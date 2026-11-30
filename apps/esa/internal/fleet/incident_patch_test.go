package fleet

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/hostops/proto"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
)

func TestNoticePatchPlan(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	a, stranger := signIn(t, s, "patch-owner"), signIn(t, s, "patch-stranger")
	srv := lifecycleServer(t, s, a, "patch-test")
	now := s.now()
	overdue := now.Add(-8 * 24 * time.Hour)
	state := store.ServerState{ServerID: srv.ID, Status: "ok", UpdatesAt: &now, Reasons: store.JSON("[]"), SecuritySeen: store.MustJSON(map[string]time.Time{"openssl": overdue, "new-package": now, "held": overdue}),
		Updates: store.MustJSON(proto.PendingUpdates{Packages: []proto.PendingPackage{{Name: "openssl", Security: true, From: "1", To: "2"}, {Name: "new-package", Security: true}, {Name: "held", Security: true}}, Held: []string{"held"}})}
	if err := s.db.Create(&state).Error; err != nil {
		t.Fatal(err)
	}
	s.openIncident(ctx, a.AccountID, srv.ID, string(AlertSecurityUpdate), "", "overdue", true)
	notices, err := s.ListIncidents(ctx, a, IncidentFilter{})
	if err != nil || len(notices) != 1 {
		t.Fatalf("notices %v, %v", notices, err)
	}
	id := notices[0].ID
	want := []string{"openssl"}
	if got := incidentState(t, s, a, id); !slices.Equal(got.PatchPackages, want) {
		t.Fatalf("eligible %v", got.PatchPackages)
	}
	if _, err := s.DraftIncidentPatchPlan(ctx, stranger, id, want, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other space: %v", err)
	}
	viewer := a
	viewer.Role = RoleViewer
	if _, err := s.DraftIncidentPatchPlan(ctx, viewer, id, want, nil); !errors.Is(err, ErrForbidden) {
		t.Fatalf("viewer: %v", err)
	}
	if _, err := s.DraftIncidentPatchPlan(ctx, a, id, []string{"new-package"}, nil); err == nil {
		t.Fatal("accepted a different package")
	}
	type result struct {
		plan PlanView
		err  error
	}
	results := make(chan result, 2)
	for range 2 {
		go func() { p, e := s.DraftIncidentPatchPlan(ctx, a, id, want, nil); results <- result{p, e} }()
	}
	first, second := <-results, <-results
	if first.err != nil || second.err != nil || first.plan.ID != second.plan.ID || !slices.Equal(first.plan.Body.Packages, want) || !slices.Equal(first.plan.Body.PinnedServerIDs, []int64{srv.ID}) {
		t.Fatalf("concurrent drafts: %+v %+v", first, second)
	}
	got := incidentState(t, s, a, id)
	if got.PatchPlan == nil || got.PatchPlan.ID != first.plan.ID || got.State != "open" || got.PatchPlan.Status != "submitted" {
		t.Fatalf("linked notice: %+v", got)
	}
	if n := auditCount(t, s, a.AccountID, "incident.patch_plan", 0); n != 1 {
		t.Fatalf("audit count %d", n)
	}
	if err := s.db.Model(&state).Update("updates_at", now.Add(-24*time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
	if got := incidentState(t, s, a, id); len(got.PatchPackages) != 0 || got.PatchPlan == nil {
		t.Fatal("stale evidence should keep plan and hide draft action")
	}
}

func TestAvailableHostFix(t *testing.T) {
	m := VulnMatch{PackageType: "deb", Version: "1.0-1", FixState: "fixed", FixedIn: []string{"1.0-3"}}
	p := proto.PendingPackage{From: "1.0-1", To: "1.0-4"}
	if !availableHostFix(m, p) {
		t.Fatal("newer Debian update covers fix")
	}
	p.To = "1.0-2"
	if availableHostFix(m, p) {
		t.Fatal("candidate predates fix")
	}
	p.To = "1.0-3"
	m.PackageType = "rpm"
	if !availableHostFix(m, p) {
		t.Fatal("exact RPM update covers fix")
	}
	m.ImageTag = "test:local"
	if availableHostFix(m, p) {
		t.Fatal("host package matched image")
	}
	m.ImageTag, m.PackageType = "", ""
	if availableHostFix(m, p) {
		t.Fatal("unknown package type matched host")
	}
}

func TestDraftRPMPatchFromScan(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	a := signIn(t, s, "rpm-notice")
	srv := lifecycleServer(t, s, a, "rocky")
	now := s.now()
	pending := proto.PendingUpdates{Packages: []proto.PendingPackage{
		{Name: "openssl.x86_64", From: "1", To: "2"}, {Name: "openssl.i686", From: "1", To: "2"},
	}}
	if err := s.db.Create(&store.ServerState{ServerID: srv.ID, Status: "ok", UpdatesAt: &now, Updates: store.MustJSON(pending)}).Error; err != nil {
		t.Fatal(err)
	}
	raw := `{"descriptor":{"name":"grype","db":{"built":"` + now.UTC().Format(time.RFC3339) + `"}},"matches":[{"artifact":{"type":"rpm","name":"openssl","version":"1","purl":"pkg:rpm/rocky/openssl@1?arch=x86_64"},"vulnerability":{"id":"CVE-test","knownExploited":[{}],"fix":{"state":"fixed","versions":["2"]}}}]}`
	if _, err := s.ImportScan(ctx, a, srv.ID, []byte(raw)); err != nil {
		t.Fatal(err)
	}
	notices, err := s.ListIncidents(ctx, a, IncidentFilter{})
	if err != nil || len(notices) != 1 {
		t.Fatalf("notices %v, %v", notices, err)
	}
	names := []string{"openssl.x86_64"}
	if got := incidentState(t, s, a, notices[0].ID); !slices.Equal(got.PatchPackages, names) {
		t.Fatalf("matched packages %v", got.PatchPackages)
	}
	token := a
	token.Source, token.TokenID, token.Scopes = SourceAPI, 1, []Scope{ScopeActions}
	if _, err := s.LatestScan(ctx, token, srv.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("actions token read a scan: %v", err)
	}
	plan, err := s.DraftIncidentPatchPlan(ctx, token, notices[0].ID, names, nil)
	if err != nil || !slices.Equal(plan.Body.Packages, names) {
		t.Fatalf("actions token draft: %v %v", plan.Body.Packages, err)
	}
}
