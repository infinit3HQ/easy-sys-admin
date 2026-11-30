package fleet

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/hostops/proto"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
)

// rebootTestServer adds a server with every helper action to a group.
func rebootTestServer(t *testing.T, s *Service, accountID int64, groupID *int64, name, host string, hostsControlPlane bool) store.Server {
	t.Helper()
	srv := store.Server{AccountID: accountID, GroupID: groupID, Name: name, Host: host, Port: 22, Username: "esa", Enrollment: "pending",
		ProtectedContainers: store.JSON("[]"), HelperCapabilities: store.MustJSON(proto.Capabilities()), HostsControlPlane: hostsControlPlane,
		CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if err := s.db.Omit("Account", "Group").Create(&srv).Error; err != nil {
		t.Fatal(err)
	}
	return srv
}

func TestRebootWaitsForAPlan(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	owner := signIn(t, s, "plan-reboot")
	g, err := s.CreateGroup(ctx, owner, GroupInput{Name: "gated", Timezone: "UTC",
		Clean:   CleanPolicy{Days: []string{"sun"}, Time: "03:00", JournalSize: "200M"},
		Updates: UpdatePolicy{Days: []string{"sun"}, Time: "04:00", PlanRequired: true}})
	if err != nil {
		t.Fatal(err)
	}
	srv := rebootTestServer(t, s, owner.AccountID, &g.ID, "web", "10.0.0.21", false)

	var verr *ValidationError
	if _, err := s.StartRun(ctx, owner, RunRequest{Kind: RunReboot, GroupID: &g.ID}); !errors.As(err, &verr) || verr.Field != "kind" {
		t.Fatalf("a direct reboot of the group must wait for a plan, got %v", err)
	}
	if _, err := s.StartRun(ctx, owner, RunRequest{Kind: RunReboot, ServerIDs: []int64{srv.ID}}); !errors.As(err, &verr) || verr.Field != "kind" {
		t.Fatalf("a direct reboot of a server in the group must wait for a plan, got %v", err)
	}
	token := owner
	token.Source, token.TokenID, token.Scopes = SourceAPI, 7, []Scope{ScopeRead, ScopeActions}
	if _, err := s.StartRun(ctx, token, RunRequest{Kind: RunReboot, GroupID: &g.ID}); !errors.As(err, &verr) || verr.Field != "kind" {
		t.Fatalf("a token reboot must wait for a plan, got %v", err)
	}
	if _, err := s.StartRun(ctx, System(owner.AccountID), RunRequest{Kind: RunReboot, GroupID: &g.ID}); !errors.As(err, &verr) || verr.Field != "kind" {
		t.Fatalf("a scheduled reboot must wait for a plan, got %v", err)
	}
	var n int64
	s.db.Model(&store.Run{}).Where("account_id = ?", owner.AccountID).Count(&n)
	if n != 0 {
		t.Fatalf("a refused reboot recorded %d runs", n)
	}

	plan, err := s.ProposePlan(ctx, token, PlanBody{Kind: RunReboot, GroupID: &g.ID, BuildCache: true, RebootIfRequired: true, Packages: []string{"bash"}})
	if err != nil {
		t.Fatal(err)
	}
	b := plan.Body
	if b.BuildCache || b.RebootIfRequired || b.Packages != nil || len(b.PinnedServerIDs) != 1 || b.PinnedServerIDs[0] != srv.ID {
		t.Fatalf("a reboot plan keeps only its servers: %+v", b)
	}
	if _, err := s.ExecutePlan(ctx, token, plan.ID); err == nil {
		t.Fatal("an unapproved reboot plan ran")
	}
	if _, err := s.ApprovePlan(ctx, token, plan.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a token must not approve a reboot plan, got %v", err)
	}
	if _, err := s.ApprovePlan(ctx, owner, plan.ID); err != nil {
		t.Fatal(err)
	}
	run, err := s.ExecutePlan(ctx, token, plan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if run.Kind != RunReboot || len(run.Servers) != 1 || run.Servers[0].ServerID != srv.ID {
		t.Fatalf("plan run: %+v", run)
	}
	s.Wait()
	var entries int64
	s.db.Model(&store.AuditEntry{}).Where("account_id = ? AND action IN ?", owner.AccountID, []string{"plan.propose", "plan.approve", "plan.execute"}).Count(&entries)
	if entries != 3 {
		t.Fatalf("want 3 plan audit entries, got %d", entries)
	}

	// A server added to the group since cancels the reboot approval.
	again, err := s.ProposePlan(ctx, token, PlanBody{Kind: RunReboot, GroupID: &g.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApprovePlan(ctx, owner, again.ID); err != nil {
		t.Fatal(err)
	}
	rebootTestServer(t, s, owner.AccountID, &g.ID, "late", "10.0.0.22", false)
	if _, err := s.ExecutePlan(ctx, token, again.ID); err == nil {
		t.Fatal("a reboot approval reached a server added later")
	}
}

func TestRebootWithoutAPlanRuleStartsDirectly(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	owner := signIn(t, s, "plan-reboot-open")
	g, err := s.CreateGroup(ctx, owner, GroupInput{Name: "open", Timezone: "UTC",
		Clean:   CleanPolicy{Days: []string{"sun"}, Time: "03:00", JournalSize: "200M"},
		Updates: UpdatePolicy{Days: []string{"sun"}, Time: "04:00"}})
	if err != nil {
		t.Fatal(err)
	}
	host := rebootTestServer(t, s, owner.AccountID, &g.ID, "esa-host", "10.0.0.23", true)
	run, err := s.StartRun(ctx, System(owner.AccountID), RunRequest{Kind: RunReboot, GroupID: &g.ID})
	if err != nil {
		t.Fatal(err)
	}
	s.Wait()
	run, err = s.GetRun(ctx, owner, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if run.Trigger != string(TriggerSchedule) || len(run.Servers) != 1 || run.Servers[0].ServerID != host.ID || run.Servers[0].Status != "skipped" {
		t.Fatalf("a scheduled reboot must skip the control plane host: %+v", run)
	}
}
