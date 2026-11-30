package fleet

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
)

type exportPost struct {
	url    string
	secret string
	body   []byte
}

// fakeExporter records audit exports. It also satisfies Notifier.
type fakeExporter struct {
	mu     sync.Mutex
	posts  []exportPost
	frames [][]byte
	fail   error
}

func (f *fakeExporter) Send(context.Context, store.NotifyChannel, []byte, Message) error { return nil }

func (f *fakeExporter) PostSigned(_ context.Context, url string, secret, body []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return f.fail
	}
	f.posts = append(f.posts, exportPost{url: url, secret: string(secret), body: body})
	return nil
}

func (f *fakeExporter) SendSyslog(_ context.Context, _ string, _ int, frames [][]byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return f.fail
	}
	f.frames = append(f.frames, frames...)
	return nil
}

func (f *fakeExporter) entries(t *testing.T) []auditExportEntry {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []auditExportEntry
	for _, p := range f.posts {
		var body struct {
			Source  string             `json:"source"`
			Entries []auditExportEntry `json:"entries"`
		}
		if err := json.Unmarshal(p.body, &body); err != nil {
			t.Fatal(err)
		}
		out = append(out, body.Entries...)
	}
	return out
}

func newWebhook(t *testing.T, s *Service, a Actor, name string) (AuditSinkView, string) {
	t.Helper()
	v, secret, err := s.CreateAuditSink(context.Background(), a, AuditSinkInput{Name: name, Kind: "webhook", URL: "https://audit.example.com/in/tok123?k=v"})
	if err != nil {
		t.Fatal(err)
	}
	return v, secret
}

func sinkRow(t *testing.T, s *Service, id int64) store.AuditSink {
	t.Helper()
	var row store.AuditSink
	if err := s.db.Where("id = ?", id).Take(&row).Error; err != nil {
		t.Fatal(err)
	}
	return row
}

func TestAuditSinksAreOwnerOnlyAndAudited(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	owner := signIn(t, s, "owner")
	v, secret := newWebhook(t, s, owner, "SIEM")
	if !strings.HasPrefix(secret, "esa_whsec_") || len(secret) < 40 {
		t.Fatalf("secret %q", secret)
	}
	if v.Target != "audit.example.com" {
		t.Fatalf("target shows more than the host: %q", v.Target)
	}
	row := sinkRow(t, s, v.ID)
	if strings.Contains(row.ConfigEnc, secret) || strings.Contains(row.ConfigEnc, "tok123") {
		t.Fatal("config stored in the clear")
	}
	if _, err := s.box.Open(row.ConfigEnc, auditSinkContext(v.ID+1)); err == nil {
		t.Fatal("sealed config opens in another row's context")
	}

	for _, role := range []Role{RoleAdmin, RoleViewer} {
		b := owner
		b.Role = role
		if _, err := s.ListAuditSinks(ctx, b); !errors.Is(err, ErrForbidden) {
			t.Fatalf("%s list: %v", role, err)
		}
		if _, _, err := s.CreateAuditSink(ctx, b, AuditSinkInput{Name: "x", Kind: "webhook", URL: "https://a.example.com"}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("%s create: %v", role, err)
		}
		if _, _, err := s.UpdateAuditSink(ctx, b, v.ID, AuditSinkUpdate{RotateSecret: true}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("%s update: %v", role, err)
		}
		if err := s.DeleteAuditSink(ctx, b, v.ID); !errors.Is(err, ErrForbidden) {
			t.Fatalf("%s delete: %v", role, err)
		}
	}
	other := signIn(t, s, "other")
	if list, err := s.ListAuditSinks(ctx, other); err != nil || len(list) != 0 {
		t.Fatalf("other account sees %d destinations, %v", len(list), err)
	}
	if _, _, err := s.UpdateAuditSink(ctx, other, v.ID, AuditSinkUpdate{RotateSecret: true}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other account update: %v", err)
	}
	if err := s.DeleteAuditSink(ctx, other, v.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other account delete: %v", err)
	}

	off := false
	_, next, err := s.UpdateAuditSink(ctx, owner, v.ID, AuditSinkUpdate{RotateSecret: true, Enabled: &off})
	if err != nil || next == "" || next == secret {
		t.Fatalf("rotate: %q %v", next, err)
	}
	if cfg, err := s.openSink(sinkRow(t, s, v.ID)); err != nil || cfg.Secret != next {
		t.Fatalf("rotated secret not stored: %v", err)
	}
	if _, again, err := s.UpdateAuditSink(ctx, owner, v.ID, AuditSinkUpdate{}); err != nil || again != "" {
		t.Fatalf("an update without rotateSecret returned a secret: %q %v", again, err)
	}
	if err := s.DeleteAuditSink(ctx, owner, v.ID); err != nil {
		t.Fatal(err)
	}

	var rows []store.AuditEntry
	if err := s.db.Where("account_id = ? AND action LIKE 'audit_sink.%'", owner.AccountID).Order("id").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, r := range rows {
		actions = append(actions, r.Action)
		if strings.Contains(r.Detail, "whsec") || strings.Contains(r.Detail, "tok123") {
			t.Fatalf("audit detail holds a secret: %s", r.Detail)
		}
	}
	if strings.Join(actions, ",") != "audit_sink.create,audit_sink.update,audit_sink.delete" {
		t.Fatalf("audit actions %v", actions)
	}
}

func TestAuditSinkValidation(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	a := signIn(t, s, "owner")
	for _, in := range []AuditSinkInput{
		{Name: "a", Kind: "webhook", URL: "http://audit.example.com"},
		{Name: "a", Kind: "webhook", URL: "https://user:pw@audit.example.com"},
		{Name: "a", Kind: "webhook", URL: "https://169.254.169.254/latest"},
		{Name: "a", Kind: "webhook", URL: "https://127.0.0.1/in"},
		{Name: "a", Kind: "syslog", Host: "10.0.0.5"},
		{Name: "a", Kind: "syslog", Host: "bad host;"},
		{Name: "a", Kind: "syslog", Host: "logs.example.com", Port: 70000},
		{Name: "a", Kind: "email"},
		{Name: "", Kind: "syslog", Host: "logs.example.com"},
	} {
		var ve *ValidationError
		if _, _, err := s.CreateAuditSink(ctx, a, in); !errors.As(err, &ve) {
			t.Fatalf("%+v: %v", in, err)
		}
	}
	v, secret, err := s.CreateAuditSink(ctx, a, AuditSinkInput{Name: "logs", Kind: "syslog", Host: "logs.example.com"})
	if err != nil || secret != "" || v.Target != "logs.example.com:6514" {
		t.Fatalf("syslog: %+v %q %v", v, secret, err)
	}
	if _, _, err := s.UpdateAuditSink(ctx, a, v.ID, AuditSinkUpdate{RotateSecret: true}); err == nil {
		t.Fatal("syslog destination rotated a secret")
	}
	s.allowPrivate = true
	if _, _, err := s.CreateAuditSink(ctx, a, AuditSinkInput{Name: "lan", Kind: "syslog", Host: "10.0.0.5"}); err != nil {
		t.Fatalf("private address with ESA_ALLOW_PRIVATE_NETWORKS: %v", err)
	}
}

func TestAuditSinkCap(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	a := signIn(t, s, "owner")
	for i := range maxAuditSinks {
		if _, _, err := s.CreateAuditSink(ctx, a, AuditSinkInput{Name: "s" + strconv.Itoa(i), Kind: "syslog", Host: "logs.example.com"}); err != nil {
			t.Fatal(err)
		}
	}
	var ce *ConflictError
	if _, _, err := s.CreateAuditSink(ctx, a, AuditSinkInput{Name: "one more", Kind: "syslog", Host: "logs.example.com"}); !errors.As(err, &ce) {
		t.Fatalf("over the cap: %v", err)
	}
}

func TestAuditExportDeliversFromTheCursor(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	f := &fakeExporter{}
	s.notifier = f
	a := signIn(t, s, "owner")
	for i := range 3 {
		s.audit(ctx, nil, a, "test.entry", strconv.Itoa(i), map[string]any{"i": i, "html": "<b>"})
	}
	v, secret := newWebhook(t, s, a, "SIEM")
	s.DeliverAuditExports(ctx)

	got := f.entries(t)
	var want []int64
	if err := s.db.Model(&store.AuditEntry{}).Where("account_id = ?", a.AccountID).Order("id").Pluck("id", &want).Error; err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("delivered %d rows, want %d", len(got), len(want))
	}
	f.mu.Lock()
	if f.posts[0].secret != secret || f.posts[0].url != "https://audit.example.com/in/tok123?k=v" {
		t.Fatalf("post went to %q with the wrong secret", f.posts[0].url)
	}
	f.mu.Unlock()
	// A receiver can recompute every hash from the exported fields alone.
	var prev []byte
	for i, e := range got {
		if e.ID != want[i] || e.Hash == nil {
			t.Fatalf("entry %d: %+v", i, e)
		}
		if e.PrevHash != nil {
			p, _ := hex.DecodeString(*e.PrevHash)
			if i > 0 && !bytes.Equal(p, prev) {
				t.Fatalf("entry %d does not link to the one before", e.ID)
			}
			prev = p
		}
		at, err := time.Parse(time.RFC3339Nano, e.CreatedAt)
		if err != nil {
			t.Fatal(err)
		}
		acc := e.AccountID
		h, err := store.AuditHash(prev, store.AuditEntry{ID: e.ID, AccountID: &acc, UserID: e.UserID, Action: e.Action,
			Target: e.Target, Source: e.Source, CreatedAt: at, Detail: string(e.Detail)})
		if err != nil || hex.EncodeToString(h) != *e.Hash {
			t.Fatalf("entry %d: recomputed hash does not match: %v", e.ID, err)
		}
		prev = h
	}
	row := sinkRow(t, s, v.ID)
	if row.DeliveredID != want[len(want)-1] || row.LastDeliveredAt == nil || row.LeaseUntil != nil {
		t.Fatalf("after delivery: %+v", row)
	}

	s.DeliverAuditExports(ctx)
	if n := len(f.entries(t)); n != len(want) {
		t.Fatalf("nothing new, but %d rows were sent", n-len(want))
	}

	s.audit(ctx, nil, a, "test.later", "", nil)
	f.fail = errors.New("connection refused")
	s.DeliverAuditExports(ctx)
	row = sinkRow(t, s, v.ID)
	if row.Failures != 1 || row.LastError == "" || row.NextAttemptAt == nil || !row.NextAttemptAt.After(s.now()) || row.DeliveredID != want[len(want)-1] {
		t.Fatalf("after a failure: %+v", row)
	}
	f.fail = nil
	s.DeliverAuditExports(ctx)
	if n := len(f.entries(t)); n != len(want) {
		t.Fatal("tried again before the wait was over")
	}
	if err := s.db.Exec(`UPDATE audit_sinks SET next_attempt_at = ? WHERE id = ?`, s.now().Add(-time.Second), v.ID).Error; err != nil {
		t.Fatal(err)
	}
	s.DeliverAuditExports(ctx)
	all := f.entries(t)
	if len(all) != len(want)+1 || all[len(all)-1].Action != "test.later" {
		t.Fatalf("after the wait: %d entries", len(all))
	}
	row = sinkRow(t, s, v.ID)
	if row.Failures != 0 || row.LastError != "" || row.NextAttemptAt != nil {
		t.Fatalf("success did not clear the failure: %+v", row)
	}
	views, err := s.ListAuditSinks(ctx, a)
	if err != nil || len(views) != 1 || views[0].Pending != 0 {
		t.Fatalf("list: %+v %v", views, err)
	}
}

func TestAuditExportRespectsLeaseAndDisable(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	f := &fakeExporter{}
	s.notifier = f
	a := signIn(t, s, "owner")
	v, _ := newWebhook(t, s, a, "SIEM")
	// Another process holds this destination.
	if err := s.db.Exec(`UPDATE audit_sinks SET lease_holder = 'other', lease_until = ? WHERE id = ?`, s.now().Add(time.Minute), v.ID).Error; err != nil {
		t.Fatal(err)
	}
	s.DeliverAuditExports(ctx)
	if len(f.entries(t)) != 0 {
		t.Fatal("delivered while another process held the lease")
	}
	if err := s.db.Exec(`UPDATE audit_sinks SET lease_until = ? WHERE id = ?`, s.now().Add(-time.Second), v.ID).Error; err != nil {
		t.Fatal(err)
	}
	off := false
	if _, _, err := s.UpdateAuditSink(ctx, a, v.ID, AuditSinkUpdate{Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	s.DeliverAuditExports(ctx)
	if len(f.entries(t)) != 0 {
		t.Fatal("delivered to a disabled destination")
	}
	on := true
	if _, _, err := s.UpdateAuditSink(ctx, a, v.ID, AuditSinkUpdate{Enabled: &on}); err != nil {
		t.Fatal(err)
	}
	s.DeliverAuditExports(ctx)
	if len(f.entries(t)) == 0 {
		t.Fatal("an expired lease blocked delivery")
	}
}

func TestAuditExportSyslogFrames(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	f := &fakeExporter{}
	s.notifier = f
	a := signIn(t, s, "owner")
	if _, _, err := s.CreateAuditSink(ctx, a, AuditSinkInput{Name: "logs", Kind: "syslog", Host: "logs.example.com"}); err != nil {
		t.Fatal(err)
	}
	s.DeliverAuditExports(ctx)
	if len(f.frames) == 0 {
		t.Fatal("no frames")
	}
	for _, fr := range f.frames {
		n, msg, ok := strings.Cut(string(fr), " ")
		if !ok {
			t.Fatalf("no length prefix: %q", fr)
		}
		if l, err := strconv.Atoi(n); err != nil || l != len(msg) {
			t.Fatalf("length %s for %d bytes", n, len(msg))
		}
		if !strings.HasPrefix(msg, "<110>1 ") {
			t.Fatalf("header %q", msg)
		}
		head, body, ok := strings.Cut(msg, " - \xEF\xBB\xBF")
		if !ok {
			t.Fatalf("no structured data marker and BOM: %q", msg)
		}
		fields := strings.Fields(head)
		if len(fields) != 6 || fields[2] != "localhost" || fields[3] != "esa" || fields[4] != "-" {
			t.Fatalf("header fields %q", fields)
		}
		var e auditExportEntry
		if err := json.Unmarshal([]byte(body), &e); err != nil || e.Hash == nil || fields[5] != e.Action || fields[1] != e.CreatedAt {
			t.Fatalf("body %q: %v", body, err)
		}
	}
}

func TestResealCoversAuditSinks(t *testing.T) {
	s := newTestService(t)
	a := signIn(t, s, "owner")
	newWebhook(t, s, a, "SIEM")
	rep, err := s.Reseal(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range rep.Classes {
		if c.Name == "audit export destinations" {
			if c.Total != 1 || c.Current != 1 {
				t.Fatalf("class %+v", c)
			}
			return
		}
	}
	t.Fatal("reseal does not list audit export destinations")
}
