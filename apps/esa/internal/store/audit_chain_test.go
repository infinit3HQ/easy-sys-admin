package store

import (
	"encoding/hex"
	"testing"
	"time"
)

func TestCanonicalJSONSortsKeysAndKeepsNumbers(t *testing.T) {
	got, err := CanonicalJSON([]byte(`{"b": [1, 2.50, {"z": null, "a": true}], "a": "<&>", "big": 12345678901234567890}`))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":"<&>","b":[1,2.50,{"a":true,"z":null}],"big":12345678901234567890}`
	if string(got) != want {
		t.Fatalf("got %s\nwant %s", got, want)
	}
	if _, err := CanonicalJSON([]byte(`{} {}`)); err == nil {
		t.Fatal("trailing data accepted")
	}
}

// The encoding is part of what an outside copy relies on. Changing it needs
// a new AuditHashVersion, not an edit here.
func TestAuditHashVersionOneIsStable(t *testing.T) {
	acc, user := int64(7), int64(3)
	e := AuditEntry{
		ID: 42, AccountID: &acc, UserID: &user, Action: "server.add", Target: "web-1",
		Detail: `{"via": 2, "name": "a"}`, Source: "web",
		CreatedAt: time.Date(2026, 1, 2, 3, 4, 5, 6000, time.UTC),
	}
	c, err := AuditCanonical(e)
	if err != nil {
		t.Fatal(err)
	}
	if want := `["esa-audit-v1",42,7,3,"server.add","web-1","web","2026-01-02T03:04:05.000006Z",{"name":"a","via":2}]`; string(c) != want {
		t.Fatalf("canonical %s", c)
	}
	first, err := AuditHash(nil, e)
	if err != nil {
		t.Fatal(err)
	}
	// sha256 of the canonical text above, checked with shasum -a 256.
	if got := hex.EncodeToString(first); got != "dfeaadfc480fc0adc2a0b5f7c3d0fb62abafedce187209e5690d6d2a2c1e6581" {
		t.Fatalf("hash %s", got)
	}
	next, _ := AuditHash(first, e)
	if hex.EncodeToString(next) == hex.EncodeToString(first) {
		t.Fatal("prev hash is not part of the hash")
	}
	e.UserID = nil
	c, _ = AuditCanonical(e)
	if want := `["esa-audit-v1",42,7,null,"server.add","web-1","web","2026-01-02T03:04:05.000006Z",{"name":"a","via":2}]`; string(c) != want {
		t.Fatalf("no user: %s", c)
	}
}
