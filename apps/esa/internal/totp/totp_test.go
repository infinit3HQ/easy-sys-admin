package totp

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

// rfcSecret is the SHA-1 seed from RFC 6238 appendix B.
var rfcSecret = []byte("12345678901234567890")

func TestRFC6238Vectors(t *testing.T) {
	for _, tc := range []struct {
		unix int64
		want string
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
		{1234567890, "89005924"},
		{2000000000, "69279037"},
		{20000000000, "65353130"},
	} {
		step := Step(time.Unix(tc.unix, 0))
		if got := code(rfcSecret, step, 8); got != tc.want {
			t.Errorf("t=%d: got %s, want %s", tc.unix, got, tc.want)
		}
		// Six digits are the last six of the eight.
		if got := Code(rfcSecret, step); got != tc.want[2:] {
			t.Errorf("t=%d: 6 digits got %s, want %s", tc.unix, got, tc.want[2:])
		}
	}
}

func TestRFC4226Vectors(t *testing.T) {
	want := []string{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"}
	for i, w := range want {
		if got := Code(rfcSecret, int64(i)); got != w {
			t.Errorf("counter %d: got %s, want %s", i, got, w)
		}
	}
}

func TestVerifySkewAndReplay(t *testing.T) {
	now := time.Unix(1111111111, 0)
	cur := Step(now)
	for _, d := range []int64{-1, 0, 1} {
		step, ok := Verify(rfcSecret, Code(rfcSecret, cur+d), now, 0)
		if !ok || step != cur+d {
			t.Errorf("offset %d: ok=%v step=%d", d, ok, step)
		}
	}
	for _, d := range []int64{-2, 2} {
		if _, ok := Verify(rfcSecret, Code(rfcSecret, cur+d), now, 0); ok {
			t.Errorf("offset %d accepted", d)
		}
	}
	// A step at or before the last used one is refused.
	if _, ok := Verify(rfcSecret, Code(rfcSecret, cur), now, cur); ok {
		t.Error("replayed step accepted")
	}
	if _, ok := Verify(rfcSecret, Code(rfcSecret, cur-1), now, cur); ok {
		t.Error("older step accepted after a newer one")
	}
	if _, ok := Verify(rfcSecret, Code(rfcSecret, cur+1), now, cur); !ok {
		t.Error("next step refused")
	}
}

func TestVerifyFormat(t *testing.T) {
	now := time.Unix(1234567890, 0)
	c := Code(rfcSecret, Step(now))
	if _, ok := Verify(rfcSecret, c[:3]+" "+c[3:], now, 0); !ok {
		t.Error("code with a space refused")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef", "12345a", "١٢٣٤٥٦"} {
		if _, ok := Verify(rfcSecret, bad, now, 0); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestURI(t *testing.T) {
	u := URI(rfcSecret, "esa example.com", "ann@example.com")
	p, err := url.Parse(u)
	if err != nil {
		t.Fatal(err)
	}
	if p.Scheme != "otpauth" || p.Host != "totp" {
		t.Fatalf("uri %s", u)
	}
	if !strings.HasPrefix(p.Path, "/esa example.com:ann@example.com") {
		t.Errorf("label %q", p.Path)
	}
	q := p.Query()
	if q.Get("secret") != "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" || q.Get("digits") != "6" || q.Get("period") != "30" || q.Get("algorithm") != "SHA1" {
		t.Errorf("query %v", q)
	}
}

func TestNewSecret(t *testing.T) {
	a, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewSecret()
	if len(a) != SecretLen || string(a) == string(b) {
		t.Error("secrets are not random 20-byte values")
	}
}
