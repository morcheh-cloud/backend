package auth

import (
	"encoding/base32"
	"testing"
	"time"
)

// RFC 6238 appendix B, SHA-1, cut to 6 digits.
func TestTotpVectors(t *testing.T) {
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	cases := map[int64]string{
		59:          "287082",
		1111111109:  "081804",
		1111111111:  "050471",
		1234567890:  "005924",
		2000000000:  "279037",
		20000000000: "353130",
	}
	for unix, code := range cases {
		now := time.Unix(unix, 0)
		if got := CheckTotp(secret, code, now); got != TotpStep(now) {
			t.Errorf("%d: code %s gave step %d, want %d", unix, code, got, TotpStep(now))
		}
	}
}

func TestTotpSkewAndJunk(t *testing.T) {
	secret, err := NewTotpSecret()
	if err != nil {
		t.Fatal(err)
	}
	key, _ := b32.DecodeString(secret)
	now := time.Unix(1_800_000_000, 0)
	prev := totpCode(key, TotpStep(now)-1)
	if CheckTotp(secret, prev, now) != TotpStep(now)-1 {
		t.Error("a code one step old should count")
	}
	old := totpCode(key, TotpStep(now)-3)
	if CheckTotp(secret, old, now) != 0 {
		t.Error("a code three steps old shouldn't count")
	}
	spaced := totpCode(key, TotpStep(now))
	if CheckTotp(secret, spaced[:3]+" "+spaced[3:], now) == 0 {
		t.Error("spaces should be ignored")
	}
	for _, junk := range []string{"", "12345", "abcdef", "1234567"} {
		if CheckTotp(secret, junk, now) != 0 {
			t.Errorf("%q matched", junk)
		}
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes, hashes, err := NewRecoveryCodes()
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != RecoveryCodeCount || len(hashes) != RecoveryCodeCount {
		t.Fatalf("got %d codes", len(codes))
	}
	c := codes[0]
	if len(c) != 11 || c[5] != '-' {
		t.Errorf("shape: %q", c)
	}
	lower := []byte(c)
	for i := range lower {
		if lower[i] >= 'A' && lower[i] <= 'Z' {
			lower[i] += 'a' - 'A'
		}
	}
	if string(HashRecoveryCode(string(lower[:5])+" "+string(lower[6:]))) != string(hashes[0]) {
		t.Error("case and separators should not matter")
	}
}
