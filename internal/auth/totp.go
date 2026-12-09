package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Two-step sign-in with an authenticator app: TOTP as in RFC 6238 with the
// settings every app understands (SHA-1, 6 digits, 30 seconds).

const (
	totpPeriod = 30
	totpDigits = 6
	// A code one step either side still counts: phone clocks drift.
	totpSkew = 1
	// RecoveryCodeCount is how many one-time codes a person gets.
	RecoveryCodeCount = 10
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTotpSecret returns 20 random bytes in base32, the form apps take.
func NewTotpSecret() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return b32.EncodeToString(b), nil
}

// TotpURI is what the QR code holds (otpauth://totp/Issuer:account?...).
func TotpURI(secret, issuer, account string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(totpDigits))
	q.Set("period", fmt.Sprint(totpPeriod))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

func totpCode(key []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	n := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", totpDigits, n%1_000_000)
}

// TotpStep is the time step a moment falls in.
func TotpStep(t time.Time) int64 { return t.Unix() / totpPeriod }

// CheckTotp returns the time step the code belongs to, or 0 when it matches
// none near now. The caller refuses a step it has seen, so a code works once.
func CheckTotp(secret, code string, now time.Time) int64 {
	code = CleanCode(code)
	if len(code) != totpDigits {
		return 0
	}
	key, err := b32.DecodeString(strings.ToUpper(secret))
	if err != nil || len(key) == 0 {
		return 0
	}
	cur := TotpStep(now)
	for d := int64(-totpSkew); d <= totpSkew; d++ {
		if hmac.Equal([]byte(totpCode(key, cur+d)), []byte(code)) {
			return cur + d
		}
	}
	return 0
}

// CleanCode drops spaces and dashes people type or paste.
func CleanCode(code string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' {
			return -1
		}
		return r
	}, strings.TrimSpace(code))
}

// recoveryAlphabet leaves out look-alikes (0/O, 1/I/L).
const recoveryAlphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"

// NewRecoveryCodes returns codes shaped XXXXX-XXXXX (~49 bits each) and the
// hashes to store.
func NewRecoveryCodes() (codes []string, hashes [][]byte, err error) {
	for range RecoveryCodeCount {
		b := make([]byte, 10)
		if _, err := rand.Read(b); err != nil {
			return nil, nil, err
		}
		var sb strings.Builder
		for i, c := range b {
			if i == 5 {
				sb.WriteByte('-')
			}
			sb.WriteByte(recoveryAlphabet[int(c)%len(recoveryAlphabet)])
		}
		code := sb.String()
		codes = append(codes, code)
		hashes = append(hashes, HashRecoveryCode(code))
	}
	return codes, hashes, nil
}

// HashRecoveryCode is how a code is stored and looked up: case, spaces and
// the dash don't matter.
func HashRecoveryCode(code string) []byte {
	h := sha256.Sum256([]byte(strings.ToUpper(CleanCode(code))))
	return h[:]
}
