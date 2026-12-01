package api

import (
	"testing"

	"github.com/google/uuid"

	"github.com/morche/backend/internal/database/sqlc"
	"github.com/morche/backend/internal/vsphere"
)

func TestWebMKSOnlyKnownHosts(t *testing.T) {
	c := sqlc.PveCluster{Url: "https://vcenter.example.com"}
	hosts := []string{"esxi1.example.com"}
	ok := []vsphere.Ticket{
		{Ticket: "a", Host: "esxi1.example.com"},
		{Ticket: "a"}, // no host = the vCenter
		{Ticket: "a", URL: "wss://ESXI1.example.com/ticket/a"},
	}
	for _, tk := range ok {
		if _, err := webmksURL(c, tk, hosts); err != nil {
			t.Errorf("%+v refused: %v", tk, err)
		}
	}
	bad := []vsphere.Ticket{
		{Ticket: "a", Host: "169.254.169.254"},
		{Ticket: "a", URL: "wss://evil.example.org/ticket/a"},
		{Ticket: "a", Host: "esxi1.example.com", Port: 6443},
	}
	for _, tk := range bad {
		if _, err := webmksURL(c, tk, hosts); err == nil {
			t.Errorf("%+v allowed", tk)
		}
	}
}

func TestSavedSecretNeedsSameTransport(t *testing.T) {
	tun := uuid.New()
	pinned := &sqlc.PveCluster{Fingerprint: "AA"}
	checked := &sqlc.PveCluster{}
	skipped := &sqlc.PveCluster{TlsSkipVerify: true}
	cases := []struct {
		name string
		prev *sqlc.PveCluster
		fp   string
		skip bool
		tun  *uuid.UUID
		want bool
	}{
		{"same pin", pinned, "AA", false, nil, true},
		{"pin dropped", pinned, "", true, nil, false},
		{"pin changed", pinned, "BB", false, nil, false},
		{"check kept", checked, "", false, nil, true},
		{"check now skipped", checked, "", true, nil, false},
		{"pin added over a CA check", checked, "AA", false, nil, false},
		{"still skipped", skipped, "", true, nil, true},
		{"tunnel added", checked, "", false, &tun, false},
		{"skip replaced by a pin", skipped, "AA", false, nil, true},
	}
	for _, c := range cases {
		if got := keepsTransport(c.prev, c.fp, c.skip, c.tun); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}
