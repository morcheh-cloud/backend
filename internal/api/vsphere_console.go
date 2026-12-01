package api

import (
	"context"
	"crypto/sha1" //nolint:gosec // ESXi names its certificate by SHA-1 thumbprint
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/coder/websocket"
	"github.com/danielgtaylor/huma/v2"

	"github.com/morche/backend/internal/database/sqlc"
	"github.com/morche/backend/internal/proxmox"
	"github.com/morche/backend/internal/vsphere"
)

// A vSphere machine's screen is WebMKS: RFB (VNC) over a websocket to the
// ESXi host that runs it, opened with a one-time ticket. As with Proxmox the
// browser only ever reaches Morche's relay; the ticket stays here.

// webmksURL is where the ticket opens the screen.
func webmksURL(c sqlc.PveCluster, t vsphere.Ticket) (string, error) {
	if strings.HasPrefix(t.URL, "wss://") {
		return t.URL, nil
	}
	base, err := url.Parse(c.Url)
	if err != nil {
		return "", err
	}
	host := t.Host
	if host == "" {
		host = base.Hostname()
	}
	port := t.Port
	if port == 0 {
		port = 443
	}
	return "wss://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/ticket/" + url.PathEscape(t.Ticket), nil
}

// thumbprintOf is a certificate's SHA-1 and SHA-256 fingerprints as AA:BB:….
func thumbprintsOf(der []byte) (string, string) {
	one := sha1.Sum(der) //nolint:gosec
	two := sha256.Sum256(der)
	return proxmox.NormalizeHex(hex.EncodeToString(one[:])), proxmox.NormalizeHex(hex.EncodeToString(two[:]))
}

// webmksTLS checks the screen's certificate: the thumbprint vSphere gave for
// the host, else the connection's own setting when it's the same address.
func webmksTLS(c sqlc.PveCluster, target string, t vsphere.Ticket) *tls.Config {
	want := proxmox.NormalizeHex(strings.ReplaceAll(t.Thumbprint, ":", ""))
	if want != "" {
		return &tls.Config{
			MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, //nolint:gosec // checked below
			VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				if len(raw) == 0 {
					return errors.New("no certificate")
				}
				one, two := thumbprintsOf(raw[0])
				if want != one && want != two {
					return errors.New("the host's certificate isn't the one vSphere named")
				}
				return nil
			},
		}
	}
	base, _ := url.Parse(c.Url)
	u, _ := url.Parse(target)
	if base != nil && u != nil && base.Hostname() == u.Hostname() {
		return proxmox.TLSConfig(c.Fingerprint, c.TlsSkipVerify)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: c.TlsSkipVerify} //nolint:gosec // the user's choice
}

func (h *pveHandler) dialWebMKS(ctx context.Context, c sqlc.PveCluster, t vsphere.Ticket) (*websocket.Conn, error) {
	target, err := webmksURL(c, t)
	if err != nil {
		return nil, err
	}
	dial := pveConnection{allowInternal: c.AllowInternal, dial: h.tunnelDial(c.WorkspaceID, c.TunnelID)}.dialer()
	hc := &http.Client{
		Transport: &http.Transport{Proxy: nil, DialContext: dial, TLSClientConfig: webmksTLS(c, target, t)},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	conn, _, err := websocket.Dial(ctx, target, &websocket.DialOptions{HTTPClient: hc, Subprotocols: []string{"binary"}})
	if err != nil {
		_, msg := pveStatus(err)
		return nil, errors.New(cmpOr(msg, err.Error()))
	}
	return conn, nil
}

func registerVSphereConsole(api huma.API, h *pveHandler) {
	huma.Register(api, huma.Operation{
		OperationID: "open-vsphere-console", Method: http.MethodPost, Path: "/pve-clusters/{id}/vsphere/vms/{vmid}/console",
		Summary: "Open a vSphere machine's screen",
		Description: "Then connect a websocket to `/pve-clusters/{id}/console/connect?token=`: it carries the screen's RFB (VNC) bytes both ways (WebMKS). " +
			"Morche's vSphere user needs the privilege VirtualMachine.Interact.ConsoleInteract.",
		Tags: []string{"Virtual machines"},
	}, func(ctx context.Context, in *struct{ VSphereVMPath }) (*struct{ Body PVEConsole }, error) {
		c, cl, err := h.withVSphere(ctx, in.ID)
		if err != nil {
			return nil, err
		}
		state, err := cl.PowerState(ctx, in.VMID)
		if err != nil {
			if vsphere.IsMissing(err) {
				return nil, huma.Error404NotFound(fmt.Sprintf("Machine vm-%d not found", in.VMID))
			}
			return nil, vsError(err)
		}
		if state != "running" {
			return nil, huma.Error409Conflict("Start the machine first: its screen needs it running.")
		}
		t, err := cl.ConsoleTicket(ctx, in.VMID)
		if err != nil {
			return nil, vsError(err)
		}
		token := consoles.put(pveConsoleGrant{
			cluster: c.ID, user: principalOf(ctx).User.ID, vmid: in.VMID, mode: "webmks", webmks: &t,
		})
		return &struct{ Body PVEConsole }{Body: PVEConsole{Token: token, Mode: "webmks", Node: t.Host, Kind: "vmware"}}, nil
	})
}
