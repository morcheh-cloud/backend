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
	"time"

	"github.com/coder/websocket"
	"github.com/danielgtaylor/huma/v2"

	"github.com/morche/backend/internal/database/sqlc"
	"github.com/morche/backend/internal/proxmox"
	"github.com/morche/backend/internal/vsphere"
)

// A vSphere machine's screen is WebMKS: RFB (VNC) over a websocket to the
// ESXi host that runs it, opened with a one-time ticket. As with Proxmox the
// browser only ever reaches Morche's relay; the ticket stays here.

// webmksURL is where the ticket opens the screen. vSphere names the host,
// but the relay only dials what the connection already knows: the saved
// address, or an ESXi host in its inventory, on port 443 (or the saved
// address's own port). Anything else is refused, so a ticket can't point
// Morche's dialer (with its private-address and tunnel allowances)
// elsewhere.
func webmksURL(c sqlc.PveCluster, t vsphere.Ticket, hosts []string) (string, error) {
	base, err := url.Parse(c.Url)
	if err != nil {
		return "", err
	}
	host, port := t.Host, t.Port
	if u, err := url.Parse(t.URL); err == nil && u.Scheme == "wss" && u.Host != "" {
		host = u.Hostname()
		if p, err := strconv.Atoi(u.Port()); err == nil {
			port = p
		}
	}
	if host == "" {
		host = base.Hostname()
	}
	if port == 0 {
		port = 443
	}
	known := strings.EqualFold(host, base.Hostname())
	for _, h := range hosts {
		if strings.EqualFold(h, host) {
			known = true
		}
	}
	if !known {
		return "", errors.New("vSphere pointed the console at a host this connection doesn't list")
	}
	if port != 443 && strconv.Itoa(port) != base.Port() {
		return "", errors.New("vSphere pointed the console at an unexpected port")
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
	hosts := []string{}
	if inv, err := h.vsInventory(ctx, c, time.Minute); err == nil {
		for _, x := range inv.Hosts {
			hosts = append(hosts, x.Name)
		}
	}
	target, err := webmksURL(c, t, hosts)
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
		// The status only, never the raw dial error.
		st, _ := pveStatus(err)
		msg := map[string]string{
			"unreachable": "the host can't be reached from Morche",
			"tls_error":   "the host's certificate isn't the one vSphere named",
			"blocked":     "the host's address isn't allowed",
		}[st]
		return nil, errors.New(cmpOr(msg, "the host refused the console"))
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
