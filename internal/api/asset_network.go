package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/morche/backend/internal/database/sqlc"
	"github.com/morche/backend/internal/dbmon"
	"github.com/morche/backend/internal/jobs"
	"github.com/morche/backend/internal/netscan"
	"github.com/morche/backend/internal/sshpool"
	"github.com/morche/backend/internal/terminal"
)

// The "network" source of asset discovery: every online server's neighbour
// table and DHCP leases (passive), the ranges a workspace scans from a
// server inside them (nmap sweep, port fingerprint, mDNS/UPnP, SNMP), and
// MikroTik/UniFi controllers over their API. Devices become findings of
// kind network_device keyed by MAC; Morche's own servers among them are
// accepted at once, so the network map still draws them.

var deviceTypeLabels = map[string]string{
	netscan.TypeRouter: "Router", netscan.TypeSwitch: "Switch", netscan.TypeAccessPoint: "Access point",
	netscan.TypeFirewall: "Firewall", netscan.TypePrinter: "Printer", netscan.TypeCamera: "Camera",
	netscan.TypePhone: "IP phone", netscan.TypeUPS: "UPS", netscan.TypeNAS: "NAS", netscan.TypeServer: "Server",
	netscan.TypeComputer: "Computer", netscan.TypeMobile: "Phone or tablet", netscan.TypeIoT: "Smart device",
	netscan.TypeUnknown: "Device",
}

// How long one range's scan may take, all steps together.
const networkScanTimeout = 45 * time.Minute

type networkRun struct {
	mu       sync.Mutex
	obs      []netscan.Observation
	byAddr   map[string]sqlc.DiscoveryServersRow // IP or MAC → the panel server it is
	ok       bool
	problems func(string)
	vendorAt string // a server with nmap's vendor list
}

func (r *networkRun) add(o ...netscan.Observation) {
	r.mu.Lock()
	r.obs = append(r.obs, o...)
	r.mu.Unlock()
}

func (r *networkRun) fail(s string) {
	r.mu.Lock()
	r.ok = false
	r.mu.Unlock()
	r.problems(s)
}

// discoverNetwork reads the network source. ok = every range and controller
// answered (a failed one keeps its devices as they were).
func (h *assetHandler) discoverNetwork(ctx context.Context, t *jobs.Task, ws uuid.UUID, servers []sqlc.DiscoveryServersRow, problem func(string)) ([]discoveryFinding, []string, bool) {
	r := &networkRun{byAddr: map[string]sqlc.DiscoveryServersRow{}, ok: true, problems: problem}
	for _, s := range servers {
		r.byAddr[strings.ToLower(s.Host)] = s
	}

	// 1. What every online server already knows.
	t.Update(func(pr *jobs.Progress) { pr.Phase = "Reading neighbour tables" })
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for _, s := range servers {
		if s.Status != "online" {
			continue
		}
		wg.Add(1)
		go func(s sqlc.DiscoveryServersRow) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			var out string
			err := h.servers.withConn(cctx, s.ID.String(), func(c *sshpool.Conn) (err error) {
				out, err = run(cctx, c, "sh -c "+terminal.ShellQuote(netscan.LocalScript))
				return err
			})
			if err != nil {
				problem(fmt.Sprintf("%s: couldn't read its neighbours (%v)", s.Name, err))
				return
			}
			l := netscan.ParseLocal(out)
			// One device per server, whatever its interfaces: they all take
			// the first MAC (or the first address).
			primary := ""
			for _, o := range l.Own {
				if m := netscan.NormMAC(o.MAC); m != "" {
					primary = m
					break
				}
			}
			r.mu.Lock()
			for i := range l.Own {
				l.Own[i].Type, l.Own[i].Name = netscan.TypeServer, s.Name
				r.byAddr[l.Own[i].IP] = s
				if m := netscan.NormMAC(l.Own[i].MAC); m != "" {
					r.byAddr[m] = s
				}
				l.Own[i].MAC = primary
			}
			r.mu.Unlock()
			if primary != "" {
				r.add(l.Own...)
			}
			// A cloud server's neighbours are its provider's routers: only
			// private networks are the organisation's.
			for _, o := range l.Seen {
				if netscan.LANAddress(o.IP) {
					r.add(o)
				}
			}
		}(s)
	}
	wg.Wait()

	// 2. The ranges the workspace scans.
	scans, err := h.q.ListNetworkScans(ctx, ws)
	if err != nil {
		problem("Network scans: " + err.Error())
	}
	creds, _ := h.q.ListSNMPCredentials(ctx, ws)
	for _, sc := range scans {
		if !sc.Enabled {
			continue
		}
		t.Update(func(pr *jobs.Progress) { pr.Phase = "Scanning " + cmpOr(sc.Name, strings.Join(sc.Cidrs, ", ")) })
		found, err := h.scanRange(ctx, t, r, sc, creds)
		res := sqlc.SetNetworkScanResultParams{ID: sc.ID, Ok: err == nil, Found: int32(found)}
		if err != nil {
			res.Problem = err.Error()
			r.fail(fmt.Sprintf("%s: %v", cmpOr(sc.Name, sc.ServerName), err))
		}
		_ = h.q.SetNetworkScanResult(ctx, res)
	}

	// 3. Routers and controllers over their API.
	ctls, _ := h.q.ListNetworkControllers(ctx, ws)
	for _, c := range ctls {
		if !c.Enabled {
			continue
		}
		if c.ViaServerID != nil && c.ViaServerName == "" {
			// Its server left the workspace: never go through another
			// workspace's server.
			r.fail(c.Name + ": the server it was reached through isn't in this workspace any more")
			continue
		}
		t.Update(func(pr *jobs.Progress) { pr.Phase = "Reading " + c.Name })
		res, err := h.readController(ctx, controllerOf(rowController(c), h))
		out := sqlc.SetNetworkControllerResultParams{ID: c.ID, Ok: err == nil, Summary: res.Summary}
		if err != nil {
			out.Problem = err.Error()
			r.fail(fmt.Sprintf("%s: %v", c.Name, err))
		} else {
			r.add(res.Obs...)
		}
		_ = h.q.SetNetworkControllerResult(ctx, out)
	}

	// 4. Fold, name the vendors, classify and wire them together.
	t.Update(func(pr *jobs.Progress) { pr.Phase = "Working out the topology" })
	var all []netscan.Observation
	for _, o := range r.obs {
		all = append(all, o)
		all = append(all, o.ARP...)
	}
	devices := netscan.Merge(all)
	h.fillVendors(ctx, r, servers, devices)
	netscan.Classify(devices)
	devices = netscan.Wire(devices)

	var findings []discoveryFinding
	var managed []string
	for _, d := range devices {
		if len(d.IPs) == 0 && d.MAC == "" {
			continue
		}
		f, isServer := deviceFinding(d, r.byAddr)
		findings = append(findings, f)
		if isServer {
			managed = append(managed, f.key)
		}
	}
	return findings, managed, r.ok
}

// deviceFinding turns a device into a finding; isServer = it's one of
// Morche's servers.
func deviceFinding(d *netscan.Device, byAddr map[string]sqlc.DiscoveryServersRow) (discoveryFinding, bool) {
	raw, _ := json.Marshal(d)
	data := map[string]any{}
	_ = json.Unmarshal(raw, &data)
	data["ips"] = d.IPs
	data["name"] = d.Label()
	data["type_label"] = deviceTypeLabels[d.Type]
	if a := d.Attached; a != nil {
		txt := a.Name
		if a.Port != "" {
			txt = "port " + a.Port + " of " + a.Name
		}
		if a.Wifi {
			txt = "Wi-Fi of " + a.Name
		}
		data["attached_text"] = txt
	}
	srv, isServer := byAddr[d.MAC]
	if !isServer || d.MAC == "" {
		for _, ip := range d.IPs {
			if s, ok := byAddr[ip]; ok {
				srv, isServer = s, true
				break
			}
		}
	}
	if isServer {
		data["panel_server_id"], data["panel_server_name"] = srv.ID.String(), srv.Name
	}
	parts := []string{deviceTypeLabels[d.Type]}
	if d.Vendor != "" {
		parts = append(parts, d.Vendor)
	}
	if d.Model != "" {
		parts = append(parts, d.Model)
	}
	if len(d.IPs) > 0 {
		parts = append(parts, strings.Join(d.IPs, ", "))
	} else if d.MAC != "" {
		parts = append(parts, d.MAC)
	}
	if s, ok := data["attached_text"].(string); ok {
		parts = append(parts, "on "+s)
	}
	title := d.Label()
	if isServer {
		title = srv.Name
	}
	return discoveryFinding{key: d.Key, kind: "network_device", source: "network", title: title,
		detail: strings.Join(parts, " · "), data: data}, isServer
}

// scanRange scans one range from its server. It returns how many hosts were
// up; an error is a step that couldn't run at all.
func (h *assetHandler) scanRange(ctx context.Context, t *jobs.Task, r *networkRun, sc sqlc.ListNetworkScansRow, creds []sqlc.SnmpCredential) (int, error) {
	if sc.ServerName == "" {
		return 0, fmt.Errorf("its server isn't in this workspace any more")
	}
	if sc.ServerStatus != "online" {
		return 0, fmt.Errorf("its server %s isn't online", sc.ServerName)
	}
	ctx, cancel := context.WithTimeout(ctx, networkScanTimeout)
	defer cancel()
	up := 0
	err := h.servers.withConn(ctx, sc.ServerID.String(), func(c *sshpool.Conn) error {
		sh, err := h.servers.rootShell(ctx, sc.ServerID.String(), c)
		if err != nil {
			return err
		}
		root := sh.priv != privUser
		tools, _ := run(ctx, c, "for t in nmap snmpget; do command -v $t >/dev/null 2>&1 && echo $t; done; true")
		hasNmap, hasSNMP := strings.Contains(tools, "nmap"), strings.Contains(tools, "snmpget")
		var problems []string

		live := map[string]bool{}
		inRange := func(ip string) bool {
			a, err := netip.ParseAddr(ip)
			if err != nil {
				return false
			}
			for _, cidr := range sc.Cidrs {
				if p, err := netip.ParsePrefix(cidr); err == nil && p.Contains(a) {
					return true
				}
			}
			return false
		}
		if hasNmap {
			res, err := sh.exec(ctx, netscan.SweepCommand(sc.Cidrs, sc.Intensity), 20*time.Minute, 16<<20)
			if err != nil {
				return err
			}
			obs, perr := netscan.ParseNmap(string(res.output), "sweep")
			if perr != nil {
				return fmt.Errorf("the sweep failed: %s", tail(string(res.output)))
			}
			for _, o := range obs {
				live[o.IP] = true
			}
			r.add(obs...)
			r.mu.Lock()
			if r.vendorAt == "" {
				r.vendorAt = sc.ServerID.String()
			}
			r.mu.Unlock()
		} else {
			problems = append(problems, "nmap isn't installed on "+sc.ServerName+": only its neighbour table was read")
		}
		// The sweep filled the server's ARP cache: read it again for MACs.
		if out, err := run(ctx, c, "sh -c "+terminal.ShellQuote(netscan.LocalScript)); err == nil {
			for _, o := range netscan.ParseLocal(out).Seen {
				if inRange(o.IP) {
					live[o.IP] = true
					r.add(o)
				}
			}
		}
		up = len(live)
		ips := make([]string, 0, len(live))
		for ip := range live {
			ips = append(ips, ip)
		}
		slices.Sort(ips)

		if hasNmap && sc.Fingerprint && len(ips) > 0 {
			t.Update(func(pr *jobs.Progress) {
				pr.Phase = fmt.Sprintf("Fingerprinting %d hosts", len(ips))
				pr.ItemsTotal = len(ips)
				pr.Items = 0
			})
			for start := 0; start < len(ips); start += 128 {
				part := ips[start:min(start+128, len(ips))]
				res, err := sh.exec(ctx, netscan.FingerprintCommand(part, sc.Intensity, root), 20*time.Minute, 32<<20)
				if err != nil {
					return err
				}
				if obs, err := netscan.ParseNmap(string(res.output), "ports"); err == nil {
					r.add(obs...)
				} else {
					problems = append(problems, "the port fingerprint failed: "+tail(string(res.output)))
				}
				t.Update(func(pr *jobs.Progress) { pr.Items += len(part) })
			}
		}
		if hasNmap && sc.Broadcast && root {
			if res, err := sh.exec(ctx, netscan.BroadcastCommand, 2*time.Minute, 4<<20); err == nil {
				for _, o := range netscan.ParseBroadcast(string(res.output)) {
					if inRange(o.IP) {
						r.add(o)
					}
				}
			}
		}
		if sc.Snmp && len(creds) > 0 {
			if !hasSNMP {
				problems = append(problems, "net-snmp isn't installed on "+sc.ServerName+": SNMP was skipped")
			} else {
				h.snmpRange(ctx, t, r, c, ips, creds)
			}
		}
		if len(problems) > 0 {
			for _, p := range problems {
				r.problems(cmpOr(sc.Name, sc.ServerName) + ": " + p)
			}
		}
		return nil
	})
	return up, err
}

func tail(s string) string {
	s = strings.TrimSpace(s)
	lines := strings.Split(s, "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// snmpRange tries each SNMP login in order on the hosts that haven't
// answered yet. The login goes on stdin (snmp.conf), never on a command line.
func (h *assetHandler) snmpRange(ctx context.Context, t *jobs.Task, r *networkRun, c *sshpool.Conn, ips []string, creds []sqlc.SnmpCredential) {
	left := slices.Clone(ips)
	for _, cr := range creds {
		if len(left) == 0 {
			return
		}
		t.Update(func(pr *jobs.Progress) { pr.Phase = fmt.Sprintf("Asking %d hosts over SNMP (%s)", len(left), cr.Name) })
		cred, secrets := h.snmpCredential(cr)
		conf, err := cred.Config()
		if err != nil {
			r.problems("SNMP login " + cr.Name + ": " + err.Error())
			continue
		}
		script := netscan.SNMPScript(left)
		out, err := runLogged(ctx, c, "sh -c "+terminal.ShellQuote(script), conf, 20*time.Minute, logAs{script: script, secrets: secrets})
		if err != nil {
			r.problems("SNMP (" + cr.Name + "): " + err.Error())
			continue
		}
		obs, missing := netscan.ParseSNMP(out, cr.Name)
		if missing {
			return
		}
		r.add(obs...)
		answered := map[string]bool{}
		for _, o := range obs {
			answered[o.IP] = true
		}
		left = slices.DeleteFunc(left, func(ip string) bool { return answered[ip] })
		_ = h.q.SetSNMPCredentialUse(ctx, sqlc.SetSNMPCredentialUseParams{ID: cr.ID, Answered: int32(len(obs))})
	}
}

func (h *assetHandler) open(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	s, err := h.box.Open(b)
	if err != nil {
		return ""
	}
	return s
}

func (h *assetHandler) snmpCredential(c sqlc.SnmpCredential) (netscan.Credential, []string) {
	cr := netscan.Credential{Name: c.Name, Version: c.Version, Community: h.open(c.CommunityEnc), Username: c.Username,
		AuthProto: c.AuthProto, AuthPass: h.open(c.AuthPassEnc), PrivProto: c.PrivProto, PrivPass: h.open(c.PrivPassEnc)}
	var secrets []string
	for _, s := range []string{cr.Community, cr.AuthPass, cr.PrivPass} {
		if s != "" {
			secrets = append(secrets, s)
		}
	}
	return cr, secrets
}

// fillVendors names the makers of MACs nmap didn't name, from nmap's vendor
// list on a server that has it.
func (h *assetHandler) fillVendors(ctx context.Context, r *networkRun, servers []sqlc.DiscoveryServersRow, devices []*netscan.Device) {
	var macs []string
	for _, d := range devices {
		if d.Vendor == "" && d.MAC != "" {
			macs = append(macs, d.MAC)
		}
	}
	script := netscan.VendorScript(macs)
	if script == "" {
		return
	}
	at := r.vendorAt
	if at == "" {
		for _, s := range servers {
			if s.Status == "online" {
				at = s.ID.String()
				break
			}
		}
	}
	if at == "" {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var out string
	if err := h.servers.withConn(cctx, at, func(c *sshpool.Conn) (err error) {
		out, err = run(cctx, c, "sh -c "+terminal.ShellQuote(script))
		return err
	}); err != nil {
		return
	}
	vendors := netscan.ParseVendors(out)
	for _, d := range devices {
		if d.Vendor == "" && d.MAC != "" {
			d.Vendor = netscan.VendorOf(vendors, d.MAC)
		}
	}
}

// ---- Controllers ----

type controllerConf struct {
	netscan.Controller
	via           *uuid.UUID
	allowInternal bool
	verifyTLS     bool
}

func rowController(c sqlc.ListNetworkControllersRow) sqlc.NetworkController {
	return sqlc.NetworkController{ID: c.ID, WorkspaceID: c.WorkspaceID, Name: c.Name, Kind: c.Kind, Url: c.Url,
		Username: c.Username, PasswordEnc: c.PasswordEnc, Site: c.Site, ViaServerID: c.ViaServerID,
		AllowInternal: c.AllowInternal, VerifyTls: c.VerifyTls, Enabled: c.Enabled}
}

func controllerOf(c sqlc.NetworkController, h *assetHandler) controllerConf {
	return controllerConf{
		Controller: netscan.Controller{Kind: c.Kind, Name: c.Name, URL: c.Url, Username: c.Username,
			Password: h.open(c.PasswordEnc), Site: c.Site},
		via: c.ViaServerID, allowInternal: c.AllowInternal, verifyTLS: c.VerifyTls,
	}
}

// readController reaches the controller from Morche (internal addresses only
// when an admin allowed them) or through a server's SSH connection.
func (h *assetHandler) readController(ctx context.Context, c controllerConf) (netscan.ControllerResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	tr := &http.Transport{
		// Routers and controllers mostly have self-signed certificates.
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: !c.verifyTLS, MinVersion: tls.VersionTLS12}, //nolint:gosec // the user's choice
		ResponseHeaderTimeout: 45 * time.Second,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if c.via != nil {
		var res netscan.ControllerResult
		err := h.servers.withConn(ctx, c.via.String(), func(conn *sshpool.Conn) error {
			tr.DialContext = conn.Client.DialContext
			var err error
			res, err = c.Read(ctx, client)
			return err
		})
		return res, err
	}
	tr.DialContext = dbmon.DirectDialer(c.allowInternal)
	return c.Read(ctx, client)
}
