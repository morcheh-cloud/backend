package api

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/morche/backend/internal/auth"
	"github.com/morche/backend/internal/database/sqlc"
	"github.com/morche/backend/internal/jobs"
	"github.com/morche/backend/internal/netscan"
	"github.com/morche/backend/internal/sshpool"
	"github.com/morche/backend/internal/terminal"
)

// Setting up network discovery: the ranges to scan and from where, SNMP
// logins, and routers/controllers to read. Workspace Owner; a range also
// needs Engineer on its server (Morche runs nmap there).

// NetworkScan is a range scanned from a server inside it.
type NetworkScan struct {
	ID           string     `json:"id,omitempty" format:"uuid" readOnly:"true"`
	Name         string     `json:"name" maxLength:"100"`
	Enabled      bool       `json:"enabled"`
	ServerID     string     `json:"server_id" format:"uuid" doc:"The server that scans: it has to sit in (or route to) the ranges"`
	ServerName   string     `json:"server_name,omitempty" readOnly:"true"`
	ServerStatus string     `json:"server_status,omitempty" readOnly:"true"`
	CIDRs        []string   `json:"cidrs" minItems:"1" maxItems:"16" doc:"IPv4 ranges (/16 or smaller) or single addresses"`
	Intensity    string     `json:"intensity" enum:"gentle,normal" doc:"gentle = slow and quiet (≤40 packets/s), normal = nmap's usual pace"`
	Fingerprint  bool       `json:"fingerprint" doc:"Read the open ports of each host to tell what it is"`
	Broadcast    bool       `json:"broadcast" doc:"Listen for mDNS/UPnP announcements (needs root or sudo)"`
	SNMP         bool       `json:"snmp" doc:"Ask hosts over SNMP with the workspace's SNMP logins"`
	LastRunAt    *time.Time `json:"last_run_at,omitempty" readOnly:"true"`
	LastOK       bool       `json:"last_ok" readOnly:"true"`
	LastProblem  string     `json:"last_problem,omitempty" readOnly:"true"`
	LastFound    int        `json:"last_found" readOnly:"true" doc:"Hosts that were up"`
}

// SNMPCredential is an SNMP login. Secrets are never sent back.
type SNMPCredential struct {
	ID           string     `json:"id,omitempty" format:"uuid" readOnly:"true"`
	Name         string     `json:"name" minLength:"1" maxLength:"100"`
	Version      string     `json:"version" enum:"v2c,v3"`
	Community    string     `json:"community,omitempty" writeOnly:"true" maxLength:"200" doc:"v2c; blank = keep the saved one"`
	Username     string     `json:"username,omitempty" maxLength:"100" doc:"v3"`
	AuthProto    string     `json:"auth_proto,omitempty" enum:",MD5,SHA,SHA-224,SHA-256,SHA-384,SHA-512"`
	AuthPass     string     `json:"auth_pass,omitempty" writeOnly:"true" maxLength:"200" doc:"blank = keep"`
	PrivProto    string     `json:"priv_proto,omitempty" enum:",DES,AES,AES-192,AES-256"`
	PrivPass     string     `json:"priv_pass,omitempty" writeOnly:"true" maxLength:"200" doc:"blank = keep"`
	HasCommunity bool       `json:"has_community" readOnly:"true"`
	HasAuthPass  bool       `json:"has_auth_pass" readOnly:"true"`
	HasPrivPass  bool       `json:"has_priv_pass" readOnly:"true"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty" readOnly:"true"`
	LastAnswered int        `json:"last_answered" readOnly:"true" doc:"Hosts that answered it the last time"`
}

// NetworkController is a router or controller read over its API.
type NetworkController struct {
	ID            string     `json:"id,omitempty" format:"uuid" readOnly:"true"`
	Name          string     `json:"name" minLength:"1" maxLength:"100"`
	Kind          string     `json:"kind" enum:"mikrotik,unifi"`
	URL           string     `json:"url" maxLength:"300" doc:"https://router or https://unifi:8443"`
	Username      string     `json:"username" maxLength:"100"`
	Password      string     `json:"password,omitempty" writeOnly:"true" maxLength:"300" doc:"blank = keep"`
	HasPassword   bool       `json:"has_password" readOnly:"true"`
	Site          string     `json:"site,omitempty" maxLength:"100" doc:"UniFi site; empty = default"`
	ViaServerID   string     `json:"via_server_id,omitempty" doc:"Reach it through this server's SSH connection; empty = from Morche"`
	ViaServerName string     `json:"via_server_name,omitempty" readOnly:"true"`
	AllowInternal bool       `json:"allow_internal" doc:"From Morche only: allow a private address. System admins only"`
	VerifyTLS     bool       `json:"verify_tls" doc:"Check its certificate (off for a self-signed one)"`
	Enabled       bool       `json:"enabled"`
	LastRunAt     *time.Time `json:"last_run_at,omitempty" readOnly:"true"`
	LastOK        bool       `json:"last_ok" readOnly:"true"`
	LastProblem   string     `json:"last_problem,omitempty" readOnly:"true"`
	LastSummary   string     `json:"last_summary,omitempty" readOnly:"true"`
}

// NetworkDiscoverySetup is everything network discovery is set up with.
type NetworkDiscoverySetup struct {
	Scans       []NetworkScan       `json:"scans"`
	Credentials []SNMPCredential    `json:"credentials"`
	Controllers []NetworkController `json:"controllers"`
	Alerts      NetworkAlerts       `json:"alerts"`
}

// NetworkScanner is what a server can do as a scanner.
type NetworkScanner struct {
	Nmap           bool     `json:"nmap"`
	SNMP           bool     `json:"snmp"`
	Access         string   `json:"access" enum:"root,sudo,user" doc:"user = no root: sweeps work, but without MACs off the local subnet, and no mDNS/UPnP"`
	Subnets        []string `json:"subnets" doc:"The IPv4 networks it's on: ranges to suggest"`
	Gateways       []string `json:"gateways"`
	PackageManager string   `json:"package_manager"`
}

func (h *assetHandler) setup(ctx context.Context, ws uuid.UUID) (NetworkDiscoverySetup, error) {
	out := NetworkDiscoverySetup{Scans: []NetworkScan{}, Credentials: []SNMPCredential{}, Controllers: []NetworkController{}}
	if st, err := h.settings(ctx, ws); err == nil {
		out.Alerts = networkAlertsOf(st)
	} else {
		return out, err
	}
	scans, err := h.q.ListNetworkScans(ctx, ws)
	if err != nil {
		return out, err
	}
	for _, s := range scans {
		out.Scans = append(out.Scans, NetworkScan{
			ID: s.ID.String(), Name: s.Name, Enabled: s.Enabled, ServerID: s.ServerID.String(), ServerName: s.ServerName,
			ServerStatus: s.ServerStatus, CIDRs: nonNil(s.Cidrs), Intensity: s.Intensity, Fingerprint: s.Fingerprint,
			Broadcast: s.Broadcast, SNMP: s.Snmp, LastRunAt: s.LastRunAt, LastOK: s.LastOk, LastProblem: s.LastProblem,
			LastFound: int(s.LastFound),
		})
	}
	creds, err := h.q.ListSNMPCredentials(ctx, ws)
	if err != nil {
		return out, err
	}
	for _, c := range creds {
		out.Credentials = append(out.Credentials, SNMPCredential{
			ID: c.ID.String(), Name: c.Name, Version: c.Version, Username: c.Username, AuthProto: c.AuthProto,
			PrivProto: c.PrivProto, HasCommunity: len(c.CommunityEnc) > 0, HasAuthPass: len(c.AuthPassEnc) > 0,
			HasPrivPass: len(c.PrivPassEnc) > 0, LastUsedAt: c.LastUsedAt, LastAnswered: int(c.LastAnswered),
		})
	}
	ctls, err := h.q.ListNetworkControllers(ctx, ws)
	if err != nil {
		return out, err
	}
	for _, c := range ctls {
		out.Controllers = append(out.Controllers, NetworkController{
			ID: c.ID.String(), Name: c.Name, Kind: c.Kind, URL: c.Url, Username: c.Username, HasPassword: len(c.PasswordEnc) > 0,
			Site: c.Site, ViaServerID: idString(c.ViaServerID), ViaServerName: c.ViaServerName, AllowInternal: c.AllowInternal,
			VerifyTLS: c.VerifyTls, Enabled: c.Enabled, LastRunAt: c.LastRunAt, LastOK: c.LastOk, LastProblem: c.LastProblem,
			LastSummary: c.LastSummary,
		})
	}
	return out, nil
}

// checkScan validates a range and that the caller may scan from its server.
func (h *assetHandler) checkScan(ctx context.Context, ws uuid.UUID, b *NetworkScan) (uuid.UUID, error) {
	sid, err := uuid.Parse(b.ServerID)
	if err != nil {
		return uuid.Nil, fieldError("body.server_id", "Pick a server", b.ServerID)
	}
	s, err := h.q.GetServer(ctx, sid)
	if err != nil || s.WorkspaceID != ws {
		return uuid.Nil, fieldError("body.server_id", "Pick a server of this workspace", b.ServerID)
	}
	if p := principalOf(ctx); p != nil {
		level, err := h.authz.serverLevel(ctx, p.Access, sid)
		if err != nil {
			return uuid.Nil, internalError(err)
		}
		if level < auth.Engineer {
			return uuid.Nil, fieldError("body.server_id", "You need Engineer on that server to scan from it", b.ServerID)
		}
	}
	var cidrs []string
	for i, raw := range b.CIDRs {
		at := fmt.Sprintf("body.cidrs[%d]", i)
		raw = strings.TrimSpace(raw)
		if a, err := netip.ParseAddr(raw); err == nil {
			raw = netip.PrefixFrom(a, a.BitLen()).String()
		}
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.Addr().Is4() {
			return uuid.Nil, fieldError(at, "An IPv4 range like 192.168.1.0/24, or one address", raw)
		}
		if p.Bits() < 16 {
			return uuid.Nil, fieldError(at, "At most a /16 (65,536 addresses): split bigger networks", raw)
		}
		p = p.Masked()
		if !slices.Contains(cidrs, p.String()) {
			cidrs = append(cidrs, p.String())
		}
	}
	if len(cidrs) == 0 {
		return uuid.Nil, fieldError("body.cidrs", "Add a range to scan", nil)
	}
	b.CIDRs = cidrs
	if b.Intensity == "" {
		b.Intensity = "gentle"
	}
	b.Name = strings.TrimSpace(b.Name)
	return sid, nil
}

func (h *assetHandler) sealOr(plain string, keep []byte) []byte {
	if plain == "" {
		return keep
	}
	return h.box.Seal(plain)
}

// sameOrigin: two controller addresses reach the same place (scheme, host
// and port). An admin's allowance and a saved password stay with the place
// they were given for.
func sameOrigin(a, b string) bool {
	ua, err1 := url.Parse(a)
	ub, err2 := url.Parse(b)
	if err1 != nil || err2 != nil {
		return false
	}
	port := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		if u.Scheme == "http" {
			return "80"
		}
		return "443"
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Hostname(), ub.Hostname()) && port(ua) == port(ub)
}

// checkController validates a controller. wasAllowed = an admin already
// allowed a private address for this very origin (the saved one).
func (h *assetHandler) checkController(ctx context.Context, ws uuid.UUID, b *NetworkController, wasAllowed bool) (*uuid.UUID, error) {
	b.Name, b.URL = strings.TrimSpace(b.Name), strings.TrimRight(strings.TrimSpace(b.URL), "/")
	if !strings.Contains(b.URL, "://") {
		b.URL = "https://" + b.URL
	}
	u, err := url.Parse(b.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return nil, fieldError("body.url", "An address like https://192.168.1.1", b.URL)
	}
	var via *uuid.UUID
	if b.ViaServerID != "" {
		id, err := uuid.Parse(b.ViaServerID)
		if err != nil {
			return nil, fieldError("body.via_server_id", "Pick a server", b.ViaServerID)
		}
		if s, err := h.q.GetServer(ctx, id); err != nil || s.WorkspaceID != ws {
			return nil, fieldError("body.via_server_id", "Pick a server of this workspace", b.ViaServerID)
		}
		if p := principalOf(ctx); p != nil {
			level, err := h.authz.serverLevel(ctx, p.Access, id)
			if err != nil || level < auth.Engineer {
				return nil, fieldError("body.via_server_id", "You need Engineer on that server to go through it", b.ViaServerID)
			}
		}
		via = &id
		b.AllowInternal = false
	}
	if b.AllowInternal && !wasAllowed {
		if p := principalOf(ctx); p == nil || !p.Access.Admin {
			return nil, fieldError("body.allow_internal", "Only a system admin can allow private addresses", true)
		}
	}
	return via, nil
}

// samePlace: a saved controller still points where its secret and an
// admin's allowance were given for: same kind, same origin, reached the
// same way (from Morche or through the same server), and not with its
// certificate check turned off since.
func samePlace(old sqlc.NetworkController, b NetworkController) bool {
	return old.Kind == b.Kind && sameOrigin(old.Url, normalURL(b.URL)) &&
		strings.TrimSpace(b.ViaServerID) == idString(old.ViaServerID) &&
		(!old.VerifyTls || b.VerifyTLS)
}

// normalURL is the address as checkController stores it.
func normalURL(raw string) string {
	u := strings.TrimRight(strings.TrimSpace(raw), "/")
	if !strings.Contains(u, "://") {
		u = "https://" + u
	}
	return u
}

const networkToolsKind = "network-tools-install"

type networkToolsParams struct {
	ServerID string `json:"server_id"`
}

func networkToolsScript(f hostFacts) (string, error) {
	pkgs := map[string][]string{
		"apt-get": {"nmap", "snmp"}, "dnf": {"nmap", "net-snmp-utils"}, "yum": {"nmap", "net-snmp-utils"},
		"zypper": {"nmap", "net-snmp"}, "apk": {"nmap", "nmap-scripts", "net-snmp-tools"}, "pacman": {"nmap", "net-snmp"},
	}[f.pm]
	return packageScript(f.pm, "install", pkgs...)
}

func registerAssetNetwork(api huma.API, h *assetHandler) {
	tags := []string{"Assets"}
	registerNetworkAlerts(api, h)
	type scanPath struct {
		WorkspacePath
		Scan string `path:"scan" format:"uuid"`
	}
	type credPath struct {
		WorkspacePath
		Cred string `path:"cred" format:"uuid"`
	}
	type ctlPath struct {
		WorkspacePath
		Controller string `path:"controller" format:"uuid"`
	}
	setupOut := func(ctx context.Context, ws uuid.UUID) (*struct{ Body NetworkDiscoverySetup }, error) {
		s, err := h.setup(ctx, ws)
		if err != nil {
			return nil, internalError(err)
		}
		return &struct{ Body NetworkDiscoverySetup }{s}, nil
	}

	huma.Register(api, huma.Operation{
		OperationID: "get-network-discovery",
		Method:      http.MethodGet,
		Path:        "/workspaces/{id}/network-discovery",
		Summary:     "Read the network discovery setup",
		Description: "The ranges scanned, the SNMP logins (never their secrets) and the controllers read.",
		Tags:        tags,
	}, func(ctx context.Context, in *WorkspacePath) (*struct{ Body NetworkDiscoverySetup }, error) {
		return setupOut(ctx, uuid.MustParse(in.ID))
	})

	// ---- Ranges ----

	huma.Register(api, huma.Operation{
		OperationID: "create-network-scan", Method: http.MethodPost, Path: "/workspaces/{id}/network-scans",
		Summary: "Add a range to scan", Tags: tags, DefaultStatus: http.StatusCreated,
		Description: "Also needs Engineer on the server that scans. It runs with the discovery's network source.",
	}, func(ctx context.Context, in *struct {
		WorkspacePath
		Body NetworkScan
	}) (*struct{ Body NetworkDiscoverySetup }, error) {
		ws := uuid.MustParse(in.ID)
		b := in.Body
		sid, err := h.checkScan(ctx, ws, &b)
		if err != nil {
			return nil, err
		}
		if _, err := h.q.CreateNetworkScan(ctx, sqlc.CreateNetworkScanParams{WorkspaceID: ws, Name: b.Name, Enabled: b.Enabled,
			ServerID: sid, Cidrs: b.CIDRs, Intensity: b.Intensity, Fingerprint: b.Fingerprint, Broadcast: b.Broadcast, Snmp: b.SNMP}); err != nil {
			return nil, internalError(err)
		}
		return setupOut(ctx, ws)
	})

	huma.Register(api, huma.Operation{
		OperationID: "update-network-scan", Method: http.MethodPut, Path: "/workspaces/{id}/network-scans/{scan}",
		Summary: "Save a range", Tags: tags,
	}, func(ctx context.Context, in *struct {
		scanPath
		Body NetworkScan
	}) (*struct{ Body NetworkDiscoverySetup }, error) {
		ws := uuid.MustParse(in.ID)
		b := in.Body
		sid, err := h.checkScan(ctx, ws, &b)
		if err != nil {
			return nil, err
		}
		n, err := h.q.UpdateNetworkScan(ctx, sqlc.UpdateNetworkScanParams{WorkspaceID: ws, ID: uuid.MustParse(in.Scan), Name: b.Name,
			Enabled: b.Enabled, ServerID: sid, Cidrs: b.CIDRs, Intensity: b.Intensity, Fingerprint: b.Fingerprint, Broadcast: b.Broadcast, Snmp: b.SNMP})
		if err != nil {
			return nil, internalError(err)
		}
		if n == 0 {
			return nil, huma.Error404NotFound("range not found")
		}
		return setupOut(ctx, ws)
	})

	huma.Register(api, huma.Operation{
		OperationID: "delete-network-scan", Method: http.MethodDelete, Path: "/workspaces/{id}/network-scans/{scan}",
		Summary: "Stop scanning a range", Tags: tags,
	}, func(ctx context.Context, in *scanPath) (*struct{ Body NetworkDiscoverySetup }, error) {
		ws := uuid.MustParse(in.ID)
		if _, err := h.q.DeleteNetworkScan(ctx, sqlc.DeleteNetworkScanParams{WorkspaceID: ws, ID: uuid.MustParse(in.Scan)}); err != nil {
			return nil, internalError(err)
		}
		return setupOut(ctx, ws)
	})

	// ---- SNMP logins ----

	checkCred := func(b *SNMPCredential, old *sqlc.SnmpCredential) (sqlc.UpdateSNMPCredentialParams, error) {
		p := sqlc.UpdateSNMPCredentialParams{Name: strings.TrimSpace(b.Name), Version: b.Version, Username: strings.TrimSpace(b.Username),
			AuthProto: b.AuthProto, PrivProto: b.PrivProto}
		var keep [3][]byte
		if old != nil {
			keep = [3][]byte{old.CommunityEnc, old.AuthPassEnc, old.PrivPassEnc}
		}
		for f, v := range map[string]string{"community": b.Community, "auth_pass": b.AuthPass, "priv_pass": b.PrivPass} {
			if strings.ContainsAny(v, "\r\n") {
				return p, fieldError("body."+f, "No line breaks", nil)
			}
		}
		if b.Version == "v3" {
			if p.Username == "" {
				return p, fieldError("body.username", "SNMPv3 needs a user", nil)
			}
			if p.AuthProto != "" {
				p.AuthPassEnc = h.sealOr(b.AuthPass, keep[1])
				if len(p.AuthPassEnc) == 0 {
					return p, fieldError("body.auth_pass", "Enter the authentication password", nil)
				}
				if len(b.AuthPass) > 0 && len(b.AuthPass) < 8 {
					return p, fieldError("body.auth_pass", "SNMPv3 passwords are at least 8 characters", nil)
				}
			}
			if p.PrivProto != "" {
				if p.AuthProto == "" {
					return p, fieldError("body.priv_proto", "Encryption needs authentication too", nil)
				}
				p.PrivPassEnc = h.sealOr(b.PrivPass, keep[2])
				if len(p.PrivPassEnc) == 0 {
					return p, fieldError("body.priv_pass", "Enter the privacy password", nil)
				}
				if len(b.PrivPass) > 0 && len(b.PrivPass) < 8 {
					return p, fieldError("body.priv_pass", "SNMPv3 passwords are at least 8 characters", nil)
				}
			}
			return p, nil
		}
		p.Username, p.AuthProto, p.PrivProto = "", "", ""
		p.CommunityEnc = h.sealOr(b.Community, keep[0])
		if len(p.CommunityEnc) == 0 {
			return p, fieldError("body.community", "Enter the community (often public on a fresh device)", nil)
		}
		return p, nil
	}

	huma.Register(api, huma.Operation{
		OperationID: "create-snmp-credential", Method: http.MethodPost, Path: "/workspaces/{id}/snmp-credentials",
		Summary: "Add an SNMP login", Description: "Logins are tried in order on every host until one answers.",
		Tags: tags, DefaultStatus: http.StatusCreated,
	}, func(ctx context.Context, in *struct {
		WorkspacePath
		Body SNMPCredential
	}) (*struct{ Body NetworkDiscoverySetup }, error) {
		ws := uuid.MustParse(in.ID)
		p, err := checkCred(&in.Body, nil)
		if err != nil {
			return nil, err
		}
		if _, err := h.q.CreateSNMPCredential(ctx, sqlc.CreateSNMPCredentialParams{WorkspaceID: ws, Name: p.Name, Version: p.Version,
			CommunityEnc: p.CommunityEnc, Username: p.Username, AuthProto: p.AuthProto, AuthPassEnc: p.AuthPassEnc,
			PrivProto: p.PrivProto, PrivPassEnc: p.PrivPassEnc}); err != nil {
			return nil, internalError(err)
		}
		return setupOut(ctx, ws)
	})

	huma.Register(api, huma.Operation{
		OperationID: "update-snmp-credential", Method: http.MethodPut, Path: "/workspaces/{id}/snmp-credentials/{cred}",
		Summary: "Save an SNMP login", Description: "A blank secret keeps the saved one.", Tags: tags,
	}, func(ctx context.Context, in *struct {
		credPath
		Body SNMPCredential
	}) (*struct{ Body NetworkDiscoverySetup }, error) {
		ws := uuid.MustParse(in.ID)
		old, err := h.q.GetSNMPCredential(ctx, sqlc.GetSNMPCredentialParams{WorkspaceID: ws, ID: uuid.MustParse(in.Cred)})
		if isNotFound(err) {
			return nil, huma.Error404NotFound("SNMP login not found")
		}
		if err != nil {
			return nil, internalError(err)
		}
		p, err := checkCred(&in.Body, &old)
		if err != nil {
			return nil, err
		}
		p.WorkspaceID, p.ID = ws, old.ID
		if _, err := h.q.UpdateSNMPCredential(ctx, p); err != nil {
			return nil, internalError(err)
		}
		return setupOut(ctx, ws)
	})

	huma.Register(api, huma.Operation{
		OperationID: "delete-snmp-credential", Method: http.MethodDelete, Path: "/workspaces/{id}/snmp-credentials/{cred}",
		Summary: "Remove an SNMP login", Tags: tags,
	}, func(ctx context.Context, in *credPath) (*struct{ Body NetworkDiscoverySetup }, error) {
		ws := uuid.MustParse(in.ID)
		if _, err := h.q.DeleteSNMPCredential(ctx, sqlc.DeleteSNMPCredentialParams{WorkspaceID: ws, ID: uuid.MustParse(in.Cred)}); err != nil {
			return nil, internalError(err)
		}
		return setupOut(ctx, ws)
	})

	// ---- Controllers ----

	huma.Register(api, huma.Operation{
		OperationID: "create-network-controller", Method: http.MethodPost, Path: "/workspaces/{id}/network-controllers",
		Summary: "Add a router or controller to read", Tags: tags, DefaultStatus: http.StatusCreated,
		Description: "MikroTik (RouterOS 7 REST API: Web or WebSSL service on, a read-only user is enough) or UniFi Network (a local read-only admin).",
	}, func(ctx context.Context, in *struct {
		WorkspacePath
		Body NetworkController
	}) (*struct{ Body NetworkDiscoverySetup }, error) {
		ws := uuid.MustParse(in.ID)
		b := in.Body
		via, err := h.checkController(ctx, ws, &b, false)
		if err != nil {
			return nil, err
		}
		if b.Password == "" {
			return nil, fieldError("body.password", "Enter the password", nil)
		}
		if _, err := h.q.CreateNetworkController(ctx, sqlc.CreateNetworkControllerParams{WorkspaceID: ws, Name: b.Name, Kind: b.Kind,
			Url: b.URL, Username: b.Username, PasswordEnc: h.box.Seal(b.Password), Site: b.Site, ViaServerID: via,
			AllowInternal: b.AllowInternal, VerifyTls: b.VerifyTLS, Enabled: b.Enabled}); err != nil {
			return nil, internalError(err)
		}
		return setupOut(ctx, ws)
	})

	huma.Register(api, huma.Operation{
		OperationID: "update-network-controller", Method: http.MethodPut, Path: "/workspaces/{id}/network-controllers/{controller}",
		Summary: "Save a router or controller", Description: "A blank password keeps the saved one.", Tags: tags,
	}, func(ctx context.Context, in *struct {
		ctlPath
		Body NetworkController
	}) (*struct{ Body NetworkDiscoverySetup }, error) {
		ws := uuid.MustParse(in.ID)
		old, err := h.q.GetNetworkController(ctx, sqlc.GetNetworkControllerParams{WorkspaceID: ws, ID: uuid.MustParse(in.Controller)})
		if isNotFound(err) {
			return nil, huma.Error404NotFound("controller not found")
		}
		if err != nil {
			return nil, internalError(err)
		}
		b := in.Body
		// An admin's earlier allowance, and the saved password, stay only
		// while the controller is still the same kind at the same place.
		same := samePlace(old, b)
		via, err := h.checkController(ctx, ws, &b, old.AllowInternal && same)
		if err != nil {
			return nil, err
		}
		keep := old.PasswordEnc
		if !same {
			keep = nil
			if b.Password == "" {
				return nil, fieldError("body.password", "Where or how it's reached changed: enter the password again", nil)
			}
		}
		if _, err := h.q.UpdateNetworkController(ctx, sqlc.UpdateNetworkControllerParams{WorkspaceID: ws, ID: old.ID, Name: b.Name,
			Kind: b.Kind, Url: b.URL, Username: b.Username, PasswordEnc: h.sealOr(b.Password, keep), Site: b.Site,
			ViaServerID: via, AllowInternal: b.AllowInternal, VerifyTls: b.VerifyTLS, Enabled: b.Enabled}); err != nil {
			return nil, internalError(err)
		}
		return setupOut(ctx, ws)
	})

	huma.Register(api, huma.Operation{
		OperationID: "delete-network-controller", Method: http.MethodDelete, Path: "/workspaces/{id}/network-controllers/{controller}",
		Summary: "Stop reading a router or controller", Tags: tags,
	}, func(ctx context.Context, in *ctlPath) (*struct{ Body NetworkDiscoverySetup }, error) {
		ws := uuid.MustParse(in.ID)
		if _, err := h.q.DeleteNetworkController(ctx, sqlc.DeleteNetworkControllerParams{WorkspaceID: ws, ID: uuid.MustParse(in.Controller)}); err != nil {
			return nil, internalError(err)
		}
		return setupOut(ctx, ws)
	})

	huma.Register(api, huma.Operation{
		OperationID: "test-network-controller", Method: http.MethodPost, Path: "/workspaces/{id}/network-controllers/test",
		Summary: "Try a router or controller without saving", Tags: tags,
		Description: "Give `id` to use a saved controller's password when the form leaves it blank.",
	}, func(ctx context.Context, in *struct {
		WorkspacePath
		Body struct {
			NetworkController
			SavedID string `json:"saved_id,omitempty" doc:"A saved controller whose password to use when password is blank"`
		}
	}) (*struct {
		Body struct {
			OK      bool   `json:"ok"`
			Summary string `json:"summary,omitempty"`
			Devices int    `json:"devices"`
			Problem string `json:"problem,omitempty"`
		}
	}, error) {
		ws := uuid.MustParse(in.ID)
		b := in.Body.NetworkController
		// A saved controller lends its password and an admin's allowance
		// only to the same kind at the same place: never to another address.
		var saved *sqlc.NetworkController
		if in.Body.SavedID != "" {
			if id, err := uuid.Parse(in.Body.SavedID); err == nil {
				if old, err := h.q.GetNetworkController(ctx, sqlc.GetNetworkControllerParams{WorkspaceID: ws, ID: id}); err == nil &&
					samePlace(old, b) {
					saved = &old
				}
			}
		}
		via, err := h.checkController(ctx, ws, &b, saved != nil && saved.AllowInternal)
		if err != nil {
			return nil, err
		}
		if b.Password == "" && saved != nil {
			b.Password = h.open(saved.PasswordEnc)
		}
		c := controllerConf{Controller: netscan.Controller{Kind: b.Kind, Name: b.Name, URL: b.URL, Username: b.Username,
			Password: b.Password, Site: b.Site}, via: via, allowInternal: b.AllowInternal, verifyTLS: b.VerifyTLS}
		res, err := h.readController(ctx, c)
		out := &struct {
			Body struct {
				OK      bool   `json:"ok"`
				Summary string `json:"summary,omitempty"`
				Devices int    `json:"devices"`
				Problem string `json:"problem,omitempty"`
			}
		}{}
		if err != nil {
			out.Body.Problem = err.Error()
			return out, nil
		}
		out.Body.OK, out.Body.Summary, out.Body.Devices = true, res.Summary, len(res.Obs)
		return out, nil
	})

	// ---- The scanner ----

	huma.Register(api, huma.Operation{
		OperationID: "get-network-scanner", Method: http.MethodGet, Path: "/servers/{id}/network-scanner",
		Summary:     "What a server can do as a network scanner",
		Description: "Whether nmap and net-snmp are installed, its access (root, sudo or its own user), and the networks it's on.",
		Tags:        tags,
	}, func(ctx context.Context, in *ServerIDPath) (*struct{ Body NetworkScanner }, error) {
		out := &struct{ Body NetworkScanner }{}
		err := h.servers.withConn(ctx, in.ID, func(c *sshpool.Conn) error {
			sh, err := h.servers.rootShell(ctx, in.ID, c)
			if err != nil {
				return err
			}
			out.Body.Access = sh.priv.access()
			tools, _ := run(ctx, c, "for t in nmap snmpget; do command -v $t >/dev/null 2>&1 && echo $t; done; true")
			out.Body.Nmap, out.Body.SNMP = strings.Contains(tools, "nmap"), strings.Contains(tools, "snmpget")
			facts, _ := run(ctx, c, hostScript)
			out.Body.PackageManager = parseHost(facts).pm
			local, err := run(ctx, c, "sh -c "+terminal.ShellQuote(netscan.LocalScript))
			if err != nil {
				return err
			}
			l := netscan.ParseLocal(local)
			out.Body.Subnets, out.Body.Gateways = nonNil(l.Subnets), nonNil(l.Gateways)
			return nil
		})
		return out, toProblem(err)
	})

	huma.Register(api, huma.Operation{
		OperationID: "install-network-tools", Method: http.MethodPost, Path: "/servers/{id}/network-scanner/install",
		Summary: "Install nmap and net-snmp", Tags: tags, DefaultStatus: http.StatusAccepted,
		Description: "With the server's package manager; needs root or sudo. Runs as a background job (kind `network-tools-install`).",
	}, func(ctx context.Context, in *ServerIDPath) (*JobOutput, error) {
		err := h.servers.withConn(ctx, in.ID, func(c *sshpool.Conn) error {
			sh, err := h.servers.rootShell(ctx, in.ID, c)
			if err != nil {
				return err
			}
			if sh.priv == privUser {
				return huma.Error403Forbidden("Installing needs root or sudo on this server")
			}
			facts, err := sh.run(ctx, hostScript)
			if err != nil {
				return err
			}
			_, err = networkToolsScript(parseHost(facts))
			return err
		})
		if err != nil {
			return nil, toProblem(err)
		}
		s, err := h.servers.get(ctx, in.ID)
		if err != nil {
			return nil, err
		}
		return submit(ctx, h.servers.jobs, jobs.Spec{Kind: networkToolsKind, Title: "Install nmap and net-snmp on " + s.Name,
			Params: networkToolsParams{ServerID: in.ID}, Refs: placeRefs(in.ID)})
	})
	h.servers.jobs.Handle(networkToolsKind, func(ctx context.Context, t *jobs.Task) (any, error) {
		var p networkToolsParams
		if err := t.Decode(&p); err != nil {
			return nil, err
		}
		err := h.servers.withConn(ctx, p.ServerID, func(c *sshpool.Conn) error {
			sh, err := h.servers.f2bRoot(ctx, p.ServerID, c)
			if err != nil {
				return err
			}
			facts, err := sh.run(ctx, hostScript)
			if err != nil {
				return err
			}
			script, err := networkToolsScript(parseHost(facts))
			if err != nil {
				return err
			}
			t.Update(func(pr *jobs.Progress) { pr.Phase, pr.Locked = "Installing", true })
			var last string
			lines := &lineWriter{fn: func(l string) {
				last = l
				t.Logf("%s", l)
				t.Update(func(pr *jobs.Progress) { pr.Current = l })
			}}
			res, err := sh.execTo(ctx, script, packageTimeout, lines)
			lines.flush()
			switch {
			case err != nil:
				return err
			case res.timedOut:
				return fmt.Errorf("It took longer than %d minutes, so Morche stopped waiting", int(packageTimeout.Minutes()))
			case res.code != 0:
				return fmt.Errorf("The package manager failed (exit %d): %s", res.code, last)
			}
			return nil
		})
		return nil, jobError(err)
	})
}
