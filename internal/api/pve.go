package api

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/morche/backend/internal/auth"
	"github.com/morche/backend/internal/database/sqlc"
	"github.com/morche/backend/internal/dbmon"
	"github.com/morche/backend/internal/jobs"
	"github.com/morche/backend/internal/proxmox"
	"github.com/morche/backend/internal/secrets"
	"github.com/morche/backend/internal/vsphere"
)

// pveHandler connects Morche to Proxmox VE clusters. Only the connection and
// the last check are stored; machines, nodes and storages are read live.
type pveHandler struct {
	q       *sqlc.Queries
	box     *secrets.Box
	authz   *authz
	servers *serverHandler
	runner  *jobs.Runner
}

type PVEClusterIDPath struct {
	ID string `path:"id" format:"uuid"`
}

// PVECluster is a connection to a virtual machine platform: Proxmox VE or
// VMware vSphere. The token's secret (or the password) never leaves the
// backend.
type PVECluster struct {
	ID            string     `json:"id" format:"uuid"`
	WorkspaceID   string     `json:"workspace_id" format:"uuid"`
	Kind          string     `json:"kind" enum:"proxmox,vsphere"`
	Name          string     `json:"name"`
	URL           string     `json:"url"`
	TokenID       string     `json:"token_id" doc:"Proxmox: user@realm!tokenname; empty for vSphere"`
	Username      string     `json:"username" doc:"vSphere: the user Morche logs in as; empty for Proxmox"`
	Fingerprint   string     `json:"fingerprint" doc:"The pinned certificate (SHA-256), empty when not pinned"`
	TLSSkipVerify bool       `json:"tls_skip_verify"`
	AllowInternal bool       `json:"allow_internal"`
	TunnelID      *string    `json:"tunnel_id" format:"uuid" nullable:"true" doc:"The tunnel it's reached through; null = straight from Morche"`
	Description   string     `json:"description"`
	Favorite      bool       `json:"favorite"`
	Status        string     `json:"status" enum:"unknown,online,unreachable,auth_failed,tls_error,blocked,error"`
	StatusMessage string     `json:"status_message"`
	Version       string     `json:"version"`
	ClusterName   string     `json:"cluster_name" doc:"Proxmox's own name for the cluster, or vSphere's datacenters; empty for a single node or ESXi host"`
	NodeCount     int32      `json:"node_count"`
	NodesOnline   int32      `json:"nodes_online"`
	GuestCount    int32      `json:"guest_count"`
	RunningCount  int32      `json:"running_count"`
	LatencyMs     *int32     `json:"latency_ms,omitempty"`
	LastCheckedAt *time.Time `json:"last_checked_at,omitempty"`
	LastOnlineAt  *time.Time `json:"last_online_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

func toPVECluster(c sqlc.PveCluster) PVECluster {
	out := PVECluster{
		ID: c.ID.String(), WorkspaceID: c.WorkspaceID.String(), Kind: c.Kind, Name: c.Name, URL: c.Url,
		TokenID: c.TokenID, Fingerprint: c.Fingerprint, TLSSkipVerify: c.TlsSkipVerify,
		AllowInternal: c.AllowInternal, Description: c.Description, Favorite: c.Favorite,
		TunnelID: optionalIDString(c.TunnelID),
		Status:   c.Status, StatusMessage: c.StatusMessage, Version: c.Version,
		ClusterName: c.ClusterName, NodeCount: c.NodeCount, NodesOnline: c.NodesOnline,
		GuestCount: c.GuestCount, RunningCount: c.RunningCount, LatencyMs: c.LatencyMs,
		LastCheckedAt: c.LastCheckedAt, LastOnlineAt: c.LastOnlineAt,
		CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt,
	}
	if c.Kind == kindVSphere {
		out.Username, out.TokenID = c.TokenID, ""
	}
	return out
}

type PVEClusterOutput struct {
	Body PVECluster
}

type PVEClusterBody struct {
	Kind          string  `json:"kind,omitempty" enum:"proxmox,vsphere" doc:"The platform; proxmox when left out. Can't change once saved."`
	Name          string  `json:"name" minLength:"1" maxLength:"100"`
	URL           string  `json:"url" minLength:"1" maxLength:"500" doc:"Proxmox: any node's address, like https://pve1.example.com:8006. vSphere: the vCenter (or ESXi host) address."`
	TokenID       string  `json:"token_id,omitempty" maxLength:"300" doc:"Proxmox: user@realm!tokenname, or the whole user@realm!tokenname=secret"`
	Username      string  `json:"username,omitempty" maxLength:"300" doc:"vSphere: the user, like morche@vsphere.local"`
	Secret        string  `json:"secret,omitempty" maxLength:"300" doc:"Proxmox: the token's secret. vSphere: the password. Blank on update keeps the saved one."`
	Fingerprint   string  `json:"fingerprint,omitempty" maxLength:"200" doc:"Pin the certificate (SHA-256). Safer than skipping the check."`
	TLSSkipVerify bool    `json:"tls_skip_verify,omitempty"`
	AllowInternal bool    `json:"allow_internal,omitempty" doc:"Reach a private or loopback address. System admins only."`
	Description   string  `json:"description,omitempty" maxLength:"500"`
	TunnelID      *string `json:"tunnel_id,omitempty" format:"uuid" nullable:"true" doc:"Reach it through this tunnel (VPN, proxy or jump host)"`
}

var pveTokenID = regexp.MustCompile(`^[^\s@!=]+@[^\s@!=]+![A-Za-z0-9._-]+$`)

// splitToken accepts the token as Proxmox shows it once, id=secret, or the
// two apart.
func splitToken(id, secret string) (string, string, error) {
	id, secret = strings.TrimSpace(id), strings.TrimSpace(secret)
	if strings.HasPrefix(id, "PVEAPIToken=") {
		id = strings.TrimPrefix(id, "PVEAPIToken=")
	}
	if i := strings.Index(id, "="); i > 0 {
		if secret == "" {
			secret = strings.TrimSpace(id[i+1:])
		}
		id = id[:i]
	}
	if !pveTokenID.MatchString(id) {
		return "", "", fieldError("body.token_id", "Enter the token ID like root@pam!morche", id)
	}
	return id, secret, nil
}

// cleanPVEURL accepts a plain https base address. Port 8006 is added when
// none is given, since that's where Proxmox listens.
func cleanPVEURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fieldError("body.url", "Enter an address like https://pve1.example.com:8006", raw)
	}
	if u.User != nil {
		return "", fieldError("body.url", "Leave the user and password out of the address", raw)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fieldError("body.url", "Enter just the node's address, with no query", raw)
	}
	host := u.Host
	if u.Port() == "" {
		host += ":8006"
	}
	path := strings.TrimSuffix(strings.TrimRight(u.EscapedPath(), "/"), "/api2/json")
	return strings.TrimRight(u.Scheme+"://"+host+path, "/"), nil
}

type pveConnection struct {
	url, tokenID, secret, fingerprint string
	skipVerify, allowInternal         bool
	// Set: through a tunnel; nil = straight from Morche.
	dial dbmon.Dialer
}

func (c pveConnection) dialer() dbmon.Dialer {
	if c.dial != nil {
		return c.dial
	}
	return dbmon.DirectDialer(c.allowInternal)
}

func pveClient(c pveConnection) *proxmox.Client {
	return proxmox.New(proxmox.Config{
		URL: c.url, TokenID: c.tokenID, Secret: c.secret, Fingerprint: c.fingerprint,
		SkipVerify: c.skipVerify, Dial: c.dialer(),
	})
}

// tunnelDial is how to reach a cluster through its tunnel; nil = directly.
func (h *pveHandler) tunnelDial(ws uuid.UUID, tunnelID *uuid.UUID) dbmon.Dialer {
	if tunnelID == nil || h.servers == nil || h.servers.tunnels == nil {
		return nil
	}
	return dbmon.Dialer(h.servers.tunnels.dialVia(ws, *tunnelID))
}

func (h *pveHandler) savedClient(c sqlc.PveCluster) (*proxmox.Client, error) {
	if c.Kind == kindVSphere {
		return nil, errNotProxmox
	}
	secret, err := h.box.Open(c.SecretEnc)
	if err != nil {
		return nil, err
	}
	return pveClient(pveConnection{c.Url, c.TokenID, secret, c.Fingerprint, c.TlsSkipVerify, c.AllowInternal,
		h.tunnelDial(c.WorkspaceID, c.TunnelID)}), nil
}

// pveStatus adds the status only this layer knows about to the client's.
func pveStatus(err error) (string, string) {
	var blocked *dbmon.BlockedError
	if errors.As(err, &blocked) {
		return dbmon.StatusBlocked, blocked.Error()
	}
	if vsphere.Owns(err) {
		return vsphere.Classify(err)
	}
	return proxmox.Classify(err)
}

func (h *pveHandler) record(ctx context.Context, id uuid.UUID, info proxmox.Info, checkErr error) (sqlc.PveCluster, error) {
	status, message := pveStatus(checkErr)
	var latency *int32
	if checkErr == nil {
		ms := int32(info.Latency.Milliseconds())
		latency = &ms
	}
	return h.q.RecordPVEClusterCheck(ctx, sqlc.RecordPVEClusterCheckParams{
		ID: id, Status: status, StatusMessage: message, Version: info.Version,
		ClusterName: info.ClusterName, NodeCount: int32(info.Nodes), NodesOnline: int32(info.NodesOnline),
		GuestCount: int32(info.Guests), RunningCount: int32(info.Running), LatencyMs: latency,
	})
}

// pveError turns what Proxmox said into the API's answer. A refusal (a bad
// value, a locked machine) is the caller's to fix.
func pveError(err error) error {
	var se huma.StatusError
	if errors.As(err, &se) {
		return err
	}
	var api *proxmox.APIError
	if errors.As(err, &api) {
		if proxmox.IsMissing(err) {
			return huma.Error404NotFound(api.Error())
		}
		return huma.Error422UnprocessableEntity(api.Error())
	}
	if vsphere.Owns(err) {
		return vsError(err)
	}
	var perm *proxmox.PermissionError
	if errors.As(err, &perm) {
		return huma.Error422UnprocessableEntity("Proxmox refused: " + perm.Error() + ". Give the API token the privilege on the cluster.")
	}
	_, message := pveStatus(err)
	return huma.Error502BadGateway("Couldn't reach the Proxmox cluster: " + message)
}

func (h *pveHandler) cluster(ctx context.Context, rawID string) (sqlc.PveCluster, error) {
	id, err := uuid.Parse(rawID)
	if err != nil {
		return sqlc.PveCluster{}, huma.Error404NotFound("Cluster not found")
	}
	c, err := h.q.GetPVECluster(ctx, id)
	if isNotFound(err) {
		return sqlc.PveCluster{}, huma.Error404NotFound("Cluster not found")
	}
	if err != nil {
		return sqlc.PveCluster{}, internalError(err)
	}
	return c, nil
}

// withCluster loads a cluster and hands over its client.
func (h *pveHandler) withCluster(ctx context.Context, rawID string) (sqlc.PveCluster, *proxmox.Client, error) {
	c, err := h.cluster(ctx, rawID)
	if err != nil {
		return c, nil, err
	}
	cl, err := h.savedClient(c)
	if errors.Is(err, errNotProxmox) {
		return c, nil, huma.Error422UnprocessableEntity("This is a VMware vSphere connection: that works on Proxmox only.")
	}
	if err != nil {
		return c, nil, internalError(err)
	}
	return c, cl, nil
}

// resolveSecret: blank = the saved one, only for the address it was saved for.
func (h *pveHandler) resolveSecret(prev *sqlc.PveCluster, cleanURL, tokenID, secret string) (string, error) {
	if secret != "" {
		return secret, nil
	}
	noun := "the token's secret"
	if prev != nil && prev.Kind == kindVSphere {
		noun = "the password"
	}
	if prev == nil {
		return "", fieldError("body.secret", "Enter "+noun, "")
	}
	if !sameDNSOrigin(prev.Url, cleanURL) {
		return "", fieldError("body.secret", "The address changed: enter "+noun+" again", "")
	}
	if prev.TokenID != tokenID {
		if prev.Kind == kindVSphere {
			return "", fieldError("body.secret", "The user changed: enter their password", "")
		}
		return "", fieldError("body.secret", "The token changed: enter its secret", "")
	}
	saved, err := h.box.Open(prev.SecretEnc)
	if err != nil {
		return "", internalError(err)
	}
	return saved, nil
}

func pveAllowInternal(p *principal, prev *sqlc.PveCluster, cleanURL string, want bool) error {
	if !want || p.Access.Admin {
		return nil
	}
	if prev != nil && prev.AllowInternal && sameDNSOrigin(prev.Url, cleanURL) {
		return nil
	}
	return fieldError("body.allow_internal", "Only a system admin can allow private addresses", true)
}

type pveSaved struct {
	kind, url, tokenID, secret, fingerprint string
}

// kindOf is the platform a body is for: a saved connection keeps its own.
func kindOf(prev *sqlc.PveCluster, b PVEClusterBody) (string, error) {
	kind := cmpOr(b.Kind, kindProxmox)
	if prev != nil {
		if b.Kind != "" && b.Kind != prev.Kind {
			return "", fieldError("body.kind", "The platform can't change: add a new connection instead", b.Kind)
		}
		kind = prev.Kind
	}
	return kind, nil
}

func (h *pveHandler) resolve(p *principal, prev *sqlc.PveCluster, b PVEClusterBody) (pveSaved, error) {
	kind, err := kindOf(prev, b)
	if err != nil {
		return pveSaved{}, err
	}
	clean := ""
	if kind == kindVSphere {
		clean, err = cleanVSphereURL(b.URL)
	} else {
		clean, err = cleanPVEURL(b.URL)
	}
	if err != nil {
		return pveSaved{}, err
	}
	if err := pveAllowInternal(p, prev, clean, b.AllowInternal); err != nil {
		return pveSaved{}, err
	}
	var id, secret string
	if kind == kindVSphere {
		id, secret = strings.TrimSpace(b.Username), b.Secret
		if id == "" {
			return pveSaved{}, fieldError("body.username", "Enter the user Morche logs in as", b.Username)
		}
	} else if id, secret, err = splitToken(b.TokenID, b.Secret); err != nil {
		return pveSaved{}, err
	}
	fp := ""
	if strings.TrimSpace(b.Fingerprint) != "" {
		if fp = proxmox.NormalizeFingerprint(b.Fingerprint); fp == "" {
			return pveSaved{}, fieldError("body.fingerprint", "Enter a SHA-256 fingerprint, like AB:CD:… (32 pairs)", b.Fingerprint)
		}
	}
	if secret == "" && prev != nil && !keepsTransport(prev, fp, b.TLSSkipVerify && fp == "", parseOptionalID(b.TunnelID)) {
		// The saved secret only goes out over a connection as strict as the
		// one it was saved for: a new pin, a skipped check or another
		// tunnel needs it typed again.
		noun := "the token's secret"
		if prev.Kind == kindVSphere {
			noun = "the password"
		}
		return pveSaved{}, fieldError("body.secret", "The connection's security changed: enter "+noun+" again", "")
	}
	secret, err = h.resolveSecret(prev, clean, id, secret)
	if err != nil {
		return pveSaved{}, err
	}
	return pveSaved{kind, clean, id, secret, fp}, nil
}

func (h *pveHandler) create(ctx context.Context, in *struct{ Body PVEClusterBody }) (*PVEClusterOutput, error) {
	p := principalOf(ctx)
	b := in.Body
	ws, err := h.authz.createTarget(ctx, p)
	if err != nil {
		return nil, err
	}
	if p.Access.WorkspaceLevel(ws) < auth.Owner {
		return nil, huma.Error403Forbidden("You need Owner access to the workspace to connect a virtual machine platform.")
	}
	s, err := h.resolve(p, nil, b)
	if err != nil {
		return nil, err
	}
	via, err := h.servers.tunnels.pick(ctx, p, ws, b.TunnelID, "body.tunnel_id")
	if err != nil {
		return nil, err
	}
	c, err := h.q.CreatePVECluster(ctx, sqlc.CreatePVEClusterParams{
		WorkspaceID: ws, Kind: s.kind, Name: strings.TrimSpace(b.Name), Url: s.url, TokenID: s.tokenID,
		SecretEnc: h.box.Seal(s.secret), Fingerprint: s.fingerprint,
		TlsSkipVerify: b.TLSSkipVerify && s.fingerprint == "", AllowInternal: b.AllowInternal,
		Description: strings.TrimSpace(b.Description),
	})
	if isUniqueViolation(err) {
		return nil, fieldError("body.name", "A connection with this name already exists", b.Name)
	}
	if err != nil {
		return nil, internalError(err)
	}
	if via != nil {
		if err := h.q.SetPVEClusterTunnel(ctx, sqlc.SetPVEClusterTunnelParams{ID: c.ID, TunnelID: via}); err != nil {
			return nil, internalError(err)
		}
		c.TunnelID = via
	}
	return &PVEClusterOutput{Body: toPVECluster(h.checkNow(ctx, c))}, nil
}

// checkNow checks a cluster just saved, so it doesn't show "unknown" until
// the monitor comes round.
func (h *pveHandler) checkNow(ctx context.Context, c sqlc.PveCluster) sqlc.PveCluster {
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	info, checkErr, err := h.checkSaved(cctx, c)
	if err != nil {
		return c
	}
	saved, err := h.record(ctx, c.ID, info, checkErr)
	if err != nil {
		return c
	}
	if checkErr == nil {
		h.syncGuests(ctx, saved, true)
	}
	return saved
}

func (h *pveHandler) update(ctx context.Context, in *struct {
	PVEClusterIDPath
	Body PVEClusterBody
}) (*PVEClusterOutput, error) {
	p := principalOf(ctx)
	b := in.Body
	prev, err := h.cluster(ctx, in.ID)
	if err != nil {
		return nil, err
	}
	s, err := h.resolve(p, &prev, b)
	if err != nil {
		return nil, err
	}
	via, err := h.servers.tunnels.pick(ctx, p, prev.WorkspaceID, b.TunnelID, "body.tunnel_id")
	if err != nil {
		return nil, err
	}
	c, err := h.q.UpdatePVECluster(ctx, sqlc.UpdatePVEClusterParams{
		ID: prev.ID, Name: strings.TrimSpace(b.Name), Url: s.url, TokenID: s.tokenID,
		SecretEnc: h.box.Seal(s.secret), Fingerprint: s.fingerprint,
		TlsSkipVerify: b.TLSSkipVerify && s.fingerprint == "", AllowInternal: b.AllowInternal,
		Description: strings.TrimSpace(b.Description),
	})
	if isUniqueViolation(err) {
		return nil, fieldError("body.name", "A connection with this name already exists", b.Name)
	}
	if err != nil {
		return nil, internalError(err)
	}
	if !sameID(via, prev.TunnelID) {
		if err := h.q.SetPVEClusterTunnel(ctx, sqlc.SetPVEClusterTunnelParams{ID: c.ID, TunnelID: via}); err != nil {
			return nil, internalError(err)
		}
	}
	c.TunnelID = via
	return &PVEClusterOutput{Body: toPVECluster(h.checkNow(ctx, c))}, nil
}

type PVETestBody struct {
	Kind          string  `json:"kind,omitempty" enum:"proxmox,vsphere"`
	URL           string  `json:"url" minLength:"1" maxLength:"500"`
	TokenID       string  `json:"token_id,omitempty" maxLength:"300"`
	Username      string  `json:"username,omitempty" maxLength:"300"`
	Secret        string  `json:"secret,omitempty" maxLength:"300"`
	Fingerprint   string  `json:"fingerprint,omitempty" maxLength:"200"`
	TLSSkipVerify bool    `json:"tls_skip_verify,omitempty"`
	AllowInternal bool    `json:"allow_internal,omitempty"`
	ClusterID     *string `json:"cluster_id,omitempty" format:"uuid" doc:"When editing: the saved cluster, whose secret a blank one stands for."`
	TunnelID      *string `json:"tunnel_id,omitempty" format:"uuid" nullable:"true"`
}

type PVETestOutput struct {
	Body struct {
		OK          bool   `json:"ok"`
		Status      string `json:"status"`
		Message     string `json:"message"`
		Version     string `json:"version"`
		ClusterName string `json:"cluster_name"`
		Nodes       int    `json:"nodes"`
		NodesOnline int    `json:"nodes_online"`
		Guests      int    `json:"guests"`
		Running     int    `json:"running"`
		LatencyMs   int64  `json:"latency_ms"`
		Fingerprint string `json:"fingerprint" doc:"The certificate the address shows now; pin it when you trust it"`
	}
}

func (h *pveHandler) test(ctx context.Context, in *struct{ Body PVETestBody }) (*PVETestOutput, error) {
	p := principalOf(ctx)
	b := in.Body
	var prev *sqlc.PveCluster
	var ws uuid.UUID
	if id := parseOptionalID(b.ClusterID); id != nil {
		c, err := h.q.GetPVECluster(ctx, *id)
		if isNotFound(err) || (err == nil && p.Access.WorkspaceLevel(c.WorkspaceID) == auth.None) {
			return nil, huma.Error404NotFound("Cluster not found")
		}
		if err != nil {
			return nil, internalError(err)
		}
		if p.Access.WorkspaceLevel(c.WorkspaceID) < auth.Owner {
			return nil, huma.Error403Forbidden("You need Owner access to use this cluster's saved token.")
		}
		prev, ws = &c, c.WorkspaceID
	} else {
		var err error
		if ws, err = h.authz.createTarget(ctx, p); err != nil {
			return nil, err
		}
		if p.Access.WorkspaceLevel(ws) < auth.Owner {
			return nil, huma.Error403Forbidden("You need Owner access to the workspace to connect a virtual machine platform.")
		}
	}
	s, err := h.resolve(p, prev, PVEClusterBody{
		Kind: b.Kind, URL: b.URL, TokenID: b.TokenID, Username: b.Username, Secret: b.Secret, Fingerprint: b.Fingerprint,
		TLSSkipVerify: b.TLSSkipVerify, AllowInternal: b.AllowInternal,
	})
	if err != nil {
		return nil, err
	}
	via, err := h.servers.tunnels.pick(ctx, p, ws, b.TunnelID, "body.tunnel_id")
	if err != nil {
		return nil, err
	}
	conn := pveConnection{s.url, s.tokenID, s.secret, s.fingerprint, b.TLSSkipVerify && s.fingerprint == "", b.AllowInternal,
		h.tunnelDial(ws, via)}
	out := &PVETestOutput{}
	if strings.HasPrefix(s.url, "https://") {
		out.Body.Fingerprint, _ = proxmox.PeekFingerprint(ctx, s.url, conn.dialer())
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var info proxmox.Info
	var checkErr error
	if s.kind == kindVSphere {
		cl := vsClient(conn)
		info, checkErr = vsCheck(cctx, cl)
		cl.Close()
	} else {
		info, checkErr = pveClient(conn).Check(cctx)
	}
	out.Body.Status, out.Body.Message = pveStatus(checkErr)
	out.Body.OK = checkErr == nil
	out.Body.Version, out.Body.ClusterName = info.Version, info.ClusterName
	out.Body.Nodes, out.Body.NodesOnline = info.Nodes, info.NodesOnline
	out.Body.Guests, out.Body.Running = info.Guests, info.Running
	out.Body.LatencyMs = info.Latency.Milliseconds()
	return out, nil
}

func (h *pveHandler) listClusters(ctx context.Context) ([]sqlc.PveCluster, error) {
	sc := principalOf(ctx).scope()
	rows, err := h.q.ListPVEClusters(ctx, sqlc.ListPVEClustersParams{
		SeeAll: sc.seeAll, WorkspaceIds: sc.workspaces, WorkspaceID: sc.current,
	})
	if err != nil {
		return nil, internalError(err)
	}
	return rows, nil
}

type PVEClustersOutput struct {
	Body struct {
		Items []PVECluster `json:"items"`
	}
}

func registerPVEClusters(api huma.API, h *pveHandler) {
	tags := []string{"Virtual machines"}

	huma.Register(api, huma.Operation{
		OperationID: "list-pve-clusters", Method: http.MethodGet, Path: "/pve-clusters",
		Summary: "List virtual machine platforms", Description: "Proxmox VE clusters and VMware vSphere connections; favourites first, then by name.", Tags: tags,
	}, func(ctx context.Context, _ *struct{}) (*PVEClustersOutput, error) {
		rows, err := h.listClusters(ctx)
		if err != nil {
			return nil, err
		}
		out := &PVEClustersOutput{}
		out.Body.Items = make([]PVECluster, 0, len(rows))
		for _, r := range rows {
			out.Body.Items = append(out.Body.Items, toPVECluster(r))
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "create-pve-cluster", Method: http.MethodPost, Path: "/pve-clusters",
		Summary: "Connect a Proxmox cluster or VMware vSphere", Tags: tags, DefaultStatus: http.StatusCreated,
	}, h.create)

	huma.Register(api, huma.Operation{
		OperationID: "test-pve-connection", Method: http.MethodPost, Path: "/pve-clusters/test-connection",
		Summary:     "Test Proxmox connection settings",
		Description: "Connects with the given settings without saving anything, and shows the certificate's fingerprint to pin.",
		Tags:        tags,
	}, h.test)

	huma.Register(api, huma.Operation{
		OperationID: "get-pve-cluster", Method: http.MethodGet, Path: "/pve-clusters/{id}",
		Summary: "Get a Proxmox cluster", Tags: tags,
	}, func(ctx context.Context, in *struct{ PVEClusterIDPath }) (*PVEClusterOutput, error) {
		c, err := h.cluster(ctx, in.ID)
		if err != nil {
			return nil, err
		}
		return &PVEClusterOutput{Body: toPVECluster(c)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "update-pve-cluster", Method: http.MethodPut, Path: "/pve-clusters/{id}",
		Summary: "Change a Proxmox cluster's connection", Tags: tags,
	}, h.update)

	huma.Register(api, huma.Operation{
		OperationID: "delete-pve-cluster", Method: http.MethodDelete, Path: "/pve-clusters/{id}",
		Summary:     "Disconnect a Proxmox cluster",
		Description: "Morche forgets the connection and its token. Nothing on the cluster changes.",
		Tags:        tags, DefaultStatus: http.StatusNoContent,
	}, func(ctx context.Context, in *struct{ PVEClusterIDPath }) (*struct{}, error) {
		id := uuid.MustParse(in.ID)
		if err := h.q.DeletePVECluster(ctx, id); err != nil {
			return nil, internalError(err)
		}
		forgetVSphere(id)
		return nil, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "set-pve-cluster-favorite", Method: http.MethodPut, Path: "/pve-clusters/{id}/favorite",
		Summary: "Star or unstar a Proxmox cluster", Tags: tags,
	}, func(ctx context.Context, in *struct {
		PVEClusterIDPath
		Body struct {
			Favorite bool `json:"favorite"`
		}
	}) (*PVEClusterOutput, error) {
		c, err := h.q.SetPVEClusterFavorite(ctx, sqlc.SetPVEClusterFavoriteParams{ID: uuid.MustParse(in.ID), Favorite: in.Body.Favorite})
		if isNotFound(err) {
			return nil, huma.Error404NotFound("Cluster not found")
		}
		if err != nil {
			return nil, internalError(err)
		}
		return &PVEClusterOutput{Body: toPVECluster(c)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "check-pve-cluster", Method: http.MethodPost, Path: "/pve-clusters/{id}/check",
		Summary: "Check a Proxmox cluster's connection", Tags: tags,
	}, func(ctx context.Context, in *struct{ PVEClusterIDPath }) (*PVEClusterOutput, error) {
		c, err := h.cluster(ctx, in.ID)
		if err != nil {
			return nil, err
		}
		return &PVEClusterOutput{Body: toPVECluster(h.checkNow(ctx, c))}, nil
	})
}

// keepsTransport says new connection settings are at least as strict as the
// saved ones, so the saved secret may go out over them: the same tunnel, and
// the same certificate check. A pin replaces the CA check, so a new or
// changed pin counts as a change, unless the saved connection skipped the
// check (anything is at least as strict as that).
func keepsTransport(prev *sqlc.PveCluster, fp string, skip bool, tunnel *uuid.UUID) bool {
	if !sameID(tunnel, prev.TunnelID) {
		return false
	}
	if prev.TlsSkipVerify {
		return true
	}
	return !skip && fp == prev.Fingerprint
}
