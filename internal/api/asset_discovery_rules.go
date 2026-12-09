package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/morche/backend/internal/database/sqlc"
	"github.com/morche/backend/internal/netscan"
)

// Discovery around the run itself: the sources and their settings, merging
// the same machine seen by several sources, keeping what changed, and the
// rules that ignore or list findings by themselves.

var discoverySources = []string{"ports", "proxmox", "cloud", "dns", "network"}

var sourceLabels = map[string]string{
	"ports": "open ports", "proxmox": "virtual machine platforms", "cloud": "cloud accounts", "dns": "DNS zones",
	"network": "the network",
}

var discoveryKinds = []string{"database", "virtual_machine", "cloud_server", "domain", "network_device"}

// ---- Source settings and state ----

type discoverySourceSetting struct {
	Enabled bool `json:"enabled"`
	Hours   int  `json:"hours"`
}

type discoverySourceState struct {
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	OK         bool       `json:"ok"`
	Problems   []string   `json:"problems"`
	Found      int        `json:"found"`
}

func (s discoverySourceState) last() *time.Time {
	if s.StartedAt != nil && (s.FinishedAt == nil || s.StartedAt.After(*s.FinishedAt)) {
		return s.StartedAt
	}
	return s.FinishedAt
}

// sourceSettings reads asset_settings.sources: a source not in it is on and
// follows the workspace's interval.
func sourceSettings(raw []byte) map[string]discoverySourceSetting {
	stored := map[string]discoverySourceSetting{}
	_ = json.Unmarshal(raw, &stored)
	out := map[string]discoverySourceSetting{}
	for _, s := range discoverySources {
		v, ok := stored[s]
		if !ok {
			v = discoverySourceSetting{Enabled: true}
		}
		out[s] = v
	}
	return out
}

func sourceSettingsOf(s sqlc.AssetSetting) map[string]discoverySourceSetting {
	return sourceSettings(s.Sources)
}

func sourceStates(raw []byte) map[string]discoverySourceState {
	out := map[string]discoverySourceState{}
	_ = json.Unmarshal(raw, &out)
	return out
}

func sourceStatesOf(s sqlc.AssetSetting) map[string]discoverySourceState {
	return sourceStates(s.SourceState)
}

// saveSourceStates writes the named sources' state, leaving the others.
func (h *assetHandler) saveSourceStates(ctx context.Context, ws uuid.UUID, states map[string]discoverySourceState, only []string) {
	part := map[string]discoverySourceState{}
	for _, s := range only {
		st := states[s]
		st.Problems = nonNil(st.Problems)
		part[s] = st
	}
	raw, _ := json.Marshal(part)
	if err := h.q.MergeAssetSourceState(ctx, sqlc.MergeAssetSourceStateParams{WorkspaceID: ws, State: raw}); err != nil {
		slog.Warn("assets: source state", "error", err)
	}
}

// ---- Merging ----

// dataSources lists the sources that see a finding.
func dataSources(data map[string]any, source string) []string {
	out := []string{source}
	if list, ok := data["sources"].([]any); ok {
		for _, x := range list {
			if s, ok := x.(string); ok && !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	return out
}

func sourcesOfFinding(f discoveryFinding) []string {
	out := []string{f.source}
	for _, a := range f.also {
		if !slices.Contains(out, a.source) {
			out = append(out, a.source)
		}
	}
	return out
}

func findingIPs(f discoveryFinding) []string {
	switch v := f.data["ips"].(type) {
	case []string:
		return v
	}
	return nil
}

// hostPart is a name without its domain: web1.lan → web1.
func hostPart(s string) string {
	s, _, _ = strings.Cut(strings.ToLower(strings.TrimSpace(s)), ".")
	return s
}

func publicIP(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified()
}

// sameMachine: two machine findings from different sources are one machine
// when they share a public address, or a private one and the name (private
// ranges repeat across networks, so an address alone isn't enough).
func sameMachine(a, b discoveryFinding) bool {
	if a.source == b.source {
		return false
	}
	for _, x := range findingIPs(a) {
		if !slices.Contains(findingIPs(b), x) {
			continue
		}
		if publicIP(x) {
			return true
		}
		an, _ := a.data["name"].(string)
		bn, _ := b.data["name"].(string)
		if an != "" && strings.EqualFold(hostPart(an), hostPart(bn)) {
			return true
		}
	}
	return false
}

// mergeFindings folds machines seen by several sources (a vSphere VM that is
// also a cloud server…) into one finding. The platform's view leads, since
// its machine is already in the inventory; the others are kept in seen_in.
func mergeFindings(found []discoveryFinding) []discoveryFinding {
	parent := make([]int, len(found))
	for i := range parent {
		parent[i] = i
	}
	var root func(int) int
	root = func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	machine := func(f discoveryFinding) bool {
		return f.kind == "virtual_machine" || f.kind == "cloud_server" || f.kind == "network_device"
	}
	for i := range found {
		if !machine(found[i]) {
			continue
		}
		for j := i + 1; j < len(found); j++ {
			if machine(found[j]) && sameMachine(found[i], found[j]) {
				parent[root(j)] = root(i)
			}
		}
	}
	groups := map[int][]int{}
	var order []int
	for i := range found {
		r := root(i)
		if _, ok := groups[r]; !ok {
			order = append(order, r)
		}
		groups[r] = append(groups[r], i)
	}
	out := make([]discoveryFinding, 0, len(order))
	for _, r := range order {
		members := groups[r]
		if len(members) == 1 {
			out = append(out, found[members[0]])
			continue
		}
		// The platform's view leads (its machine is in the inventory), then
		// the cloud's; a network device only leads alone.
		lead := members[0]
		rank := map[string]int{"virtual_machine": 0, "cloud_server": 1, "network_device": 2}
		for _, m := range members {
			if rank[found[m].kind] < rank[found[lead].kind] {
				lead = m
			}
		}
		f := found[lead]
		data := map[string]any{}
		for k, v := range f.data {
			data[k] = v
		}
		ips := slices.Clone(findingIPs(f))
		var seen []AssetDiscoverySeen
		sources := []string{f.source}
		for _, m := range members {
			if m == lead {
				continue
			}
			o := found[m]
			f.also = append(f.also, o)
			if o.kind == "network_device" {
				// The map still draws it, from the merged finding.
				data["device"] = o.data
			}
			seen = append(seen, AssetDiscoverySeen{Source: o.source, Key: o.key, Title: o.title, Detail: o.detail})
			if !slices.Contains(sources, o.source) {
				sources = append(sources, o.source)
			}
			for _, ip := range findingIPs(o) {
				if !slices.Contains(ips, ip) {
					ips = append(ips, ip)
				}
			}
		}
		data["ips"], data["seen_in"], data["sources"] = ips, seen, sources
		f.data = data
		out = append(out, f)
	}
	return out
}

// ---- Saving and changes ----

type watchedField struct{ key, label string }

// What counts as a change worth telling, per kind. Power states aren't here:
// they come and go all day.
var watchedFields = map[string][]watchedField{
	"database":        {{"exposure", "Exposure"}, {"service", "Service"}, {"container", "Container"}},
	"virtual_machine": {{"ips", "Addresses"}, {"node", "Host"}, {"cpus", "CPUs"}, {"maxmem", "Memory"}, {"maxdisk", "Disk"}, {"os", "Operating system"}},
	"cloud_server":    {{"ips", "Addresses"}, {"plan", "Plan"}, {"region", "Region"}, {"os", "Operating system"}},
	"domain":          {{"dns_server_name", "DNS server"}},
	"network_device": {{"ips", "Addresses"}, {"type_label", "Type"}, {"model", "Model"}, {"firmware", "Firmware"},
		{"serial", "Serial number"}, {"attached_text", "Plugged into"}},
}

func discoveryText(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	case []any:
		var parts []string
		for _, e := range x {
			if s := discoveryText(e); s != "" {
				parts = append(parts, s)
			}
		}
		slices.Sort(parts)
		return strings.Join(parts, ", ")
	}
	raw, _ := json.Marshal(v)
	return string(raw)
}

func fieldText(key string, v any) string {
	if n, ok := v.(float64); ok && (key == "maxmem" || key == "maxdisk") {
		if n == 0 {
			return ""
		}
		return humanBytes(int64(n))
	}
	return discoveryText(v)
}

// diffFinding compares what's stored with what was seen now. A value that
// isn't known now (a stopped VM has no addresses) keeps the stored one, and
// a value seen for the first time isn't a change.
func diffFinding(kind string, old, next map[string]any, at time.Time) []AssetDiscoveryChange {
	var out []AssetDiscoveryChange
	for _, w := range watchedFields[kind] {
		from, to := fieldText(w.key, old[w.key]), fieldText(w.key, next[w.key])
		if to == "" && from != "" {
			next[w.key] = old[w.key]
			continue
		}
		if from == "" || from == to {
			continue
		}
		out = append(out, AssetDiscoveryChange{At: at, Field: w.label, From: from, To: to})
	}
	return out
}

func asJSONMap(v map[string]any) map[string]any {
	raw, _ := json.Marshal(v)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return out
}

// saveFindings writes what was found over the stored findings: a merged
// group takes over the stored row of any of its keys (a handled one first,
// so a decision stays), the other new rows of the group are folded away.
// It returns how many findings changed.
// It also returns the network devices seen for the first time.
func (h *assetHandler) saveFindings(ctx context.Context, ws uuid.UUID, found []discoveryFinding) (int, []uuid.UUID, error) {
	stored, err := h.q.ListAssetDiscoveries(ctx, ws)
	if err != nil {
		return 0, nil, err
	}
	var fresh []uuid.UUID
	byKey := map[string]int{}
	for i, r := range stored {
		byKey[r.Key] = i
	}
	for i, r := range stored {
		for _, k := range r.AlsoKeys {
			if _, ok := byKey[k]; !ok {
				byKey[k] = i
			}
		}
	}
	rank := func(r sqlc.ListAssetDiscoveriesRow) int {
		switch {
		case r.AssetID != nil:
			return 0
		case r.State != "new":
			return 1
		}
		return 2
	}
	claimed := map[int]bool{}
	var drop []uuid.UUID
	changed := 0
	now := time.Now()
	for _, f := range found {
		keys := []string{f.key}
		for _, a := range f.also {
			keys = append(keys, a.key)
		}
		var cands []int
		for _, k := range keys {
			if i, ok := byKey[k]; ok && !claimed[i] && !slices.Contains(cands, i) {
				cands = append(cands, i)
			}
		}
		slices.SortStableFunc(cands, func(a, b int) int {
			if d := rank(stored[a]) - rank(stored[b]); d != 0 {
				return d
			}
			return stored[a].FirstSeen.Compare(stored[b].FirstSeen)
		})
		primary := f.key
		var old *sqlc.ListAssetDiscoveriesRow
		if len(cands) > 0 {
			old = &stored[cands[0]]
			primary = old.Key
			claimed[cands[0]] = true
			for _, c := range cands[1:] {
				if stored[c].State == "new" && stored[c].AssetID == nil {
					claimed[c] = true
					drop = append(drop, stored[c].ID)
				}
			}
		}
		also := []string{}
		for _, k := range keys {
			if k != primary {
				also = append(also, k)
			}
		}
		next := asJSONMap(f.data)
		history := []AssetDiscoveryChange{}
		var changedAt *time.Time
		if old != nil {
			_ = json.Unmarshal(old.Changes, &history)
			prev := map[string]any{}
			_ = json.Unmarshal(old.Data, &prev)
			diff := diffFinding(f.kind, prev, next, now)
			if old.Gone {
				diff = append(diff, AssetDiscoveryChange{At: now, Field: "Seen", From: "Not any more", To: "Again"})
			}
			if len(diff) > 0 {
				changed++
				changedAt = &now
				history = append(diff, history...)
				if len(history) > 20 {
					history = history[:20]
				}
				if old.AssetID != nil {
					var ch []AssetChange
					for _, d := range diff {
						ch = append(ch, AssetChange{Field: d.Field, From: d.From, To: d.To})
					}
					h.event(ctx, *old.AssetID, "Discovery", "changed", ch)
				}
			}
		}
		data, _ := json.Marshal(next)
		changes, _ := json.Marshal(history)
		row, err := h.q.UpsertAssetDiscovery(ctx, sqlc.UpsertAssetDiscoveryParams{
			WorkspaceID: ws, Key: primary, Kind: f.kind, Title: f.title, Detail: f.detail, Source: f.source,
			ServerID: f.server, Data: data, AlsoKeys: also, Changes: changes, ChangedAt: changedAt,
		})
		if err != nil {
			return changed, fresh, err
		}
		if row.Inserted && f.kind == "network_device" {
			fresh = append(fresh, row.ID)
		}
	}
	if len(drop) > 0 {
		if err := h.q.DeleteAssetDiscoveries(ctx, sqlc.DeleteAssetDiscoveriesParams{WorkspaceID: ws, Ids: drop}); err != nil {
			return changed, fresh, err
		}
	}
	return changed, fresh, nil
}

// ---- Rules ----

// AssetDiscoveryRule ignores or lists findings by itself: the first enabled
// rule that matches a new finding handles it.
type AssetDiscoveryRule struct {
	ID           string   `json:"id,omitempty" format:"uuid" doc:"Keep it to update a rule; empty = a new one"`
	Name         string   `json:"name" maxLength:"100"`
	Enabled      bool     `json:"enabled"`
	Action       string   `json:"action" enum:"ignore,list" doc:"ignore, or list it as an asset (never for machines on a platform: they're in the inventory already)"`
	Kinds        []string `json:"kinds" maxItems:"5" doc:"Empty = any kind"`
	Sources      []string `json:"sources" maxItems:"5" doc:"Empty = any source"`
	ServerIDs    []string `json:"server_ids" maxItems:"200" doc:"Databases on these servers only; empty = any"`
	Pattern      string   `json:"pattern" maxLength:"200" doc:"Matches the title; * and ? work, plain text = contains"`
	Exposure     string   `json:"exposure" enum:",local,private,public" doc:"Databases reachable this way only"`
	DeviceTypes  []string `json:"device_types" maxItems:"14" doc:"Network devices of these types only (router, switch, printer…); empty = any"`
	OwnerUserID  string   `json:"owner_user_id,omitempty" doc:"Listed assets get this owner; empty = the owner rules decide"`
	OwnerGroupID string   `json:"owner_group_id,omitempty"`
	Environment  string   `json:"environment,omitempty" enum:",production,staging,development,test"`
	OwnerName    string   `json:"owner_name,omitempty" readOnly:"true"`
	GroupName    string   `json:"group_name,omitempty" readOnly:"true"`
	Handled      int      `json:"handled" readOnly:"true" doc:"Findings this rule has handled so far"`
}

func patternMatches(pattern, name string) bool {
	if pattern == "" {
		return true
	}
	pat := strings.ToLower(pattern)
	if !strings.ContainsAny(pat, "*?[") {
		pat = "*" + pat + "*"
	}
	ok, _ := path.Match(pat, strings.ToLower(name))
	return ok
}

// discoveryRuleMatches mirrors the frontend's ruleMatches in discovery.
func discoveryRuleMatches(r sqlc.ListAssetDiscoveryRulesRow, d AssetDiscovery) bool {
	if !r.Enabled {
		return false
	}
	if r.Action == "list" && d.Kind == "virtual_machine" {
		return false
	}
	if len(r.Kinds) > 0 && !slices.Contains(r.Kinds, d.Kind) {
		return false
	}
	if len(r.Sources) > 0 && !slices.ContainsFunc(d.Sources, func(s string) bool { return slices.Contains(r.Sources, s) }) {
		return false
	}
	if len(r.ServerIds) > 0 {
		if d.ServerID == "" || !slices.ContainsFunc(r.ServerIds, func(id uuid.UUID) bool { return id.String() == d.ServerID }) {
			return false
		}
	}
	if r.Exposure != "" {
		if e, _ := d.Data["exposure"].(string); e != r.Exposure {
			return false
		}
	}
	if len(r.DeviceTypes) > 0 {
		if t, _ := d.Data["type"].(string); d.Kind != "network_device" || !slices.Contains(r.DeviceTypes, t) {
			return false
		}
	}
	return patternMatches(r.Pattern, d.Title)
}

// applyDiscoveryRules hands the new findings to the rules. only = these
// rules (nil = all).
func (h *assetHandler) applyDiscoveryRules(ctx context.Context, ws uuid.UUID, only []uuid.UUID) (ignored, listed int, err error) {
	rules, err := h.q.ListAssetDiscoveryRules(ctx, ws)
	if err != nil || len(rules) == 0 {
		return 0, 0, err
	}
	rows, err := h.q.ListAssetDiscoveries(ctx, ws)
	if err != nil {
		return 0, 0, err
	}
	ignore := map[uuid.UUID][]uuid.UUID{}
	var problems []string
	for _, row := range rows {
		if row.State != "new" || row.Gone {
			continue
		}
		d := toAssetDiscovery(row)
		for _, r := range rules {
			if !discoveryRuleMatches(r, d) {
				continue
			}
			if only != nil && !slices.Contains(only, r.ID) {
				break
			}
			if r.Action == "ignore" {
				ignore[r.ID] = append(ignore[r.ID], row.ID)
				break
			}
			b := trackBody(row.Kind, row.Title, row.Detail, row.Data)
			b.OwnerUserID, b.OwnerGroupID, b.Environment = idString(r.OwnerUserID), idString(r.OwnerGroupID), r.Environment
			id, err := h.create(ctx, ws, b)
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s: %v", row.Title, err))
				break
			}
			rid := r.ID
			if err := h.q.SetAssetDiscoveryAsset(ctx, sqlc.SetAssetDiscoveryAssetParams{ID: row.ID, AssetID: &id, HandledBy: "rule", RuleID: &rid}); err != nil {
				return ignored, listed, err
			}
			listed++
			break
		}
	}
	for rid, ids := range ignore {
		if err := h.q.RuleIgnoreAssetDiscoveries(ctx, sqlc.RuleIgnoreAssetDiscoveriesParams{WorkspaceID: ws, Ids: ids, RuleID: &rid}); err != nil {
			return ignored, listed, err
		}
		ignored += len(ids)
	}
	if len(problems) > 0 {
		return ignored, listed, errors.New("couldn't list " + strings.Join(problems, "; "))
	}
	return ignored, listed, nil
}

func (h *assetHandler) discoveryRules(ctx context.Context, ws uuid.UUID) ([]AssetDiscoveryRule, error) {
	rules, err := h.q.ListAssetDiscoveryRules(ctx, ws)
	if err != nil {
		return nil, err
	}
	rows, err := h.q.ListAssetDiscoveries(ctx, ws)
	if err != nil {
		return nil, err
	}
	handled := map[uuid.UUID]int{}
	for _, r := range rows {
		if r.RuleID != nil {
			handled[*r.RuleID]++
		}
	}
	out := make([]AssetDiscoveryRule, len(rules))
	for i, r := range rules {
		servers := make([]string, len(r.ServerIds))
		for j, s := range r.ServerIds {
			servers[j] = s.String()
		}
		out[i] = AssetDiscoveryRule{
			ID: r.ID.String(), Name: r.Name, Enabled: r.Enabled, Action: r.Action, Kinds: nonNil(r.Kinds), Sources: nonNil(r.Sources),
			ServerIDs: servers, Pattern: r.Pattern, Exposure: r.Exposure, DeviceTypes: nonNil(r.DeviceTypes), OwnerUserID: idString(r.OwnerUserID),
			OwnerGroupID: idString(r.OwnerGroupID), Environment: r.Environment, OwnerName: r.OwnerUserName,
			GroupName: r.OwnerGroupName, Handled: handled[r.ID],
		}
	}
	return out, nil
}

// AssetDiscoverySource is one source with its settings and last read.
type AssetDiscoverySource struct {
	Source     string     `json:"source" enum:"ports,proxmox,cloud,dns,network"`
	Enabled    bool       `json:"enabled"`
	Hours      int        `json:"hours" minimum:"0" maximum:"720" doc:"How often it's read; 0 = the workspace's interval"`
	Targets    int        `json:"targets" readOnly:"true" doc:"What it has to read: online servers, connections, accounts or DNS servers"`
	StartedAt  *time.Time `json:"started_at,omitempty" readOnly:"true"`
	FinishedAt *time.Time `json:"finished_at,omitempty" readOnly:"true"`
	OK         bool       `json:"ok" readOnly:"true" doc:"The last read answered for every target"`
	Problems   []string   `json:"problems" readOnly:"true"`
	Found      int        `json:"found" readOnly:"true"`
	NextAt     *time.Time `json:"next_at,omitempty" readOnly:"true" doc:"When it's read next on its own; empty = not on a schedule"`
}

type assetDiscoverySources struct {
	AutoDiscover  bool                   `json:"auto_discover" readOnly:"true"`
	DiscoverHours int                    `json:"discover_hours" readOnly:"true"`
	Items         []AssetDiscoverySource `json:"items"`
}

func (h *assetHandler) discoverySourcesOf(ctx context.Context, ws uuid.UUID) (assetDiscoverySources, error) {
	s, err := h.settings(ctx, ws)
	if err != nil {
		return assetDiscoverySources{}, err
	}
	counts, err := h.q.DiscoverySourceCounts(ctx, ws)
	if err != nil {
		return assetDiscoverySources{}, err
	}
	targets := map[string]int{"ports": int(counts.Online), "proxmox": int(counts.Clusters), "cloud": int(counts.Accounts),
		"dns": int(counts.DnsServers), "network": int(counts.Scans + counts.Controllers)}
	set, states := sourceSettingsOf(s), sourceStatesOf(s)
	out := assetDiscoverySources{AutoDiscover: s.AutoDiscover, DiscoverHours: int(s.DiscoverHours), Items: []AssetDiscoverySource{}}
	for _, src := range discoverySources {
		st := states[src]
		item := AssetDiscoverySource{
			Source: src, Enabled: set[src].Enabled, Hours: set[src].Hours, Targets: targets[src],
			StartedAt: st.StartedAt, FinishedAt: st.FinishedAt, OK: st.OK, Problems: nonNil(st.Problems), Found: st.Found,
		}
		if s.AutoDiscover && item.Enabled {
			hours := item.Hours
			if hours == 0 {
				hours = int(s.DiscoverHours)
			}
			next := time.Now()
			if last := st.last(); last != nil {
				next = last.Add(time.Duration(hours) * time.Hour)
			} else if s.LastDiscoveryAt != nil {
				next = s.LastDiscoveryAt.Add(time.Duration(hours) * time.Hour)
			}
			item.NextAt = &next
		}
		out.Items = append(out.Items, item)
	}
	return out, nil
}

func registerAssetDiscoveryRules(api huma.API, h *assetHandler) {
	tags := []string{"Assets"}

	type assetDiscoveryRuleList struct {
		Items []AssetDiscoveryRule `json:"items"`
	}

	huma.Register(api, huma.Operation{
		OperationID: "get-asset-discovery-rules",
		Method:      http.MethodGet,
		Path:        "/workspaces/{id}/asset-discovery-rules",
		Summary:     "List the discovery rules",
		Description: "A new finding is handled by the first enabled rule that matches it: ignored, or listed as an asset.",
		Tags:        tags,
	}, func(ctx context.Context, in *WorkspacePath) (*struct{ Body assetDiscoveryRuleList }, error) {
		items, err := h.discoveryRules(ctx, uuid.MustParse(in.ID))
		if err != nil {
			return nil, internalError(err)
		}
		return &struct{ Body assetDiscoveryRuleList }{assetDiscoveryRuleList{items}}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "set-asset-discovery-rules",
		Method:      http.MethodPut,
		Path:        "/workspaces/{id}/asset-discovery-rules",
		Summary:     "Replace the discovery rules",
		Description: "In order: the first match wins. A rule keeps its id (and the findings it handled) when sent back with it. `apply_now` also hands the findings waiting for review to the rules.",
		Tags:        tags,
	}, func(ctx context.Context, in *struct {
		WorkspacePath
		Body struct {
			Items    []AssetDiscoveryRule `json:"items" maxItems:"100"`
			ApplyNow bool                 `json:"apply_now,omitempty"`
		}
	}) (*struct {
		Body struct {
			Items   []AssetDiscoveryRule `json:"items"`
			Ignored int                  `json:"ignored"`
			Listed  int                  `json:"listed"`
		}
	}, error) {
		ws := uuid.MustParse(in.ID)
		params := make([]sqlc.UpsertAssetDiscoveryRuleParams, 0, len(in.Body.Items))
		keep := []uuid.UUID{}
		for i, r := range in.Body.Items {
			at := func(f string) string { return fmt.Sprintf("body.items[%d].%s", i, f) }
			id := uuid.Must(uuid.NewV7())
			if r.ID != "" {
				parsed, err := uuid.Parse(r.ID)
				if err != nil {
					return nil, fieldError(at("id"), "Not a rule id", r.ID)
				}
				id = parsed
				keep = append(keep, id)
			}
			for _, k := range r.Kinds {
				if !slices.Contains(discoveryKinds, k) {
					return nil, fieldError(at("kinds"), "Unknown kind "+k, k)
				}
			}
			for _, s := range r.Sources {
				if !slices.Contains(discoverySources, s) {
					return nil, fieldError(at("sources"), "Unknown source "+s, s)
				}
			}
			for _, t := range r.DeviceTypes {
				if !slices.Contains(netscan.Types, t) {
					return nil, fieldError(at("device_types"), "Unknown device type "+t, t)
				}
			}
			if r.Action == "list" && len(r.Kinds) == 1 && r.Kinds[0] == "virtual_machine" {
				return nil, fieldError(at("action"), "Machines on a platform are in the inventory already: pick another kind or Ignore", r.Action)
			}
			pattern := strings.TrimSpace(r.Pattern)
			if pattern != "" {
				if _, err := path.Match(strings.ToLower(pattern), ""); err != nil {
					return nil, fieldError(at("pattern"), "That pattern isn't valid", pattern)
				}
			}
			servers := []uuid.UUID{}
			for _, s := range r.ServerIDs {
				sid, err := uuid.Parse(s)
				if err != nil {
					return nil, fieldError(at("server_ids"), "Pick servers from the list", s)
				}
				servers = append(servers, sid)
			}
			p := sqlc.UpsertAssetDiscoveryRuleParams{
				ID: id, WorkspaceID: ws, Position: int32(i), Name: strings.TrimSpace(r.Name), Enabled: r.Enabled,
				Action: r.Action, Kinds: nonNil(r.Kinds), Sources: nonNil(r.Sources), ServerIds: servers,
				Pattern: pattern, Exposure: r.Exposure, DeviceTypes: nonNil(r.DeviceTypes),
			}
			if r.Action == "list" {
				var err error
				if p.OwnerUserID, err = assetID(r.OwnerUserID, fmt.Sprintf("items[%d].owner_user_id", i)); err != nil {
					return nil, err
				}
				if p.OwnerGroupID, err = assetID(r.OwnerGroupID, fmt.Sprintf("items[%d].owner_group_id", i)); err != nil {
					return nil, err
				}
				p.Environment = r.Environment
			}
			if r.Name == "" && pattern == "" && len(r.Kinds) == 0 && len(r.Sources) == 0 && len(servers) == 0 && r.Exposure == "" && len(r.DeviceTypes) == 0 {
				return nil, fieldError(at("kinds"), "Say what it matches: a kind, source, server, exposure or name", nil)
			}
			params = append(params, p)
		}
		tx, err := h.servers.db.Begin(ctx)
		if err != nil {
			return nil, internalError(err)
		}
		defer tx.Rollback(ctx)
		q := h.q.WithTx(tx)
		if err := q.DeleteAssetDiscoveryRulesExcept(ctx, sqlc.DeleteAssetDiscoveryRulesExceptParams{WorkspaceID: ws, Keep: keep}); err != nil {
			return nil, internalError(err)
		}
		for i, p := range params {
			n, err := q.UpsertAssetDiscoveryRule(ctx, p)
			if isForeignKeyViolation(err) {
				return nil, huma.Error422UnprocessableEntity("A person or group you picked no longer exists")
			}
			if err != nil {
				return nil, internalError(err)
			}
			if n == 0 {
				return nil, fieldError(fmt.Sprintf("body.items[%d].id", i), "Not a rule of this workspace", p.ID.String())
			}
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, internalError(err)
		}
		out := &struct {
			Body struct {
				Items   []AssetDiscoveryRule `json:"items"`
				Ignored int                  `json:"ignored"`
				Listed  int                  `json:"listed"`
			}
		}{}
		if in.Body.ApplyNow {
			var err error
			out.Body.Ignored, out.Body.Listed, err = h.applyDiscoveryRules(ctx, ws, nil)
			if err != nil {
				slog.Warn("assets: apply discovery rules", "error", err)
			}
		}
		if out.Body.Items, err = h.discoveryRules(ctx, ws); err != nil {
			return nil, internalError(err)
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-asset-discovery-sources",
		Method:      http.MethodGet,
		Path:        "/workspaces/{id}/asset-discovery-sources",
		Summary:     "List discovery's sources",
		Description: "Each source with whether it's read on a schedule, how often, and how its last read went.",
		Tags:        tags,
	}, func(ctx context.Context, in *WorkspacePath) (*struct{ Body assetDiscoverySources }, error) {
		out, err := h.discoverySourcesOf(ctx, uuid.MustParse(in.ID))
		if err != nil {
			return nil, internalError(err)
		}
		return &struct{ Body assetDiscoverySources }{out}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "set-asset-discovery-sources",
		Method:      http.MethodPut,
		Path:        "/workspaces/{id}/asset-discovery-sources",
		Summary:     "Save discovery's sources",
		Description: "Turns sources on or off and sets how often each is read. A source left out keeps its settings.",
		Tags:        tags,
	}, func(ctx context.Context, in *struct {
		WorkspacePath
		Body struct {
			Items []AssetDiscoverySource `json:"items" maxItems:"5"`
		}
	}) (*struct{ Body assetDiscoverySources }, error) {
		ws := uuid.MustParse(in.ID)
		s, err := h.settings(ctx, ws)
		if err != nil {
			return nil, internalError(err)
		}
		set := sourceSettingsOf(s)
		for i, it := range in.Body.Items {
			if !slices.Contains(discoverySources, it.Source) {
				return nil, fieldError(fmt.Sprintf("body.items[%d].source", i), "Unknown source", it.Source)
			}
			set[it.Source] = discoverySourceSetting{Enabled: it.Enabled, Hours: it.Hours}
		}
		raw, _ := json.Marshal(set)
		if err := h.q.SetAssetDiscoverySources(ctx, sqlc.SetAssetDiscoverySourcesParams{WorkspaceID: ws, Sources: raw}); err != nil {
			return nil, internalError(err)
		}
		out, err := h.discoverySourcesOf(ctx, ws)
		if err != nil {
			return nil, internalError(err)
		}
		return &struct{ Body assetDiscoverySources }{out}, nil
	})
}
