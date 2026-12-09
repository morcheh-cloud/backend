package netscan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
)

// Controller is a router or controller Morche reads over its API.
type Controller struct {
	Kind     string // mikrotik, unifi
	Name     string
	URL      string
	Username string
	Password string
	Site     string // UniFi site, "default" when empty
}

// ControllerResult is what a controller told.
type ControllerResult struct {
	Obs     []Observation
	Summary string // e.g. "RB4011 · RouterOS 7.14 · 38 clients"
}

const maxBody = 32 << 20

func getJSON(ctx context.Context, c *http.Client, method, u string, body any, auth func(*http.Request), out any) (http.Header, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if auth != nil {
		auth(req)
	}
	res, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxBody))
	if err != nil {
		return nil, err
	}
	switch {
	case res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden:
		return nil, &StatusError{res.StatusCode, "the login was refused"}
	case res.StatusCode == http.StatusNotFound:
		return nil, &StatusError{res.StatusCode, "not found (wrong address, or the API isn't on)"}
	case res.StatusCode >= 300:
		return nil, &StatusError{res.StatusCode, strings.TrimSpace(string(data[:min(len(data), 200)]))}
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return nil, fmt.Errorf("unexpected answer: %w", err)
		}
	}
	return res.Header, nil
}

// StatusError is an HTTP answer that wasn't a success.
type StatusError struct {
	Code int
	Msg  string
}

func (e *StatusError) Error() string { return fmt.Sprintf("HTTP %d: %s", e.Code, e.Msg) }

// Read asks the controller for its devices and clients.
func (c Controller) Read(ctx context.Context, hc *http.Client) (ControllerResult, error) {
	switch c.Kind {
	case "mikrotik":
		return c.mikrotik(ctx, hc)
	case "unifi":
		return c.unifi(ctx, hc)
	}
	return ControllerResult{}, errors.New("unknown controller kind " + c.Kind)
}

// ---- MikroTik (RouterOS 7 REST API) ----

type rosRow map[string]any

func (r rosRow) s(k string) string {
	switch v := r[k].(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	}
	return ""
}

func (c Controller) mikrotik(ctx context.Context, hc *http.Client) (ControllerResult, error) {
	base := strings.TrimRight(c.URL, "/") + "/rest"
	auth := func(r *http.Request) { r.SetBasicAuth(c.Username, c.Password) }
	get := func(path string) ([]rosRow, error) {
		var rows []rosRow
		_, err := getJSON(ctx, hc, http.MethodGet, base+path, nil, auth, &rows)
		return rows, err
	}
	getOne := func(path string) rosRow {
		var row rosRow
		if _, err := getJSON(ctx, hc, http.MethodGet, base+path, nil, auth, &row); err != nil {
			return rosRow{}
		}
		return row
	}
	res := getOne("/system/resource")
	if len(res) == 0 {
		// The resource call is what tells a working login apart: ask again
		// for the error.
		var row rosRow
		if _, err := getJSON(ctx, hc, http.MethodGet, base+"/system/resource", nil, auth, &row); err != nil {
			return ControllerResult{}, err
		}
	}
	board := getOne("/system/routerboard")
	identity := getOne("/system/identity")

	host, _ := url.Parse(c.URL)
	self := Observation{
		Via: "mikrotik", Type: TypeRouter, Vendor: "MikroTik", Name: first(identity.s("name"), c.Name),
		Model: first(board.s("model"), res.s("board-name")), Serial: board.s("serial-number"),
		Firmware: "RouterOS " + res.s("version"), Gateway: true,
	}
	if host != nil {
		self.IP = host.Hostname()
	}
	// Its own MACs: the bridge or first ethernet carries the router's.
	if ifs, err := get("/interface"); err == nil {
		for _, i := range ifs {
			if m := NormMAC(i.s("mac-address")); m != "" && (i.s("type") == "bridge" || self.MAC == "") {
				self.MAC = m
			}
		}
	}
	clients := 0
	var obs []Observation
	if rows, err := get("/ip/dhcp-server/lease"); err == nil {
		for _, l := range rows {
			obs = append(obs, Observation{IP: first(l.s("active-address"), l.s("address")), MAC: first(l.s("active-mac-address"), l.s("mac-address")),
				Hostname: first(l.s("host-name"), l.s("comment")), Via: "mikrotik"})
		}
	}
	if rows, err := get("/ip/arp"); err == nil {
		for _, a := range rows {
			if a.s("complete") == "false" || a.s("invalid") == "true" {
				continue
			}
			obs = append(obs, Observation{IP: a.s("address"), MAC: a.s("mac-address"), Via: "mikrotik"})
		}
	}
	if rows, err := get("/interface/bridge/host"); err == nil {
		for _, h := range rows {
			if h.s("local") == "true" || h.s("external") == "true" {
				continue
			}
			if m := NormMAC(h.s("mac-address")); m != "" {
				self.Learned = append(self.Learned, Learned{MAC: m, Port: h.s("on-interface")})
			}
		}
	}
	for _, path := range []string{"/interface/wifi/registration-table", "/interface/wireless/registration-table"} {
		rows, err := get(path)
		if err != nil {
			continue
		}
		for _, r := range rows {
			if m := NormMAC(r.s("mac-address")); m != "" {
				clients++
				obs = append(obs, Observation{MAC: m, Via: "mikrotik", Wireless: true})
				self.Learned = append(self.Learned, Learned{MAC: m, Port: r.s("interface")})
			}
		}
	}
	if rows, err := get("/ip/neighbor"); err == nil {
		for _, n := range rows {
			nb := Neighbor{LocalPort: strings.Split(n.s("interface"), ",")[0], Name: n.s("identity"), MAC: NormMAC(n.s("mac-address")),
				IP: n.s("address4"), RemotePort: n.s("interface-name"), Via: "mndp"}
			if nb.IP == "" {
				nb.IP = n.s("address")
			}
			self.Neigh = append(self.Neigh, nb)
			obs = append(obs, Observation{IP: nb.IP, MAC: nb.MAC, Name: nb.Name, Via: "mikrotik",
				Vendor: n.s("platform"), Model: n.s("board"), Firmware: n.s("version")})
		}
	}
	obs = append([]Observation{self}, obs...)
	summary := strings.Join(nonEmpty(self.Model, self.Firmware, fmt.Sprintf("%d devices seen", len(obs)-1)), " · ")
	_ = clients
	return ControllerResult{Obs: obs, Summary: summary}, nil
}

func nonEmpty(v ...string) []string {
	var out []string
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			out = append(out, s)
		}
	}
	return out
}

// ---- UniFi Network (UniFi OS consoles and the classic controller) ----

type unifiList struct {
	Data []map[string]any `json:"data"`
	Meta struct {
		RC  string `json:"rc"`
		Msg string `json:"msg"`
	} `json:"meta"`
}

func str(m map[string]any, k string) string {
	switch v := m[k].(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	}
	return ""
}

var unifiTypes = map[string]string{"uap": TypeAccessPoint, "usw": TypeSwitch, "ugw": TypeRouter, "udm": TypeRouter,
	"uxg": TypeRouter, "ubb": TypeAccessPoint, "uck": TypeServer}

func (c Controller) unifi(ctx context.Context, hc *http.Client) (ControllerResult, error) {
	jar, _ := cookiejar.New(nil)
	client := *hc
	client.Jar = jar
	base := strings.TrimRight(c.URL, "/")
	site := first(c.Site, "default")
	login := map[string]any{"username": c.Username, "password": c.Password, "remember": false}
	csrf := ""
	auth := func(r *http.Request) {
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
		}
	}
	// UniFi OS (UDM, Cloud Key Gen2+) first, then the classic controller.
	prefix := "/proxy/network"
	h, err := getJSON(ctx, &client, http.MethodPost, base+"/api/auth/login", login, nil, nil)
	if err != nil {
		prefix = ""
		if h, err = getJSON(ctx, &client, http.MethodPost, base+"/api/login", login, nil, nil); err != nil {
			return ControllerResult{}, err
		}
	}
	csrf = h.Get("X-CSRF-Token")
	get := func(path string) ([]map[string]any, error) {
		var l unifiList
		if _, err := getJSON(ctx, &client, http.MethodGet, base+prefix+"/api/s/"+url.PathEscape(site)+path, nil, auth, &l); err != nil {
			return nil, err
		}
		if l.Meta.RC != "" && l.Meta.RC != "ok" {
			return nil, errors.New(first(l.Meta.Msg, "the controller refused"))
		}
		return l.Data, nil
	}
	devices, err := get("/stat/device")
	if err != nil {
		return ControllerResult{}, err
	}
	var obs []Observation
	for _, d := range devices {
		o := Observation{
			Via: "unifi", MAC: str(d, "mac"), IP: str(d, "ip"), Name: first(str(d, "name"), str(d, "hostname")),
			Vendor: "Ubiquiti", Model: first(str(d, "model_in_lts"), str(d, "model")), Serial: str(d, "serial"),
			Firmware: str(d, "version"), Type: unifiTypes[str(d, "type")],
		}
		if up, ok := d["uplink"].(map[string]any); ok {
			if m := NormMAC(str(up, "uplink_mac")); m != "" {
				o.Uplink = &Neighbor{MAC: m, RemotePort: str(up, "uplink_remote_port"), LocalPort: str(up, "port_idx"),
					Name: str(up, "uplink_device_name"), Via: "unifi"}
			}
		}
		obs = append(obs, o)
	}
	clients, err := get("/stat/sta")
	if err != nil {
		return ControllerResult{}, err
	}
	for _, s := range clients {
		o := Observation{Via: "unifi", MAC: str(s, "mac"), IP: first(str(s, "ip"), str(s, "last_ip")),
			Hostname: str(s, "hostname"), Name: str(s, "name"), Vendor: str(s, "oui")}
		wired := str(s, "is_wired") == "true"
		if wired && str(s, "sw_mac") != "" {
			o.Uplink = &Neighbor{MAC: NormMAC(str(s, "sw_mac")), RemotePort: str(s, "sw_port"), Via: "unifi"}
		} else if ap := NormMAC(str(s, "ap_mac")); ap != "" {
			o.Uplink = &Neighbor{MAC: ap, RemotePort: str(s, "essid"), Via: "unifi"}
			o.Wireless = true
		}
		obs = append(obs, o)
	}
	return ControllerResult{Obs: obs, Summary: fmt.Sprintf("%d devices, %d clients", len(devices), len(clients))}, nil
}
