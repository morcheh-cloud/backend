package netscan

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMikroTik(t *testing.T) {
	answers := map[string]any{
		"/rest/system/resource":    map[string]any{"version": "7.14.2", "board-name": "RB4011iGS+"},
		"/rest/system/routerboard": map[string]any{"model": "RB4011iGS+", "serial-number": "HE10ABC"},
		"/rest/system/identity":    map[string]any{"name": "office-gw"},
		"/rest/interface": []any{
			map[string]any{"name": "ether1", "type": "ether", "mac-address": "48:A9:8A:00:00:01"},
			map[string]any{"name": "bridge", "type": "bridge", "mac-address": "48:A9:8A:00:00:02"},
		},
		"/rest/ip/dhcp-server/lease": []any{
			map[string]any{"address": "192.168.88.10", "mac-address": "00:80:77:AA:BB:CC", "host-name": "printer"},
		},
		"/rest/ip/arp": []any{
			map[string]any{"address": "192.168.88.20", "mac-address": "28:57:BE:11:22:33", "complete": "true"},
		},
		"/rest/interface/bridge/host": []any{
			map[string]any{"mac-address": "00:80:77:AA:BB:CC", "on-interface": "ether3", "local": "false"},
			map[string]any{"mac-address": "48:A9:8A:00:00:02", "on-interface": "bridge", "local": "true"},
		},
		"/rest/ip/neighbor": []any{
			map[string]any{"interface": "ether5", "identity": "floor-switch", "mac-address": "D4:CA:6D:00:00:09",
				"address4": "192.168.88.2", "interface-name": "ether24", "platform": "MikroTik", "board": "CRS326"},
		},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "ro" || p != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		a, ok := answers[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(a)
	}))
	defer srv.Close()

	c := Controller{Kind: "mikrotik", URL: srv.URL, Username: "ro", Password: "secret"}
	res, err := c.Read(context.Background(), srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	devices := Merge(res.Obs)
	Classify(devices)
	devices = Wire(devices)
	var gw, printer, sw *Device
	for _, d := range devices {
		switch {
		case d.Name == "office-gw":
			gw = d
		case d.MAC == "00:80:77:aa:bb:cc":
			printer = d
		case d.Name == "floor-switch":
			sw = d
		}
	}
	if gw == nil || gw.Type != TypeRouter || gw.Serial != "HE10ABC" || gw.MAC != "48:a9:8a:00:00:02" {
		t.Fatalf("router %+v", gw)
	}
	if printer == nil || printer.Hostnames[0] != "printer" || printer.Attached == nil || printer.Attached.Port != "ether3" {
		t.Fatalf("printer %+v", printer)
	}
	if sw == nil || len(gw.Links) != 1 || gw.Links[0].Device != sw.Key || gw.Links[0].LocalPort != "ether5" {
		t.Fatalf("links %+v / %+v", gw.Links, sw)
	}

	bad := Controller{Kind: "mikrotik", URL: srv.URL, Username: "ro", Password: "wrong"}
	if _, err := bad.Read(context.Background(), srv.Client()); err == nil {
		t.Fatal("a wrong password passed")
	}
}

func TestUniFi(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth/login":
			w.WriteHeader(http.StatusNotFound) // a classic controller
		case "/api/login":
			http.SetCookie(w, &http.Cookie{Name: "unifises", Value: "x", Path: "/"})
			_ = json.NewEncoder(w).Encode(map[string]any{"meta": map[string]any{"rc": "ok"}})
		case "/api/s/default/stat/device":
			if _, err := r.Cookie("unifises"); err != nil {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"meta": map[string]any{"rc": "ok"}, "data": []any{
				map[string]any{"type": "usw", "mac": "78:8a:20:00:00:01", "ip": "10.0.0.2", "name": "core-sw", "model": "US24", "serial": "S1", "version": "6.5"},
				map[string]any{"type": "uap", "mac": "78:8a:20:00:00:02", "ip": "10.0.0.3", "name": "lobby-ap",
					"uplink": map[string]any{"uplink_mac": "78:8a:20:00:00:01", "uplink_remote_port": 7}},
			}})
		case "/api/s/default/stat/sta":
			_ = json.NewEncoder(w).Encode(map[string]any{"meta": map[string]any{"rc": "ok"}, "data": []any{
				map[string]any{"mac": "3c:22:fb:00:00:05", "ip": "10.0.0.50", "hostname": "anna-laptop", "is_wired": false, "ap_mac": "78:8a:20:00:00:02", "essid": "Office"},
				map[string]any{"mac": "00:80:77:00:00:06", "ip": "10.0.0.60", "name": "Printer 2F", "is_wired": true, "sw_mac": "78:8a:20:00:00:01", "sw_port": 12},
			}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := Controller{Kind: "unifi", URL: srv.URL, Username: "ro", Password: "x"}
	res, err := c.Read(context.Background(), srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	devices := Merge(res.Obs)
	Classify(devices)
	devices = Wire(devices)
	by := map[string]*Device{}
	for _, d := range devices {
		by[d.Label()] = d
	}
	if by["core-sw"] == nil || by["core-sw"].Type != TypeSwitch || by["lobby-ap"].Type != TypeAccessPoint {
		t.Fatalf("devices %+v", by)
	}
	if l := by["lobby-ap"].Links; len(l) != 1 || l[0].Device != by["core-sw"].Key || l[0].RemotePort != "7" {
		t.Fatalf("ap uplink %+v", l)
	}
	if a := by["Printer 2F"].Attached; a == nil || a.Port != "12" || a.Wifi {
		t.Fatalf("printer %+v", a)
	}
	if a := by["anna-laptop"].Attached; a == nil || !a.Wifi || a.Device != by["lobby-ap"].Key {
		t.Fatalf("laptop %+v", a)
	}
}
