// Package netscan finds the devices on a network from a server inside it:
// the neighbour (ARP) tables and DHCP leases Morche's servers already have,
// an nmap sweep and port fingerprint of chosen ranges, SNMP (model, serial,
// firmware, LLDP/CDP neighbours, the switches' MAC tables) and the APIs of
// MikroTik routers and UniFi controllers. Every source gives observations;
// Merge folds them into devices keyed by MAC address (by IP when the MAC
// isn't known), Classify names what each one is, and Wire works out which
// switch port each device sits on and how the switches connect.
package netscan

import (
	"net/netip"
	"slices"
	"sort"
	"strings"
)

// Device types, from the most to the least specific.
const (
	TypeRouter      = "router"
	TypeSwitch      = "switch"
	TypeAccessPoint = "access_point"
	TypeFirewall    = "firewall"
	TypePrinter     = "printer"
	TypeCamera      = "camera"
	TypePhone       = "phone"
	TypeUPS         = "ups"
	TypeNAS         = "nas"
	TypeServer      = "server"
	TypeComputer    = "computer"
	TypeMobile      = "mobile"
	TypeIoT         = "iot"
	TypeUnknown     = "unknown"
)

// Types lists every type, for validation.
var Types = []string{TypeRouter, TypeSwitch, TypeAccessPoint, TypeFirewall, TypePrinter, TypeCamera,
	TypePhone, TypeUPS, TypeNAS, TypeServer, TypeComputer, TypeMobile, TypeIoT, TypeUnknown}

// Port is an open TCP port and what answers on it.
type Port struct {
	Port    int    `json:"port"`
	Service string `json:"service,omitempty"`
	Product string `json:"product,omitempty"`
	Version string `json:"version,omitempty"`
}

// SNMPInfo is what a device told over SNMP.
type SNMPInfo struct {
	Name     string `json:"name,omitempty"`
	Descr    string `json:"descr,omitempty"`
	ObjectID string `json:"object_id,omitempty"`
	Location string `json:"location,omitempty"`
	Contact  string `json:"contact,omitempty"`
	Uptime   string `json:"uptime,omitempty"`
	Model    string `json:"model,omitempty"`
	Serial   string `json:"serial,omitempty"`
	Firmware string `json:"firmware,omitempty"`
	Ports    int    `json:"ports,omitempty"`
	Up       int    `json:"up,omitempty"`
	Cred     string `json:"credential,omitempty"`
	Forwards bool   `json:"forwards,omitempty"` // ipForwarding = routes packets
}

// Neighbor is a device a switch or router sees directly on one of its
// ports, by LLDP, CDP, MNDP or a controller's uplink.
type Neighbor struct {
	LocalPort  string `json:"local_port,omitempty"`
	Name       string `json:"name,omitempty"`
	MAC        string `json:"mac,omitempty"`
	IP         string `json:"ip,omitempty"`
	RemotePort string `json:"remote_port,omitempty"`
	Via        string `json:"via"` // lldp, cdp, mndp, unifi
}

// Learned is a MAC address a switch learned on one of its ports.
type Learned struct {
	MAC  string `json:"mac"`
	Port string `json:"port"`
}

// Observation is what one source saw about one address.
type Observation struct {
	MAC      string
	IP       string
	Hostname string
	Vendor   string
	Via      string // neighbors, dhcp, sweep, ports, mdns, upnp, snmp, mikrotik, unifi
	Ports    []Port
	Title    string // the web page's <title>
	Cert     string // the TLS certificate's subject
	Services []string
	UPnP     map[string]string // name, manufacturer, model
	SNMP     *SNMPInfo
	Neigh    []Neighbor
	Learned  []Learned
	ARP      []Observation // the device's own ARP table (routers): more devices
	Type     string        // when the source knows (a controller)
	Model    string
	Serial   string
	Firmware string
	Name     string // a name given by an admin (controller, SNMP sysName)
	Uplink   *Neighbor
	Wireless bool
	Gateway  bool
}

// Device is one thing on the network, merged from every observation.
type Device struct {
	Key       string            `json:"key"`
	MAC       string            `json:"mac,omitempty"`
	IPs       []string          `json:"ips"`
	Hostnames []string          `json:"hostnames,omitempty"`
	Name      string            `json:"name,omitempty"`
	Vendor    string            `json:"vendor,omitempty"`
	Type      string            `json:"type"`
	TypeWhy   string            `json:"type_why,omitempty"`
	Model     string            `json:"model,omitempty"`
	Serial    string            `json:"serial,omitempty"`
	Firmware  string            `json:"firmware,omitempty"`
	Via       []string          `json:"via"`
	Ports     []Port            `json:"ports,omitempty"`
	Title     string            `json:"web_title,omitempty"`
	Cert      string            `json:"cert,omitempty"`
	Services  []string          `json:"services,omitempty"`
	UPnP      map[string]string `json:"upnp,omitempty"`
	SNMP      *SNMPInfo         `json:"snmp,omitempty"`
	Neighbors []Neighbor        `json:"neighbors,omitempty"`
	Learned   []Learned         `json:"-"`
	Uplink    *Neighbor         `json:"uplink,omitempty"`
	Wireless  bool              `json:"wireless,omitempty"`
	Gateway   bool              `json:"gateway,omitempty"`
	Private   bool              `json:"private_mac,omitempty"` // a randomised MAC (phones)
	// Where it's plugged in: the switch (its key) and port, worked out from
	// the switches' MAC tables or a controller.
	Attached *Attachment `json:"attached,omitempty"`
	// The devices it connects to directly (switch to switch, router…).
	Links []Link `json:"links,omitempty"`
}

// Attachment is the switch port a device is plugged into.
type Attachment struct {
	Device string `json:"device"` // the switch's key
	Name   string `json:"name"`
	Port   string `json:"port,omitempty"`
	Via    string `json:"via"` // fdb, unifi, mikrotik
	Wifi   bool   `json:"wifi,omitempty"`
}

// Link is a direct connection between two network devices.
type Link struct {
	Device     string `json:"device"`
	Name       string `json:"name"`
	LocalPort  string `json:"local_port,omitempty"`
	RemotePort string `json:"remote_port,omitempty"`
	Via        string `json:"via"`
}

// NormMAC writes a MAC as aa:bb:cc:dd:ee:ff, from any common spelling
// (dashes, dots, "0:1b:…", hex with spaces); "" when it isn't one.
func NormMAC(s string) string {
	s = strings.TrimSpace(strings.Trim(strings.TrimSpace(s), `"`))
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	var parts []string
	switch {
	case strings.ContainsAny(s, ":-") || strings.Count(s, " ") == 5:
		parts = strings.FieldsFunc(s, func(r rune) bool { return r == ':' || r == '-' || r == ' ' })
	case strings.Count(s, ".") == 2:
		h := strings.ReplaceAll(s, ".", "")
		for i := 0; i+2 <= len(h); i += 2 {
			parts = append(parts, h[i:i+2])
		}
	case len(s) == 12:
		for i := 0; i < 12; i += 2 {
			parts = append(parts, s[i:i+2])
		}
	}
	if len(parts) != 6 {
		return ""
	}
	out := make([]string, 6)
	zero := true
	for i, p := range parts {
		if len(p) == 1 {
			p = "0" + p
		}
		if len(p) != 2 || strings.Trim(strings.ToLower(p), "0123456789abcdef") != "" {
			return ""
		}
		out[i] = strings.ToLower(p)
		if out[i] != "00" {
			zero = false
		}
	}
	m := strings.Join(out, ":")
	if zero || m == "ff:ff:ff:ff:ff:ff" || strings.HasPrefix(m, "01:00:5e") || strings.HasPrefix(m, "33:33") {
		return ""
	}
	return m
}

// PrivateMAC is a locally administered (randomised) address.
func PrivateMAC(mac string) bool {
	if len(mac) < 2 {
		return false
	}
	switch mac[1] {
	case '2', '6', 'a', 'e':
		return true
	}
	return false
}

// UsableIP is an IPv4 unicast address worth listing.
func UsableIP(s string) bool {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return false
	}
	return !(a.IsLoopback() || a.IsMulticast() || a.IsUnspecified() || a.IsLinkLocalUnicast() ||
		a == netip.AddrFrom4([4]byte{255, 255, 255, 255}))
}

func addUnique(list []string, v string) []string {
	if v == "" || slices.Contains(list, v) {
		return list
	}
	return append(list, v)
}

func first(vals ...string) string {
	for _, v := range vals {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

// Merge folds observations into devices: by MAC when one is known, else by
// IP (and an IP-only device takes the MAC a later observation brings).
func Merge(obs []Observation) []*Device {
	byMAC := map[string]*Device{}
	byIP := map[string]*Device{}
	var order []*Device
	get := func(o Observation) *Device {
		mac := NormMAC(o.MAC)
		if mac != "" {
			if d, ok := byMAC[mac]; ok {
				return d
			}
			if d, ok := byIP[o.IP]; ok && o.IP != "" && d.MAC == "" {
				d.MAC, d.Key = mac, "net:"+mac
				byMAC[mac] = d
				return d
			}
			d := &Device{Key: "net:" + mac, MAC: mac, IPs: []string{}, Via: []string{}}
			byMAC[mac] = d
			order = append(order, d)
			return d
		}
		if o.IP == "" {
			return nil
		}
		if d, ok := byIP[o.IP]; ok {
			return d
		}
		d := &Device{Key: "net:ip:" + o.IP, IPs: []string{}, Via: []string{}}
		order = append(order, d)
		return d
	}
	for _, o := range obs {
		if o.IP != "" && !UsableIP(o.IP) {
			o.IP = ""
		}
		d := get(o)
		if d == nil {
			continue
		}
		if o.IP != "" {
			d.IPs = addUnique(d.IPs, o.IP)
			if cur, ok := byIP[o.IP]; !ok || cur.MAC == "" {
				byIP[o.IP] = d
			}
		}
		d.Via = addUnique(d.Via, o.Via)
		d.Hostnames = addUnique(d.Hostnames, strings.TrimSuffix(strings.TrimSpace(o.Hostname), "."))
		d.Vendor = first(d.Vendor, o.Vendor)
		if o.Name != "" && (d.Name == "" || o.Via == "unifi" || o.Via == "mikrotik") {
			d.Name = o.Name
		}
		d.Model, d.Serial, d.Firmware = first(o.Model, d.Model), first(o.Serial, d.Serial), first(o.Firmware, d.Firmware)
		if o.Type != "" {
			d.Type = o.Type
		}
		for _, p := range o.Ports {
			if !slices.ContainsFunc(d.Ports, func(x Port) bool { return x.Port == p.Port }) {
				d.Ports = append(d.Ports, p)
			}
		}
		d.Title, d.Cert = first(d.Title, o.Title), first(d.Cert, o.Cert)
		for _, s := range o.Services {
			d.Services = addUnique(d.Services, s)
		}
		if len(o.UPnP) > 0 {
			if d.UPnP == nil {
				d.UPnP = map[string]string{}
			}
			for k, v := range o.UPnP {
				if d.UPnP[k] == "" {
					d.UPnP[k] = v
				}
			}
		}
		if o.SNMP != nil {
			d.SNMP = o.SNMP
			d.Model, d.Serial, d.Firmware = first(d.Model, o.SNMP.Model), first(d.Serial, o.SNMP.Serial), first(d.Firmware, o.SNMP.Firmware)
			if d.Name == "" {
				d.Name = o.SNMP.Name
			}
		}
		d.Neighbors = append(d.Neighbors, o.Neigh...)
		d.Learned = append(d.Learned, o.Learned...)
		if o.Uplink != nil {
			d.Uplink = o.Uplink
		}
		d.Wireless = d.Wireless || o.Wireless
		d.Gateway = d.Gateway || o.Gateway
	}
	for _, d := range order {
		sort.Slice(d.Ports, func(i, j int) bool { return d.Ports[i].Port < d.Ports[j].Port })
		d.Private = d.MAC != "" && PrivateMAC(d.MAC)
		sortIPs(d.IPs)
	}
	return order
}

func sortIPs(ips []string) {
	sort.Slice(ips, func(i, j int) bool {
		a, _ := netip.ParseAddr(ips[i])
		b, _ := netip.ParseAddr(ips[j])
		return a.Less(b)
	})
}

// Label is the best short name for a device.
func (d *Device) Label() string {
	host := firstOf(d.Hostnames)
	if i := strings.IndexByte(host, '.'); i > 0 && net4(host) == "" {
		host = host[:i]
	}
	n := first(d.Name, host, d.UPnP["name"])
	if n != "" {
		return n
	}
	ip := firstOf(d.IPs)
	if d.Vendor != "" && ip != "" {
		return d.Vendor + " " + ip
	}
	return first(ip, d.MAC, d.Key)
}

func firstOf(l []string) string {
	if len(l) > 0 {
		return l[0]
	}
	return ""
}

func net4(s string) string {
	if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
		return s
	}
	return ""
}

// LANAddress is an address of a private network (RFC 1918 or CGNAT), the
// kind a neighbour table is worth reading for.
func LANAddress(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4() && (a.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(a))
}
