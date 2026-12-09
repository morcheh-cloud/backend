package netscan

import (
	"strings"
	"testing"
)

func TestNormMAC(t *testing.T) {
	for in, want := range map[string]string{
		"AA-BB-CC-DD-EE-01":    "aa:bb:cc:dd:ee:01",
		"0:1b:21:a:b:c":        "00:1b:21:0a:0b:0c",
		"aabb.ccdd.ee01":       "aa:bb:cc:dd:ee:01",
		`"00 1B 21 3A 4B 5C "`: "00:1b:21:3a:4b:5c",
		"ff:ff:ff:ff:ff:ff":    "",
		"01:00:5e:00:00:fb":    "",
		"nope":                 "",
	} {
		if got := NormMAC(in); got != want {
			t.Errorf("NormMAC(%q) = %q, want %q", in, got, want)
		}
	}
}

const sweepXML = `<?xml version="1.0"?><nmaprun>
<host><status state="up"/><address addr="192.168.1.1" addrtype="ipv4"/><address addr="4C:5E:0C:11:22:33" addrtype="mac" vendor="Routerboard.com"/>
<hostnames><hostname name="gw.lan" type="PTR"/></hostnames></host>
<host><status state="up"/><address addr="192.168.1.20" addrtype="ipv4"/><address addr="00:80:77:AA:BB:CC" addrtype="mac" vendor="Brother Industries"/>
<ports><port protocol="tcp" portid="9100"><state state="open"/><service name="jetdirect"/></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl" product="Debut embedded httpd"/>
<script id="http-title" output="Brother HL-L2350DW series"/><script id="ssl-cert" output="Subject: commonName=BRN008077AABBCC/organizationName=Brother"/></port></ports></host>
<host><status state="down"/><address addr="192.168.1.99" addrtype="ipv4"/></host>
</nmaprun>`

func TestParseNmap(t *testing.T) {
	obs, err := ParseNmap(sweepXML, "sweep")
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 2 {
		t.Fatalf("got %d hosts", len(obs))
	}
	p := obs[1]
	if p.Vendor != "Brother Industries" || len(p.Ports) != 2 || p.Ports[1].Service != "https" || p.Title != "Brother HL-L2350DW series" || p.Cert != "BRN008077AABBCC" {
		t.Fatalf("printer: %+v", p)
	}
	if obs[0].Hostname != "gw.lan" {
		t.Fatalf("hostname %q", obs[0].Hostname)
	}
}

const broadcastXML = `<nmaprun><prescript>
<script id="broadcast-upnp-info" output="&#xa;  192.168.1.1&#xa;      Server: Linux UPnP/1.0&#xa;      Location: http://192.168.1.1:1900/&#xa;        Name: Home Router&#xa;        Manufacturer: TP-Link&#xa;        Model Name: Archer C6&#xa;"/>
<script id="broadcast-dns-service-discovery" output="&#xa;  224.0.0.251&#xa;    631/tcp ipp&#xa;      Address=192.168.1.20 fe80::1&#xa;    9/tcp _googlecast&#xa;      Address=192.168.1.30&#xa;"/>
</prescript></nmaprun>`

func TestParseBroadcast(t *testing.T) {
	obs := ParseBroadcast(broadcastXML)
	if len(obs) != 3 {
		t.Fatalf("got %+v", obs)
	}
	if obs[0].UPnP["model"] != "Archer C6" || obs[0].UPnP["manufacturer"] != "TP-Link" {
		t.Fatalf("upnp %+v", obs[0])
	}
	if obs[1].IP != "192.168.1.20" || obs[1].Services[0] != "ipp" {
		t.Fatalf("mdns %+v", obs[1])
	}
}

const localOut = `@addr
1: lo    inet 127.0.0.1/8 scope host lo
2: eth0    inet 192.168.1.10/24 brd 192.168.1.255 scope global eth0
@link
2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500 qdisc fq state UP mode DEFAULT group default qlen 1000\    link/ether 52:54:00:12:34:56 brd ff:ff:ff:ff:ff:ff
@neigh
192.168.1.1 dev eth0 lladdr 4c:5e:0c:11:22:33 router REACHABLE
192.168.1.50 dev eth0  FAILED
192.168.1.21 dev eth0 lladdr 3a:11:22:33:44:55 STALE
@route
default via 192.168.1.1 dev eth0 proto dhcp
@dnsmasq
1733900000 00:11:32:aa:bb:cc 192.168.1.40 nas01 *
@isc
lease 192.168.1.41 {
  hardware ethernet 00:11:22:33:44:66;
  client-hostname "laptop";
}
@hostname
web1
`

func TestParseLocal(t *testing.T) {
	l := ParseLocal(localOut)
	if len(l.Own) != 1 || l.Own[0].MAC != "52:54:00:12:34:56" || l.Own[0].Hostname != "web1" {
		t.Fatalf("own %+v", l.Own)
	}
	if len(l.Subnets) != 1 || l.Subnets[0] != "192.168.1.0/24" {
		t.Fatalf("subnets %v", l.Subnets)
	}
	if len(l.Seen) != 4 || !l.Seen[0].Gateway || l.Seen[2].Hostname != "nas01" || l.Seen[3].Hostname != "laptop" {
		t.Fatalf("seen %+v", l.Seen)
	}
}

const snmpOut = `@host 192.168.1.2
@w sys
.1.3.6.1.2.1.1.1.0 "Cisco IOS Software, C2960 Software
Version 15.0(2)SE"
.1.3.6.1.2.1.1.2.0 .1.3.6.1.4.1.9.1.716
.1.3.6.1.2.1.1.5.0 "sw-core"
@w ent-class
.1.3.6.1.2.1.47.1.1.1.1.5.1001 3
@w ent-model
.1.3.6.1.2.1.47.1.1.1.1.13.1001 "WS-C2960-24TT-L"
@w ent-serial
.1.3.6.1.2.1.47.1.1.1.1.11.1001 "FOC1234X0AB"
@w ent-fw
.1.3.6.1.2.1.47.1.1.1.1.10.1001 "15.0(2)SE"
@w if-name
.1.3.6.1.2.1.31.1.1.1.1.10001 "Fa0/1"
.1.3.6.1.2.1.31.1.1.1.1.10002 "Fa0/2"
.1.3.6.1.2.1.31.1.1.1.1.10024 "Gi0/1"
@w if-type
.1.3.6.1.2.1.2.2.1.3.10001 6
.1.3.6.1.2.1.2.2.1.3.10002 6
.1.3.6.1.2.1.2.2.1.3.10024 6
@w if-oper
.1.3.6.1.2.1.2.2.1.8.10001 1
.1.3.6.1.2.1.2.2.1.8.10002 2
.1.3.6.1.2.1.2.2.1.8.10024 1
@w cdp
.1.3.6.1.4.1.9.9.23.1.2.1.1.4.10024.1 "C0 A8 01 03 "
.1.3.6.1.4.1.9.9.23.1.2.1.1.6.10024.1 "sw-floor2"
.1.3.6.1.4.1.9.9.23.1.2.1.1.7.10024.1 "GigabitEthernet0/1"
@w bport
.1.3.6.1.2.1.17.1.4.1.2.1 10001
.1.3.6.1.2.1.17.1.4.1.2.24 10024
@w fdb
.1.3.6.1.2.1.17.4.3.1.2.0.128.119.170.187.204 1
.1.3.6.1.2.1.17.4.3.1.3.0.128.119.170.187.204 3
.1.3.6.1.2.1.17.4.3.1.2.0.17.34.51.68.102 24
.1.3.6.1.2.1.17.4.3.1.2.0.17.34.51.68.103 24
@w arp
.1.3.6.1.2.1.4.22.1.2.10024.192.168.5.9 "00 11 22 33 44 77 "
@w fwd
.1.3.6.1.2.1.4.1.0 2
`

func TestParseSNMP(t *testing.T) {
	obs, missing := ParseSNMP(snmpOut, "office")
	if missing || len(obs) != 1 {
		t.Fatalf("got %d, missing %v", len(obs), missing)
	}
	o := obs[0]
	s := o.SNMP
	if s.Name != "sw-core" || s.Model != "WS-C2960-24TT-L" || s.Serial != "FOC1234X0AB" || s.Ports != 3 || s.Up != 2 {
		t.Fatalf("info %+v", s)
	}
	if !strings.Contains(s.Descr, "Version 15.0") {
		t.Fatalf("descr %q", s.Descr)
	}
	if len(o.Neigh) != 1 || o.Neigh[0].Name != "sw-floor2" || o.Neigh[0].IP != "192.168.1.3" || o.Neigh[0].LocalPort != "Gi0/1" {
		t.Fatalf("cdp %+v", o.Neigh)
	}
	if len(o.Learned) != 3 || o.Learned[0].Port != "Fa0/1" || o.Learned[0].MAC != "00:80:77:aa:bb:cc" {
		t.Fatalf("fdb %+v", o.Learned)
	}
	if len(o.ARP) != 1 || o.ARP[0].IP != "192.168.5.9" {
		t.Fatalf("arp %+v", o.ARP)
	}
}

func TestPipeline(t *testing.T) {
	sweep, _ := ParseNmap(sweepXML, "sweep")
	snmp, _ := ParseSNMP(snmpOut, "office")
	obs := append(sweep, snmp...)
	obs = append(obs, Observation{IP: "192.168.1.2", MAC: "00:1a:2b:3c:4d:5e", Via: "neighbors"})
	devices := Merge(obs)
	Classify(devices)
	devices = Wire(devices)
	var printer, sw, floor *Device
	for _, d := range devices {
		switch {
		case d.MAC == "00:80:77:aa:bb:cc":
			printer = d
		case d.Name == "sw-core":
			sw = d
		case d.Name == "sw-floor2":
			floor = d
		}
	}
	if printer == nil || sw == nil || floor == nil {
		t.Fatalf("devices %+v", devices)
	}
	if printer.Type != TypePrinter {
		t.Fatalf("printer type %s (%s)", printer.Type, printer.TypeWhy)
	}
	if sw.Type != TypeSwitch || sw.MAC != "00:1a:2b:3c:4d:5e" {
		t.Fatalf("switch %+v", sw)
	}
	if printer.Attached == nil || printer.Attached.Port != "Fa0/1" || printer.Attached.Device != sw.Key {
		t.Fatalf("attached %+v", printer.Attached)
	}
	if len(sw.Links) != 1 || sw.Links[0].Device != floor.Key || sw.Links[0].LocalPort != "Gi0/1" {
		t.Fatalf("links %+v", sw.Links)
	}
}

func TestSNMPConfig(t *testing.T) {
	if _, err := (Credential{Community: "a\nb"}).Config(); err == nil {
		t.Fatal("line break allowed")
	}
	c, _ := Credential{Version: "v3", Username: "mon", AuthProto: "SHA", AuthPass: "x", PrivProto: "AES", PrivPass: "y"}.Config()
	if !strings.Contains(c, "authPriv") || !strings.Contains(c, "defPrivPassphrase y") {
		t.Fatal(c)
	}
}
