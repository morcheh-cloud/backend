package netscan

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Credential is one SNMP login to try.
type Credential struct {
	Name      string
	Version   string // v2c or v3
	Community string
	Username  string
	AuthProto string // MD5, SHA, SHA-256…; "" = noAuth
	AuthPass  string
	PrivProto string // DES, AES, AES-256…; "" = noPriv
	PrivPass  string
}

// Config is the snmp.conf the script reads from stdin, so no secret is on a
// command line (ps) or in the command log.
func (c Credential) Config() (string, error) {
	for _, s := range []string{c.Community, c.Username, c.AuthPass, c.PrivPass} {
		if strings.ContainsAny(s, "\r\n") {
			return "", errors.New("a credential can't hold a line break")
		}
	}
	if c.Version != "v3" {
		if c.Community == "" {
			return "", errors.New("no community")
		}
		return "defVersion 2c\ndefCommunity " + c.Community + "\n", nil
	}
	if c.Username == "" {
		return "", errors.New("no SNMPv3 user")
	}
	s := "defVersion 3\ndefSecurityName " + c.Username + "\n"
	switch {
	case c.AuthProto != "" && c.PrivProto != "":
		s += "defSecurityLevel authPriv\ndefAuthType " + c.AuthProto + "\ndefAuthPassphrase " + c.AuthPass +
			"\ndefPrivType " + c.PrivProto + "\ndefPrivPassphrase " + c.PrivPass + "\n"
	case c.AuthProto != "":
		s += "defSecurityLevel authNoPriv\ndefAuthType " + c.AuthProto + "\ndefAuthPassphrase " + c.AuthPass + "\n"
	default:
		s += "defSecurityLevel noAuthNoPriv\n"
	}
	return s, nil
}

// What a walk reads, by name.
var snmpWalks = [][2]string{
	{"sys", "1.3.6.1.2.1.1"},
	{"ent-class", "1.3.6.1.2.1.47.1.1.1.1.5"},
	{"ent-fw", "1.3.6.1.2.1.47.1.1.1.1.10"},
	{"ent-serial", "1.3.6.1.2.1.47.1.1.1.1.11"},
	{"ent-model", "1.3.6.1.2.1.47.1.1.1.1.13"},
	{"if-name", "1.3.6.1.2.1.31.1.1.1.1"},
	{"if-descr", "1.3.6.1.2.1.2.2.1.2"},
	{"if-type", "1.3.6.1.2.1.2.2.1.3"},
	{"if-oper", "1.3.6.1.2.1.2.2.1.8"},
	{"lldp-loc", "1.0.8802.1.1.2.1.3.7.1"},
	{"lldp-rem", "1.0.8802.1.1.2.1.4.1.1"},
	{"lldp-addr", "1.0.8802.1.1.2.1.4.2.1.3"},
	{"cdp", "1.3.6.1.4.1.9.9.23.1.2.1.1"},
	{"bport", "1.3.6.1.2.1.17.1.4.1.2"},
	{"fdbq", "1.3.6.1.2.1.17.7.1.2.2.1"},
	{"fdb", "1.3.6.1.2.1.17.4.3.1"},
	{"arp", "1.3.6.1.2.1.4.22.1.2"},
}

// SNMPScript tries a credential (snmp.conf on stdin) on ips and walks every
// host that answers. A host listed in skip already answered another one.
func SNMPScript(ips []string) string {
	var b strings.Builder
	b.WriteString(`command -v snmpget >/dev/null 2>&1 || { echo @missing; exit 0; }
d=$(mktemp -d) || exit 1
trap 'rm -rf "$d"' EXIT
cat > "$d/snmp.conf"
export SNMPCONFPATH="$d" SNMP_PERSISTENT_DIR="$d" MIBS=""
O="-OnqetU -t 2 -r 1"
ok=$(n=0; for ip in ` + strings.Join(quoteAll(ips), " ") + `; do
  (snmpget -OnqetU -t 1 -r 0 "$ip" 1.3.6.1.2.1.1.2.0 >/dev/null 2>&1 && echo "$ip") &
  n=$((n+1)); [ $((n % 24)) -eq 0 ] && wait
done; wait)
for ip in $ok; do
  echo "@host $ip"
`)
	for _, w := range snmpWalks {
		fmt.Fprintf(&b, "  echo '@w %s'; timeout 90 snmpwalk $O -Cc \"$ip\" %s 2>/dev/null\n", w[0], w[1])
	}
	b.WriteString("  echo '@w fwd'; snmpget $O \"$ip\" 1.3.6.1.2.1.4.1.0 2>/dev/null\ndone\n")
	return b.String()
}

// snmpVal is one OID's value: the OID's suffix after the walked root.
type snmpVal struct {
	suffix string
	value  string
}

// ParseSNMP reads SNMPScript's output: one observation per host, its own
// ARP table as more observations. missing = snmpget isn't installed.
func ParseSNMP(out, cred string) (obs []Observation, missing bool) {
	type host struct {
		ip    string
		walks map[string][]snmpVal
	}
	var hosts []*host
	var cur *host
	walk := ""
	for _, line := range strings.Split(out, "\n") {
		switch {
		case line == "@missing":
			return nil, true
		case strings.HasPrefix(line, "@host "):
			cur = &host{ip: strings.TrimSpace(strings.TrimPrefix(line, "@host ")), walks: map[string][]snmpVal{}}
			hosts = append(hosts, cur)
			walk = ""
		case strings.HasPrefix(line, "@w "):
			walk = strings.TrimSpace(strings.TrimPrefix(line, "@w "))
		case cur == nil || walk == "":
		case strings.HasPrefix(line, "."):
			oid, val, _ := strings.Cut(line, " ")
			root := walkRoot(walk)
			suffix := strings.TrimPrefix(strings.TrimPrefix(oid, "."+root), ".")
			cur.walks[walk] = append(cur.walks[walk], snmpVal{suffix, cleanValue(val)})
		default:
			// A string value that runs over several lines (sysDescr).
			if l := cur.walks[walk]; len(l) > 0 && strings.TrimSpace(line) != "" {
				l[len(l)-1].value = strings.TrimSpace(l[len(l)-1].value + " " + cleanValue(line))
			}
		}
	}
	for _, h := range hosts {
		if o, ok := snmpHost(h.ip, h.walks, cred); ok {
			obs = append(obs, o)
		}
	}
	return obs, false
}

func walkRoot(name string) string {
	if name == "fwd" {
		return "1.3.6.1.2.1.4.1"
	}
	for _, w := range snmpWalks {
		if w[0] == name {
			return w[1]
		}
	}
	return ""
}

func cleanValue(v string) string {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, `"`) && strings.HasSuffix(v, `"`) && len(v) >= 2 {
		v = v[1 : len(v)-1]
	}
	v = strings.TrimSpace(v)
	if v == "No Such Object available on this agent at this OID" || v == "No Such Instance currently exists at this OID" ||
		v == "No more variables left in this MIB View (It is past the end of the MIB tree)" {
		return ""
	}
	return v
}

// hexText turns "41 42 43" (a string the agent sent as hex) into "ABC" when
// it's printable.
func hexText(v string) string {
	f := strings.Fields(v)
	if len(f) < 2 {
		return v
	}
	var b []byte
	for _, x := range f {
		n, err := strconv.ParseUint(x, 16, 8)
		if err != nil || len(x) != 2 {
			return v
		}
		if n == 0 {
			continue
		}
		if n < 32 || n > 126 {
			return v
		}
		b = append(b, byte(n))
	}
	return string(b)
}

func byIndex(vals []snmpVal, column string) map[string]string {
	out := map[string]string{}
	for _, v := range vals {
		col, idx, ok := strings.Cut(v.suffix, ".")
		if column == "" {
			out[v.suffix] = v.value
		} else if ok && col == column {
			out[idx] = v.value
		}
	}
	return out
}

// macFromIndex reads six decimal OID parts as a MAC.
func macFromIndex(parts []string) string {
	if len(parts) != 6 {
		return ""
	}
	hex := make([]string, 6)
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return ""
		}
		hex[i] = fmt.Sprintf("%02x", n)
	}
	return NormMAC(strings.Join(hex, ":"))
}

func snmpHost(ip string, w map[string][]snmpVal, cred string) (Observation, bool) {
	sys := byIndex(w["sys"], "")
	info := &SNMPInfo{
		Descr: hexText(sys["1.0"]), ObjectID: strings.TrimPrefix(sys["2.0"], "."), Uptime: sys["3.0"],
		Contact: hexText(sys["4.0"]), Name: hexText(sys["5.0"]), Location: hexText(sys["6.0"]), Cred: cred,
	}
	if info.Descr == "" && info.Name == "" && info.ObjectID == "" {
		return Observation{}, false
	}
	if f := byIndex(w["fwd"], ""); f["0"] == "1" {
		info.Forwards = true
	}
	// The chassis entry's model, serial and firmware, else the first filled.
	class := byIndex(w["ent-class"], "")
	model, serial, fw := byIndex(w["ent-model"], ""), byIndex(w["ent-serial"], ""), byIndex(w["ent-fw"], "")
	var idx []string
	for k := range model {
		idx = append(idx, k)
	}
	for k := range serial {
		if _, ok := model[k]; !ok {
			idx = append(idx, k)
		}
	}
	sort.Slice(idx, func(i, j int) bool {
		ci, cj := class[idx[i]] == "3", class[idx[j]] == "3"
		if ci != cj {
			return ci
		}
		a, _ := strconv.Atoi(idx[i])
		b, _ := strconv.Atoi(idx[j])
		return a < b
	})
	for _, k := range idx {
		info.Model = first(info.Model, hexText(model[k]))
		info.Serial = first(info.Serial, hexText(serial[k]))
		info.Firmware = first(info.Firmware, hexText(fw[k]))
	}

	names := byIndex(w["if-name"], "")
	for k, v := range byIndex(w["if-descr"], "") {
		if names[k] == "" {
			names[k] = hexText(v)
		}
	}
	types, oper := byIndex(w["if-type"], ""), byIndex(w["if-oper"], "")
	for k, t := range types {
		if t == "6" || t == "117" || t == "62" || t == "69" {
			info.Ports++
			if oper[k] == "1" {
				info.Up++
			}
		}
	}
	o := Observation{IP: ip, Via: "snmp", SNMP: info, Name: info.Name}

	// LLDP: neighbours by local port number.
	locID, locDesc := byIndex(w["lldp-loc"], "3"), byIndex(w["lldp-loc"], "4")
	portName := func(n string) string {
		return first(hexText(locDesc[n]), hexText(locID[n]), names[n], n)
	}
	rem := map[string]*Neighbor{}
	var remOrder []string
	for _, v := range w["lldp-rem"] {
		col, idx, ok := strings.Cut(v.suffix, ".")
		if !ok {
			continue
		}
		parts := strings.Split(idx, ".")
		if len(parts) < 3 {
			continue
		}
		key := parts[1] + "." + parts[2]
		n, ok := rem[key]
		if !ok {
			n = &Neighbor{LocalPort: portName(parts[1]), Via: "lldp"}
			rem[key] = n
			remOrder = append(remOrder, key)
		}
		switch col {
		case "5":
			n.MAC = NormMAC(v.value)
		case "7":
			if m := NormMAC(v.value); m != "" {
				n.MAC = first(n.MAC, m)
			} else {
				n.RemotePort = first(n.RemotePort, hexText(v.value))
			}
		case "8":
			n.RemotePort = first(hexText(v.value), n.RemotePort)
		case "9":
			n.Name = hexText(v.value)
		}
	}
	for _, v := range w["lldp-addr"] {
		// timeMark.localPort.remIndex.addrSubtype.addrLen.a.b.c.d
		p := strings.Split(v.suffix, ".")
		if len(p) == 9 && p[3] == "1" && p[4] == "4" {
			if n := rem[p[1]+"."+p[2]]; n != nil {
				n.IP = strings.Join(p[5:9], ".")
			}
		}
	}
	for _, k := range remOrder {
		o.Neigh = append(o.Neigh, *rem[k])
	}

	// CDP (Cisco): by ifIndex.deviceIndex.
	cdp := map[string]*Neighbor{}
	var cdpOrder []string
	for _, v := range w["cdp"] {
		col, idx, ok := strings.Cut(v.suffix, ".")
		if !ok {
			continue
		}
		n, ok := cdp[idx]
		if !ok {
			ifIdx, _, _ := strings.Cut(idx, ".")
			n = &Neighbor{LocalPort: first(names[ifIdx], ifIdx), Via: "cdp"}
			cdp[idx] = n
			cdpOrder = append(cdpOrder, idx)
		}
		switch col {
		case "4":
			if f := strings.Fields(v.value); len(f) == 4 {
				var oct []string
				for _, x := range f {
					b, err := strconv.ParseUint(x, 16, 8)
					if err != nil {
						oct = nil
						break
					}
					oct = append(oct, strconv.Itoa(int(b)))
				}
				if len(oct) == 4 {
					n.IP = strings.Join(oct, ".")
				}
			}
		case "6":
			n.Name = hexText(v.value)
		case "7":
			n.RemotePort = hexText(v.value)
		}
	}
	for _, k := range cdpOrder {
		o.Neigh = append(o.Neigh, *cdp[k])
	}

	// The MAC table: bridge port → ifIndex → name.
	bport := byIndex(w["bport"], "")
	learnedOn := func(port string) string {
		if i, ok := bport[port]; ok {
			return first(names[i], i)
		}
		return first(names[port], port)
	}
	seen := map[string]bool{}
	addFDB := func(vals []snmpVal, macAt int) {
		status := byIndex(vals, "3")
		for idx, port := range byIndex(vals, "2") {
			parts := strings.Split(idx, ".")
			if len(parts) < macAt+6 || port == "0" {
				continue
			}
			if s := status[idx]; s == "4" || s == "5" { // self, mgmt
				continue
			}
			mac := macFromIndex(parts[macAt : macAt+6])
			if mac == "" || seen[mac+port] {
				continue
			}
			seen[mac+port] = true
			o.Learned = append(o.Learned, Learned{MAC: mac, Port: learnedOn(port)})
		}
	}
	addFDB(w["fdbq"], 1)
	if len(o.Learned) == 0 {
		addFDB(w["fdb"], 0)
	}
	sort.Slice(o.Learned, func(i, j int) bool {
		if o.Learned[i].Port != o.Learned[j].Port {
			return o.Learned[i].Port < o.Learned[j].Port
		}
		return o.Learned[i].MAC < o.Learned[j].MAC
	})

	// Its ARP table: more devices, on networks the scanner may not reach.
	for _, v := range w["arp"] {
		p := strings.Split(v.suffix, ".")
		if len(p) != 5 {
			continue
		}
		mac := NormMAC(v.value)
		ipv := strings.Join(p[1:], ".")
		if mac != "" && UsableIP(ipv) && ipv != ip {
			o.ARP = append(o.ARP, Observation{IP: ipv, MAC: mac, Via: "router-arp"})
		}
	}
	return o, true
}
