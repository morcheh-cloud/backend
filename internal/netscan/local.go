package netscan

import (
	"fmt"
	"sort"
	"strings"
)

// LocalScript reads, without sending anything on the network, what a server
// already knows: its own addresses (to recognise it), its neighbour (ARP)
// table, its default gateways and the DHCP leases it hands out (dnsmasq,
// ISC dhcpd, Kea). Sections start with "@name".
const LocalScript = `echo @addr; ip -o addr show 2>/dev/null
echo @link; ip -o link show 2>/dev/null
echo @neigh; ip neigh show 2>/dev/null
echo @route; ip route show default 2>/dev/null
for f in /var/lib/misc/dnsmasq.leases /var/lib/dnsmasq/dnsmasq.leases /tmp/dnsmasq.leases; do
  [ -r "$f" ] && { echo @dnsmasq; cat "$f"; }
done
[ -r /var/lib/dhcp/dhcpd.leases ] && { echo @isc; cat /var/lib/dhcp/dhcpd.leases; }
[ -r /var/lib/kea/kea-leases4.csv ] && { echo @kea; cat /var/lib/kea/kea-leases4.csv; }
echo @hostname; hostname 2>/dev/null
true
`

// Local is what LocalScript read on one server.
type Local struct {
	Own      []Observation // the server's own interfaces
	Seen     []Observation // its neighbours and DHCP clients
	Gateways []string
	Subnets  []string // the IPv4 networks it's on, e.g. 192.168.1.0/24
}

// ParseLocal reads LocalScript's output.
func ParseLocal(out string) Local {
	var l Local
	sections := map[string][]string{}
	cur := ""
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "@") && !strings.Contains(line, " ") {
			cur = strings.TrimPrefix(strings.TrimSpace(line), "@")
			continue
		}
		if strings.TrimSpace(line) != "" {
			sections[cur] = append(sections[cur], line)
		}
	}
	virtual := map[string]bool{} // container and VM bridges: their neighbours are this host's own guests
	macs := map[string]string{}  // interface → MAC
	for _, line := range sections["link"] {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		name := strings.TrimSuffix(strings.Split(f[1], "@")[0], ":")
		if VirtualInterface(name) {
			virtual[name] = true
		}
		for i, w := range f {
			if w == "link/ether" && i+1 < len(f) {
				macs[name] = NormMAC(f[i+1])
			}
		}
	}
	host := strings.TrimSpace(strings.Join(sections["hostname"], ""))
	for _, line := range sections["addr"] {
		f := strings.Fields(line)
		// 2: eth0    inet 192.168.1.10/24 brd ... scope global eth0
		if len(f) < 4 || f[2] != "inet" || VirtualInterface(f[1]) {
			continue
		}
		ip, cidr, _ := strings.Cut(f[3], "/")
		if !UsableIP(ip) {
			continue
		}
		l.Own = append(l.Own, Observation{IP: ip, MAC: macs[f[1]], Hostname: host, Via: "server"})
		if n := networkOf(ip, cidr); n != "" && !contains(l.Subnets, n) {
			l.Subnets = append(l.Subnets, n)
		}
	}
	for _, line := range sections["route"] {
		f := strings.Fields(line)
		for i, w := range f {
			if w == "via" && i+1 < len(f) && UsableIP(f[i+1]) {
				l.Gateways = addUnique(l.Gateways, f[i+1])
			}
		}
	}
	for _, line := range sections["neigh"] {
		// 192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff router REACHABLE
		f := strings.Fields(line)
		if len(f) < 4 || !UsableIP(f[0]) {
			continue
		}
		state := f[len(f)-1]
		if state == "FAILED" || state == "INCOMPLETE" {
			continue
		}
		o := Observation{IP: f[0], Via: "neighbors"}
		skip := false
		for i, w := range f {
			if w == "dev" && i+1 < len(f) && VirtualInterface(f[i+1]) {
				skip = true
			}
			if w == "lladdr" && i+1 < len(f) {
				o.MAC = f[i+1]
			}
			if w == "router" {
				o.Gateway = true
			}
		}
		if !skip && NormMAC(o.MAC) != "" {
			o.Gateway = o.Gateway || contains(l.Gateways, o.IP)
			l.Seen = append(l.Seen, o)
		}
	}
	for _, line := range sections["dnsmasq"] {
		// expiry mac ip hostname client-id
		f := strings.Fields(line)
		if len(f) >= 4 {
			h := f[3]
			if h == "*" {
				h = ""
			}
			l.Seen = append(l.Seen, Observation{MAC: f[1], IP: f[2], Hostname: h, Via: "dhcp"})
		}
	}
	l.Seen = append(l.Seen, parseISCLeases(sections["isc"])...)
	for i, line := range sections["kea"] {
		// address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,…
		f := strings.Split(line, ",")
		if i == 0 && strings.HasPrefix(line, "address") || len(f) < 9 {
			continue
		}
		l.Seen = append(l.Seen, Observation{IP: f[0], MAC: f[1], Hostname: f[8], Via: "dhcp"})
	}
	for i := range l.Own {
		l.Own[i].Gateway = false
	}
	return l
}

// VirtualInterface is a bridge or link for this host's own containers and
// VMs (Docker, Kubernetes CNIs, libvirt, LXC). A Proxmox vmbr is a real LAN
// bridge and isn't one.
func VirtualInterface(name string) bool {
	for _, p := range []string{"docker", "br-", "veth", "cni", "flannel", "cali", "kube", "virbr", "lxcbr", "lxdbr", "podman", "tap", "vnet", "weave", "vxlan", "cilium", "tun", "wg"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func parseISCLeases(lines []string) []Observation {
	var out []Observation
	var cur *Observation
	for _, line := range lines {
		t := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line), ";"))
		switch {
		case strings.HasPrefix(t, "lease "):
			out = append(out, Observation{IP: strings.Fields(t)[1], Via: "dhcp"})
			cur = &out[len(out)-1]
		case cur != nil && strings.HasPrefix(t, "hardware ethernet "):
			cur.MAC = strings.TrimPrefix(t, "hardware ethernet ")
		case cur != nil && strings.HasPrefix(t, "client-hostname "):
			cur.Hostname = strings.Trim(strings.TrimPrefix(t, "client-hostname "), `"`)
		case t == "}":
			cur = nil
		}
	}
	return out
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

// networkOf gives the network of ip/bits, e.g. 192.168.1.10 + 24 →
// 192.168.1.0/24.
func networkOf(ip, bits string) string {
	var a, b, c, d, n int
	if _, err := fmt.Sscanf(ip+"/"+bits, "%d.%d.%d.%d/%d", &a, &b, &c, &d, &n); err != nil || n < 8 || n > 32 {
		return ""
	}
	v := uint32(a)<<24 | uint32(b)<<16 | uint32(c)<<8 | uint32(d)
	mask := ^uint32(0) << (32 - n)
	v &= mask
	return fmt.Sprintf("%d.%d.%d.%d/%d", v>>24, (v>>16)&255, (v>>8)&255, v&255, n)
}

// VendorScript looks MAC prefixes up in nmap's vendor list on the scanner
// (no copy of it is kept in Morche). It prints "PREFIX Vendor" lines.
func VendorScript(macs []string) string {
	seen := map[string]bool{}
	var prefixes []string
	for _, m := range macs {
		m = NormMAC(m)
		if m == "" || PrivateMAC(m) {
			continue
		}
		p := strings.ToUpper(strings.ReplaceAll(m[:8], ":", ""))
		if !seen[p] {
			seen[p] = true
			prefixes = append(prefixes, p)
		}
	}
	if len(prefixes) == 0 {
		return ""
	}
	sort.Strings(prefixes)
	return "f=''; for p in /usr/share/nmap/nmap-mac-prefixes /usr/local/share/nmap/nmap-mac-prefixes /usr/share/arp-scan/ieee-oui.txt; do [ -r \"$p\" ] && { f=$p; break; }; done\n" +
		"[ -n \"$f\" ] || exit 0\n" +
		"grep -iE '^(" + strings.Join(prefixes, "|") + ")[[:space:]]' \"$f\"\n"
}

// ParseVendors reads VendorScript's output: prefix (AABBCC) → vendor.
func ParseVendors(out string) map[string]string {
	v := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		p, name, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			p, name, ok = strings.Cut(strings.TrimSpace(line), "\t")
		}
		if ok && len(p) == 6 {
			v[strings.ToUpper(p)] = strings.TrimSpace(name)
		}
	}
	return v
}

// VendorOf finds a MAC's vendor in a ParseVendors map.
func VendorOf(vendors map[string]string, mac string) string {
	if len(mac) < 8 {
		return ""
	}
	return vendors[strings.ToUpper(strings.ReplaceAll(mac[:8], ":", ""))]
}
