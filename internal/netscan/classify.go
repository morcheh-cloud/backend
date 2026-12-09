package netscan

import (
	"slices"
	"strings"
)

// Vendors by what they mostly make; the first match wins, so the specific
// ones come first.
var vendorTypes = []struct {
	kind  string
	words []string
}{
	{TypeCamera, []string{"hikvision", "dahua", "axis communications", "hanwha", "uniview", "reolink", "amcrest", "vivotek", "milesight"}},
	{TypePrinter, []string{"brother", "canon", "seiko epson", "epson", "lexmark", "kyocera", "ricoh", "xerox", "konica", "zebra"}},
	{TypeUPS, []string{"american power conversion", "apc by schneider", "eaton", "cyberpower", "riello", "vertiv", "liebert", "socomec"}},
	{TypeNAS, []string{"synology", "qnap", "asustor", "terramaster"}},
	{TypePhone, []string{"yealink", "grandstream", "polycom", "snom", "fanvil", "avaya", "mitel", "gigaset"}},
	{TypeFirewall, []string{"fortinet", "palo alto", "sophos", "sonicwall", "watchguard", "check point", "barracuda", "netgate"}},
	{TypeAccessPoint, []string{"ubiquiti", "ruckus", "cambium", "aerohive", "meraki", "engenius"}},
	{TypeRouter, []string{"mikrotik", "routerboard", "tp-link", "d-link", "zyxel", "netgear", "huawei technologies", "zte", "sagemcom", "technicolor", "arcadyan", "avm", "draytek", "teltonika", "tenda", "linksys"}},
	{TypeSwitch, []string{"cisco", "juniper", "aruba", "arista", "extreme networks", "h3c", "allied telesis", "hewlett packard enterprise", "dell emc networking", "edgecore", "brocade"}},
	{TypeServer, []string{"vmware", "xensource", "microsoft", "supermicro", "proxmox", "qemu", "nutanix"}},
	{TypeMobile, []string{"apple", "samsung", "xiaomi", "oneplus", "huawei device", "oppo", "vivo mobile", "motorola mobility", "realme", "honor"}},
	{TypeIoT, []string{"espressif", "tuya", "shelly", "sonos", "amazon technologies", "roku", "lg electronics", "philips lighting", "signify", "nest labs", "ecobee", "xiaomi communications"}},
	{TypeComputer, []string{"intel corporate", "realtek", "dell", "lenovo", "asustek", "micro-star", "gigabyte", "hp inc", "azurewave", "liteon", "raspberry pi", "hewlett packard"}},
}

// SNMP sysObjectID enterprise numbers.
var enterprises = map[string]string{
	"1.3.6.1.4.1.14988":   TypeRouter,   // MikroTik
	"1.3.6.1.4.1.12356":   TypeFirewall, // Fortinet
	"1.3.6.1.4.1.25461":   TypeFirewall, // Palo Alto
	"1.3.6.1.4.1.318":     TypeUPS,      // APC
	"1.3.6.1.4.1.534":     TypeUPS,      // Eaton
	"1.3.6.1.4.1.935":     TypeUPS,      // PowerCom/CyberPower
	"1.3.6.1.4.1.6574":    TypeNAS,      // Synology
	"1.3.6.1.4.1.24681":   TypeNAS,      // QNAP
	"1.3.6.1.4.1.55062":   TypeNAS,      // QNAP (newer)
	"1.3.6.1.4.1.2435":    TypePrinter,  // Brother
	"1.3.6.1.4.1.1602":    TypePrinter,  // Canon
	"1.3.6.1.4.1.1248":    TypePrinter,  // Epson
	"1.3.6.1.4.1.367":     TypePrinter,  // Ricoh
	"1.3.6.1.4.1.641":     TypePrinter,  // Lexmark
	"1.3.6.1.4.1.253":     TypePrinter,  // Xerox
	"1.3.6.1.4.1.1347":    TypePrinter,  // Kyocera
	"1.3.6.1.4.1.39165":   TypeCamera,   // Hikvision
	"1.3.6.1.4.1.1004849": TypeCamera,   // Dahua
}

var textTypes = []struct {
	kind  string
	words []string
}{
	{TypeFirewall, []string{"fortigate", "pfsense", "opnsense", "sophos", "palo alto", "sonicwall", "firewall"}},
	{TypeUPS, []string{"ups", "powerchute", "network management card", "smart-ups"}},
	{TypePrinter, []string{"printer", "laserjet", "officejet", "jetdirect", "imagerunner", "bizhub", "workcentre", "ews"}},
	{TypeCamera, []string{"camera", "nvr", "dvr", "ipc", "webcam", "hikvision", "dahua"}},
	{TypeNAS, []string{"synology", "diskstation", "qnap", "nas", "truenas", "freenas"}},
	{TypeAccessPoint, []string{"access point", "unifi ap", "wireless ap", "aironet"}},
	{TypeSwitch, []string{"switch", "catalyst", "ws-c", "procurve", "nexus", "comware", "edgeswitch"}},
	{TypeRouter, []string{"routeros", "router", "modem", "gateway", "adsl", "vdsl", "gpon", "ont", "openwrt", "dd-wrt", "asuswrt", "isr", "fritz!box"}},
}

// mDNS services that tell what a device is.
var serviceTypes = map[string]string{
	"_ipp": TypePrinter, "_ipps": TypePrinter, "_printer": TypePrinter, "_pdl-datastream": TypePrinter,
	"_airplay": TypeIoT, "_googlecast": TypeIoT, "_hap": TypeIoT, "_spotify-connect": TypeIoT, "_raop": TypeIoT,
	"_smb": TypeComputer, "_afpovertcp": TypeNAS, "_rfb": TypeComputer, "_device-info": TypeComputer,
	"_companion-link": TypeMobile, "_apple-mobdev2": TypeMobile,
}

func hasWord(text string, words []string) string {
	text = strings.ToLower(text)
	for _, w := range words {
		if len(w) <= 4 {
			// Short words must stand alone ("ups" not in "groups").
			for _, f := range strings.FieldsFunc(text, func(r rune) bool {
				return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-')
			}) {
				if f == w {
					return w
				}
			}
			continue
		}
		if strings.Contains(text, w) {
			return w
		}
	}
	return ""
}

func (d *Device) hasPort(ports ...int) bool {
	for _, p := range d.Ports {
		if slices.Contains(ports, p.Port) {
			return true
		}
	}
	return false
}

// Classify says what each device is and why.
func Classify(devices []*Device) {
	for _, d := range devices {
		if d.Type != "" && d.Type != TypeUnknown {
			if d.TypeWhy == "" {
				d.TypeWhy = "Its controller says so"
				if slices.Contains(d.Via, "server") {
					d.TypeWhy = "It's one of Morche's servers"
				}
			}
			continue
		}
		d.Type, d.TypeWhy = classify(d)
	}
}

func classify(d *Device) (string, string) {
	if s := d.SNMP; s != nil {
		for prefix, t := range enterprises {
			if s.ObjectID == prefix || strings.HasPrefix(s.ObjectID, prefix+".") {
				return t, "Its SNMP identity (" + s.ObjectID + ")"
			}
		}
		text := s.Descr + " " + s.Model
		for _, t := range textTypes {
			if w := hasWord(text, t.words); w != "" {
				return t.kind, "Its SNMP description mentions “" + w + "”"
			}
		}
		if len(d.Learned) > 0 && !s.Forwards {
			return TypeSwitch, "It learns MAC addresses on its ports over SNMP"
		}
		if s.Forwards && !strings.Contains(strings.ToLower(s.Descr), "linux") {
			return TypeRouter, "It forwards packets (SNMP)"
		}
	}
	if strings.HasPrefix(d.MAC, "02:42:") {
		return TypeServer, "Its MAC is a Docker container's"
	}
	switch {
	case d.hasPort(9100, 515, 631):
		return TypePrinter, "It accepts print jobs (port 9100/515/631)"
	case d.hasPort(554, 37777):
		return TypeCamera, "It streams video (RTSP)"
	case d.hasPort(8291, 8728, 8729):
		return TypeRouter, "It answers MikroTik's ports (Winbox/API)"
	case d.hasPort(62078):
		return TypeMobile, "It answers Apple's sync port"
	}
	for _, s := range d.Services {
		if t, ok := serviceTypes[s]; ok {
			return t, "It announces " + s + " (mDNS)"
		}
	}
	upnp := d.UPnP["manufacturer"] + " " + d.UPnP["model"] + " " + d.UPnP["description"]
	for _, t := range textTypes {
		if w := hasWord(upnp, t.words); w != "" {
			return t.kind, "Its UPnP description mentions “" + w + "”"
		}
	}
	for _, t := range vendorTypes {
		if w := hasWord(d.Vendor, t.words); w != "" {
			if t.kind == TypeSwitch && d.Gateway {
				return TypeRouter, "It's the gateway and made by " + d.Vendor
			}
			if t.kind == TypeComputer && d.hasPort(22) && !d.hasPort(3389, 445) {
				return TypeServer, "Made by " + d.Vendor + ", with SSH open"
			}
			return t.kind, "Made by " + d.Vendor
		}
	}
	if d.Gateway {
		return TypeRouter, "It's a default gateway"
	}
	if w := hasWord(d.Title+" "+d.Cert, flatWords()); w != "" {
		for _, t := range textTypes {
			if slices.Contains(t.words, w) {
				return t.kind, "Its web page mentions “" + w + "”"
			}
		}
	}
	switch {
	case d.hasPort(5060):
		return TypePhone, "It speaks SIP (port 5060)"
	case d.hasPort(3389) || d.hasPort(445) && d.hasPort(135):
		return TypeComputer, "It answers Windows' ports (RDP/SMB)"
	case d.hasPort(22) && d.hasPort(80, 443, 3306, 5432, 6379, 27017, 8080, 9000):
		return TypeServer, "It runs SSH and server ports"
	case d.hasPort(22):
		return TypeServer, "It answers SSH"
	case d.hasPort(25, 53, 389, 3306, 5432, 6379, 9000, 27017, 873, 10000):
		return TypeServer, "It runs server software (" + d.Ports[0].Service + ")"
	case d.hasPort(1883):
		return TypeIoT, "It speaks MQTT"
	case d.Private:
		return TypeMobile, "Its MAC is randomised, as phones and laptops do"
	}
	return TypeUnknown, ""
}

func flatWords() []string {
	var all []string
	for _, t := range textTypes {
		all = append(all, t.words...)
	}
	return all
}

// IsNetwork is a device other devices plug into.
func IsNetwork(t string) bool {
	return t == TypeSwitch || t == TypeRouter || t == TypeAccessPoint || t == TypeFirewall
}

// Wire works out the topology: neighbours (LLDP, CDP, MNDP, a controller's
// uplinks) become links between devices, a device a neighbour names that
// wasn't seen otherwise is added, and every device gets the switch port it
// sits on from the switches' MAC tables (the port with the fewest addresses
// that see it: an access port, not an uplink).
func Wire(devices []*Device) []*Device {
	byMAC, byIP, byName := map[string]*Device{}, map[string]*Device{}, map[string]*Device{}
	index := func(d *Device) {
		if d.MAC != "" {
			byMAC[d.MAC] = d
		}
		for _, ip := range d.IPs {
			if _, ok := byIP[ip]; !ok {
				byIP[ip] = d
			}
		}
		for _, n := range append([]string{d.Name}, d.Hostnames...) {
			if n = shortName(n); n != "" {
				if _, ok := byName[n]; !ok {
					byName[n] = d
				}
			}
		}
	}
	for _, d := range devices {
		index(d)
	}
	find := func(n Neighbor) *Device {
		if d := byMAC[n.MAC]; n.MAC != "" && d != nil {
			return d
		}
		if d := byIP[n.IP]; n.IP != "" && d != nil {
			return d
		}
		if d := byName[shortName(n.Name)]; n.Name != "" && d != nil {
			return d
		}
		return nil
	}
	link := func(a, b *Device, aPort, bPort, via string) {
		if a == b {
			return
		}
		add := func(x, y *Device, xp, yp string) {
			for i, l := range x.Links {
				if l.Device == y.Key {
					x.Links[i].LocalPort, x.Links[i].RemotePort = first(l.LocalPort, xp), first(l.RemotePort, yp)
					return
				}
			}
			x.Links = append(x.Links, Link{Device: y.Key, Name: y.Label(), LocalPort: xp, RemotePort: yp, Via: via})
		}
		add(a, b, aPort, bPort)
		add(b, a, bPort, aPort)
	}

	for _, d := range slices.Clone(devices) {
		for _, n := range d.Neighbors {
			other := find(n)
			if other == nil {
				if n.MAC == "" && n.Name == "" {
					continue
				}
				other = &Device{IPs: []string{}, Via: []string{n.Via}, MAC: n.MAC, Name: n.Name, Type: TypeSwitch,
					TypeWhy: "Its neighbour " + d.Label() + " sees it over " + strings.ToUpper(n.Via)}
				if n.IP != "" && UsableIP(n.IP) {
					other.IPs = []string{n.IP}
				}
				switch {
				case n.MAC != "":
					other.Key = "net:" + n.MAC
				case n.IP != "":
					other.Key = "net:ip:" + n.IP
				default:
					other.Key = "net:name:" + shortName(n.Name)
				}
				devices = append(devices, other)
				index(other)
			}
			link(d, other, n.LocalPort, n.RemotePort, n.Via)
		}
	}
	// Uplinks a controller reports: network gear links, clients attach.
	for _, d := range devices {
		u := d.Uplink
		if u == nil {
			continue
		}
		up := find(*u)
		if up == nil {
			continue
		}
		if IsNetwork(d.Type) {
			link(d, up, u.LocalPort, u.RemotePort, u.Via)
		} else {
			d.Attached = &Attachment{Device: up.Key, Name: up.Label(), Port: u.RemotePort, Via: u.Via, Wifi: d.Wireless}
		}
	}

	// MAC tables: count addresses per port, skip ports that lead to another
	// switch, attach each device to its least crowded port.
	type cand struct {
		sw    *Device
		port  string
		count int
	}
	best := map[string]cand{}
	for _, sw := range devices {
		if len(sw.Learned) == 0 {
			continue
		}
		uplinks := map[string]bool{}
		for _, l := range sw.Links {
			uplinks[l.LocalPort] = true
		}
		count := map[string]int{}
		for _, l := range sw.Learned {
			count[l.Port]++
		}
		for _, l := range sw.Learned {
			if uplinks[l.Port] || l.MAC == sw.MAC {
				continue
			}
			c := cand{sw, l.Port, count[l.Port]}
			cur, ok := best[l.MAC]
			if !ok || c.count < cur.count || c.count == cur.count && cur.sw.Type != TypeSwitch && sw.Type == TypeSwitch {
				best[l.MAC] = c
			}
		}
	}
	for mac, c := range best {
		d := byMAC[mac]
		if d == nil || d == c.sw || d.Attached != nil && d.Attached.Via != "fdb" {
			continue
		}
		if IsNetwork(d.Type) && c.count > 1 {
			// Another switch behind a crowded port: a link, not a client.
			link(d, c.sw, "", c.port, "fdb")
			continue
		}
		d.Attached = &Attachment{Device: c.sw.Key, Name: c.sw.Label(), Port: c.port, Via: "fdb"}
	}
	return devices
}

func shortName(n string) string {
	n = strings.ToLower(strings.TrimSpace(n))
	if i := strings.IndexByte(n, '.'); i > 0 {
		n = n[:i]
	}
	return n
}
