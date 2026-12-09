package netscan

import (
	"encoding/xml"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// FingerprintPorts are the TCP ports the fingerprint looks at: enough to
// tell a printer from a camera from a switch, quick on a /24.
var FingerprintPorts = []int{21, 22, 23, 25, 53, 80, 81, 88, 135, 139, 389, 443, 445, 515, 548, 554, 631, 873,
	1883, 3306, 3389, 5000, 5001, 5060, 5432, 5900, 6379, 7547, 8000, 8008, 8080, 8081, 8291, 8443, 8728,
	8729, 9000, 9100, 10000, 27017, 37777, 49152, 62078}

// Intensity is how hard a scan pushes: gentle stays under IDS radars and
// busy links, normal is nmap's usual pace.
func nmapTiming(intensity string) string {
	if intensity == "normal" {
		return "-T4"
	}
	return "-T2 --max-rate 40"
}

// SweepCommand finds the hosts that are up in cidrs. With root nmap uses ARP
// on a local subnet, which also gives each host's MAC and vendor.
func SweepCommand(cidrs []string, intensity string) string {
	return fmt.Sprintf("nmap -sn %s -oX - %s", nmapTiming(intensity), strings.Join(quoteAll(cidrs), " "))
}

// FingerprintCommand reads the open ports among FingerprintPorts and what
// answers on them, the web page title and the certificate.
func FingerprintCommand(ips []string, intensity string, root bool) string {
	ports := make([]string, len(FingerprintPorts))
	for i, p := range FingerprintPorts {
		ports[i] = strconv.Itoa(p)
	}
	scan := "-sT"
	if root {
		scan = "-sS"
	}
	return fmt.Sprintf("nmap -Pn -n %s %s --open -p %s -sV --version-light --script http-title,ssl-cert --script-timeout 8s --host-timeout 90s -oX - %s",
		scan, nmapTiming(intensity), strings.Join(ports, ","), strings.Join(quoteAll(ips), " "))
}

// BroadcastCommand listens for what devices announce themselves (mDNS/
// Bonjour, UPnP/SSDP). Needs root to send the broadcasts.
const BroadcastCommand = "nmap --script broadcast-dns-service-discovery,broadcast-upnp-info --script-args timeout=8s -oX -"

func quoteAll(v []string) []string {
	out := make([]string, len(v))
	for i, s := range v {
		out[i] = "'" + strings.ReplaceAll(s, "'", "") + "'"
	}
	return out
}

type nmapRun struct {
	Hosts     []nmapHost   `xml:"host"`
	PreScript []nmapScript `xml:"prescript>script"`
}

type nmapHost struct {
	Status struct {
		State string `xml:"state,attr"`
	} `xml:"status"`
	Addresses []struct {
		Addr   string `xml:"addr,attr"`
		Type   string `xml:"addrtype,attr"`
		Vendor string `xml:"vendor,attr"`
	} `xml:"address"`
	Hostnames []struct {
		Name string `xml:"name,attr"`
	} `xml:"hostnames>hostname"`
	Ports []struct {
		Proto string `xml:"protocol,attr"`
		ID    int    `xml:"portid,attr"`
		State struct {
			State string `xml:"state,attr"`
		} `xml:"state"`
		Service struct {
			Name    string `xml:"name,attr"`
			Product string `xml:"product,attr"`
			Version string `xml:"version,attr"`
			Tunnel  string `xml:"tunnel,attr"`
		} `xml:"service"`
		Scripts []nmapScript `xml:"script"`
	} `xml:"ports>port"`
}

type nmapScript struct {
	ID     string `xml:"id,attr"`
	Output string `xml:"output,attr"`
}

// ParseNmap reads nmap's XML: one observation per host that is up.
func ParseNmap(out, via string) ([]Observation, error) {
	var r nmapRun
	if err := xml.Unmarshal([]byte(out), &r); err != nil {
		return nil, fmt.Errorf("couldn't read nmap's answer: %w", err)
	}
	var obs []Observation
	for _, h := range r.Hosts {
		if h.Status.State != "" && h.Status.State != "up" {
			continue
		}
		o := Observation{Via: via}
		for _, a := range h.Addresses {
			switch a.Type {
			case "ipv4":
				o.IP = a.Addr
			case "mac":
				o.MAC, o.Vendor = a.Addr, a.Vendor
			}
		}
		if len(h.Hostnames) > 0 {
			o.Hostname = h.Hostnames[0].Name
		}
		for _, p := range h.Ports {
			if p.State.State != "open" || p.Proto != "tcp" {
				continue
			}
			name := p.Service.Name
			if p.Service.Tunnel == "ssl" && name != "" && !strings.HasSuffix(name, "s") {
				name += "s"
			}
			o.Ports = append(o.Ports, Port{Port: p.ID, Service: name, Product: p.Service.Product, Version: p.Service.Version})
			for _, s := range p.Scripts {
				switch s.ID {
				case "http-title":
					t := strings.TrimSpace(s.Output)
					if t != "" && !strings.HasPrefix(t, "Did not follow") && !strings.HasPrefix(t, "Site doesn't have a title") {
						o.Title = first(o.Title, t)
					}
				case "ssl-cert":
					if m := certSubject.FindStringSubmatch(s.Output); m != nil {
						o.Cert = first(o.Cert, strings.TrimSpace(m[1]))
					}
				}
			}
		}
		if o.IP != "" || o.MAC != "" {
			obs = append(obs, o)
		}
	}
	return obs, nil
}

var certSubject = regexp.MustCompile(`Subject: commonName=([^/\n]+)`)

var ipLine = regexp.MustCompile(`^\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s*$`)
var addrField = regexp.MustCompile(`Address=(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})`)

// ParseBroadcast reads the mDNS and UPnP announcements nmap heard.
func ParseBroadcast(out string) []Observation {
	var r nmapRun
	if err := xml.Unmarshal([]byte(out), &r); err != nil {
		return nil
	}
	found := map[string]*Observation{}
	get := func(ip, via string) *Observation {
		o, ok := found[ip+via]
		if !ok {
			o = &Observation{IP: ip, Via: via}
			found[ip+via] = o
		}
		return o
	}
	var order []string
	for _, s := range r.PreScript {
		switch s.ID {
		case "broadcast-upnp-info":
			var cur *Observation
			for _, line := range strings.Split(s.Output, "\n") {
				if m := ipLine.FindStringSubmatch(line); m != nil {
					cur = get(m[1], "upnp")
					order = append(order, m[1]+"upnp")
					continue
				}
				if cur == nil {
					continue
				}
				k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
				if !ok {
					continue
				}
				v = strings.TrimSpace(v)
				if v == "" {
					continue
				}
				if cur.UPnP == nil {
					cur.UPnP = map[string]string{}
				}
				switch strings.ToLower(strings.TrimSpace(k)) {
				case "name":
					cur.UPnP["name"] = first(cur.UPnP["name"], v)
				case "manufacturer":
					cur.UPnP["manufacturer"] = first(cur.UPnP["manufacturer"], v)
				case "model name":
					cur.UPnP["model"] = first(cur.UPnP["model"], v)
				case "model descr":
					cur.UPnP["description"] = first(cur.UPnP["description"], v)
				case "server":
					cur.UPnP["server"] = first(cur.UPnP["server"], v)
				}
			}
		case "broadcast-dns-service-discovery":
			// "  80/tcp http" lines name a service, the "Address=" line under
			// them says who offers it.
			service := ""
			for _, line := range strings.Split(s.Output, "\n") {
				t := strings.TrimSpace(line)
				if f := strings.Fields(t); len(f) >= 2 && strings.Contains(f[0], "/tcp") || len(f) >= 2 && strings.Contains(f[0], "/udp") {
					service = f[1]
					continue
				}
				if m := addrField.FindStringSubmatch(t); m != nil && service != "" {
					o := get(m[1], "mdns")
					order = append(order, m[1]+"mdns")
					o.Services = addUnique(o.Services, service)
				}
			}
		}
	}
	var obs []Observation
	seen := map[string]bool{}
	for _, k := range order {
		if seen[k] {
			continue
		}
		seen[k] = true
		obs = append(obs, *found[k])
	}
	return obs
}
