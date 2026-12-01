package vsphere

import (
	"context"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/vmware/govmomi/view"
	"github.com/vmware/govmomi/vim25"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"
)

// Info is what a check reads: the product and the platform's shape.
type Info struct {
	Version     string // "VMware vCenter Server 7.0.3 build-24927011"
	ClusterName string // the datacenters' names
	Standalone  bool   // a single ESXi host rather than vCenter
	Nodes       int
	NodesOnline int
	Guests      int
	Running     int
	Latency     time.Duration
}

// VM is one virtual machine as the inventory lists it.
type VM struct {
	ID          int // the number in vm-123
	Name        string
	Template    bool
	Power       string // running, stopped, paused (suspended)
	Host        string // the ESXi host's name
	HostID      int
	Folder      string
	CPUs        int
	MemoryMB    int
	CPUUsedMHz  int64
	CPUMaxMHz   int64
	MemUsedMB   int64 // guest memory in use
	Uptime      int64
	Committed   int64 // bytes on datastores
	Provisioned int64
	IPs         []string
	GuestOS     string
	Tools       string // running, not running, not installed
	Health      string // green, yellow, red, gray
	Notes       string
}

// Host is one ESXi host.
type Host struct {
	ID         int
	Name       string
	Cluster    string
	Status     string // online, offline, maintenance
	Connection string // connected, disconnected, notResponding
	Power      string
	CPUMHz     int64 // total
	CPUUsedMHz int64
	Cores      int
	MemBytes   int64
	MemUsedMB  int64
	Uptime     int64
	Product    string
	Health     string
	VMs        int
	Running    int
}

// Datastore is one datastore.
type Datastore struct {
	ID         int
	Name       string
	Type       string
	Capacity   int64
	Free       int64
	Accessible bool
	Shared     bool
	Hosts      []string
	Health     string
}

// Network is a port group or network machines connect to.
type Network struct {
	ID   int
	Name string
	Type string
}

// Inventory is everything the lists show, read at once.
type Inventory struct {
	Info       Info
	VMs        []VM
	Hosts      []Host
	Datastores []Datastore
	Networks   []Network
}

var vmProps = []string{
	"name", "config.template", "config.guestFullName", "config.annotation",
	"config.hardware.numCPU", "config.hardware.memoryMB",
	"runtime.powerState", "runtime.host", "runtime.maxCpuUsage",
	"summary.quickStats.overallCpuUsage", "summary.quickStats.guestMemoryUsage",
	"summary.quickStats.uptimeSeconds", "summary.storage.committed", "summary.storage.uncommitted",
	"guest.ipAddress", "guest.net", "guest.toolsRunningStatus", "guest.toolsStatus",
	"guest.guestFullName", "overallStatus", "parent",
}

var hostProps = []string{
	"name", "parent", "overallStatus",
	"runtime.connectionState", "runtime.powerState", "runtime.inMaintenanceMode",
	"summary.hardware.cpuMhz", "summary.hardware.numCpuCores", "summary.hardware.memorySize",
	"summary.quickStats.overallCpuUsage", "summary.quickStats.overallMemoryUsage", "summary.quickStats.uptime",
	"summary.config.product.fullName",
}

var dsProps = []string{"summary", "host", "overallStatus"}

func powerOf(s types.VirtualMachinePowerState) string {
	switch s {
	case types.VirtualMachinePowerStatePoweredOn:
		return "running"
	case types.VirtualMachinePowerStatePoweredOff:
		return "stopped"
	case types.VirtualMachinePowerStateSuspended:
		return "paused"
	}
	return "unknown"
}

func toolsOf(g *types.GuestInfo) string {
	if g == nil {
		return "unknown"
	}
	if g.ToolsStatus == types.VirtualMachineToolsStatusToolsNotInstalled {
		return "not installed"
	}
	if g.ToolsRunningStatus == string(types.VirtualMachineToolsRunningStatusGuestToolsRunning) {
		return "running"
	}
	return "not running"
}

// usefulIPs drops loopback, link-local and container bridges; IPv4 first.
func usefulIPs(g *types.GuestInfo) []string {
	out := []string{}
	if g == nil {
		return out
	}
	seen := map[string]bool{}
	add := func(a string) {
		ip := net.ParseIP(strings.Split(a, "/")[0])
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || seen[ip.String()] {
			return
		}
		seen[ip.String()] = true
		out = append(out, ip.String())
	}
	if g.IpAddress != "" {
		add(g.IpAddress)
	}
	for _, n := range g.Net {
		if strings.HasPrefix(n.Network, "docker") || strings.HasPrefix(n.Network, "br-") {
			continue
		}
		for _, a := range n.IpAddress {
			add(a)
		}
	}
	sort.SliceStable(out, func(a, b int) bool {
		return strings.Contains(out[b], ":") && !strings.Contains(out[a], ":")
	})
	return out
}

func ptrInt64(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}

// names reads the names of objects of the given kinds, by reference value.
func names(ctx context.Context, vc *vim25.Client, m *view.Manager, kinds []string) (map[string]string, error) {
	v, err := m.CreateContainerView(ctx, vc.ServiceContent.RootFolder, kinds, true)
	if err != nil {
		return nil, err
	}
	defer func() { _ = v.Destroy(context.Background()) }()
	var objs []mo.ManagedEntity
	if err := v.Retrieve(ctx, kinds, []string{"name"}, &objs); err != nil {
		return nil, err
	}
	out := make(map[string]string, len(objs))
	for _, o := range objs {
		out[o.Self.Value] = unescape(o.Name)
	}
	return out, nil
}

func retrieve(ctx context.Context, vc *vim25.Client, m *view.Manager, kind string, props []string, dst any) error {
	v, err := m.CreateContainerView(ctx, vc.ServiceContent.RootFolder, []string{kind}, true)
	if err != nil {
		return err
	}
	defer func() { _ = v.Destroy(context.Background()) }()
	return v.Retrieve(ctx, []string{kind}, props, dst)
}

// Inventory reads machines, hosts, datastores and networks.
func (c *Client) Inventory(ctx context.Context) (Inventory, error) {
	start := time.Now()
	var inv Inventory
	err := c.Do(ctx, func(vc *vim25.Client) error {
		inv = Inventory{}
		m := view.NewManager(vc)
		var (
			vms   []mo.VirtualMachine
			hosts []mo.HostSystem
			dss   []mo.Datastore
			nets  []mo.Network
		)
		if err := retrieve(ctx, vc, m, "VirtualMachine", vmProps, &vms); err != nil {
			return err
		}
		if err := retrieve(ctx, vc, m, "HostSystem", hostProps, &hosts); err != nil {
			return err
		}
		if err := retrieve(ctx, vc, m, "Datastore", dsProps, &dss); err != nil {
			return err
		}
		if err := retrieve(ctx, vc, m, "Network", []string{"name"}, &nets); err != nil {
			return err
		}
		folders, err := names(ctx, vc, m, []string{"Folder", "ComputeResource", "Datacenter"})
		if err != nil {
			return err
		}
		dcs := []string{}
		{
			v, err := m.CreateContainerView(ctx, vc.ServiceContent.RootFolder, []string{"Datacenter"}, true)
			if err == nil {
				var list []mo.Datacenter
				if v.Retrieve(ctx, []string{"Datacenter"}, []string{"name"}, &list) == nil {
					for _, d := range list {
						dcs = append(dcs, d.Name)
					}
				}
				_ = v.Destroy(context.Background())
			}
		}
		sort.Strings(dcs)
		inv.Info.Version = vc.ServiceContent.About.FullName
		inv.Info.Standalone = vc.ServiceContent.About.ApiType == "HostAgent"
		inv.Info.ClusterName = strings.Join(dcs, ", ")
		if inv.Info.Standalone {
			inv.Info.ClusterName = ""
		}

		hostName := map[string]string{}
		for _, h := range hosts {
			hostName[h.Self.Value] = h.Name
		}
		perHost := map[string][2]int{}
		for _, v := range vms {
			x := VM{
				ID: IDOf(v.Self.Value), Name: unescape(v.Name), Health: string(v.OverallStatus),
				Power: powerOf(v.Runtime.PowerState), IPs: usefulIPs(v.Guest), Tools: toolsOf(v.Guest),
				CPUUsedMHz: int64(v.Summary.QuickStats.OverallCpuUsage),
				MemUsedMB:  int64(v.Summary.QuickStats.GuestMemoryUsage),
				Uptime:     int64(v.Summary.QuickStats.UptimeSeconds),
				CPUMaxMHz:  int64(v.Runtime.MaxCpuUsage),
			}
			if v.Summary.Storage != nil {
				x.Committed = v.Summary.Storage.Committed
				x.Provisioned = v.Summary.Storage.Committed + v.Summary.Storage.Uncommitted
			}
			if v.Config != nil {
				x.Template = v.Config.Template
				x.GuestOS = v.Config.GuestFullName
				x.Notes = v.Config.Annotation
				x.CPUs = int(v.Config.Hardware.NumCPU)
				x.MemoryMB = int(v.Config.Hardware.MemoryMB)
			}
			if v.Guest != nil && v.Guest.GuestFullName != "" {
				x.GuestOS = v.Guest.GuestFullName
			}
			if v.Runtime.Host != nil {
				x.Host = hostName[v.Runtime.Host.Value]
				x.HostID = IDOf(v.Runtime.Host.Value)
				if !x.Template {
					n := perHost[v.Runtime.Host.Value]
					n[0]++
					if x.Power == "running" {
						n[1]++
					}
					perHost[v.Runtime.Host.Value] = n
				}
			}
			if v.Parent != nil {
				if f := folders[v.Parent.Value]; f != "vm" {
					x.Folder = f
				}
			}
			if x.ID == 0 {
				continue
			}
			inv.VMs = append(inv.VMs, x)
			if !x.Template {
				inv.Info.Guests++
				if x.Power == "running" {
					inv.Info.Running++
				}
			}
		}
		for _, h := range hosts {
			x := Host{
				ID: IDOf(h.Self.Value), Name: h.Name, Health: string(h.OverallStatus),
				Connection: string(h.Runtime.ConnectionState), Power: string(h.Runtime.PowerState),
				CPUUsedMHz: int64(h.Summary.QuickStats.OverallCpuUsage),
				MemUsedMB:  int64(h.Summary.QuickStats.OverallMemoryUsage),
				Uptime:     int64(h.Summary.QuickStats.Uptime),
				Product:    h.Summary.Config.Product.FullName,
			}
			if hw := h.Summary.Hardware; hw != nil {
				x.Cores = int(hw.NumCpuCores)
				x.CPUMHz = int64(hw.CpuMhz) * int64(hw.NumCpuCores)
				x.MemBytes = hw.MemorySize
			}
			if h.Parent != nil && h.Parent.Type == "ClusterComputeResource" {
				x.Cluster = folders[h.Parent.Value]
			}
			switch {
			case h.Runtime.ConnectionState != types.HostSystemConnectionStateConnected ||
				h.Runtime.PowerState != types.HostSystemPowerStatePoweredOn:
				x.Status = "offline"
			case h.Runtime.InMaintenanceMode:
				x.Status = "maintenance"
			default:
				x.Status = "online"
			}
			n := perHost[h.Self.Value]
			x.VMs, x.Running = n[0], n[1]
			inv.Hosts = append(inv.Hosts, x)
			inv.Info.Nodes++
			if x.Status != "offline" {
				inv.Info.NodesOnline++
			}
		}
		for _, d := range dss {
			x := Datastore{
				ID: IDOf(d.Self.Value), Name: unescape(d.Summary.Name), Type: d.Summary.Type,
				Capacity: d.Summary.Capacity, Free: d.Summary.FreeSpace, Accessible: d.Summary.Accessible,
				Health: string(d.OverallStatus), Hosts: []string{},
			}
			if d.Summary.MultipleHostAccess != nil {
				x.Shared = *d.Summary.MultipleHostAccess
			}
			for _, m := range d.Host {
				if n := hostName[m.Key.Value]; n != "" {
					x.Hosts = append(x.Hosts, n)
				}
			}
			sort.Strings(x.Hosts)
			if len(x.Hosts) > 1 {
				x.Shared = true
			}
			inv.Datastores = append(inv.Datastores, x)
		}
		for _, n := range nets {
			inv.Networks = append(inv.Networks, Network{ID: IDOf(n.Self.Value), Name: unescape(n.Name), Type: n.Self.Type})
		}
		sort.Slice(inv.VMs, func(a, b int) bool { return strings.ToLower(inv.VMs[a].Name) < strings.ToLower(inv.VMs[b].Name) })
		sort.Slice(inv.Hosts, func(a, b int) bool { return inv.Hosts[a].Name < inv.Hosts[b].Name })
		sort.Slice(inv.Datastores, func(a, b int) bool { return inv.Datastores[a].Name < inv.Datastores[b].Name })
		sort.Slice(inv.Networks, func(a, b int) bool { return inv.Networks[a].Name < inv.Networks[b].Name })
		return nil
	})
	inv.Info.Latency = time.Since(start)
	return inv, err
}

// Check logs in and reads the platform's shape.
func (c *Client) Check(ctx context.Context) (Info, error) {
	inv, err := c.Inventory(ctx)
	return inv.Info, err
}

// unescape undoes vSphere's escaping of names (%2f for /, %5c for \, %25
// for %).
func unescape(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}
