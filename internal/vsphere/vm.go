package vsphere

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/vmware/govmomi/event"
	"github.com/vmware/govmomi/fault"
	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/performance"
	"github.com/vmware/govmomi/property"
	"github.com/vmware/govmomi/vim25"
	"github.com/vmware/govmomi/vim25/methods"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/progress"
	"github.com/vmware/govmomi/vim25/types"
)

// Disk is one virtual disk.
type Disk struct {
	Label     string
	Capacity  int64
	Datastore string
	File      string
	Thin      bool
	Mode      string
}

// NIC is one network adapter.
type NIC struct {
	Label     string
	Network   string
	MAC       string
	Type      string
	Connected bool
	IPs       []string
}

// GuestDisk is a filesystem the guest reports (VMware Tools).
type GuestDisk struct {
	Path     string
	Capacity int64
	Free     int64
}

// Snapshot is one point in a machine's snapshot tree.
type Snapshot struct {
	ID          int // the number in snapshot-123
	Name        string
	Description string
	Created     time.Time
	State       string // the power state when taken
	Quiesced    bool
	Memory      bool
	Parent      int // 0 = a root
	Current     bool
}

// VMDetail is one machine with its hardware, guest and snapshots.
type VMDetail struct {
	VM
	UUID           string
	InstanceUUID   string
	GuestID        string
	HostName       string // the guest's own
	ToolsVersion   string
	ToolsStatus    string
	Firmware       string
	HWVersion      string
	CoresPerSocket int
	CPUHotAdd      bool
	MemHotAdd      bool
	BootTime       *time.Time
	VMPath         string
	ResourcePool   string
	Datastores     []string
	Disks          []Disk
	NICs           []NIC
	GuestDisks     []GuestDisk
	CDROMs         []string
	Snapshots      []Snapshot
	Alarms         []string
	Question       string // a question the machine waits on, like after a move
	ServerGUID     string // vCenter's own id, for links into the vSphere Client
	Consolidate    bool   // disks need consolidating
}

func (c *Client) vm(vc *vim25.Client, id int) *object.VirtualMachine {
	return object.NewVirtualMachine(vc, refOf("VirtualMachine", "vm", id))
}

// load reads the given properties of a machine; a missing one is MissingError.
func load(ctx context.Context, vc *vim25.Client, ref types.ManagedObjectReference, props []string, dst any) error {
	err := property.DefaultCollector(vc).RetrieveOne(ctx, ref, props, dst)
	if err != nil {
		var missing *types.ManagedObjectNotFound
		if _, ok := asFault(err, &missing); ok {
			return &MissingError{What: "The machine"}
		}
	}
	return err
}

var detailProps = append(append([]string{}, vmProps...),
	"config.uuid", "config.instanceUuid", "config.guestId", "config.firmware", "config.version",
	"config.hardware.numCoresPerSocket", "config.hardware.device", "config.cpuHotAddEnabled",
	"config.memoryHotAddEnabled", "summary.config.vmPathName", "runtime.bootTime",
	"runtime.question", "runtime.consolidationNeeded", "resourcePool", "datastore",
	"guest.hostName", "guest.toolsVersion", "guest.disk", "guest.guestId", "snapshot",
	"triggeredAlarmState",
)

// VMDetail reads one machine.
func (c *Client) VMDetail(ctx context.Context, id int) (VMDetail, error) {
	var d VMDetail
	err := c.Do(ctx, func(vc *vim25.Client) error {
		var v mo.VirtualMachine
		ref := refOf("VirtualMachine", "vm", id)
		if err := load(ctx, vc, ref, detailProps, &v); err != nil {
			return err
		}
		pc := property.DefaultCollector(vc)
		// Names of what it points at, in one go.
		refs := []types.ManagedObjectReference{}
		if v.Runtime.Host != nil {
			refs = append(refs, *v.Runtime.Host)
		}
		if v.Parent != nil {
			refs = append(refs, *v.Parent)
		}
		if v.ResourcePool != nil {
			refs = append(refs, *v.ResourcePool)
		}
		refs = append(refs, v.Datastore...)
		netRefs := map[string]types.ManagedObjectReference{}
		if v.Config != nil {
			for _, dev := range v.Config.Hardware.Device {
				if n, ok := dev.(types.BaseVirtualEthernetCard); ok {
					switch b := n.GetVirtualEthernetCard().Backing.(type) {
					case *types.VirtualEthernetCardNetworkBackingInfo:
						if b.Network != nil {
							netRefs[b.Network.Value] = *b.Network
						}
					case *types.VirtualEthernetCardDistributedVirtualPortBackingInfo:
						if k := b.Port.PortgroupKey; k != "" {
							netRefs[k] = types.ManagedObjectReference{Type: "DistributedVirtualPortgroup", Value: k}
						}
					}
				}
			}
		}
		for _, r := range netRefs {
			refs = append(refs, r)
		}
		nameOf := map[string]string{}
		if len(refs) > 0 {
			var ents []mo.ManagedEntity
			if err := pc.Retrieve(ctx, refs, []string{"name"}, &ents); err == nil {
				for _, e := range ents {
					nameOf[e.Self.Value] = unescape(e.Name)
				}
			}
		}
		// Distributed port groups are named through their key.
		dvKeys := map[string]string{}
		{
			var pgs []mo.DistributedVirtualPortgroup
			m := []types.ManagedObjectReference{}
			for _, r := range netRefs {
				if r.Type == "DistributedVirtualPortgroup" {
					m = append(m, r)
				}
			}
			if len(m) > 0 && pc.Retrieve(ctx, m, []string{"name", "key"}, &pgs) == nil {
				for _, p := range pgs {
					dvKeys[p.Key] = unescape(p.Name)
				}
			}
		}

		d = VMDetail{VM: vmOf(v, nameOf)}
		if vc.ServiceContent.About.ApiType == "VirtualCenter" {
			d.ServerGUID = vc.ServiceContent.About.InstanceUuid
		}
		if v.Config != nil {
			cfg := v.Config
			d.UUID, d.InstanceUUID, d.GuestID = cfg.Uuid, cfg.InstanceUuid, cfg.GuestId
			d.Firmware, d.HWVersion = cfg.Firmware, cfg.Version
			if cfg.Hardware.NumCoresPerSocket != nil {
				d.CoresPerSocket = int(*cfg.Hardware.NumCoresPerSocket)
			}
			d.CPUHotAdd = cfg.CpuHotAddEnabled != nil && *cfg.CpuHotAddEnabled
			d.MemHotAdd = cfg.MemoryHotAddEnabled != nil && *cfg.MemoryHotAddEnabled
			d.Disks, d.NICs, d.CDROMs = devices(cfg.Hardware.Device, nameOf, dvKeys, v.Guest)
		}
		d.VMPath = v.Summary.Config.VmPathName
		d.BootTime = v.Runtime.BootTime
		if v.ResourcePool != nil {
			d.ResourcePool = nameOf[v.ResourcePool.Value]
		}
		for _, r := range v.Datastore {
			if n := nameOf[r.Value]; n != "" {
				d.Datastores = append(d.Datastores, n)
			}
		}
		sort.Strings(d.Datastores)
		if g := v.Guest; g != nil {
			d.HostName, d.ToolsVersion = g.HostName, g.ToolsVersion
			d.ToolsStatus = string(g.ToolsStatus)
			for _, gd := range g.Disk {
				d.GuestDisks = append(d.GuestDisks, GuestDisk{Path: gd.DiskPath, Capacity: gd.Capacity, Free: gd.FreeSpace})
			}
		}
		if q := v.Runtime.Question; q != nil {
			d.Question = q.Text
		}
		d.Consolidate = v.Runtime.ConsolidationNeeded
		if v.Snapshot != nil {
			cur := 0
			if v.Snapshot.CurrentSnapshot != nil {
				cur = IDOf(v.Snapshot.CurrentSnapshot.Value)
			}
			d.Snapshots = flatten(v.Snapshot.RootSnapshotList, 0, cur, nil)
		}
		if len(v.TriggeredAlarmState) > 0 {
			alarms := []types.ManagedObjectReference{}
			for _, a := range v.TriggeredAlarmState {
				alarms = append(alarms, a.Alarm)
			}
			var list []mo.Alarm
			if pc.Retrieve(ctx, alarms, []string{"info.name"}, &list) == nil {
				for i, a := range list {
					status := ""
					if i < len(v.TriggeredAlarmState) {
						status = string(v.TriggeredAlarmState[i].OverallStatus)
					}
					d.Alarms = append(d.Alarms, strings.TrimSpace(a.Info.Name+" "+status))
				}
			}
		}
		return nil
	})
	return d, err
}

func asFault(err error, target any) (string, bool) {
	defer func() { _ = recover() }()
	return faultAs(err, target)
}

func vmOf(v mo.VirtualMachine, nameOf map[string]string) VM {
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
		x.Template, x.GuestOS, x.Notes = v.Config.Template, v.Config.GuestFullName, v.Config.Annotation
		x.CPUs, x.MemoryMB = int(v.Config.Hardware.NumCPU), int(v.Config.Hardware.MemoryMB)
	}
	if v.Guest != nil && v.Guest.GuestFullName != "" {
		x.GuestOS = v.Guest.GuestFullName
	}
	if v.Runtime.Host != nil {
		x.Host, x.HostID = nameOf[v.Runtime.Host.Value], IDOf(v.Runtime.Host.Value)
	}
	if v.Parent != nil {
		if f := nameOf[v.Parent.Value]; f != "vm" {
			x.Folder = f
		}
	}
	return x
}

func devices(devs []types.BaseVirtualDevice, nameOf, dvKeys map[string]string, g *types.GuestInfo) ([]Disk, []NIC, []string) {
	disks, nics, cds := []Disk{}, []NIC{}, []string{}
	for _, dev := range devs {
		base := dev.GetVirtualDevice()
		label := ""
		if base.DeviceInfo != nil {
			label = base.DeviceInfo.GetDescription().Label
		}
		switch x := dev.(type) {
		case *types.VirtualDisk:
			d := Disk{Label: label, Capacity: x.CapacityInBytes}
			if d.Capacity == 0 {
				d.Capacity = x.CapacityInKB * 1024
			}
			if b, ok := x.Backing.(types.BaseVirtualDeviceFileBackingInfo); ok {
				fb := b.GetVirtualDeviceFileBackingInfo()
				d.File = fb.FileName
				if fb.Datastore != nil {
					d.Datastore = nameOf[fb.Datastore.Value]
				}
			}
			if b, ok := x.Backing.(*types.VirtualDiskFlatVer2BackingInfo); ok {
				d.Thin = b.ThinProvisioned != nil && *b.ThinProvisioned
				d.Mode = b.DiskMode
			}
			if d.Datastore == "" && strings.HasPrefix(d.File, "[") {
				if i := strings.Index(d.File, "]"); i > 0 {
					d.Datastore = d.File[1:i]
				}
			}
			disks = append(disks, d)
		case *types.VirtualCdrom:
			what := "empty"
			if b, ok := x.Backing.(*types.VirtualCdromIsoBackingInfo); ok {
				what = b.FileName
			} else if base.Connectable != nil && base.Connectable.Connected {
				what = "connected"
			}
			cds = append(cds, label+": "+what)
		default:
			n, ok := dev.(types.BaseVirtualEthernetCard)
			if !ok {
				continue
			}
			card := n.GetVirtualEthernetCard()
			nic := NIC{Label: label, MAC: card.MacAddress, Type: strings.TrimPrefix(fmt.Sprintf("%T", dev), "*types.Virtual"), IPs: []string{}}
			nic.Type = strings.ToLower(nic.Type)
			if card.Connectable != nil {
				nic.Connected = card.Connectable.Connected
			}
			switch b := card.Backing.(type) {
			case *types.VirtualEthernetCardNetworkBackingInfo:
				if b.Network != nil {
					nic.Network = nameOf[b.Network.Value]
				}
				if nic.Network == "" {
					nic.Network = b.DeviceName
				}
			case *types.VirtualEthernetCardDistributedVirtualPortBackingInfo:
				nic.Network = dvKeys[b.Port.PortgroupKey]
				if nic.Network == "" {
					nic.Network = nameOf[b.Port.PortgroupKey]
				}
				if nic.Network == "" {
					nic.Network = b.Port.PortgroupKey
				}
			}
			if g != nil {
				for _, gn := range g.Net {
					if strings.EqualFold(gn.MacAddress, nic.MAC) {
						nic.IPs = append(nic.IPs, gn.IpAddress...)
					}
				}
			}
			nics = append(nics, nic)
		}
	}
	return disks, nics, cds
}

func flatten(list []types.VirtualMachineSnapshotTree, parent, current int, out []Snapshot) []Snapshot {
	for _, s := range list {
		id := IDOf(s.Snapshot.Value)
		out = append(out, Snapshot{
			ID: id, Name: unescape(s.Name), Description: s.Description, Created: s.CreateTime,
			State: powerOf(s.State), Quiesced: s.Quiesced, Parent: parent, Current: id == current,
			Memory: s.State == types.VirtualMachinePowerStatePoweredOn || s.State == types.VirtualMachinePowerStateSuspended,
		})
		out = flatten(s.ChildSnapshotList, id, current, out)
	}
	return out
}

// Task is a vSphere task under way: its reference, to follow.
type Task struct{ Ref string }

func taskOf(t *object.Task) Task { return Task{Ref: t.Reference().Value} }

// Power changes a machine's power. start/stop/reset/suspend are tasks;
// shutdown and reboot ask the guest (VMware Tools) and return no task.
func (c *Client) Power(ctx context.Context, id int, action string) (Task, error) {
	var out Task
	err := c.Do(ctx, func(vc *vim25.Client) error {
		vm := c.vm(vc, id)
		var t *object.Task
		var err error
		switch action {
		case "start", "resume":
			t, err = vm.PowerOn(ctx)
		case "stop":
			t, err = vm.PowerOff(ctx)
		case "reset":
			t, err = vm.Reset(ctx)
		case "suspend":
			t, err = vm.Suspend(ctx)
		case "shutdown":
			return vm.ShutdownGuest(ctx)
		case "reboot":
			return vm.RebootGuest(ctx)
		default:
			return &APIError{Message: "unknown action " + action}
		}
		if err != nil {
			return err
		}
		out = taskOf(t)
		return nil
	})
	return out, err
}

// PowerState is a machine's power right now.
func (c *Client) PowerState(ctx context.Context, id int) (string, error) {
	state := ""
	err := c.Do(ctx, func(vc *vim25.Client) error {
		var v mo.VirtualMachine
		if err := load(ctx, vc, refOf("VirtualMachine", "vm", id), []string{"runtime.powerState"}, &v); err != nil {
			return err
		}
		state = powerOf(v.Runtime.PowerState)
		return nil
	})
	return state, err
}

// CreateSnapshot takes a snapshot; memory keeps the running state.
func (c *Client) CreateSnapshot(ctx context.Context, id int, name, description string, memory, quiesce bool) (Task, error) {
	var out Task
	err := c.Do(ctx, func(vc *vim25.Client) error {
		t, err := c.vm(vc, id).CreateSnapshot(ctx, name, description, memory, quiesce)
		if err != nil {
			return err
		}
		out = taskOf(t)
		return nil
	})
	return out, err
}

func snapshotRef(id int) types.ManagedObjectReference {
	return refOf("VirtualMachineSnapshot", "snapshot", id)
}

// RevertSnapshot goes back to a snapshot. The machine keeps the power state
// the snapshot has unless suppressPowerOn.
func (c *Client) RevertSnapshot(ctx context.Context, snapshot int, suppressPowerOn bool) (Task, error) {
	var out Task
	err := c.Do(ctx, func(vc *vim25.Client) error {
		req := types.RevertToSnapshot_Task{This: snapshotRef(snapshot), SuppressPowerOn: &suppressPowerOn}
		res, err := revertToSnapshot(ctx, vc, &req)
		if err != nil {
			return err
		}
		out = Task{Ref: res.Value}
		return nil
	})
	return out, err
}

// RemoveSnapshot deletes a snapshot (its changes merge into its child), or
// with children the whole branch.
func (c *Client) RemoveSnapshot(ctx context.Context, snapshot int, children bool) (Task, error) {
	var out Task
	err := c.Do(ctx, func(vc *vim25.Client) error {
		consolidate := true
		req := types.RemoveSnapshot_Task{This: snapshotRef(snapshot), RemoveChildren: children, Consolidate: &consolidate}
		res, err := removeSnapshot(ctx, vc, &req)
		if err != nil {
			return err
		}
		out = Task{Ref: res.Value}
		return nil
	})
	return out, err
}

// RemoveAllSnapshots deletes every snapshot of a machine.
func (c *Client) RemoveAllSnapshots(ctx context.Context, id int) (Task, error) {
	var out Task
	err := c.Do(ctx, func(vc *vim25.Client) error {
		consolidate := true
		t, err := c.vm(vc, id).RemoveAllSnapshot(ctx, &consolidate)
		if err != nil {
			return err
		}
		out = taskOf(t)
		return nil
	})
	return out, err
}

// Wait follows a task to its end, reporting progress (0–100).
func (c *Client) Wait(ctx context.Context, t Task, progress func(pct int)) error {
	return c.Do(ctx, func(vc *vim25.Client) error {
		ref := types.ManagedObjectReference{Type: "Task", Value: t.Ref}
		task := object.NewTask(vc, ref)
		if progress == nil {
			return task.Wait(ctx)
		}
		_, err := task.WaitForResult(ctx, progressFunc(progress))
		return err
	})
}

// CancelTask asks vSphere to cancel a task (not every task can be).
func (c *Client) CancelTask(ctx context.Context, t Task) error {
	return c.Do(ctx, func(vc *vim25.Client) error {
		return object.NewTask(vc, types.ManagedObjectReference{Type: "Task", Value: t.Ref}).Cancel(ctx)
	})
}

// Point is one sample: the keys PVE's RRD uses (time, cpu 0–1, maxcpu, mem,
// maxmem, netin, netout, diskread, diskwrite in bytes/s).
type Point map[string]float64

// Ranges and the vCenter statistics interval each reads. Realtime (20 s)
// covers the last hour, only for a running machine.
var rangeSpec = map[string]struct {
	interval int32
	span     time.Duration
}{
	"hour":  {20, time.Hour},
	"day":   {300, 24 * time.Hour},
	"week":  {1800, 7 * 24 * time.Hour},
	"month": {7200, 30 * 24 * time.Hour},
	"year":  {86400, 365 * 24 * time.Hour},
}

var perfCounters = []string{
	"cpu.usage.average", "mem.usage.average", "net.received.average", "net.transmitted.average",
	"net.usage.average", "disk.read.average", "disk.write.average", "disk.usage.average",
}

// Performance reads a machine's usage over a range (hour, day, week, month,
// year). vCenter keeps the longer ranges at its statistics level; a counter
// it doesn't keep is left out of the points.
func (c *Client) Performance(ctx context.Context, id int, rng string) ([]Point, error) {
	spec, ok := rangeSpec[rng]
	if !ok {
		spec = rangeSpec["hour"]
	}
	out := []Point{}
	err := c.Do(ctx, func(vc *vim25.Client) error {
		ref := refOf("VirtualMachine", "vm", id)
		var v mo.VirtualMachine
		if err := load(ctx, vc, ref, []string{"config.hardware.numCPU", "config.hardware.memoryMB"}, &v); err != nil {
			return err
		}
		pm := performance.NewManager(vc)
		end := time.Now()
		start := end.Add(-spec.span)
		q := types.PerfQuerySpec{IntervalId: spec.interval, StartTime: &start, EndTime: &end}
		if spec.interval == 20 {
			q.StartTime, q.EndTime = nil, nil
			q.MaxSample = 180
		}
		sample, err := pm.SampleByName(ctx, q, perfCounters, []types.ManagedObjectReference{ref})
		if err != nil {
			return err
		}
		series, err := pm.ToMetricSeries(ctx, sample)
		if err != nil {
			return err
		}
		maxcpu, maxmem := 0.0, 0.0
		if v.Config != nil {
			maxcpu = float64(v.Config.Hardware.NumCPU)
			maxmem = float64(v.Config.Hardware.MemoryMB) * 1024 * 1024
		}
		for _, em := range series {
			for i, si := range em.SampleInfo {
				p := Point{"time": float64(si.Timestamp.Unix())}
				if maxcpu > 0 {
					p["maxcpu"] = maxcpu
				}
				if maxmem > 0 {
					p["maxmem"] = maxmem
				}
				for _, s := range em.Value {
					// The machine's total is the series without an instance.
					if s.Instance != "" || i >= len(s.Value) || s.Value[i] < 0 {
						continue
					}
					val := float64(s.Value[i])
					switch s.Name {
					case "cpu.usage.average": // hundredths of a percent
						p["cpu"] = val / 10000
					case "mem.usage.average":
						if maxmem > 0 {
							p["mem"] = val / 10000 * maxmem
						}
					case "net.received.average": // KB/s
						p["netin"] = val * 1024
					case "net.transmitted.average":
						p["netout"] = val * 1024
					case "disk.read.average":
						p["diskread"] = val * 1024
					case "disk.write.average":
						p["diskwrite"] = val * 1024
					case "net.usage.average":
						p["net"] = val * 1024
					case "disk.usage.average":
						p["diskio"] = val * 1024
					}
				}
				out = append(out, p)
			}
		}
		sort.Slice(out, func(a, b int) bool { return out[a]["time"] < out[b]["time"] })
		return nil
	})
	return out, err
}

// Event is one thing vSphere logged about a machine.
type Event struct {
	ID       int32
	Time     time.Time
	Type     string
	Message  string
	User     string
	Severity string // info, warning, error
}

// Events reads a machine's latest events, newest first.
func (c *Client) Events(ctx context.Context, id, limit int) ([]Event, error) {
	out := []Event{}
	err := c.Do(ctx, func(vc *vim25.Client) error {
		ref := refOf("VirtualMachine", "vm", id)
		m := event.NewManager(vc)
		filter := types.EventFilterSpec{
			Entity: &types.EventFilterSpecByEntity{Entity: ref, Recursion: types.EventFilterSpecRecursionOptionSelf},
		}
		col, err := m.CreateCollectorForEvents(ctx, filter)
		if err != nil {
			return err
		}
		defer func() { _ = col.Destroy(context.Background()) }()
		if err := col.SetPageSize(ctx, int32(limit)); err != nil {
			return err
		}
		evs, err := col.LatestPage(ctx)
		if err != nil {
			return err
		}
		for _, e := range evs {
			b := e.GetEvent()
			kind := strings.TrimPrefix(fmt.Sprintf("%T", e), "*types.")
			ev := Event{ID: b.Key, Time: b.CreatedTime, Type: kind, Message: strings.TrimSpace(b.FullFormattedMessage), User: b.UserName, Severity: severityOf(e, kind)}
			out = append(out, ev)
		}
		sort.SliceStable(out, func(a, b int) bool { return out[a].Time.After(out[b].Time) })
		if len(out) > limit {
			out = out[:limit]
		}
		return nil
	})
	return out, err
}

func severityOf(e types.BaseEvent, kind string) string {
	if ex, ok := e.(*types.EventEx); ok {
		switch ex.Severity {
		case "error":
			return "error"
		case "warning":
			return "warning"
		}
		return "info"
	}
	if a, ok := e.(*types.AlarmStatusChangedEvent); ok {
		switch a.To {
		case "red":
			return "error"
		case "yellow":
			return "warning"
		}
		return "info"
	}
	low := strings.ToLower(kind)
	switch {
	case strings.Contains(low, "failed") || strings.Contains(low, "error") || strings.Contains(low, "lost"):
		return "error"
	case strings.Contains(low, "warning") || strings.Contains(low, "disconnected") || strings.Contains(low, "question"):
		return "warning"
	}
	return "info"
}

// Ticket is how to reach a machine's screen (WebMKS).
type Ticket struct {
	Ticket     string
	Host       string // empty = the address Morche reaches vSphere at
	Port       int
	Thumbprint string // the host's certificate (SHA-1 or SHA-256), when given
	URL        string // a full wss:// address, when vSphere gives one
}

// ConsoleTicket asks for a one-time WebMKS ticket.
func (c *Client) ConsoleTicket(ctx context.Context, id int) (Ticket, error) {
	var out Ticket
	err := c.Do(ctx, func(vc *vim25.Client) error {
		t, err := c.vm(vc, id).AcquireTicket(ctx, string(types.VirtualMachineTicketTypeWebmks))
		if err != nil {
			return err
		}
		out = Ticket{Ticket: t.Ticket, Host: t.Host, Port: int(t.Port), Thumbprint: t.SslThumbprint, URL: t.Url}
		return nil
	})
	return out, err
}

func faultAs(err error, target any) (string, bool) { return fault.As(err, target) }

func revertToSnapshot(ctx context.Context, vc *vim25.Client, req *types.RevertToSnapshot_Task) (types.ManagedObjectReference, error) {
	res, err := methods.RevertToSnapshot_Task(ctx, vc, req)
	if err != nil {
		return types.ManagedObjectReference{}, err
	}
	return res.Returnval, nil
}

func removeSnapshot(ctx context.Context, vc *vim25.Client, req *types.RemoveSnapshot_Task) (types.ManagedObjectReference, error) {
	res, err := methods.RemoveSnapshot_Task(ctx, vc, req)
	if err != nil {
		return types.ManagedObjectReference{}, err
	}
	return res.Returnval, nil
}

// progressFunc turns a percentage callback into govmomi's progress sink.
func progressFunc(fn func(int)) progress.Sinker {
	return progress.SinkFunc(func() chan<- progress.Report {
		ch := make(chan progress.Report)
		go func() {
			last := -1
			for r := range ch {
				if p := int(r.Percentage()); p != last {
					last = p
					fn(p)
				}
			}
		}()
		return ch
	})
}
