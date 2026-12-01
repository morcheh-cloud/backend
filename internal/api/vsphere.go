package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/morche/backend/internal/auth"
	"github.com/morche/backend/internal/database/sqlc"
	"github.com/morche/backend/internal/jobs"
	"github.com/morche/backend/internal/proxmox"
	"github.com/morche/backend/internal/vsphere"
)

// VMware vSphere connections live beside Proxmox clusters (pve_clusters with
// kind vsphere): lists, alerts, assets, tunnels and access treat both alike.
// What only vSphere has (its machine page, snapshots, events, console) lives
// under /pve-clusters/{id}/vsphere/….

const (
	kindProxmox = "proxmox"
	kindVSphere = "vsphere"
)

var errNotProxmox = errors.New("not a Proxmox connection")

// cleanVSphereURL keeps the scheme and the host (and a port when given):
// vCenter answers its API at /sdk on the same address.
func cleanVSphereURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fieldError("body.url", "Enter an address like https://vcenter.example.com", raw)
	}
	if u.User != nil {
		return "", fieldError("body.url", "Leave the user and password out of the address", raw)
	}
	return u.Scheme + "://" + u.Host, nil
}

func vsClient(c pveConnection) *vsphere.Client {
	return vsphere.New(vsphere.Config{
		URL: c.url, Username: c.tokenID, Password: c.secret,
		TLS: proxmox.TLSConfig(c.fingerprint, c.skipVerify), Dial: c.dialer(),
	})
}

func vsInfo(i vsphere.Info) proxmox.Info {
	return proxmox.Info{
		Version: i.Version, ClusterName: i.ClusterName, Nodes: i.Nodes, NodesOnline: i.NodesOnline,
		Guests: i.Guests, Running: i.Running, Latency: i.Latency,
	}
}

func vsCheck(ctx context.Context, cl *vsphere.Client) (proxmox.Info, error) {
	i, err := cl.Check(ctx)
	return vsInfo(i), err
}

// One logged-in client per saved connection: vCenter sessions are costly to
// make, so they are kept until the settings change or the connection goes.
type vsEntry struct {
	key string
	cl  *vsphere.Client
}

var (
	vsMu   sync.Mutex
	vsPool = map[uuid.UUID]vsEntry{}
)

func (h *pveHandler) vsSaved(c sqlc.PveCluster) (*vsphere.Client, error) {
	if c.Kind != kindVSphere {
		return nil, errors.New("not a vSphere connection")
	}
	secret, err := h.box.Open(c.SecretEnc)
	if err != nil {
		return nil, err
	}
	tunnel := ""
	if c.TunnelID != nil {
		tunnel = c.TunnelID.String()
	}
	sum := sha256.Sum256([]byte(strings.Join([]string{
		c.Url, c.TokenID, secret, c.Fingerprint, strconv.FormatBool(c.TlsSkipVerify),
		strconv.FormatBool(c.AllowInternal), tunnel,
	}, "\x00")))
	key := hex.EncodeToString(sum[:])
	vsMu.Lock()
	defer vsMu.Unlock()
	if e, ok := vsPool[c.ID]; ok {
		if e.key == key {
			return e.cl, nil
		}
		go e.cl.Close()
	}
	cl := vsClient(pveConnection{c.Url, c.TokenID, secret, c.Fingerprint, c.TlsSkipVerify, c.AllowInternal,
		h.tunnelDial(c.WorkspaceID, c.TunnelID)})
	vsPool[c.ID] = vsEntry{key, cl}
	return cl, nil
}

// forgetVSphere logs out of a removed connection.
func forgetVSphere(id uuid.UUID) {
	vsMu.Lock()
	e, ok := vsPool[id]
	delete(vsPool, id)
	vsMu.Unlock()
	if ok {
		go e.cl.Close()
	}
	vsInventories.Delete(id)
}

// The lists (machines, hosts, datastores) and the monitor all read the same
// inventory; it's kept a few seconds so a page that asks for two lists at
// once reads vSphere once.
type vsCached struct {
	mu  sync.Mutex
	at  time.Time
	inv vsphere.Inventory
	err error
}

var vsInventories sync.Map // cluster id → *vsCached

const vsInventoryAge = 5 * time.Second

func (h *pveHandler) vsInventory(ctx context.Context, c sqlc.PveCluster, maxAge time.Duration) (vsphere.Inventory, error) {
	v, _ := vsInventories.LoadOrStore(c.ID, &vsCached{})
	e := v.(*vsCached)
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.at.IsZero() && time.Since(e.at) < maxAge {
		return e.inv, e.err
	}
	cl, err := h.vsSaved(c)
	if err != nil {
		return vsphere.Inventory{}, err
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	inv, err := cl.Inventory(cctx)
	e.at, e.inv, e.err = time.Now(), inv, err
	return inv, err
}

// checkSaved checks a saved connection of either kind. err is a setup
// problem (the secret can't be opened); checkErr is what the check found.
func (h *pveHandler) checkSaved(ctx context.Context, c sqlc.PveCluster) (info proxmox.Info, checkErr, err error) {
	if c.Kind == kindVSphere {
		inv, checkErr := h.vsInventory(ctx, c, 0)
		return vsInfo(inv.Info), checkErr, nil
	}
	cl, err := h.savedClient(c)
	if err != nil {
		return info, nil, err
	}
	info, checkErr = cl.Check(ctx)
	return info, checkErr, nil
}

// resources is what the monitor reads, in Proxmox's terms for both kinds.
func (h *pveHandler) resources(ctx context.Context, c sqlc.PveCluster) ([]proxmox.Resource, error) {
	if c.Kind == kindVSphere {
		inv, err := h.vsInventory(ctx, c, vsInventoryAge)
		if err != nil {
			return nil, err
		}
		return vsResources(inv), nil
	}
	cl, err := h.savedClient(c)
	if err != nil {
		return nil, err
	}
	return cl.Resources(ctx, "")
}

// vsResources maps an inventory to resources the alert rules read: hosts are
// nodes (one in maintenance isn't down), datastores storages, machines VMs.
func vsResources(inv vsphere.Inventory) []proxmox.Resource {
	out := make([]proxmox.Resource, 0, len(inv.Hosts)+len(inv.Datastores)+len(inv.VMs))
	for _, h := range inv.Hosts {
		st := "online"
		if h.Status == "offline" {
			st = "offline"
		}
		out = append(out, proxmox.Resource{Type: "node", Node: h.Name, Status: st})
	}
	for _, d := range inv.Datastores {
		r := proxmox.Resource{Type: "storage", Storage: d.Name, MaxDisk: d.Capacity, Disk: d.Capacity - d.Free, Shared: 1}
		if !d.Shared && len(d.Hosts) == 1 {
			r.Node, r.Shared = d.Hosts[0], 0
		}
		if d.Accessible {
			r.Status = "available"
		}
		out = append(out, r)
	}
	for _, v := range inv.VMs {
		t := 0
		if v.Template {
			t = 1
		}
		out = append(out, proxmox.Resource{Type: "qemu", VMID: v.ID, Name: v.Name, Status: v.Power, Template: t})
	}
	return out
}

func vsGuest(c sqlc.PveCluster, v vsphere.VM) PVEGuest {
	cpu := 0.0
	if v.CPUMaxMHz > 0 {
		cpu = float64(v.CPUUsedMHz) / float64(v.CPUMaxMHz)
	}
	return PVEGuest{
		ClusterID: c.ID.String(), ClusterName: c.Name, VMID: v.ID, Kind: "vmware", Name: v.Name,
		Node: v.Host, Status: v.Power, Template: v.Template, CPU: cpu, CPUs: float64(v.CPUs),
		Mem: v.MemUsedMB << 20, MaxMem: int64(v.MemoryMB) << 20, Disk: v.Committed, MaxDisk: v.Provisioned,
		Uptime: v.Uptime, Tags: []string{}, Pool: v.Folder, IPs: nonNil(v.IPs), OS: v.GuestOS, Tools: v.Tools,
	}
}

func (h *pveHandler) vsGuests(ctx context.Context, c sqlc.PveCluster) ([]PVEGuest, error) {
	inv, err := h.vsInventory(ctx, c, vsInventoryAge)
	if err != nil {
		return nil, err
	}
	out := make([]PVEGuest, 0, len(inv.VMs))
	for _, v := range inv.VMs {
		out = append(out, vsGuest(c, v))
	}
	return out, nil
}

func (h *pveHandler) vsInfra(ctx context.Context, c sqlc.PveCluster) ([]PVENode, []PVEStorage, error) {
	inv, err := h.vsInventory(ctx, c, vsInventoryAge)
	if err != nil {
		return nil, nil, err
	}
	nodes := make([]PVENode, 0, len(inv.Hosts))
	for _, x := range inv.Hosts {
		cpu := 0.0
		if x.CPUMHz > 0 {
			cpu = float64(x.CPUUsedMHz) / float64(x.CPUMHz)
		}
		nodes = append(nodes, PVENode{
			ClusterID: c.ID.String(), ClusterName: c.Name, Node: x.Name, Status: x.Status,
			CPU: cpu, MaxCPU: x.Cores, Mem: x.MemUsedMB << 20, MaxMem: x.MemBytes, Uptime: x.Uptime,
			Guests: x.VMs, Running: x.Running, Product: x.Product, Group: x.Cluster,
		})
	}
	storages := make([]PVEStorage, 0, len(inv.Datastores))
	for _, d := range inv.Datastores {
		st := PVEStorage{
			ClusterID: c.ID.String(), ClusterName: c.Name, Storage: d.Name, Type: d.Type,
			Content: []string{"images"}, Shared: d.Shared, Status: "available",
			Used: d.Capacity - d.Free, Total: d.Capacity, Hosts: nonNil(d.Hosts),
		}
		if !d.Accessible {
			st.Status = "unavailable"
		}
		if len(d.Hosts) == 1 && !d.Shared {
			st.Node = d.Hosts[0]
		}
		storages = append(storages, st)
	}
	return nodes, storages, nil
}

// vsError turns what vSphere said into the API's answer.
func vsError(err error) error {
	var se huma.StatusError
	if errors.As(err, &se) {
		return err
	}
	var missing *vsphere.MissingError
	if errors.As(err, &missing) {
		return huma.Error404NotFound(missing.Error())
	}
	var perm *vsphere.PermissionError
	if errors.As(err, &perm) {
		return huma.Error422UnprocessableEntity("vSphere refused: " + perm.Error() + ". Give Morche's vSphere user a role with it.")
	}
	var api *vsphere.APIError
	if errors.As(err, &api) {
		return huma.Error422UnprocessableEntity(api.Error())
	}
	_, message := pveStatus(err)
	return huma.Error502BadGateway("Couldn't reach vSphere: " + message)
}

// withVSphere loads a vSphere connection and its client.
func (h *pveHandler) withVSphere(ctx context.Context, rawID string) (sqlc.PveCluster, *vsphere.Client, error) {
	c, err := h.cluster(ctx, rawID)
	if err != nil {
		return c, nil, err
	}
	if c.Kind != kindVSphere {
		return c, nil, huma.Error422UnprocessableEntity("This is a Proxmox cluster: use its own machine pages.")
	}
	cl, err := h.vsSaved(c)
	if err != nil {
		return c, nil, internalError(err)
	}
	return c, cl, nil
}

type VSphereVMPath struct {
	ID   string `path:"id" format:"uuid"`
	VMID int    `path:"vmid" minimum:"1" maximum:"999999999" doc:"The number in the machine's id (vm-123 → 123)"`
}

type VSphereSnapshotPath struct {
	VSphereVMPath
	Snapshot int `path:"snapshot" minimum:"1" maximum:"999999999" doc:"The number in the snapshot's id (snapshot-45 → 45)"`
}

type VSphereDisk struct {
	Label     string `json:"label"`
	Capacity  int64  `json:"capacity"`
	Datastore string `json:"datastore"`
	File      string `json:"file"`
	Thin      bool   `json:"thin"`
	Mode      string `json:"mode"`
}

type VSphereNIC struct {
	Label     string   `json:"label"`
	Network   string   `json:"network"`
	MAC       string   `json:"mac"`
	Type      string   `json:"type"`
	Connected bool     `json:"connected"`
	IPs       []string `json:"ips"`
}

type VSphereGuestDisk struct {
	Path     string `json:"path"`
	Capacity int64  `json:"capacity"`
	Free     int64  `json:"free"`
}

type VSphereSnapshot struct {
	ID          int       `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Created     time.Time `json:"created"`
	State       string    `json:"state" doc:"The machine's power when it was taken"`
	Quiesced    bool      `json:"quiesced"`
	Memory      bool      `json:"memory" doc:"It holds the running memory too"`
	Parent      int       `json:"parent" doc:"0 = a root"`
	Current     bool      `json:"current" doc:"The machine runs on top of this one"`
}

// VSphereVM is one vSphere machine with its hardware, guest and snapshots.
type VSphereVM struct {
	PVEGuest
	HostID         int                `json:"host_id"`
	Health         string             `json:"health" doc:"vSphere's overall status: green, yellow, red or gray"`
	Notes          string             `json:"notes"`
	UUID           string             `json:"uuid"`
	InstanceUUID   string             `json:"instance_uuid"`
	GuestID        string             `json:"guest_id"`
	HostName       string             `json:"host_name" doc:"The guest's own host name (VMware Tools)"`
	ToolsVersion   string             `json:"tools_version"`
	ToolsStatus    string             `json:"tools_status"`
	Firmware       string             `json:"firmware"`
	HWVersion      string             `json:"hw_version"`
	CoresPerSocket int                `json:"cores_per_socket"`
	CPUHotAdd      bool               `json:"cpu_hot_add"`
	MemHotAdd      bool               `json:"mem_hot_add"`
	BootTime       *time.Time         `json:"boot_time,omitempty"`
	VMPath         string             `json:"vm_path"`
	ResourcePool   string             `json:"resource_pool"`
	Datastores     []string           `json:"datastores"`
	Disks          []VSphereDisk      `json:"disks"`
	NICs           []VSphereNIC       `json:"nics"`
	GuestDisks     []VSphereGuestDisk `json:"guest_disks"`
	CDROMs         []string           `json:"cdroms"`
	Snapshots      []VSphereSnapshot  `json:"snapshots"`
	Alarms         []string           `json:"alarms"`
	Question       string             `json:"question" doc:"A question the machine is waiting on; answer it in the vSphere Client"`
	Consolidate    bool               `json:"consolidate" doc:"Its disks need consolidating"`
	WebURL         string             `json:"web_url" doc:"The machine in the vSphere Client (sign in there with your own account)"`
}

func (h *pveHandler) vsDetail(ctx context.Context, c sqlc.PveCluster, cl *vsphere.Client, id int) (VSphereVM, error) {
	d, err := cl.VMDetail(ctx, id)
	if err != nil {
		if vsphere.IsMissing(err) {
			return VSphereVM{}, huma.Error404NotFound(fmt.Sprintf("Machine vm-%d not found", id))
		}
		return VSphereVM{}, vsError(err)
	}
	guests := []PVEGuest{vsGuest(c, d.VM)}
	h.addLinks(ctx, guests)
	out := VSphereVM{
		PVEGuest: guests[0], HostID: d.HostID, Health: d.Health, Notes: d.Notes,
		UUID: d.UUID, InstanceUUID: d.InstanceUUID, GuestID: d.GuestID, HostName: d.HostName,
		ToolsVersion: d.ToolsVersion, ToolsStatus: d.ToolsStatus, Firmware: d.Firmware, HWVersion: d.HWVersion,
		CoresPerSocket: d.CoresPerSocket, CPUHotAdd: d.CPUHotAdd, MemHotAdd: d.MemHotAdd, BootTime: d.BootTime,
		VMPath: d.VMPath, ResourcePool: d.ResourcePool, Datastores: nonNil(d.Datastores),
		CDROMs: nonNil(d.CDROMs), Alarms: nonNil(d.Alarms), Question: d.Question, Consolidate: d.Consolidate,
		Disks: []VSphereDisk{}, NICs: []VSphereNIC{}, GuestDisks: []VSphereGuestDisk{}, Snapshots: []VSphereSnapshot{},
	}
	for _, x := range d.Disks {
		out.Disks = append(out.Disks, VSphereDisk(x))
	}
	for _, x := range d.NICs {
		out.NICs = append(out.NICs, VSphereNIC{Label: x.Label, Network: x.Network, MAC: x.MAC, Type: x.Type, Connected: x.Connected, IPs: nonNil(x.IPs)})
	}
	for _, x := range d.GuestDisks {
		out.GuestDisks = append(out.GuestDisks, VSphereGuestDisk(x))
	}
	for _, x := range d.Snapshots {
		out.Snapshots = append(out.Snapshots, VSphereSnapshot(x))
	}
	if d.ServerGUID != "" {
		out.WebURL = fmt.Sprintf("%s/ui/app/vm;nav=v/urn:vmomi:VirtualMachine:vm-%d:%s/summary", c.Url, id, d.ServerGUID)
	} else {
		out.WebURL = fmt.Sprintf("%s/ui/#/host/vms/%d", c.Url, id)
	}
	return out, nil
}

// vsName is a machine's name from the last inventory, for job titles.
func (h *pveHandler) vsName(ctx context.Context, c sqlc.PveCluster, id int) string {
	if inv, err := h.vsInventory(ctx, c, time.Minute); err == nil {
		for _, v := range inv.VMs {
			if v.ID == id {
				return v.Name
			}
		}
	}
	return fmt.Sprintf("vm-%d", id)
}

// vsTaskParams is the vsphere-task job: the request starts the work in
// vSphere (so a refusal shows at once), the job follows it to the end.
type vsTaskParams struct {
	Cluster string `json:"cluster"`
	VMID    int    `json:"vmid"`
	Task    string `json:"task,omitempty"`
	// Wait: "off" = the guest was asked to shut down: wait until it's off.
	Wait string `json:"wait,omitempty"`
	Note string `json:"note,omitempty"`
}

func (h *pveHandler) vsFollow(ctx context.Context, c sqlc.PveCluster, id int, title string, p vsTaskParams) (*JobOutput, error) {
	p.Cluster, p.VMID = c.ID.String(), id
	return submit(ctx, h.runner, jobs.Spec{
		Kind: "vsphere-task", Title: title, Params: p, Refs: []uuid.UUID{c.ID},
		Target: JobPlace{ClusterID: c.ID.String(), VMID: id, Name: h.vsName(ctx, c, id)}, Quick: true,
	})
}

func (h *pveHandler) runVSphereTask(ctx context.Context, t *jobs.Task) (any, error) {
	var p vsTaskParams
	if err := t.Decode(&p); err != nil {
		return nil, err
	}
	id, err := uuid.Parse(p.Cluster)
	if err != nil {
		return nil, err
	}
	c, err := h.q.GetPVECluster(ctx, id)
	if err != nil {
		return nil, errors.New("The connection was removed from Morche.")
	}
	cl, err := h.vsSaved(c)
	if err != nil {
		return nil, err
	}
	defer vsInventories.Delete(c.ID) // the lists show the change at once
	if p.Note != "" {
		t.Logf("%s", p.Note)
	}
	if p.Task != "" {
		t.Update(func(pr *jobs.Progress) { pr.Phase = "Working"; pr.ItemsTotal = 100 })
		err := cl.Wait(ctx, vsphere.Task{Ref: p.Task}, func(pct int) {
			t.Update(func(pr *jobs.Progress) { pr.Items = pct })
		})
		if ctx.Err() != nil {
			sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = cl.CancelTask(sctx, vsphere.Task{Ref: p.Task})
			return nil, ctx.Err()
		}
		if err != nil {
			_, msg := pveStatus(err)
			return nil, errors.New(cmpOr(msg, err.Error()))
		}
		t.Logf("Done.")
	}
	if p.Wait == "off" {
		t.Update(func(pr *jobs.Progress) { pr.Phase = "Waiting for the guest to shut down" })
		tk := time.NewTicker(3 * time.Second)
		defer tk.Stop()
		deadline := time.Now().Add(10 * time.Minute)
		for {
			state, err := cl.PowerState(ctx, p.VMID)
			if err == nil && state == "stopped" {
				t.Logf("The machine is off.")
				break
			}
			if time.Now().After(deadline) {
				return nil, errors.New("The guest didn't shut down within 10 minutes. Try again, or power it off.")
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-tk.C:
			}
		}
	}
	return map[string]any{"vmid": p.VMID}, nil
}

type VSphereVMOutput struct {
	Body VSphereVM
}

type VSphereEvent struct {
	ID       int32     `json:"id"`
	Time     time.Time `json:"time"`
	Type     string    `json:"type"`
	Message  string    `json:"message"`
	User     string    `json:"user"`
	Severity string    `json:"severity" enum:"info,warning,error"`
}

func registerVSphere(api huma.API, h *pveHandler) {
	tags := []string{"Virtual machines"}
	h.runner.Handle("vsphere-task", h.runVSphereTask)

	huma.Register(api, huma.Operation{
		OperationID: "get-vsphere-vm", Method: http.MethodGet, Path: "/pve-clusters/{id}/vsphere/vms/{vmid}",
		Summary: "A vSphere machine with its hardware, guest and snapshots", Tags: tags,
	}, func(ctx context.Context, in *struct{ VSphereVMPath }) (*VSphereVMOutput, error) {
		c, cl, err := h.withVSphere(ctx, in.ID)
		if err != nil {
			return nil, err
		}
		d, err := h.vsDetail(ctx, c, cl, in.VMID)
		if err != nil {
			return nil, err
		}
		return &VSphereVMOutput{Body: d}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "power-vsphere-vm", Method: http.MethodPost, Path: "/pve-clusters/{id}/vsphere/vms/{vmid}/power",
		Summary:     "Start, power off, shut down, restart, reset or suspend a vSphere machine",
		Description: "shutdown and reboot ask the guest through VMware Tools; stop and reset act at once, like pulling the plug.",
		Tags:        tags,
	}, func(ctx context.Context, in *struct {
		VSphereVMPath
		Body struct {
			Action string `json:"action" enum:"start,stop,shutdown,reboot,reset,suspend"`
		}
	}) (*JobOutput, error) {
		c, cl, err := h.withVSphere(ctx, in.ID)
		if err != nil {
			return nil, err
		}
		a := in.Body.Action
		task, err := cl.Power(ctx, in.VMID, a)
		if err != nil {
			return nil, vsError(err)
		}
		if a != "reboot" {
			markPVEPower(c.ID, in.VMID)
		}
		p := vsTaskParams{Task: task.Ref}
		switch a {
		case "shutdown":
			p.Wait, p.Note = "off", "Asked the guest to shut down (VMware Tools)."
		case "reboot":
			p.Note = "Asked the guest to restart (VMware Tools)."
		}
		label := map[string]string{"start": "Start", "stop": "Power off", "shutdown": "Shut down", "reboot": "Restart", "reset": "Reset", "suspend": "Suspend"}[a]
		return h.vsFollow(ctx, c, in.VMID, label+" "+h.vsName(ctx, c, in.VMID), p)
	})

	huma.Register(api, huma.Operation{
		OperationID: "create-vsphere-snapshot", Method: http.MethodPost, Path: "/pve-clusters/{id}/vsphere/vms/{vmid}/snapshots",
		Summary: "Take a snapshot of a vSphere machine", Tags: tags,
	}, func(ctx context.Context, in *struct {
		VSphereVMPath
		Body struct {
			Name        string `json:"name" minLength:"1" maxLength:"80"`
			Description string `json:"description,omitempty" maxLength:"500"`
			Memory      bool   `json:"memory,omitempty" doc:"Keep the running memory, so going back resumes it as it was"`
			Quiesce     bool   `json:"quiesce,omitempty" doc:"Ask VMware Tools to settle the guest's file systems first"`
		}
	}) (*JobOutput, error) {
		c, cl, err := h.withVSphere(ctx, in.ID)
		if err != nil {
			return nil, err
		}
		b := in.Body
		name := strings.TrimSpace(b.Name)
		if name == "" {
			return nil, fieldError("body.name", "Give the snapshot a name", b.Name)
		}
		task, err := cl.CreateSnapshot(ctx, in.VMID, name, strings.TrimSpace(b.Description), b.Memory, b.Quiesce && !b.Memory)
		if err != nil {
			return nil, vsError(err)
		}
		return h.vsFollow(ctx, c, in.VMID, "Snapshot "+h.vsName(ctx, c, in.VMID)+": "+name, vsTaskParams{Task: task.Ref})
	})

	huma.Register(api, huma.Operation{
		OperationID: "revert-vsphere-snapshot", Method: http.MethodPost, Path: "/pve-clusters/{id}/vsphere/vms/{vmid}/snapshots/{snapshot}/revert",
		Summary:     "Go back to a snapshot",
		Description: "Everything since the snapshot is lost unless another snapshot keeps it. The machine takes the power state the snapshot has.",
		Tags:        tags,
	}, func(ctx context.Context, in *struct {
		VSphereSnapshotPath
		Body struct {
			StayOff bool `json:"stay_off,omitempty" doc:"Don't start the machine even when the snapshot was taken running"`
		}
	}) (*JobOutput, error) {
		c, cl, err := h.withVSphere(ctx, in.ID)
		if err != nil {
			return nil, err
		}
		task, err := cl.RevertSnapshot(ctx, in.Snapshot, in.Body.StayOff)
		if err != nil {
			return nil, vsError(err)
		}
		markPVEPower(c.ID, in.VMID)
		return h.vsFollow(ctx, c, in.VMID, "Go back to a snapshot of "+h.vsName(ctx, c, in.VMID), vsTaskParams{Task: task.Ref})
	})

	huma.Register(api, huma.Operation{
		OperationID: "delete-vsphere-snapshot", Method: http.MethodDelete, Path: "/pve-clusters/{id}/vsphere/vms/{vmid}/snapshots/{snapshot}",
		Summary:     "Delete a snapshot",
		Description: "Its changes merge into what came after it; the machine itself doesn't change. children = delete the snapshots under it too.",
		Tags:        tags,
	}, func(ctx context.Context, in *struct {
		VSphereSnapshotPath
		Children bool `query:"children"`
	}) (*JobOutput, error) {
		c, cl, err := h.withVSphere(ctx, in.ID)
		if err != nil {
			return nil, err
		}
		task, err := cl.RemoveSnapshot(ctx, in.Snapshot, in.Children)
		if err != nil {
			return nil, vsError(err)
		}
		return h.vsFollow(ctx, c, in.VMID, "Delete a snapshot of "+h.vsName(ctx, c, in.VMID), vsTaskParams{Task: task.Ref})
	})

	huma.Register(api, huma.Operation{
		OperationID: "delete-all-vsphere-snapshots", Method: http.MethodDelete, Path: "/pve-clusters/{id}/vsphere/vms/{vmid}/snapshots",
		Summary: "Delete every snapshot of a machine", Tags: tags,
	}, func(ctx context.Context, in *struct{ VSphereVMPath }) (*JobOutput, error) {
		c, cl, err := h.withVSphere(ctx, in.ID)
		if err != nil {
			return nil, err
		}
		task, err := cl.RemoveAllSnapshots(ctx, in.VMID)
		if err != nil {
			return nil, vsError(err)
		}
		return h.vsFollow(ctx, c, in.VMID, "Delete every snapshot of "+h.vsName(ctx, c, in.VMID), vsTaskParams{Task: task.Ref})
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-vsphere-vm-performance", Method: http.MethodGet, Path: "/pve-clusters/{id}/vsphere/vms/{vmid}/performance",
		Summary:     "A vSphere machine's usage over time",
		Description: "The same points as a Proxmox machine's RRD. hour = vCenter's real-time samples (20 s, running machines only); the longer ranges are what vCenter keeps at its statistics level.",
		Tags:        tags,
	}, func(ctx context.Context, in *struct {
		VSphereVMPath
		Range string `query:"range" enum:"hour,day,week,month,year" default:"hour"`
	}) (*PVERRDOutput, error) {
		_, cl, err := h.withVSphere(ctx, in.ID)
		if err != nil {
			return nil, err
		}
		pts, err := cl.Performance(ctx, in.VMID, in.Range)
		if err != nil {
			return nil, vsError(err)
		}
		out := &PVERRDOutput{}
		out.Body.Points = make([]map[string]float64, 0, len(pts))
		for _, p := range pts {
			out.Body.Points = append(out.Body.Points, map[string]float64(p))
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-vsphere-vm-events", Method: http.MethodGet, Path: "/pve-clusters/{id}/vsphere/vms/{vmid}/events",
		Summary: "What vSphere logged about a machine", Description: "Newest first.", Tags: tags,
	}, func(ctx context.Context, in *struct {
		VSphereVMPath
		Limit int `query:"limit" minimum:"1" maximum:"500" default:"100"`
	}) (*struct {
		Body struct {
			Items []VSphereEvent `json:"items"`
		}
	}, error) {
		_, cl, err := h.withVSphere(ctx, in.ID)
		if err != nil {
			return nil, err
		}
		evs, err := cl.Events(ctx, in.VMID, in.Limit)
		if err != nil {
			return nil, vsError(err)
		}
		out := &struct {
			Body struct {
				Items []VSphereEvent `json:"items"`
			}
		}{}
		out.Body.Items = make([]VSphereEvent, 0, len(evs))
		for _, e := range evs {
			out.Body.Items = append(out.Body.Items, VSphereEvent(e))
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "link-vsphere-vm", Method: http.MethodPut, Path: "/pve-clusters/{id}/vsphere/vms/{vmid}/link",
		Summary:     "Say which Morche server a vSphere machine is",
		Description: "The server's page then shows the machine, its host and power. A server is linked to one machine at most.",
		Tags:        tags,
	}, func(ctx context.Context, in *struct {
		VSphereVMPath
		Body struct {
			ServerID string `json:"server_id" format:"uuid"`
		}
	}) (*VSphereVMOutput, error) {
		c, cl, err := h.withVSphere(ctx, in.ID)
		if err != nil {
			return nil, err
		}
		if _, err := cl.PowerState(ctx, in.VMID); err != nil {
			if vsphere.IsMissing(err) {
				return nil, huma.Error404NotFound(fmt.Sprintf("Machine vm-%d not found", in.VMID))
			}
			return nil, vsError(err)
		}
		sid, err := uuid.Parse(in.Body.ServerID)
		if err != nil {
			return nil, fieldError("body.server_id", "Pick a server", in.Body.ServerID)
		}
		p := principalOf(ctx)
		lvl, err := h.authz.serverLevel(ctx, p.Access, sid)
		if err != nil {
			return nil, internalError(err)
		}
		if lvl == auth.None {
			return nil, fieldError("body.server_id", "Server not found", in.Body.ServerID)
		}
		if lvl < auth.Engineer {
			return nil, huma.Error403Forbidden("You need Engineer access to the server to link it.")
		}
		if err := h.link(ctx, c.ID, in.VMID, sid); err != nil {
			return nil, internalError(err)
		}
		d, err := h.vsDetail(ctx, c, cl, in.VMID)
		if err != nil {
			return nil, err
		}
		return &VSphereVMOutput{Body: d}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "unlink-vsphere-vm", Method: http.MethodDelete, Path: "/pve-clusters/{id}/vsphere/vms/{vmid}/link",
		Summary: "Forget which server a vSphere machine is", Tags: tags, DefaultStatus: http.StatusNoContent,
	}, func(ctx context.Context, in *struct{ VSphereVMPath }) (*struct{}, error) {
		if err := h.q.DeletePVELink(ctx, sqlc.DeletePVELinkParams{ClusterID: uuid.MustParse(in.ID), Vmid: int32(in.VMID)}); err != nil {
			return nil, internalError(err)
		}
		return nil, nil
	})
}
