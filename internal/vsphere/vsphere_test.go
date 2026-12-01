package vsphere

import (
	"context"
	"crypto/tls"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/vmware/govmomi/session"
	"github.com/vmware/govmomi/simulator"
	"github.com/vmware/govmomi/vim25"
)

// sim starts vcsim (VMware's own simulator) and a client logged in to it.
func sim(t *testing.T) *Client {
	t.Helper()
	m := simulator.VPX()
	m.Host = 2
	if err := m.Create(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Remove)
	m.Service.Listen = &url.URL{User: url.UserPassword("morche@vsphere.local", "secret")}
	s := m.Service.NewServer()
	t.Cleanup(s.Close)
	pw, _ := s.URL.User.Password()
	d := &net.Dialer{}
	c := New(Config{
		URL: s.URL.Scheme + "://" + s.URL.Host, Username: s.URL.User.Username(), Password: pw,
		TLS: &tls.Config{InsecureSkipVerify: true}, Dial: d.DialContext, //nolint:gosec // the simulator's own certificate
	})
	t.Cleanup(c.Close)
	return c
}

func TestInventory(t *testing.T) {
	c := sim(t)
	ctx := context.Background()
	inv, err := c.Inventory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.VMs) == 0 || len(inv.Hosts) == 0 || len(inv.Datastores) == 0 {
		t.Fatalf("empty inventory: %+v", inv.Info)
	}
	if inv.Info.Standalone || inv.Info.Version == "" || inv.Info.Nodes != len(inv.Hosts) {
		t.Fatalf("info: %+v", inv.Info)
	}
	for _, v := range inv.VMs {
		if v.ID == 0 || v.Host == "" {
			t.Fatalf("vm without id or host: %+v", v)
		}
	}
}

func TestBadLogin(t *testing.T) {
	c := sim(t)
	bad := New(Config{URL: c.cfg.URL, Username: "nobody", Password: "wrong", TLS: c.cfg.TLS, Dial: c.cfg.Dial})
	_, err := bad.Check(context.Background())
	if st, _ := Classify(err); st != "auth_failed" {
		t.Fatalf("got %q (%v)", st, err)
	}
}

func TestPowerAndSnapshots(t *testing.T) {
	c := sim(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	inv, err := c.Inventory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	id := inv.VMs[0].ID

	task, err := c.Power(ctx, id, "stop")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Wait(ctx, task, nil); err != nil {
		t.Fatal(err)
	}
	if st, _ := c.PowerState(ctx, id); st != "stopped" {
		t.Fatalf("after stop: %s", st)
	}
	// Stopping it again is refused with vSphere's reason.
	if task, err = c.Power(ctx, id, "stop"); err == nil {
		err = c.Wait(ctx, task, nil)
	}
	if err == nil || !Owns(err) || err.Error() != "The machine is powered off" {
		t.Fatalf("second stop: %v", err)
	}
	task, err = c.Power(ctx, id, "start")
	if err != nil {
		t.Fatal(err)
	}
	var seen []int
	if err := c.Wait(ctx, task, func(p int) { seen = append(seen, p) }); err != nil {
		t.Fatal(err)
	}

	task, err = c.CreateSnapshot(ctx, id, "before update", "", false, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Wait(ctx, task, nil); err != nil {
		t.Fatal(err)
	}
	d, err := c.VMDetail(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Snapshots) != 1 || d.Snapshots[0].Name != "before update" || !d.Snapshots[0].Current {
		t.Fatalf("snapshots: %+v", d.Snapshots)
	}
	if len(d.Disks) == 0 || len(d.NICs) == 0 {
		t.Fatalf("devices: %+v %+v", d.Disks, d.NICs)
	}
	snap := d.Snapshots[0].ID
	if task, err = c.RevertSnapshot(ctx, snap, true); err != nil {
		t.Fatal(err)
	}
	if err := c.Wait(ctx, task, nil); err != nil {
		t.Fatal(err)
	}
	if task, err = c.RemoveSnapshot(ctx, snap, false); err != nil {
		t.Fatal(err)
	}
	if err := c.Wait(ctx, task, nil); err != nil {
		t.Fatal(err)
	}
	if d, _ = c.VMDetail(ctx, id); len(d.Snapshots) != 0 {
		t.Fatalf("left: %+v", d.Snapshots)
	}

	if _, err := c.VMDetail(ctx, 999999); !IsMissing(err) {
		t.Fatalf("missing machine: %v", err)
	}
	evs, err := c.Events(ctx, id, 20)
	if err != nil || len(evs) == 0 {
		t.Fatalf("events: %d %v", len(evs), err)
	}
}

func TestSessionComesBack(t *testing.T) {
	c := sim(t)
	ctx := context.Background()
	if _, err := c.Check(ctx); err != nil {
		t.Fatal(err)
	}
	// vSphere forgets the session (an idle timeout, a restart): the next
	// call logs in again by itself.
	c.mu.Lock()
	vc := c.vc
	c.mu.Unlock()
	if err := sessionManagerLogout(ctx, vc); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Check(ctx); err != nil {
		t.Fatalf("after logout: %v", err)
	}
}

func TestIDOf(t *testing.T) {
	for in, want := range map[string]int{"vm-123": 123, "snapshot-4": 4, "host-": 0, "group-v3": 0, "vm-12a": 0} {
		if got := IDOf(in); got != want {
			t.Errorf("IDOf(%q) = %d, want %d", in, got, want)
		}
	}
	if words("InvalidDatastorePath") != "Invalid datastore path" {
		t.Error("words")
	}
	if unescape("a%2fb") != "a/b" || unescape("100%") != "100%" {
		t.Error("unescape")
	}
}

func sessionManagerLogout(ctx context.Context, vc *vim25.Client) error {
	return session.NewManager(vc).Logout(ctx)
}
