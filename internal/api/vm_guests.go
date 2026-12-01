package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/morche/backend/internal/database/sqlc"
)

// The asset inventory lists every machine of every connected platform, so
// each can have an owner. Machines are read live everywhere else; vm_guests
// is the copy the inventory's view reads, refreshed by the platform monitor.

const guestSyncEvery = 2 * time.Minute

var guestSynced sync.Map // cluster id → time of the last write

type vmGuestRow struct {
	VMID    int      `json:"vmid"`
	Kind    string   `json:"kind"`
	Name    string   `json:"name"`
	Status  string   `json:"status"`
	Node    string   `json:"node"`
	Folder  string   `json:"folder"`
	OS      string   `json:"os"`
	IPs     []string `json:"ips"`
	Tags    []string `json:"tags"`
	CPUs    float64  `json:"cpus"`
	MaxMem  int64    `json:"maxmem"`
	MaxDisk int64    `json:"maxdisk"`
}

// guestRows reads a platform's machines (templates left out). Proxmox's come
// from one cluster call, with the addresses the lists already looked up.
func (h *pveHandler) guestRows(ctx context.Context, c sqlc.PveCluster) ([]vmGuestRow, error) {
	var guests []PVEGuest
	if c.Kind == kindVSphere {
		gs, err := h.vsGuests(ctx, c)
		if err != nil {
			return nil, err
		}
		guests = gs
	} else {
		cl, err := h.savedClient(c)
		if err != nil {
			return nil, err
		}
		res, err := cl.Resources(ctx, "vm")
		if err != nil {
			return nil, err
		}
		for _, r := range res {
			if r.Type != "qemu" && r.Type != "lxc" {
				continue
			}
			g := toPVEGuest(c, r)
			if v, ok := pveIPCache.Load(fmt.Sprintf("%s/%d", c.ID, g.VMID)); ok {
				g.IPs = v.(pveIPs).ips
			}
			guests = append(guests, g)
		}
	}
	out := make([]vmGuestRow, 0, len(guests))
	for _, g := range guests {
		if g.Template {
			continue
		}
		// The folder (vSphere) or pool (Proxmox) counts as a tag, so an
		// owner rule can take in a whole folder.
		tags := slices.Clone(g.Tags)
		if g.Pool != "" && !slices.Contains(tags, g.Pool) {
			tags = append(tags, g.Pool)
		}
		out = append(out, vmGuestRow{
			VMID: g.VMID, Kind: g.Kind, Name: guestName2(g), Status: g.Status, Node: g.Node,
			Folder: g.Pool, OS: g.OS, IPs: nonNil(g.IPs), Tags: nonNil(tags),
			CPUs: g.CPUs, MaxMem: g.MaxMem, MaxDisk: g.MaxDisk,
		})
	}
	return out, nil
}

func guestName2(g PVEGuest) string {
	if g.Name != "" {
		return truncate(g.Name, 200)
	}
	return fmt.Sprintf("Machine %d", g.VMID)
}

// syncGuests writes a platform's machines when the last write is old enough
// (force = now). A platform that doesn't answer keeps its last list.
func (h *pveHandler) syncGuests(ctx context.Context, c sqlc.PveCluster, force bool) {
	if v, ok := guestSynced.Load(c.ID); ok && !force && time.Since(v.(time.Time)) < guestSyncEvery {
		return
	}
	rows, err := h.guestRows(ctx, c)
	if err != nil {
		return
	}
	raw, err := json.Marshal(rows)
	if err != nil {
		return
	}
	if err := h.q.UpsertVMGuests(ctx, sqlc.UpsertVMGuestsParams{ClusterID: c.ID, Rows: raw}); err != nil {
		slog.Warn("vm guests: write", "cluster", c.ID, "error", err)
		return
	}
	ids := make([]int32, 0, len(rows))
	for _, r := range rows {
		ids = append(ids, int32(r.VMID))
	}
	if err := h.q.DeleteVMGuestsExcept(ctx, sqlc.DeleteVMGuestsExceptParams{ClusterID: c.ID, Vmids: ids}); err != nil {
		slog.Warn("vm guests: prune", "cluster", c.ID, "error", err)
		return
	}
	guestSynced.Store(c.ID, time.Now())
}
