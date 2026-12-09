package api

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/morche/backend/internal/database/sqlc"
	"github.com/morche/backend/internal/events"
	"github.com/morche/backend/internal/jobs"
	"github.com/morche/backend/internal/notify"
)

// Telling about devices that show up on the network for the first time:
// event network.device_new for each one (automations, webhooks), and a
// message to the workspace's channels. The first network read of a
// workspace is what's normal (nothing is told); a device a rule ignored or
// one of Morche's servers isn't new to anyone; many at once are one message.

// NetworkAlerts says what's told about new devices.
type NetworkAlerts struct {
	Mode       string   `json:"mode" enum:"off,unknown,all" doc:"all = every new device; unknown = only ones Morche can't identify (no type, or a randomised MAC); off = only the event"`
	ChannelIDs []string `json:"channel_ids" maxItems:"20" doc:"Where messages go; empty = the workspace's default channels"`
	Baselined  bool     `json:"baselined" readOnly:"true" doc:"The first read is done: from now on new devices are told"`
}

func networkAlertsOf(s sqlc.AssetSetting) NetworkAlerts {
	out := NetworkAlerts{Mode: cmpOr(s.DeviceAlerts, "all"), ChannelIDs: []string{}, Baselined: s.DevicesBaselined}
	for _, c := range s.DeviceAlertChannelIds {
		out.ChannelIDs = append(out.ChannelIDs, c.String())
	}
	return out
}

// unidentified: Morche can't say what it is.
func unidentified(data map[string]any) bool {
	t, _ := data["type"].(string)
	private, _ := data["private_mac"].(bool)
	return t == "" || t == "unknown" || private
}

func (h *assetHandler) announceDevices(ctx context.Context, t *jobs.Task, ws uuid.UUID, s sqlc.AssetSetting, fresh []uuid.UUID) {
	if !s.DevicesBaselined {
		if err := h.q.BaselineNetworkDevices(ctx, ws); err != nil {
			slog.Warn("assets: baseline devices", "error", err)
		}
		if len(fresh) > 0 {
			t.Logf("First network read: %d devices taken as what's normal, none told", len(fresh))
		}
		return
	}
	if len(fresh) == 0 {
		return
	}
	rows, err := h.q.ListAssetDiscoveries(ctx, ws)
	if err != nil {
		return
	}
	want := map[uuid.UUID]bool{}
	for _, id := range fresh {
		want[id] = true
	}
	var news []AssetDiscovery
	for _, r := range rows {
		// Accepted = one of Morche's servers; ignored = a rule said so.
		if want[r.ID] && r.State == "new" && !r.Gone {
			news = append(news, toAssetDiscovery(r))
		}
	}
	if len(news) == 0 {
		return
	}
	base := ""
	if h.up != nil && h.up.panelURL != "" {
		base = h.up.panelURL
	}
	for _, d := range news {
		e := deviceEvent(d, ws, base)
		h.authz.publish(e)
	}
	t.Logf("%d new devices on the network", len(news))

	mode := cmpOr(s.DeviceAlerts, "all")
	if mode == "off" || h.up == nil {
		return
	}
	var tell []AssetDiscovery
	for _, d := range news {
		if mode == "all" || unidentified(d.Data) {
			tell = append(tell, d)
		}
	}
	if len(tell) == 0 {
		return
	}
	msg := deviceMessage(tell, base)
	chans, err := h.q.AssetReminderChannels(ctx, sqlc.AssetReminderChannelsParams{WorkspaceID: ws, Ids: s.DeviceAlertChannelIds})
	if err != nil || len(chans) == 0 {
		t.Logf("No notification channel to tell about the new devices")
		return
	}
	for _, c := range chans {
		go func(c sqlc.NotificationChannel) {
			ch, err := h.up.sendable(c)
			if err == nil {
				sctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				err = notify.Send(sctx, ch, msg)
				cancel()
			}
			h.up.recordSend(context.Background(), c.ID, nil, msg.Title, err)
		}(c)
	}
}

func deviceFacts(d AssetDiscovery) (ip, mac, vendor, typeLabel, attached string) {
	s := func(k string) string { v, _ := d.Data[k].(string); return v }
	if ips, ok := d.Data["ips"].([]any); ok && len(ips) > 0 {
		ip, _ = ips[0].(string)
	}
	return ip, s("mac"), s("vendor"), cmpOr(s("type_label"), "Device"), s("attached_text")
}

func discoveryLink(base string, d AssetDiscovery) string {
	if base == "" {
		return ""
	}
	q := url.Values{"kind": {"network_device"}, "q": {d.Title}}
	return base + "/assets/discovery?" + q.Encode()
}

func deviceEvent(d AssetDiscovery, ws uuid.UUID, base string) events.Event {
	ip, mac, vendor, typeLabel, attached := deviceFacts(d)
	name := cmpOr(ip, d.Title)
	text := []string{typeLabel}
	if vendor != "" {
		text = append(text, vendor)
	}
	if attached != "" {
		text = append(text, "on "+attached)
	}
	ips := []string{}
	if l, ok := d.Data["ips"].([]any); ok {
		for _, x := range l {
			if v, ok := x.(string); ok {
				ips = append(ips, v)
			}
		}
	}
	t, _ := d.Data["type"].(string)
	return events.Event{
		Type: events.NetworkDeviceNew, WorkspaceID: ws, Severity: events.Warning,
		Title: "New device on the network: " + name, Text: strings.Join(text, " · "), URL: discoveryLink(base, d),
		Subject: events.Subject{Kind: events.SubjectDevice, ID: d.Key, Name: d.Title},
		Data: map[string]any{"finding_id": d.ID, "ips": ips, "mac": mac, "vendor": vendor, "type": t,
			"type_label": typeLabel, "attached": attached, "known": !unidentified(d.Data)},
	}
}

// deviceMessage is one device's message, or one summary for several found
// in the same read.
func deviceMessage(list []AssetDiscovery, base string) notify.Message {
	msg := notify.Message{Event: notify.EventSecurity, At: time.Now()}
	{
		if len(list) == 1 {
			d := list[0]
			ip, mac, vendor, typeLabel, attached := deviceFacts(d)
			msg.Title = "New device on the network: " + cmpOr(ip, d.Title)
			msg.Text = "Asset discovery saw it for the first time. If nobody knows it, find it by its switch port or MAC."
			msg.URL = discoveryLink(base, d)
			for _, f := range [][2]string{{"Name", d.Title}, {"Type", typeLabel}, {"Maker", vendor}, {"MAC", mac}, {"Plugged into", attached}} {
				if f[1] != "" && !(f[0] == "Name" && f[1] == ip) {
					msg.Fields = append(msg.Fields, notify.Field{Name: f[0], Value: f[1]})
				}
			}
			msg.Data = map[string]any{"finding_id": d.ID, "ip": ip, "mac": mac}
			return msg
		}
	}
	msg.Title = fmt.Sprintf("%d new devices on the network", len(list))
	var lines []string
	for i, d := range list {
		if i == 10 {
			lines = append(lines, fmt.Sprintf("…and %d more", len(list)-10))
			break
		}
		ip, _, vendor, typeLabel, _ := deviceFacts(d)
		line := cmpOr(ip, d.Title) + " · " + typeLabel
		if vendor != "" {
			line += " · " + vendor
		}
		if d.Title != ip {
			line = d.Title + " (" + line + ")"
		}
		lines = append(lines, line)
	}
	msg.Text = strings.Join(lines, "\n")
	if base != "" {
		msg.URL = base + "/assets/discovery?kind=network_device"
	}
	return msg
}

func registerNetworkAlerts(api huma.API, h *assetHandler) {
	huma.Register(api, huma.Operation{
		OperationID: "set-network-alerts", Method: http.MethodPut, Path: "/workspaces/{id}/network-alerts",
		Summary: "Choose what's told about new devices on the network", Tags: []string{"Assets"},
		Description: "Each new device is also the event network.device_new, whatever this says (automations and webhooks).",
	}, func(ctx context.Context, in *struct {
		WorkspacePath
		Body NetworkAlerts
	}) (*struct{ Body NetworkDiscoverySetup }, error) {
		ws := uuid.MustParse(in.ID)
		chans := []uuid.UUID{}
		if len(in.Body.ChannelIDs) > 0 {
			ids := []uuid.UUID{}
			for _, s := range in.Body.ChannelIDs {
				id, err := uuid.Parse(s)
				if err != nil {
					return nil, fieldError("body.channel_ids", "Pick channels from the list", s)
				}
				ids = append(ids, id)
			}
			found, err := h.q.AssetReminderChannels(ctx, sqlc.AssetReminderChannelsParams{WorkspaceID: ws, Ids: ids})
			if err != nil {
				return nil, internalError(err)
			}
			for _, c := range found {
				chans = append(chans, c.ID)
			}
		}
		if err := h.q.SetNetworkAlerts(ctx, sqlc.SetNetworkAlertsParams{WorkspaceID: ws, DeviceAlerts: in.Body.Mode, ChannelIds: chans}); err != nil {
			return nil, internalError(err)
		}
		s, err := h.setup(ctx, ws)
		if err != nil {
			return nil, internalError(err)
		}
		return &struct{ Body NetworkDiscoverySetup }{s}, nil
	})
}
