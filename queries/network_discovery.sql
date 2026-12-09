-- ---- Network discovery ----

-- name: ListNetworkScans :many
SELECT n.*, coalesce(s.name, '')::text AS server_name, coalesce(s.status, '')::text AS server_status
FROM network_scans n LEFT JOIN servers s ON s.id = n.server_id AND s.workspace_id = n.workspace_id
WHERE n.workspace_id = @workspace_id ORDER BY n.created_at;

-- name: GetNetworkScan :one
SELECT * FROM network_scans WHERE workspace_id = @workspace_id AND id = @id;

-- name: CreateNetworkScan :one
INSERT INTO network_scans (workspace_id, name, enabled, server_id, cidrs, intensity, fingerprint, broadcast, snmp)
VALUES (@workspace_id, @name, @enabled, @server_id, @cidrs, @intensity, @fingerprint, @broadcast, @snmp)
RETURNING id;

-- name: UpdateNetworkScan :execrows
UPDATE network_scans SET name = @name, enabled = @enabled, server_id = @server_id, cidrs = @cidrs,
    intensity = @intensity, fingerprint = @fingerprint, broadcast = @broadcast, snmp = @snmp, updated_at = now()
WHERE workspace_id = @workspace_id AND id = @id;

-- name: DeleteNetworkScan :execrows
DELETE FROM network_scans WHERE workspace_id = @workspace_id AND id = @id;

-- name: SetNetworkScanResult :exec
UPDATE network_scans SET last_run_at = now(), last_ok = @ok, last_problem = @problem, last_found = @found WHERE id = @id;

-- name: ListSNMPCredentials :many
SELECT * FROM snmp_credentials WHERE workspace_id = @workspace_id ORDER BY position, created_at;

-- name: GetSNMPCredential :one
SELECT * FROM snmp_credentials WHERE workspace_id = @workspace_id AND id = @id;

-- name: CreateSNMPCredential :one
INSERT INTO snmp_credentials (workspace_id, name, version, community_enc, username, auth_proto, auth_pass_enc, priv_proto, priv_pass_enc, position)
VALUES (@workspace_id, @name, @version, @community_enc, @username, @auth_proto, @auth_pass_enc, @priv_proto, @priv_pass_enc,
    (SELECT coalesce(max(position) + 1, 0) FROM snmp_credentials WHERE workspace_id = @workspace_id))
RETURNING id;

-- name: UpdateSNMPCredential :execrows
UPDATE snmp_credentials SET name = @name, version = @version, community_enc = @community_enc, username = @username,
    auth_proto = @auth_proto, auth_pass_enc = @auth_pass_enc, priv_proto = @priv_proto, priv_pass_enc = @priv_pass_enc,
    updated_at = now()
WHERE workspace_id = @workspace_id AND id = @id;

-- name: DeleteSNMPCredential :execrows
DELETE FROM snmp_credentials WHERE workspace_id = @workspace_id AND id = @id;

-- name: SetSNMPCredentialUse :exec
UPDATE snmp_credentials SET last_used_at = now(), last_answered = @answered WHERE id = @id;

-- name: ListNetworkControllers :many
SELECT c.*, coalesce(s.name, '')::text AS via_server_name
FROM network_controllers c LEFT JOIN servers s ON s.id = c.via_server_id AND s.workspace_id = c.workspace_id
WHERE c.workspace_id = @workspace_id ORDER BY c.created_at;

-- name: GetNetworkController :one
SELECT * FROM network_controllers WHERE workspace_id = @workspace_id AND id = @id;

-- name: CreateNetworkController :one
INSERT INTO network_controllers (workspace_id, name, kind, url, username, password_enc, site, via_server_id, allow_internal, verify_tls, enabled)
VALUES (@workspace_id, @name, @kind, @url, @username, @password_enc, @site, sqlc.narg('via_server_id'), @allow_internal, @verify_tls, @enabled)
RETURNING id;

-- name: UpdateNetworkController :execrows
UPDATE network_controllers SET name = @name, kind = @kind, url = @url, username = @username, password_enc = @password_enc,
    site = @site, via_server_id = sqlc.narg('via_server_id'), allow_internal = @allow_internal, verify_tls = @verify_tls,
    enabled = @enabled, updated_at = now()
WHERE workspace_id = @workspace_id AND id = @id;

-- name: DeleteNetworkController :execrows
DELETE FROM network_controllers WHERE workspace_id = @workspace_id AND id = @id;

-- name: SetNetworkControllerResult :exec
UPDATE network_controllers SET last_run_at = now(), last_ok = @ok, last_problem = @problem, last_summary = @summary WHERE id = @id;

-- name: AcceptManagedDiscoveries :exec
-- Findings that are Morche's own servers: done, but still present (the
-- network map draws them).
UPDATE asset_discoveries SET state = 'accepted', handled_by = 'Morche', handled_at = now(), rule_id = NULL
WHERE workspace_id = @workspace_id AND key = ANY (@keys::text[]) AND state = 'new';

-- name: SetNetworkAlerts :exec
INSERT INTO asset_settings (workspace_id, device_alerts, device_alert_channel_ids)
VALUES (@workspace_id, @device_alerts, @channel_ids)
ON CONFLICT (workspace_id) DO UPDATE SET device_alerts = EXCLUDED.device_alerts,
    device_alert_channel_ids = EXCLUDED.device_alert_channel_ids, updated_at = now();

-- name: BaselineNetworkDevices :exec
INSERT INTO asset_settings (workspace_id, devices_baselined) VALUES (@workspace_id, true)
ON CONFLICT (workspace_id) DO UPDATE SET devices_baselined = true;
