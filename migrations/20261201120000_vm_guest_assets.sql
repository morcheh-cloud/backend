-- +goose Up
-- The machines of every connected Proxmox cluster and vCenter, as the
-- platform monitor last read them (templates left out). They are read live
-- everywhere else; this copy is what the asset inventory lists, so each
-- machine is an asset that can have an owner.
CREATE TABLE vm_guests (
    cluster_id uuid NOT NULL REFERENCES pve_clusters (id) ON DELETE CASCADE,
    vmid       integer NOT NULL,
    kind       text NOT NULL,
    name       text NOT NULL,
    status     text NOT NULL DEFAULT '',
    node       text NOT NULL DEFAULT '',
    folder     text NOT NULL DEFAULT '',
    os         text NOT NULL DEFAULT '',
    ips        text[] NOT NULL DEFAULT '{}',
    tags       text[] NOT NULL DEFAULT '{}',
    cpus       real NOT NULL DEFAULT 0,
    maxmem     bigint NOT NULL DEFAULT 0,
    maxdisk    bigint NOT NULL DEFAULT 0,
    seen_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (cluster_id, vmid)
);

DROP VIEW asset_source_links;
DROP VIEW asset_sources;

CREATE VIEW asset_sources AS
SELECT s.workspace_id, 'server'::text AS kind, s.id::text AS ref, s.name,
    jsonb_build_object(
        'status', s.status, 'host', s.host, 'hostname', s.hostname,
        'os_id', s.os_id, 'os_name', s.os_name, 'os_version', s.os_version,
        'arch', s.arch, 'kernel', s.kernel, 'tags', to_jsonb(s.tags),
        'monitors', (SELECT count(*) FROM monitors m WHERE m.server_id = s.id OR m.config->>'host' = s.host)
    ) AS facts
FROM servers s
UNION ALL
SELECT d.workspace_id, 'database', d.id::text, d.name,
    jsonb_build_object(
        'status', CASE WHEN d.paused THEN 'paused' ELSE d.status END,
        'engine', d.engine, 'version', d.version, 'host', d.host, 'port', d.port,
        'server_id', d.server_id, 'size_bytes', d.size_bytes, 'health', d.health,
        'backups', (SELECT count(*) FROM database_backup_plans p WHERE p.database_id = d.id AND p.enabled)
    )
FROM databases d
UNION ALL
SELECT st.workspace_id, 'storage', st.id::text, st.name,
    jsonb_build_object('status', st.status, 'protocol', st.protocol, 'provider', st.provider,
        'host', st.host, 'bucket', st.bucket)
FROM storages st
UNION ALL
SELECT n.workspace_id, 'dns_server', n.id::text, n.name,
    jsonb_build_object('status', n.status, 'url', n.url, 'version', n.version, 'zones', n.zone_count)
FROM dns_servers n
UNION ALL
SELECT s.workspace_id, 'proxy', p.id::text,
    s.name || CASE WHEN p.container <> '' THEN ' · ' || p.container ELSE '' END || ' (' || p.kind || ')',
    jsonb_build_object('status', p.status, 'proxy_kind', p.kind, 'version', p.version,
        'server_id', p.server_id, 'server_name', s.name, 'container', p.container)
FROM proxies p JOIN servers s ON s.id = p.server_id
UNION ALL
SELECT s.workspace_id, 'website', h.id::text,
    CASE WHEN h.config->>'type' = 'stream' THEN 'Port ' || coalesce(h.config->>'port', '?') || ' on ' || s.name
         ELSE coalesce(h.domains[1], 'Site on ' || s.name) END,
    jsonb_build_object('status', CASE WHEN h.enabled THEN 'on' ELSE 'off' END,
        'domains', to_jsonb(h.domains), 'site_type', h.config->>'type',
        'upstream', h.config->>'upstream', 'proxy_id', p.id, 'server_id', s.id, 'server_name', s.name,
        'monitors', (SELECT count(*) FROM monitors m WHERE EXISTS (
            SELECT 1 FROM unnest(h.domains) dm WHERE dm <> '' AND m.config->>'url' ILIKE '%://' || dm || '%')),
        'cert_expires_at', (SELECT min(m.cert_expires_at) FROM monitors m WHERE EXISTS (
            SELECT 1 FROM unnest(h.domains) dm WHERE dm <> '' AND m.config->>'url' ILIKE '%://' || dm || '%')))
FROM proxy_hosts h JOIN proxies p ON p.id = h.proxy_id JOIN servers s ON s.id = p.server_id
UNION ALL
SELECT c.workspace_id, 'vm_cluster', c.id::text, c.name,
    jsonb_build_object('status', c.status, 'url', c.url, 'version', c.version,
        'nodes', c.node_count, 'guests', c.guest_count, 'running', c.running_count)
FROM pve_clusters c
UNION ALL
SELECT a.workspace_id, 'cloud_account', a.id::text, a.name,
    jsonb_build_object('status', a.status, 'provider', a.provider, 'servers', a.server_count, 'running', a.running_count)
FROM cloud_accounts a
UNION ALL
SELECT ap.workspace_id, 'web_service', ap.id::text, ap.name,
    jsonb_build_object('address', ap.address, 'critical', ap.critical,
        'monitors', (SELECT count(*) FROM monitors m WHERE ap.address <> '' AND m.config->>'url' ILIKE '%' || regexp_replace(ap.address, '^[a-z]+://', '') || '%'))
FROM apps ap
UNION ALL
SELECT s.workspace_id, 'compose_project', ps.server_id::text || '/' || ps.project,
    coalesce(nullif(pm.title, ''), ps.project) || ' on ' || s.name,
    jsonb_build_object('status', CASE WHEN ps.total = 0 THEN 'off' WHEN ps.running = ps.total AND ps.unhealthy = 0 THEN 'on' ELSE 'warning' END,
        'project', ps.project, 'server_id', ps.server_id, 'server_name', s.name,
        'running', ps.running, 'total', ps.total)
FROM (SELECT DISTINCT ON (server_id, project) server_id, project, running, total, unhealthy
      FROM docker_project_stats WHERE at > now() - interval '2 days'
      ORDER BY server_id, project, at DESC) ps
JOIN servers s ON s.id = ps.server_id
LEFT JOIN docker_project_meta pm ON pm.server_id = ps.server_id AND pm.project = ps.project
UNION ALL
SELECT si.workspace_id, 'application', si.id::text, si.name || ' on ' || s.name,
    jsonb_build_object('status', si.status, 'version', si.version, 'latest', si.latest,
        'update_available', si.update_available, 'recipe', si.recipe_id,
        'server_id', si.server_id, 'server_name', s.name)
FROM software_installs si JOIN servers s ON s.id = si.server_id
-- Every machine on a connected Proxmox cluster or vCenter (vm_guests is kept
-- by the platform monitor).
UNION ALL
SELECT c.workspace_id, 'vm_guest', g.cluster_id::text || '/' || g.vmid::text, g.name,
    jsonb_build_object('status', g.status, 'platform', c.kind, 'cluster_id', g.cluster_id,
        'cluster_name', c.name, 'vmid', g.vmid, 'guest_kind', g.kind, 'host', g.node,
        'folder', g.folder, 'os', g.os, 'ips', to_jsonb(g.ips), 'cpus', g.cpus,
        'memory', g.maxmem, 'disk', g.maxdisk, 'tags', to_jsonb(g.tags))
FROM vm_guests g JOIN pve_clusters c ON c.id = g.cluster_id;

CREATE VIEW asset_source_links AS
-- A server runs on a Proxmox cluster.
SELECT 'server'::text AS from_kind, l.server_id::text AS from_ref, 'vm_guest'::text AS to_kind, l.cluster_id::text || '/' || l.vmid::text AS to_ref, 'runs_on'::text AS kind
FROM pve_vm_links l
UNION ALL
SELECT 'database', d.id::text, 'server', d.server_id::text, 'runs_on'
FROM databases d WHERE d.server_id IS NOT NULL
UNION ALL
SELECT 'proxy', p.id::text, 'server', p.server_id::text, 'runs_on'
FROM proxies p
UNION ALL
SELECT 'website', h.id::text, 'proxy', h.proxy_id::text, 'runs_on'
FROM proxy_hosts h
-- A site forwarding to another panel server depends on it.
UNION ALL
SELECT DISTINCT 'website', h.id::text, 'server', s.id::text, 'depends_on'
FROM proxy_hosts h
JOIN proxies p ON p.id = h.proxy_id
JOIN servers ps ON ps.id = p.server_id
JOIN servers s ON s.workspace_id = ps.workspace_id AND s.id <> p.server_id AND s.host <> ''
    AND regexp_replace(coalesce(h.config->>'upstream', ''), '^[a-z]+://([^/:]+).*$', '\1') = s.host
UNION ALL
SELECT 'compose_project', ps.server_id::text || '/' || ps.project, 'server', ps.server_id::text, 'runs_on'
FROM (SELECT DISTINCT server_id, project FROM docker_project_stats WHERE at > now() - interval '2 days') ps
UNION ALL
SELECT 'application', si.id::text, 'server', si.server_id::text, 'runs_on'
FROM software_installs si
UNION ALL
SELECT DISTINCT 'database', p.database_id::text, 'storage', ps.storage_id::text, 'backs_up_to'
FROM database_backup_plans p JOIN database_backup_plan_storages ps ON ps.plan_id = p.id
-- A web service whose address is a panel site depends on that site.
UNION ALL
SELECT DISTINCT 'web_service', ap.id::text, 'website', h.id::text, 'depends_on'
FROM apps ap
JOIN proxy_hosts h ON ap.address <> '' AND EXISTS (
    SELECT 1 FROM unnest(h.domains) dm
    WHERE dm <> '' AND regexp_replace(ap.address, '^[a-z]+://([^/:]+).*$', '\1') = dm)
-- A machine runs on its platform (Proxmox cluster or vCenter).
UNION ALL
SELECT 'vm_guest', g.cluster_id::text || '/' || g.vmid::text, 'vm_cluster', g.cluster_id::text, 'runs_on'
FROM vm_guests g;

-- +goose Down
DROP VIEW asset_source_links;
DROP VIEW asset_sources;

CREATE VIEW asset_sources AS
SELECT s.workspace_id, 'server'::text AS kind, s.id::text AS ref, s.name,
    jsonb_build_object(
        'status', s.status, 'host', s.host, 'hostname', s.hostname,
        'os_id', s.os_id, 'os_name', s.os_name, 'os_version', s.os_version,
        'arch', s.arch, 'kernel', s.kernel, 'tags', to_jsonb(s.tags),
        'monitors', (SELECT count(*) FROM monitors m WHERE m.server_id = s.id OR m.config->>'host' = s.host)
    ) AS facts
FROM servers s
UNION ALL
SELECT d.workspace_id, 'database', d.id::text, d.name,
    jsonb_build_object(
        'status', CASE WHEN d.paused THEN 'paused' ELSE d.status END,
        'engine', d.engine, 'version', d.version, 'host', d.host, 'port', d.port,
        'server_id', d.server_id, 'size_bytes', d.size_bytes, 'health', d.health,
        'backups', (SELECT count(*) FROM database_backup_plans p WHERE p.database_id = d.id AND p.enabled)
    )
FROM databases d
UNION ALL
SELECT st.workspace_id, 'storage', st.id::text, st.name,
    jsonb_build_object('status', st.status, 'protocol', st.protocol, 'provider', st.provider,
        'host', st.host, 'bucket', st.bucket)
FROM storages st
UNION ALL
SELECT n.workspace_id, 'dns_server', n.id::text, n.name,
    jsonb_build_object('status', n.status, 'url', n.url, 'version', n.version, 'zones', n.zone_count)
FROM dns_servers n
UNION ALL
SELECT s.workspace_id, 'proxy', p.id::text,
    s.name || CASE WHEN p.container <> '' THEN ' · ' || p.container ELSE '' END || ' (' || p.kind || ')',
    jsonb_build_object('status', p.status, 'proxy_kind', p.kind, 'version', p.version,
        'server_id', p.server_id, 'server_name', s.name, 'container', p.container)
FROM proxies p JOIN servers s ON s.id = p.server_id
UNION ALL
SELECT s.workspace_id, 'website', h.id::text,
    CASE WHEN h.config->>'type' = 'stream' THEN 'Port ' || coalesce(h.config->>'port', '?') || ' on ' || s.name
         ELSE coalesce(h.domains[1], 'Site on ' || s.name) END,
    jsonb_build_object('status', CASE WHEN h.enabled THEN 'on' ELSE 'off' END,
        'domains', to_jsonb(h.domains), 'site_type', h.config->>'type',
        'upstream', h.config->>'upstream', 'proxy_id', p.id, 'server_id', s.id, 'server_name', s.name,
        'monitors', (SELECT count(*) FROM monitors m WHERE EXISTS (
            SELECT 1 FROM unnest(h.domains) dm WHERE dm <> '' AND m.config->>'url' ILIKE '%://' || dm || '%')),
        'cert_expires_at', (SELECT min(m.cert_expires_at) FROM monitors m WHERE EXISTS (
            SELECT 1 FROM unnest(h.domains) dm WHERE dm <> '' AND m.config->>'url' ILIKE '%://' || dm || '%')))
FROM proxy_hosts h JOIN proxies p ON p.id = h.proxy_id JOIN servers s ON s.id = p.server_id
UNION ALL
SELECT c.workspace_id, 'vm_cluster', c.id::text, c.name,
    jsonb_build_object('status', c.status, 'url', c.url, 'version', c.version,
        'nodes', c.node_count, 'guests', c.guest_count, 'running', c.running_count)
FROM pve_clusters c
UNION ALL
SELECT a.workspace_id, 'cloud_account', a.id::text, a.name,
    jsonb_build_object('status', a.status, 'provider', a.provider, 'servers', a.server_count, 'running', a.running_count)
FROM cloud_accounts a
UNION ALL
SELECT ap.workspace_id, 'web_service', ap.id::text, ap.name,
    jsonb_build_object('address', ap.address, 'critical', ap.critical,
        'monitors', (SELECT count(*) FROM monitors m WHERE ap.address <> '' AND m.config->>'url' ILIKE '%' || regexp_replace(ap.address, '^[a-z]+://', '') || '%'))
FROM apps ap
UNION ALL
SELECT s.workspace_id, 'compose_project', ps.server_id::text || '/' || ps.project,
    coalesce(nullif(pm.title, ''), ps.project) || ' on ' || s.name,
    jsonb_build_object('status', CASE WHEN ps.total = 0 THEN 'off' WHEN ps.running = ps.total AND ps.unhealthy = 0 THEN 'on' ELSE 'warning' END,
        'project', ps.project, 'server_id', ps.server_id, 'server_name', s.name,
        'running', ps.running, 'total', ps.total)
FROM (SELECT DISTINCT ON (server_id, project) server_id, project, running, total, unhealthy
      FROM docker_project_stats WHERE at > now() - interval '2 days'
      ORDER BY server_id, project, at DESC) ps
JOIN servers s ON s.id = ps.server_id
LEFT JOIN docker_project_meta pm ON pm.server_id = ps.server_id AND pm.project = ps.project
UNION ALL
SELECT si.workspace_id, 'application', si.id::text, si.name || ' on ' || s.name,
    jsonb_build_object('status', si.status, 'version', si.version, 'latest', si.latest,
        'update_available', si.update_available, 'recipe', si.recipe_id,
        'server_id', si.server_id, 'server_name', s.name)
FROM software_installs si JOIN servers s ON s.id = si.server_id;

CREATE VIEW asset_source_links AS
-- A server runs on a Proxmox cluster.
SELECT 'server'::text AS from_kind, l.server_id::text AS from_ref, 'vm_cluster'::text AS to_kind, l.cluster_id::text AS to_ref, 'runs_on'::text AS kind
FROM pve_vm_links l
UNION ALL
SELECT 'database', d.id::text, 'server', d.server_id::text, 'runs_on'
FROM databases d WHERE d.server_id IS NOT NULL
UNION ALL
SELECT 'proxy', p.id::text, 'server', p.server_id::text, 'runs_on'
FROM proxies p
UNION ALL
SELECT 'website', h.id::text, 'proxy', h.proxy_id::text, 'runs_on'
FROM proxy_hosts h
-- A site forwarding to another panel server depends on it.
UNION ALL
SELECT DISTINCT 'website', h.id::text, 'server', s.id::text, 'depends_on'
FROM proxy_hosts h
JOIN proxies p ON p.id = h.proxy_id
JOIN servers ps ON ps.id = p.server_id
JOIN servers s ON s.workspace_id = ps.workspace_id AND s.id <> p.server_id AND s.host <> ''
    AND regexp_replace(coalesce(h.config->>'upstream', ''), '^[a-z]+://([^/:]+).*$', '\1') = s.host
UNION ALL
SELECT 'compose_project', ps.server_id::text || '/' || ps.project, 'server', ps.server_id::text, 'runs_on'
FROM (SELECT DISTINCT server_id, project FROM docker_project_stats WHERE at > now() - interval '2 days') ps
UNION ALL
SELECT 'application', si.id::text, 'server', si.server_id::text, 'runs_on'
FROM software_installs si
UNION ALL
SELECT DISTINCT 'database', p.database_id::text, 'storage', ps.storage_id::text, 'backs_up_to'
FROM database_backup_plans p JOIN database_backup_plan_storages ps ON ps.plan_id = p.id
-- A web service whose address is a panel site depends on that site.
UNION ALL
SELECT DISTINCT 'web_service', ap.id::text, 'website', h.id::text, 'depends_on'
FROM apps ap
JOIN proxy_hosts h ON ap.address <> '' AND EXISTS (
    SELECT 1 FROM unnest(h.domains) dm
    WHERE dm <> '' AND regexp_replace(ap.address, '^[a-z]+://([^/:]+).*$', '\1') = dm);

DROP TABLE vm_guests;
