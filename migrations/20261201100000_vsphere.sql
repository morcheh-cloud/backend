-- +goose Up
-- A virtual machine platform connection is Proxmox VE (an API token) or
-- VMware vSphere (vCenter or a standalone ESXi host, with a user and a
-- password). For vSphere, token_id holds the user name and secret_enc the
-- password; machines are keyed by the number in their id (vm-123 → 123).
ALTER TABLE pve_clusters ADD COLUMN kind text NOT NULL DEFAULT 'proxmox'
    CHECK (kind IN ('proxmox', 'vsphere'));

-- +goose Down
DELETE FROM pve_clusters WHERE kind = 'vsphere';
ALTER TABLE pve_clusters DROP COLUMN kind;
