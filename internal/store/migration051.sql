ALTER TABLE nodes
  ADD COLUMN IF NOT EXISTS auto_firewall boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS firewall_status jsonb NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE node_groups
  ADD COLUMN IF NOT EXISTS auto_firewall boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS quic_obfs_mode text NOT NULL DEFAULT 'off' CHECK (quic_obfs_mode IN ('off', 'compat', 'required')),
  ADD COLUMN IF NOT EXISTS quic_obfs_key text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS probe_ban_threshold integer NOT NULL DEFAULT 0 CHECK (probe_ban_threshold BETWEEN 0 AND 100),
  ADD COLUMN IF NOT EXISTS probe_ban_seconds integer NOT NULL DEFAULT 600 CHECK (probe_ban_seconds BETWEEN 60 AND 86400);

ALTER TABLE rule_target_health
  ADD COLUMN IF NOT EXISTS tls_warning text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS tls_cert_subject text NOT NULL DEFAULT '';

INSERT INTO schema_version VALUES (51) ON CONFLICT DO NOTHING;
