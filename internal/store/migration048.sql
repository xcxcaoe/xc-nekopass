ALTER TABLE nodes ADD COLUMN IF NOT EXISTS deny_tcp_ingress boolean NOT NULL DEFAULT false;
ALTER TABLE node_groups ADD COLUMN IF NOT EXISTS ingress_protocol_mode text NOT NULL DEFAULT 'both' CHECK (ingress_protocol_mode IN ('both','tcp_only','udp_only'));

INSERT INTO schema_version VALUES (48) ON CONFLICT DO NOTHING;
