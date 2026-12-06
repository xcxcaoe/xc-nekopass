ALTER TABLE node_groups ADD COLUMN IF NOT EXISTS tls_inbound_only boolean NOT NULL DEFAULT false;
ALTER TABLE node_groups ADD COLUMN IF NOT EXISTS allow_empty_sni boolean NOT NULL DEFAULT false;
ALTER TABLE node_groups ADD COLUMN IF NOT EXISTS allowed_sni jsonb NOT NULL DEFAULT '[]'::jsonb;

UPDATE node_groups g SET tls_inbound_only = true
WHERE g.ingress_tls_port > 0
 AND NOT EXISTS(
  SELECT 1 FROM rules r
  WHERE r.ingress_group_id = g.id AND r.protocol = 'tcp' AND r.listen_port > 0
 )
 AND NOT EXISTS(
  SELECT 1 FROM node_group_members m
  JOIN rules r ON r.node_id = m.node_id
  WHERE m.group_id = g.id AND r.protocol = 'tcp' AND r.tls_inbound_id IS NULL
 );

UPDATE revision SET value = value + 1;
INSERT INTO schema_version VALUES(45) ON CONFLICT DO NOTHING;
