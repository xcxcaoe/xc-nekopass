ALTER TABLE node_groups ADD COLUMN IF NOT EXISTS group_kind text NOT NULL DEFAULT 'hybrid' CHECK(group_kind IN ('ingress','egress','hybrid'));
ALTER TABLE node_groups ADD COLUMN IF NOT EXISTS default_rule_id bigint REFERENCES rules(id) ON DELETE SET NULL;

UPDATE node_groups SET group_kind = 'ingress'
WHERE (public_address <> '' OR ingress_tls_port > 0)
 AND NOT EXISTS(SELECT 1 FROM rules r WHERE r.egress_group_id = node_groups.id);

UPDATE node_groups SET group_kind = 'egress'
WHERE public_address = '' AND ingress_tls_port = 0
 AND NOT EXISTS(SELECT 1 FROM rules r WHERE r.ingress_group_id = node_groups.id)
 AND EXISTS(
  SELECT 1 FROM node_group_members m
  JOIN nodes n ON n.id = m.node_id AND n.tunnel_exit_enabled
  WHERE m.group_id = node_groups.id
 );

INSERT INTO rule_usage(node_id, rule_id, user_id)
SELECT m.node_id, r.id, r.user_id
FROM rules r
JOIN node_group_members m ON m.group_id = r.ingress_group_id AND m.role <> 'disabled'
JOIN nodes n ON n.id = m.node_id AND n.ingress_enabled
WHERE r.ingress_group_id IS NOT NULL
ON CONFLICT DO NOTHING;

UPDATE revision SET value = value + 1;
INSERT INTO schema_version VALUES(44) ON CONFLICT DO NOTHING;
