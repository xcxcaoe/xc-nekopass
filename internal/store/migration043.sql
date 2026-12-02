ALTER TABLE node_groups ADD COLUMN IF NOT EXISTS public_address text NOT NULL DEFAULT '';
ALTER TABLE node_groups ADD COLUMN IF NOT EXISTS ingress_tls_port integer NOT NULL DEFAULT 0 CHECK(ingress_tls_port = 0 OR ingress_tls_port BETWEEN 1 AND 65535);
ALTER TABLE node_groups ADD COLUMN IF NOT EXISTS dns_config jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE node_groups ADD COLUMN IF NOT EXISTS dns_status jsonb NOT NULL DEFAULT '{}'::jsonb;

CREATE TABLE IF NOT EXISTS node_group_install_tickets (
 token_hash text PRIMARY KEY,
 group_id bigint NOT NULL REFERENCES node_groups(id) ON DELETE CASCADE,
 expires_at timestamptz NOT NULL,
 max_uses integer NOT NULL DEFAULT 0 CHECK(max_uses >= 0),
 use_count integer NOT NULL DEFAULT 0 CHECK(use_count >= 0),
 config jsonb NOT NULL DEFAULT '{}'::jsonb,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS node_group_install_tickets_group ON node_group_install_tickets(group_id);

ALTER TABLE rules ALTER COLUMN node_id DROP NOT NULL;
ALTER TABLE rules ADD COLUMN IF NOT EXISTS ingress_group_id bigint REFERENCES node_groups(id);
ALTER TABLE rules DROP CONSTRAINT IF EXISTS rules_ingress_target_check;
ALTER TABLE rules ADD CONSTRAINT rules_ingress_target_check CHECK(num_nonnulls(node_id, ingress_group_id) = 1);
CREATE INDEX IF NOT EXISTS rules_ingress_group ON rules(ingress_group_id) WHERE ingress_group_id IS NOT NULL;

ALTER TABLE rules DROP CONSTRAINT IF EXISTS rules_listen_port_check;
ALTER TABLE rules ADD CONSTRAINT rules_listen_port_check CHECK(
 (tls_inbound_id IS NULL AND listen_port BETWEEN 1024 AND 65535)
 OR (tls_inbound_id IS NOT NULL AND listen_port = 0 AND protocol = 'tcp' AND jsonb_array_length(sni_names) BETWEEN 1 AND 32)
 OR (ingress_group_id IS NOT NULL AND tls_inbound_id IS NULL AND listen_port = 0 AND protocol = 'tcp' AND jsonb_array_length(sni_names) BETWEEN 1 AND 32)
);

CREATE OR REPLACE FUNCTION reserve_rule_ports() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 DELETE FROM rule_ports WHERE rule_id = NEW.id;
 IF NEW.node_id IS NOT NULL AND NEW.tls_inbound_id IS NULL THEN
  INSERT INTO rule_ports(node_id, protocol, listen_port, rule_id)
  VALUES(NEW.node_id, NEW.protocol, NEW.listen_port, NEW.id);
 ELSIF NEW.ingress_group_id IS NOT NULL AND NEW.listen_port > 0 THEN
  INSERT INTO rule_ports(node_id, protocol, listen_port, rule_id)
  SELECT m.node_id, NEW.protocol, NEW.listen_port, NEW.id
  FROM node_group_members m
  JOIN nodes n ON n.id = m.node_id
  WHERE m.group_id = NEW.ingress_group_id AND m.role <> 'disabled' AND n.ingress_enabled
  ON CONFLICT DO NOTHING;
 END IF;
 RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS reserve_rule_ports ON rules;
CREATE TRIGGER reserve_rule_ports AFTER INSERT OR UPDATE OF node_id, ingress_group_id, listen_port, protocol, tls_inbound_id ON rules
FOR EACH ROW EXECUTE FUNCTION reserve_rule_ports();

CREATE OR REPLACE FUNCTION sync_group_member_rule_ports() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
 gid bigint;
 gids bigint[] := '{}';
BEGIN
 IF TG_OP = 'DELETE' OR TG_OP = 'UPDATE' THEN
  gids := array_append(gids, OLD.group_id);
 END IF;
 IF TG_OP = 'INSERT' OR TG_OP = 'UPDATE' THEN
  gids := array_append(gids, NEW.group_id);
 END IF;
 FOR gid IN SELECT DISTINCT g FROM unnest(gids) AS g WHERE g IS NOT NULL LOOP
  DELETE FROM rule_ports rp
  USING rules r
  WHERE rp.rule_id = r.id AND r.ingress_group_id = gid;

  INSERT INTO rule_ports(node_id, protocol, listen_port, rule_id)
  SELECT m.node_id, r.protocol, r.listen_port, r.id
  FROM rules r
  JOIN node_group_members m ON m.group_id = r.ingress_group_id AND m.role <> 'disabled'
  JOIN nodes n ON n.id = m.node_id AND n.ingress_enabled
  WHERE r.ingress_group_id = gid AND r.listen_port > 0
  ON CONFLICT DO NOTHING;
 END LOOP;
 RETURN NULL;
END $$;

DROP TRIGGER IF EXISTS sync_group_member_rule_ports ON node_group_members;
CREATE TRIGGER sync_group_member_rule_ports AFTER INSERT OR UPDATE OR DELETE ON node_group_members
FOR EACH ROW EXECUTE FUNCTION sync_group_member_rule_ports();

CREATE OR REPLACE VIEW rule_outbound_routes AS
 SELECT r.id AS rule_id, n.id AS egress_node_id, 1 AS weight, 'active'::text AS role
 FROM rules r
 JOIN nodes n ON n.id = r.egress_node_id AND n.enabled AND n.tunnel_exit_enabled
 JOIN user_nodes a ON a.user_id = r.user_id AND a.node_id = n.id
 WHERE (
  (r.node_id IS NOT NULL AND n.id <> r.node_id AND EXISTS(
   SELECT 1 FROM node_tunnel_links l WHERE l.ingress_node_id = r.node_id AND l.egress_node_id = n.id
  ))
  OR (r.ingress_group_id IS NOT NULL AND EXISTS(
   SELECT 1 FROM node_group_members im
   JOIN nodes in_n ON in_n.id = im.node_id AND in_n.enabled AND in_n.ingress_enabled
   JOIN node_tunnel_links l ON l.ingress_node_id = in_n.id AND l.egress_node_id = n.id
   WHERE im.group_id = r.ingress_group_id AND im.role <> 'disabled' AND n.id <> in_n.id
  ))
 )
 AND (r.protocol = 'udp' OR n.tunnel_protocol NOT IN ('plain_udp', 'dtls_udp'))
 UNION ALL
 SELECT r.id AS rule_id, n.id AS egress_node_id, m.weight, m.role
 FROM rules r
 JOIN user_node_groups ug ON ug.user_id = r.user_id AND ug.group_id = r.egress_group_id
 JOIN node_groups g ON g.id = ug.group_id AND g.enabled
 JOIN node_group_members m ON m.group_id = g.id AND m.role <> 'disabled'
 JOIN nodes n ON n.id = m.node_id AND n.enabled AND n.tunnel_exit_enabled
 JOIN user_nodes a ON a.user_id = r.user_id AND a.node_id = n.id
 WHERE (
  (r.node_id IS NOT NULL AND n.id <> r.node_id AND EXISTS(
   SELECT 1 FROM node_tunnel_links l WHERE l.ingress_node_id = r.node_id AND l.egress_node_id = n.id
  ))
  OR (r.ingress_group_id IS NOT NULL AND EXISTS(
   SELECT 1 FROM node_group_members im
   JOIN nodes in_n ON in_n.id = im.node_id AND in_n.enabled AND in_n.ingress_enabled
   JOIN node_tunnel_links l ON l.ingress_node_id = in_n.id AND l.egress_node_id = n.id
   WHERE im.group_id = r.ingress_group_id AND im.role <> 'disabled' AND n.id <> in_n.id
  ))
 )
 AND (r.protocol = 'udp' OR n.tunnel_protocol NOT IN ('plain_udp', 'dtls_udp'));

UPDATE revision SET value = value + 1;
INSERT INTO schema_version VALUES(43) ON CONFLICT DO NOTHING;
