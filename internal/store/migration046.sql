ALTER TABLE rules DROP CONSTRAINT IF EXISTS rules_listen_port_check;
ALTER TABLE rules ADD CONSTRAINT rules_listen_port_check CHECK(
 (tls_inbound_id IS NULL AND listen_port BETWEEN 1024 AND 65535)
 OR (tls_inbound_id IS NOT NULL AND listen_port = 0 AND protocol IN ('tcp', 'udp') AND jsonb_array_length(sni_names) BETWEEN 1 AND 32)
 OR (ingress_group_id IS NOT NULL AND tls_inbound_id IS NULL AND listen_port = 0 AND protocol IN ('tcp', 'udp') AND jsonb_array_length(sni_names) BETWEEN 1 AND 32)
);

ALTER TABLE rule_sni_names ADD COLUMN IF NOT EXISTS protocol text NOT NULL DEFAULT 'tcp' CHECK(protocol IN ('tcp', 'udp'));
ALTER TABLE rule_sni_names DROP CONSTRAINT IF EXISTS rule_sni_names_pkey;
ALTER TABLE rule_sni_names ADD PRIMARY KEY(tls_inbound_id, protocol, name);

CREATE OR REPLACE FUNCTION reserve_rule_sni() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 DELETE FROM rule_sni_names WHERE rule_id = NEW.id;
 IF NEW.tls_inbound_id IS NOT NULL THEN
  INSERT INTO rule_sni_names(tls_inbound_id, protocol, name, rule_id)
  SELECT NEW.tls_inbound_id, NEW.protocol, value, NEW.id
  FROM jsonb_array_elements_text(NEW.sni_names);
 END IF;
 RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS reserve_rule_sni ON rules;
CREATE TRIGGER reserve_rule_sni AFTER INSERT OR UPDATE OF tls_inbound_id, protocol, sni_names ON rules
FOR EACH ROW EXECUTE FUNCTION reserve_rule_sni();

UPDATE revision SET value = value + 1;
INSERT INTO schema_version VALUES(46) ON CONFLICT DO NOTHING;
