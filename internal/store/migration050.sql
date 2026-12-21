CREATE TABLE IF NOT EXISTS rule_target_health (
  rule_id bigint NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
  node_id bigint NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  target text NOT NULL,
  status text NOT NULL CHECK (status IN ('ok', 'error', 'unknown')),
  error_code text NOT NULL DEFAULT '',
  error_message text NOT NULL DEFAULT '',
  latency_ms integer NOT NULL DEFAULT 0 CHECK (latency_ms >= 0),
  checked_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (rule_id, node_id, target)
);

CREATE INDEX IF NOT EXISTS rule_target_health_rule_idx ON rule_target_health (rule_id);

INSERT INTO schema_version VALUES (50) ON CONFLICT DO NOTHING;
