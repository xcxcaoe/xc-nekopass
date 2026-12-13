DO $$
DECLARE
  con record;
BEGIN
  FOR con IN
    SELECT c.conname
    FROM pg_constraint c
    JOIN pg_class t ON t.oid = c.conrelid
    JOIN pg_namespace n ON n.oid = t.relnamespace
    WHERE n.nspname = current_schema()
      AND t.relname = 'rules'
      AND c.contype = 'c'
      AND pg_get_constraintdef(c.oid) LIKE '%balance%'
  LOOP
    EXECUTE format('ALTER TABLE rules DROP CONSTRAINT IF EXISTS %I', con.conname);
  END LOOP;

  FOR con IN
    SELECT c.conname
    FROM pg_constraint c
    JOIN pg_class t ON t.oid = c.conrelid
    JOIN pg_namespace n ON n.oid = t.relnamespace
    WHERE n.nspname = current_schema()
      AND t.relname = 'node_groups'
      AND c.contype = 'c'
      AND pg_get_constraintdef(c.oid) LIKE '%strategy%'
  LOOP
    EXECUTE format('ALTER TABLE node_groups DROP CONSTRAINT IF EXISTS %I', con.conname);
  END LOOP;
END $$;

ALTER TABLE rules ADD CONSTRAINT rules_balance_check CHECK (
  balance IN ('random','round_robin','least_connections','least_traffic','ip_hash','failover')
);

ALTER TABLE node_groups ADD CONSTRAINT node_groups_strategy_check CHECK (
  strategy IN ('least_connections','round_robin','random','least_traffic','ip_hash')
);

ALTER TABLE nodes ADD COLUMN IF NOT EXISTS default_rule_balance text NOT NULL DEFAULT 'least_traffic'
  CHECK (default_rule_balance IN ('random','round_robin','least_connections','least_traffic','ip_hash','failover'));

ALTER TABLE node_groups ADD COLUMN IF NOT EXISTS default_rule_balance text NOT NULL DEFAULT 'least_traffic'
  CHECK (default_rule_balance IN ('random','round_robin','least_connections','least_traffic','ip_hash','failover'));

INSERT INTO schema_version VALUES (49) ON CONFLICT DO NOTHING;
