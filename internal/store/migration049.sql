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
END $$;

ALTER TABLE rules ADD CONSTRAINT rules_balance_check CHECK (
  balance IN ('random','round_robin','least_connections','least_traffic','ip_hash','failover')
);

INSERT INTO schema_version VALUES (49) ON CONFLICT DO NOTHING;
