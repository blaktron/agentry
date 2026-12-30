-- +goose Up
-- Moves one month's rows out of audit_events_default into that month's own
-- partition, creating it when it is missing. Rows get into the default
-- partition when they are written before their month has a partition, and
-- PostgreSQL then refuses to create one.
--
-- The rows are copied unchanged. Detaching the default partition takes an
-- exclusive lock on the log and on that partition until the transaction ends,
-- so no other session sees a row twice, a row missing, or the partition
-- without its append-only triggers. The detached table loses the row trigger
-- it inherited, which is what lets the copied rows be removed from it, and gets
-- it back when it is attached again. Audited changes wait meanwhile.

-- +goose StatementBegin
CREATE FUNCTION audit_move_default_rows(d date) RETURNS bigint AS $$
DECLARE
  part_start date := date_trunc('month', d)::date;
  part_end   date := (date_trunc('month', d) + interval '1 month')::date;
  copied     bigint;
  removed    bigint;
BEGIN
  ALTER TABLE audit_events DETACH PARTITION audit_events_default;
  PERFORM audit_ensure_partition(part_start);
  INSERT INTO audit_events
    (id, occurred_at, actor_id, actor_kind, org_id, action, target_kind, target_id, ip, user_agent, detail)
  SELECT id, occurred_at, actor_id, actor_kind, org_id, action, target_kind, target_id, ip, user_agent, detail
  FROM audit_events_default
  WHERE occurred_at >= part_start AND occurred_at < part_end;
  GET DIAGNOSTICS copied = ROW_COUNT;
  DELETE FROM audit_events_default
  WHERE occurred_at >= part_start AND occurred_at < part_end;
  GET DIAGNOSTICS removed = ROW_COUNT;
  IF removed <> copied THEN
    RAISE EXCEPTION 'audit_move_default_rows: copied % rows but would remove %', copied, removed;
  END IF;
  ALTER TABLE audit_events ATTACH PARTITION audit_events_default DEFAULT;
  RETURN copied;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

-- +goose Down
DROP FUNCTION IF EXISTS audit_move_default_rows(date);
