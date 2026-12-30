-- +goose Up
-- The status of a server version no known advisory names says what was
-- found, not a verdict on the server: not_affected, where it was safe.
-- 'safe' stays admitted for one release: while a deployment replaces its
-- processes one at a time, one of the release before still writes it, and
-- every reader takes it as not_affected.
ALTER TABLE mcp_server_scans DROP CONSTRAINT mcp_server_scans_status_check;
ALTER TABLE mcp_server_scans ADD CONSTRAINT mcp_server_scans_status_check
  CHECK (status IN ('not_affected','safe','vulnerable','error','not-found'));
UPDATE mcp_server_scans SET status = 'not_affected' WHERE status = 'safe';

-- +goose Down
UPDATE mcp_server_scans SET status = 'safe' WHERE status = 'not_affected';
ALTER TABLE mcp_server_scans DROP CONSTRAINT mcp_server_scans_status_check;
ALTER TABLE mcp_server_scans ADD CONSTRAINT mcp_server_scans_status_check
  CHECK (status IN ('safe','vulnerable','error','not-found'));
