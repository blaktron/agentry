-- +goose Up
-- The answer an Idempotency-Key replays is kept here, sealed with the server's
-- sealing key. Nothing writes response_body; the server moves what a row still
-- holds there into response_sealed.
ALTER TABLE idempotency_keys ADD COLUMN response_sealed bytea;

-- Past its expiry a row is replayed to nobody.
DELETE FROM idempotency_keys WHERE expires_at < now();

-- +goose Down
ALTER TABLE idempotency_keys DROP COLUMN IF EXISTS response_sealed;
