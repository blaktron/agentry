-- Idempotency-Key replay store ("Mutating POSTs accept Idempotency-Key").

-- name: ClaimIdempotencyKey :one
-- Reserves the key for this request. A conflicting row means the key was
-- used before: the existing row comes back so the caller can decide between
-- replaying its recorded response (same request_hash), refusing (409) and,
-- once it has expired, taking it over (TakeOverExpiredIdempotencyKey).
INSERT INTO idempotency_keys (key, user_id, endpoint, request_hash, expires_at)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (user_id, endpoint, key) DO UPDATE
  SET key = idempotency_keys.key           -- no-op update so RETURNING fires
RETURNING *, (xmax = 0) AS claimed, (expires_at < now())::boolean AS expired;

-- name: TakeOverExpiredIdempotencyKey :execrows
-- Makes an expired row this request's claim, whatever it held. Of several
-- requests at once, one updates the row and the others find it no longer
-- expired.
UPDATE idempotency_keys
SET request_hash = $4, expires_at = $5, created_at = now(),
    response_status = NULL, response_sealed = NULL, response_body = NULL,
    resource_id = NULL
WHERE user_id = $1 AND endpoint = $2 AND key = $3 AND expires_at < now();

-- name: CompleteIdempotencyKey :exec
UPDATE idempotency_keys
SET response_status = $4, response_sealed = $5, response_body = NULL, resource_id = $6
WHERE user_id = $1 AND endpoint = $2 AND key = $3;

-- name: ListUnsealedAnswers :many
-- The rows whose answer is in response_body, for the server to seal.
SELECT user_id, endpoint, key, response_body FROM idempotency_keys
WHERE response_body IS NOT NULL
LIMIT $1;

-- name: SealSavedAnswer :execrows
UPDATE idempotency_keys
SET response_sealed = $4, response_body = NULL
WHERE user_id = $1 AND endpoint = $2 AND key = $3 AND response_body IS NOT NULL;

-- name: ReleaseIdempotencyKey :exec
-- Drops an unfinished claim so a failed request does not poison the key.
DELETE FROM idempotency_keys
WHERE user_id = $1 AND endpoint = $2 AND key = $3 AND response_status IS NULL;

-- name: PurgeExpiredIdempotencyKeys :execrows
-- The hourly sweep. An expired row is anyone's to claim, so nothing needs it.
DELETE FROM idempotency_keys WHERE expires_at < now();
