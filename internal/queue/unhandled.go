package queue

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river/rivertype"
)

// RetryUnhandled gives back the jobs a worker cancelled because it had no
// handler for their kind, when this client has one, and reports how many. While
// a new version is rolled out, its first process can enqueue a kind that the
// last worker of the old one does not know, and what that worker cancels is
// work nobody else would do. A job is given back for a day at most, so a worker
// that never learns the kind does not cancel it for ever.
func (c *RiverClient) RetryUnhandled(ctx context.Context) (int, error) {
	c.mu.Lock()
	kinds := make([]string, 0, len(c.handlers))
	for kind := range c.handlers {
		kinds = append(kinds, kind)
	}
	c.mu.Unlock()
	rows, err := c.st.Pool().Query(ctx, `
		SELECT id FROM river_job
		WHERE state = 'cancelled' AND kind = ANY($1)
		  AND created_at > now() - interval '1 day'
		  AND cardinality(errors) > 0
		  AND errors[cardinality(errors)]->>'error' = $2 || kind
		ORDER BY id LIMIT 100`, kinds, (&rivertype.UnknownJobKindError{}).Error())
	if err != nil {
		return 0, fmt.Errorf("queue: list unhandled jobs: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return 0, fmt.Errorf("queue: list unhandled jobs: %w", err)
	}
	if len(ids) == 0 {
		return 0, nil
	}
	cl, err := c.insertClient()
	if err != nil {
		return 0, err
	}
	retried := 0
	for _, id := range ids {
		if _, err := cl.JobRetry(ctx, id); errors.Is(err, rivertype.ErrNotFound) {
			continue // cleaned up since
		} else if err != nil {
			return retried, fmt.Errorf("queue: retry unhandled job %d: %w", id, err)
		}
		retried++
	}
	c.log.InfoContext(ctx, "queue: jobs an older worker had no handler for given back", "count", retried)
	return retried, nil
}
