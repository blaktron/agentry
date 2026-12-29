package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	storegen "github.com/blaktron/agentry/internal/store/gen"
)

// auditPartitionLockWait bounds how long a change to the audit log's partitions
// waits for its locks: every audit write that arrives meanwhile queues behind
// it.
const auditPartitionLockWait = 2 * time.Second

// AuditPartitions is what EnsureAuditPartitions did and found.
type AuditPartitions struct {
	// Made and Found name the partitions it created and those already there.
	Made, Found []string
	// DefaultRows is how many events are in the default partition, which has
	// none unless a month was written to before it had a partition.
	DefaultRows int64
}

// EnsureAuditPartitions creates the audit log's partitions for now's month and
// the one after it, where they are missing. Each is made in a transaction of
// its own under one advisory lock, so any number of processes may call it at
// once, and a month that cannot be made does not hold back the other. The
// audit writer never does this itself (audit.Writer.Write).
func (s *Store) EnsureAuditPartitions(ctx context.Context, now time.Time) (AuditPartitions, error) {
	now = now.UTC()
	first := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	var out AuditPartitions
	var errs []error
	for _, month := range []time.Time{first, first.AddDate(0, 1, 0)} {
		name := "audit_events_" + month.Format("200601")
		var found bool
		err := s.withAuditPartitionsLocked(ctx, func(q *storegen.Queries) (err error) {
			if found, err = q.AuditPartitionExists(ctx, name); err != nil || found {
				return err
			}
			return q.EnsureAuditPartition(ctx, pgtype.Date{Time: month, Valid: true})
		})
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("store: audit partition for %s: %w", month.Format("2006-01"), err))
		case found:
			out.Found = append(out.Found, name)
		default:
			out.Made = append(out.Made, name)
		}
	}
	var err error
	if out.DefaultRows, err = s.Queries().CountAuditDefaultRows(ctx); err != nil {
		errs = append(errs, fmt.Errorf("store: audit default partition: %w", err))
	}
	return out, errors.Join(errs...)
}

// MovedAuditMonth is one month whose events left the default partition.
type MovedAuditMonth struct {
	Month string // YYYY-MM
	Rows  int64
}

// MoveAuditDefaultRows moves the events in the default partition into their
// months' own partitions, each month in a transaction of its own, and creates
// the partitions that are missing. The audit log is locked while a month is
// copied. A month that cannot be moved stays where it is and does not hold back
// the others.
func (s *Store) MoveAuditDefaultRows(ctx context.Context) ([]MovedAuditMonth, error) {
	months, err := s.Queries().ListAuditDefaultMonths(ctx)
	if err != nil {
		return nil, fmt.Errorf("store: audit default partition: %w", err)
	}
	var moved []MovedAuditMonth
	var errs []error
	for _, month := range months {
		m := MovedAuditMonth{Month: month.Time.Format("2006-01")}
		if err := s.withAuditPartitionsLocked(ctx, func(q *storegen.Queries) (err error) {
			m.Rows, err = q.MoveAuditDefaultRows(ctx, month)
			return err
		}); err != nil {
			errs = append(errs, fmt.Errorf("store: move audit events of %s: %w", m.Month, err))
			continue
		}
		moved = append(moved, m)
	}
	return moved, errors.Join(errs...)
}

// withAuditPartitionsLocked runs fn in a transaction that holds the advisory
// lock on the audit log's partitions and gives up on a lock it waits too long
// for.
func (s *Store) withAuditPartitionsLocked(ctx context.Context, fn func(q *storegen.Queries) error) error {
	return s.WithTx(ctx, func(q *storegen.Queries) error {
		if err := q.LimitLockWait(ctx, auditPartitionLockWait.String()); err != nil {
			return err
		}
		if err := q.LockKey(ctx, "audit_events partitions"); err != nil {
			return err
		}
		return fn(q)
	})
}
