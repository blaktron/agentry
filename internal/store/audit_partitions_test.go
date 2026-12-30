package store

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/blaktron/agentry/internal/audit"
	storegen "github.com/blaktron/agentry/internal/store/gen"
)

// auditStore is a migrated database of the test's own, so partitions can be
// dropped without another test's rows in the way.
func auditStore(t *testing.T, ctx context.Context, prefix string) *Store {
	t.Helper()
	url := scratchDatabase(t, testDatabaseURL(t), prefix)
	if err := Migrate(ctx, url); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	st, err := Connect(ctx, url)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { closeStore(st) })
	return st
}

// writeAudit records one event through w in a transaction that ends with
// fail: nil commits it, anything else rolls it back.
func writeAudit(ctx context.Context, st *Store, w *audit.Writer, fail error) error {
	return st.WithTx(ctx, func(q *storegen.Queries) error {
		if err := w.Write(ctx, q, audit.Event{ActorKind: audit.ActorSystem, Action: audit.ActionAuditPrune}); err != nil {
			return err
		}
		return fail
	})
}

func exec(t *testing.T, ctx context.Context, st *Store, sql string) {
	t.Helper()
	if _, err := st.Pool().Exec(ctx, sql); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// In a month that has no partition yet, one process's rolled-back audit write
// changes nothing for the writes after it, its own or another process's.
func TestAuditWritesOutliveARolledBackFirstWriteOfTheMonth(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	st := auditStore(t, ctx, "agentry_audit_rollback")
	exec(t, ctx, st, `DROP TABLE audit_events_`+time.Now().UTC().Format("200601"))

	first, other := audit.NewWriter(nil), audit.NewWriter(nil)
	boom := errors.New("a later step of the request failed")
	if err := writeAudit(ctx, st, first, boom); !errors.Is(err, boom) {
		t.Fatalf("the rolled-back write: %v, want its own failure", err)
	}
	for _, c := range []struct {
		who string
		w   *audit.Writer
	}{{"the same process", first}, {"another process", other}, {"another process again", other}, {"a process started afterwards", audit.NewWriter(nil)}} {
		if err := writeAudit(ctx, st, c.w, nil); err != nil {
			t.Errorf("%s: %v", c.who, err)
		}
	}
	var rows int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 4 {
		t.Errorf("%d audit rows, want the 4 that committed", rows)
	}
}

// monthlyPartitions names the audit log's partitions, the default left out.
func monthlyPartitions(t *testing.T, ctx context.Context, st *Store) []string {
	t.Helper()
	rows, err := st.Pool().Query(ctx, `SELECT inhrelid::regclass::text FROM pg_inherits
		WHERE inhparent = 'audit_events'::regclass AND inhrelid <> 'audit_events_default'::regclass ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return names
}

// The partitions for a month and the one after it are made ahead of time, by
// any number of processes at once, and a month that cannot be made is reported
// without holding back the other or any audit write.
func TestEnsureAuditPartitionsMakesThisMonthAndTheNext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	st := auditStore(t, ctx, "agentry_audit_ahead")
	reset := func() {
		t.Helper()
		for _, name := range monthlyPartitions(t, ctx, st) {
			exec(t, ctx, st, `DROP TABLE `+name)
		}
	}
	want := func(names ...string) {
		t.Helper()
		if got := monthlyPartitions(t, ctx, st); !slices.Equal(got, names) {
			t.Errorf("partitions %v, want %v", got, names)
		}
	}

	report := func(got AuditPartitions, err error) func(made, found []string) {
		return func(made, found []string) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got.Made, made) || !slices.Equal(got.Found, found) || got.DefaultRows != 0 {
				t.Errorf("reported %+v, want made %v, found %v and nothing in the default partition", got, made, found)
			}
		}
	}

	t.Run("across a year's end, by its UTC month", func(t *testing.T) {
		reset()
		// Still 31 December in UTC, already January two hours to the east.
		at := time.Date(2027, time.January, 1, 1, 0, 0, 0, time.FixedZone("east", 2*60*60))
		dec, jan, feb := "audit_events_202612", "audit_events_202701", "audit_events_202702"
		report(st.EnsureAuditPartitions(ctx, at))([]string{dec, jan}, nil)
		want(dec, jan)
		report(st.EnsureAuditPartitions(ctx, at))(nil, []string{dec, jan})
		want(dec, jan)
		// From the last day of a long month, the next one is not skipped.
		report(st.EnsureAuditPartitions(ctx, time.Date(2027, time.January, 31, 12, 0, 0, 0, time.UTC)))([]string{feb}, []string{jan})
		want(dec, jan, feb)
	})

	t.Run("with next month's already created by hand", func(t *testing.T) {
		reset()
		exec(t, ctx, st, `SELECT audit_ensure_partition('2027-01-01')`)
		dec, jan := "audit_events_202612", "audit_events_202701"
		report(st.EnsureAuditPartitions(ctx, time.Date(2026, time.December, 29, 14, 0, 0, 0, time.UTC)))([]string{dec}, []string{jan})
		want(dec, jan)
	})

	t.Run("from many processes at once", func(t *testing.T) {
		reset()
		errs := make(chan error)
		const processes = 6
		for range processes {
			go func() {
				_, err := st.EnsureAuditPartitions(ctx, time.Date(2031, time.May, 9, 0, 0, 0, 0, time.UTC))
				errs <- err
			}()
		}
		for range processes {
			if err := <-errs; err != nil {
				t.Error(err)
			}
		}
		want("audit_events_203105", "audit_events_203106")
	})

	t.Run("while a transaction holds the log", func(t *testing.T) {
		reset()
		tx, err := st.Pool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if err := audit.NewWriter(nil).Write(ctx, storegen.New(tx), audit.Event{ActorKind: audit.ActorSystem, Action: audit.ActionAuditPrune}); err != nil {
			t.Fatal(err)
		}
		at := time.Date(2031, time.May, 9, 0, 0, 0, 0, time.UTC)
		var refused *pgconn.PgError
		if _, err := st.EnsureAuditPartitions(ctx, at); !errors.As(err, &refused) || refused.Code != "55P03" {
			t.Errorf("err = %v, want it to give up waiting for the lock", err)
		}
		want()
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := st.EnsureAuditPartitions(ctx, at); err != nil {
			t.Errorf("once the transaction is over: %v", err)
		}
		want("audit_events_203105", "audit_events_203106")
	})

	t.Run("with the month's rows already in the default partition", func(t *testing.T) {
		reset()
		w := audit.NewWriter(nil)
		if err := writeAudit(ctx, st, w, nil); err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		got, err := st.EnsureAuditPartitions(ctx, now)
		if err == nil || !strings.Contains(err.Error(), "audit partition for "+now.Format("2006-01")) {
			t.Errorf("err = %v, want this month refused", err)
		}
		if got.DefaultRows != 1 {
			t.Errorf("reported %d rows in the default partition, want 1", got.DefaultRows)
		}
		want("audit_events_" + now.AddDate(0, 0, 1-now.Day()).AddDate(0, 1, 0).Format("200601"))
		if err := writeAudit(ctx, st, w, nil); err != nil {
			t.Errorf("an audit write after the refusal: %v", err)
		}
	})
}

// Events written before their month had a partition are moved into it with
// nothing changed, and the log is as guarded and as usable as before.
func TestMoveAuditDefaultRowsGivesEachMonthItsPartition(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	st := auditStore(t, ctx, "agentry_audit_move")
	for _, name := range monthlyPartitions(t, ctx, st) {
		exec(t, ctx, st, `DROP TABLE `+name)
	}
	now := time.Now().UTC()
	thisMonth := "audit_events_" + now.Format("200601")
	contents := func() string {
		t.Helper()
		var all string
		if err := st.Pool().QueryRow(ctx, `SELECT coalesce(string_agg(e::text, E'\n' ORDER BY id), '') FROM audit_events e`).Scan(&all); err != nil {
			t.Fatal(err)
		}
		return all
	}
	rowsIn := func(table string) (n int) {
		t.Helper()
		if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	if moved, err := st.MoveAuditDefaultRows(ctx); err != nil || len(moved) != 0 {
		t.Fatalf("with an empty default partition: moved %v, %v", moved, err)
	}

	// Two events of an older month, at its first and last instants, and two of
	// this one.
	exec(t, ctx, st, `INSERT INTO audit_events (id, occurred_at, actor_id, actor_kind, org_id, action, target_kind, target_id, ip, user_agent, detail) VALUES
		(gen_random_uuid(), '2020-02-01'::date, gen_random_uuid(), 'user', gen_random_uuid(), 'org.create', 'org', gen_random_uuid(), '203.0.113.7', 'curl/8', '{"handle":"acme"}'),
		(gen_random_uuid(), '2020-03-01'::date - interval '1 microsecond', NULL, 'system', NULL, 'audit.prune', NULL, NULL, NULL, NULL, '{}')`)
	w := audit.NewWriter(nil)
	for range 2 {
		if err := writeAudit(ctx, st, w, nil); err != nil {
			t.Fatal(err)
		}
	}
	before := contents()

	// While a transaction holds the log, the move gives up and changes nothing.
	tx, err := st.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := w.Write(ctx, storegen.New(tx), audit.Event{ActorKind: audit.ActorSystem, Action: audit.ActionAuditPrune}); err != nil {
		t.Fatal(err)
	}
	var refused *pgconn.PgError
	if moved, err := st.MoveAuditDefaultRows(ctx); !errors.As(err, &refused) || refused.Code != "55P03" || len(moved) != 0 {
		t.Errorf("while a transaction holds the log: moved %v, %v, want it to give up waiting for the lock", moved, err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if n := rowsIn("audit_events_default"); n != 4 {
		t.Fatalf("%d rows in the default partition after a refused move, want all 4", n)
	}

	moved, err := st.MoveAuditDefaultRows(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := []MovedAuditMonth{{"2020-02", 2}, {now.Format("2006-01"), 2}}; !slices.Equal(moved, want) {
		t.Errorf("moved %v, want %v", moved, want)
	}
	if after := contents(); after != before {
		t.Errorf("the events changed:\n%s\nwant\n%s", after, before)
	}
	for table, want := range map[string]int{"audit_events_default": 0, "audit_events_202002": 2, thisMonth: 2} {
		if n := rowsIn(table); n != want {
			t.Errorf("%s holds %d rows, want %d", table, n, want)
		}
	}
	if got, err := st.EnsureAuditPartitions(ctx, now); err != nil || !slices.Contains(got.Found, thisMonth) || got.DefaultRows != 0 {
		t.Errorf("partitions afterwards: %+v, %v", got, err)
	}
	if err := writeAudit(ctx, st, w, nil); err != nil {
		t.Fatalf("an audit write afterwards: %v", err)
	}

	// The default partition catches a month without a partition again, and all
	// three tables still refuse to lose or change an event.
	exec(t, ctx, st, `INSERT INTO audit_events (id, occurred_at, actor_kind, action) VALUES (gen_random_uuid(), '2019-07-04', 'system', 'audit.prune')`)
	for _, table := range []string{"audit_events_default", "audit_events_202002", thisMonth} {
		for _, change := range []string{`DELETE FROM ` + table, `UPDATE ` + table + ` SET action = 'tampered'`, `TRUNCATE ` + table} {
			if _, err := st.Pool().Exec(ctx, change); err == nil || !strings.Contains(err.Error(), "append-only") {
				t.Errorf("%s: %v, want it refused as append-only", change, err)
			}
		}
	}
	// Every index of the log is whole: each partition has its part of it.
	var broken int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM pg_index WHERE indrelid = 'audit_events'::regclass AND NOT indisvalid`).Scan(&broken); err != nil {
		t.Fatal(err)
	}
	if broken != 0 {
		t.Errorf("%d indexes of audit_events are no longer valid", broken)
	}
}
