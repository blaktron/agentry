package queue

import (
	"context"
	"sync/atomic"
	"testing"
)

// A job cancelled by a worker that has no handler for it runs on one that has.
// A job cancelled for another reason, of a kind this worker does not know
// either, or created long ago stays cancelled.
func TestRetryUnhandledGivesBackWhatAnOlderWorkerCancelled(t *testing.T) {
	older, st := newRiverTestClient(t)
	q := testQueueName(t, st)
	ctx := context.Background()
	for _, kind := range []string{"river.new-kind", "river.new-kind-old", "river.nobodys"} {
		if _, err := older.Enqueue(ctx, kind, q, struct{}{}); err != nil {
			t.Fatal(err)
		}
	}
	older.Register("river.known", func(context.Context, Job) error { return nil })
	older.Drain(ctx, q)
	if _, err := st.Pool().Exec(ctx, `UPDATE river_job SET created_at = now() - interval '2 days' WHERE queue = $1 AND kind = 'river.new-kind-old'`, q); err != nil {
		t.Fatal(err)
	}
	// Cancelled by hand: no error, or not this one.
	if _, err := older.Enqueue(ctx, "river.new-kind-by-hand", q, struct{}{}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool().Exec(ctx, `UPDATE river_job SET state = 'cancelled', finalized_at = now() WHERE queue = $1 AND kind = 'river.new-kind-by-hand'`, q); err != nil {
		t.Fatal(err)
	}
	states := func() map[string]string {
		t.Helper()
		rows, err := st.Pool().Query(ctx, `SELECT kind, state::text FROM river_job WHERE queue = $1`, q)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]string{}
		for rows.Next() {
			var kind, state string
			if err := rows.Scan(&kind, &state); err != nil {
				t.Fatal(err)
			}
			out[kind] = state
		}
		return out
	}
	for kind, state := range states() {
		if state != "cancelled" {
			t.Fatalf("setup: %s is %s, want cancelled", kind, state)
		}
	}

	newer := NewRiverClient(st, nil)
	newer.SetTestOnly(true)
	var ran atomic.Int32
	for _, kind := range []string{"river.new-kind", "river.new-kind-old", "river.new-kind-by-hand"} {
		newer.Register(kind, func(context.Context, Job) error { ran.Add(1); return nil })
	}
	if n, err := newer.RetryUnhandled(ctx); err != nil || n != 1 {
		t.Fatalf("RetryUnhandled = %d, %v, want 1", n, err)
	}
	newer.Drain(ctx, q)
	if n := ran.Load(); n != 1 {
		t.Errorf("%d jobs ran, want 1", n)
	}
	want := map[string]string{"river.new-kind": "completed", "river.new-kind-old": "cancelled", "river.nobodys": "cancelled", "river.new-kind-by-hand": "cancelled"}
	for kind, state := range states() {
		if state != want[kind] {
			t.Errorf("%s is %s, want %s", kind, state, want[kind])
		}
	}
	if n, err := newer.RetryUnhandled(ctx); err != nil || n != 0 {
		t.Errorf("a second RetryUnhandled = %d, %v, want 0", n, err)
	}
}
