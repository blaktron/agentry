package extension

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/blaktron/agentry/internal/api"
	"github.com/blaktron/agentry/internal/store"
)

// A role makes the audit log's partitions for this month and the next as it
// starts and logs what it made and found. The worker also runs the job that
// keeps making them and that empties the default partition.
func TestRolesMakeTheAuditPartitionsAheadOfTime(t *testing.T) {
	base := os.Getenv("AGENTRY_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("AGENTRY_TEST_DATABASE_URL not set; skipping integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	old := slog.Default()
	t.Cleanup(func() { slog.SetDefault(old) })

	// A database of the test's own: it drops partitions.
	server, err := store.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	name := fmt.Sprintf("agentry_role_audit_%d", time.Now().UnixNano())
	if _, err := server.Pool().Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := server.Pool().Exec(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)"); err != nil {
			t.Errorf("drop %s: %v", name, err)
		}
	})
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	if err := store.Migrate(ctx, u.String()); err != nil {
		t.Fatal(err)
	}
	st, err := store.Connect(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)

	path := roleConfigFile(t)
	t.Setenv("AGENTRY_DATABASE_URL", u.String())
	t.Setenv("AGENTRY_HTTP_ADDR", "127.0.0.1:0")
	t.Setenv("AGENTRY_SCAN_OSV_URL", "none")
	t.Setenv("AGENTRY_STORAGE_LOCAL_DIR", filepath.Join(t.TempDir(), "blobs"))

	now := time.Now().UTC()
	months := []string{now.Format("200601"), time.Date(now.Year(), now.Month()+1, 1, 0, 0, 0, 0, time.UTC).Format("200601")}
	count := func(sql string, args ...any) (n int) {
		t.Helper()
		if err := st.Pool().QueryRow(ctx, sql, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	exec := func(sql string) {
		t.Helper()
		if _, err := st.Pool().Exec(ctx, sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	for _, role := range []string{"api", "worker"} {
		t.Run(role, func(t *testing.T) {
			for _, m := range months {
				exec("DROP TABLE audit_events_" + m)
			}
			if role == "worker" {
				// An event of this month, written before it had a partition.
				exec(`INSERT INTO audit_events (id, occurred_at, actor_kind, action) VALUES (gen_random_uuid(), now(), 'system', 'audit.prune')`)
			}
			running, stop := context.WithCancel(ctx)
			defer stop()
			ended := make(chan error, 1)
			go func() { ended <- RunWith(running, path, role, Options{Queues: []string{"core"}}) }()

			done := func() bool {
				made := count(`SELECT count(*) FROM pg_class WHERE relname IN ($1, $2)`, "audit_events_"+months[0], "audit_events_"+months[1])
				ran := count(`SELECT count(*) FROM river_job WHERE kind = $1 AND state = 'completed'`, api.JobAuditPartitions)
				return made == 2 && (role != "worker" || ran > 0 && count(`SELECT count(*) FROM audit_events_default`) == 0)
			}
			for !done() {
				select {
				case err := <-ended:
					t.Fatalf("the role ended: %v", err)
				case <-ctx.Done():
					t.Fatal("the partitions were not made, or the worker's job did not run")
				case <-time.After(100 * time.Millisecond):
				}
			}
			stop()
			if err := <-ended; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("the role ended with %v", err)
			}
		})
	}
	this, next := "audit_events_"+months[0], "audit_events_"+months[1]
	started := func() (lines []map[string]any) {
		t.Helper()
		var buf bytes.Buffer
		auditPartitionsAtStart(ctx, st, slog.New(slog.NewJSONHandler(&buf, nil)))
		for dec := json.NewDecoder(&buf); dec.More(); {
			var l map[string]any
			if err := dec.Decode(&l); err != nil {
				t.Fatal(err)
			}
			lines = append(lines, l)
		}
		return lines
	}
	if l := started(); len(l) != 1 || l[0]["level"] != "INFO" || l[0]["made"] != "" || l[0]["found"] != this+","+next {
		t.Errorf("a start with both partitions there logged %v, want one line that found them", l)
	}
	exec("DROP TABLE " + next)
	exec(`INSERT INTO audit_events (id, occurred_at, actor_kind, action) VALUES (gen_random_uuid(), '2019-07-04', 'system', 'audit.prune')`)
	if l := started(); len(l) != 2 || l[0]["made"] != next || l[0]["found"] != this || l[1]["level"] != "WARN" || l[1]["rows"] != 1.0 {
		t.Errorf("a start without next month's partition, and with one event in the default partition, logged %v, want what it made and found and a warning of 1 row", l)
	}
}
