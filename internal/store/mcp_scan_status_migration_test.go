// 00071_mcp_server_scans_not_affected: every stored "safe" becomes
// "not_affected", the other statuses stay, a process of the release before
// may still write the old word, and the step back restores it. Proven on a
// scratch database driven stepwise, because the shared test database is
// already at the latest version by the time any package looks at it.
package store

import (
	"context"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pressly/goose/v3"
)

func TestMCPScanStatusMigration(t *testing.T) {
	baseURL := testDatabaseURL(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	cfg, err := pgx.ParseConfig(baseURL)
	if err != nil {
		t.Fatalf("parse test DSN: %v", err)
	}
	scratch := fmt.Sprintf("agentry_mcpstatus_%d", time.Now().UnixNano())
	admin, err := Connect(ctx, baseURL)
	if err != nil {
		t.Fatalf("connect (admin): %v", err)
	}
	defer admin.Close()
	if _, err := admin.Pool().Exec(ctx, "CREATE DATABASE "+scratch); err != nil {
		t.Fatalf("create scratch database: %v", err)
	}
	defer func() {
		_, _ = admin.Pool().Exec(context.Background(), "DROP DATABASE IF EXISTS "+scratch+" WITH (FORCE)")
	}()

	db, err := connectStd(fmt.Sprintf("postgres://%s:%s@%s:%d/%s?sslmode=disable",
		cfg.User, url.PathEscape(cfg.Password), cfg.Host, cfg.Port, scratch))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	goose.SetBaseFS(migrationsFS)
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	insert := func(pkg, status string) error {
		_, err := db.ExecContext(ctx, `INSERT INTO mcp_server_scans (ecosystem, package, version, status, advisories)
			VALUES ('npm', $1, '1.0.0', $2, '[]')`, pkg, status)
		return err
	}
	expect := func(when string, want map[string]string) {
		t.Helper()
		for pkg, status := range want {
			var got string
			if err := db.QueryRowContext(ctx, `SELECT status FROM mcp_server_scans WHERE package = $1`, pkg).Scan(&got); err != nil {
				t.Fatalf("%s: %s: %v", when, pkg, err)
			}
			if got != status {
				t.Errorf("%s: %s is %q, want %q", when, pkg, got, status)
			}
		}
	}

	if err := goose.UpToContext(ctx, db, "migrations", 70); err != nil {
		t.Fatalf("up to 70: %v", err)
	}
	before := map[string]string{"clear": "safe", "bad": "vulnerable", "failed": "error", "absent": "not-found"}
	for pkg, status := range before {
		if err := insert(pkg, status); err != nil {
			t.Fatalf("seed %s: %v", pkg, err)
		}
	}
	if err := goose.UpToContext(ctx, db, "migrations", 71); err != nil {
		t.Fatalf("up to 71: %v", err)
	}
	expect("after the migration", map[string]string{"clear": "not_affected", "bad": "vulnerable", "failed": "error", "absent": "not-found"})
	if err := insert("new", "not_affected"); err != nil {
		t.Fatalf("the new word is refused: %v", err)
	}
	if err := insert("rolling", "safe"); err != nil {
		t.Fatalf("a process of the release before cannot write: %v", err)
	}
	if err := insert("bogus", "fine"); err == nil {
		t.Fatal("a status that is none of them is admitted")
	}
	if err := goose.DownToContext(ctx, db, "migrations", 70); err != nil {
		t.Fatalf("down to 70: %v", err)
	}
	before["new"], before["rolling"] = "safe", "safe"
	expect("after the step back", before)
}
