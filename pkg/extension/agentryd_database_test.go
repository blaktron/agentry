package extension

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// startWithoutDatabase starts the api role with a database address nothing
// listens on and returns what the start ended with. It is told to stop after
// a moment, so a server that goes on without its database returns nil.
func startWithoutDatabase(t *testing.T, required string) error {
	t.Helper()
	free := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close() //nolint:errcheck // the address is what is wanted
		return l.Addr().String()
	}
	dir := t.TempDir()
	cfg := filepath.Join(dir, "agentry.yaml")
	body := "env: dev\ndevMode: true\nhttp:\n  addr: \"" + free() + "\"\n" +
		"database:\n  url: \"postgres://agentry@" + free() + "/agentry?sslmode=disable&connect_timeout=2\"\n" + required +
		"storage:\n  kind: local\n  localDir: \"" + filepath.Join(dir, "objects") + "\"\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return RunWith(ctx, cfg, "api", Options{})
}

func TestADevServerGoesOnWithoutItsDatabaseUnlessItIsRequired(t *testing.T) {
	if err := startWithoutDatabase(t, ""); err != nil {
		t.Errorf("a dev server without its database ended: %v", err)
	}
	err := startWithoutDatabase(t, "  required: true\n")
	if err == nil {
		t.Fatal("a dev server whose database is required went on without it")
	}
	if !strings.Contains(err.Error(), "connect") {
		t.Errorf("the error does not say the database could not be reached: %v", err)
	}
}
