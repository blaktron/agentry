package webhook

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/blaktron/agentry/internal/queue"
	"github.com/blaktron/agentry/internal/store"
)

// A delivery that is gone ends its job. One that cannot be read is retried: the
// endpoint is still waiting for it.
func TestDeliver_RetriesADeliveryItCannotRead(t *testing.T) {
	url := os.Getenv("AGENTRY_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("AGENTRY_TEST_DATABASE_URL not set; skipping integration test")
	}
	ctx := context.Background()
	if err := store.Migrate(ctx, url); err != nil {
		t.Fatal(err)
	}
	st, err := store.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	d := NewDispatcher(Deps{Store: st})
	defer func() { _ = d.Close() }()
	args, err := json.Marshal(deliverArgs{DeliveryID: uuid.New()})
	if err != nil {
		t.Fatal(err)
	}
	job := queue.Job{Kind: JobDeliver, Args: args, Attempt: 1}
	if err := d.deliver(ctx, job); err != nil {
		t.Errorf("a delivery that no longer exists: %v, want nil", err)
	}
	st.Close()
	if err := d.deliver(ctx, job); err == nil || !strings.Contains(err.Error(), "webhook: load delivery") {
		t.Errorf("with the database down: %v, want an error the queue retries", err)
	}
}
