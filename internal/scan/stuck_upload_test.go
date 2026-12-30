package scan_test

import (
	"context"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/blaktron/agentry/internal/queue"
	"github.com/blaktron/agentry/internal/registry"
	"github.com/blaktron/agentry/internal/scan"
	storegen "github.com/blaktron/agentry/internal/store/gen"
)

// An upload whose move into the scan fails leaves nothing behind, so the
// publisher's retry of the same version is taken.
func TestAnUploadIsRecordedOnlyWithItsScan(t *testing.T) {
	e := newPipeEnv(t)
	handle := handleOf(t, e)
	first := e.publish("enter", "public", benignFiles(handle, "enter", "1.0.0"))
	stop := failOn(t, e, "agent_versions", "UPDATE", fmt.Sprintf(`NEW.agent_id = '%s' AND NEW.status = 'scanning' AND OLD.status = 'submitted'`, first.AgentID))
	next := benignFiles(handle, "enter", "1.0.1")
	if err := e.submitFor("enter", next); err == nil {
		t.Fatal("the submission reported no failure")
	}
	if n := countRows(t, e, `SELECT count(*) FROM agent_versions WHERE agent_id = $1 AND version = '1.0.1'`, first.AgentID); n != 0 {
		t.Errorf("the failed submission left %d versions, want none", n)
	}
	stop()
	if err := e.submitFor("enter", next); err != nil {
		t.Fatalf("the publisher's retry: %v", err)
	}
	if v := versionNamed(t, e, first.AgentID, "1.0.1"); v.Status != "published" {
		t.Errorf("the retried version is %s, want published", v.Status)
	}
}

// An upload left in submitted is taken into the scan by the watchdog. It is not
// rejected: its archive is stored, and its publisher cannot send it again.
func TestTheWatchdogScansAnUploadLeftInSubmitted(t *testing.T) {
	ctx := context.Background()
	e := newPipeEnv(t)
	handle := handleOf(t, e)
	e.reg.SetPipeline(idlePipeline{})
	stuck := func(name string, ago time.Duration) storegen.AgentVersion {
		t.Helper()
		v := e.publish(name, "public", benignFiles(handle, name, "1.0.0"))
		// As an interrupted submission leaves it; no transition leads back here.
		tx, err := e.st.Pool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		for _, sql := range []string{
			`ALTER TABLE agent_versions DISABLE TRIGGER USER`,
			fmt.Sprintf(`UPDATE agent_versions SET status = 'submitted', updated_at = now() - interval '%d seconds' WHERE id = '%s'`, int(ago.Seconds()), v.ID),
			`ALTER TABLE agent_versions ENABLE TRIGGER USER`,
		} {
			if _, err := tx.Exec(ctx, sql); err != nil {
				t.Fatal(err)
			}
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		return v
	}
	old, recent := stuck("sub-old", registry.StuckSubmissionCap+time.Minute), stuck("sub-recent", time.Minute)
	q := queue.NewRiverClient(e.st, slog.New(slog.DiscardHandler))
	q.SetTestOnly(true)
	e.pipe.RegisterHandlers(q)
	if _, err := q.Enqueue(ctx, scan.JobScanReconcile, "core", struct{}{}); err != nil {
		t.Fatal(err)
	}
	q.Drain(ctx, "core")
	if got := statusOf(t, e, old.ID); got != "scanning" {
		t.Fatalf("an upload left in submitted is %s after the watchdog, want scanning", got)
	}
	if got := statusOf(t, e, recent.ID); got != "submitted" {
		t.Errorf("an upload submitted a minute ago is %s, want it left alone", got)
	}
	q.Drain(ctx, "sandbox")
	if got := statusOf(t, e, old.ID); got != "published" {
		t.Errorf("after its scan the upload is %s, want published", got)
	}
}
