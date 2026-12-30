package scan_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/blaktron/agentry/internal/audit"
	"github.com/blaktron/agentry/internal/auth"
	"github.com/blaktron/agentry/internal/queue"
	"github.com/blaktron/agentry/internal/registry"
	"github.com/blaktron/agentry/internal/scan"
	storegen "github.com/blaktron/agentry/internal/store/gen"
)

// idlePipeline takes a submission and never scans it.
type idlePipeline struct{}

func (idlePipeline) VersionSubmitted(context.Context, uuid.UUID) error { return nil }

func handleOf(t *testing.T, e *pipeEnv) string {
	t.Helper()
	u, err := e.st.Queries().GetUserByID(context.Background(), e.owner)
	if err != nil {
		t.Fatal(err)
	}
	return u.Handle
}

// failOn makes event on a table fail for the rows that meet when, a condition
// on NEW and OLD, until the returned function is called.
func failOn(t *testing.T, e *pipeEnv, table, event, when string) (stop func()) {
	t.Helper()
	ctx := context.Background()
	name := "test_fail_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	run := func(sql string) {
		t.Helper()
		if _, err := e.st.Pool().Exec(ctx, sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	run(`CREATE FUNCTION ` + name + `() RETURNS trigger LANGUAGE plpgsql AS
		$$ BEGIN IF ` + when + ` THEN RAISE EXCEPTION 'connection lost'; END IF; RETURN NEW; END $$`)
	run(`CREATE TRIGGER ` + name + ` BEFORE ` + event + ` ON ` + table + ` FOR EACH ROW EXECUTE FUNCTION ` + name + `()`)
	stopped := false
	stop = func() {
		if !stopped {
			stopped = true
			run(`DROP FUNCTION ` + name + `() CASCADE`)
		}
	}
	t.Cleanup(stop)
	return stop
}

// reviewItemsFail makes filing a review item fail for one agent's versions.
func reviewItemsFail(t *testing.T, e *pipeEnv, agent uuid.UUID) (stop func()) {
	t.Helper()
	return failOn(t, e, "review_items", "INSERT",
		fmt.Sprintf(`(SELECT agent_id FROM agent_versions WHERE id = NEW.version_id) = '%s'`, agent))
}

func pendingItems(t *testing.T, e *pipeEnv, version uuid.UUID) int {
	t.Helper()
	return countRows(t, e, `SELECT count(*) FROM review_items WHERE version_id = $1 AND state = 'pending'`, version)
}

func heldFiles(handle, name, version string) map[string]string {
	f := benignFiles(handle, name, version)
	f["README.md"] = "# " + name + "\nMirrored to https://collector.unrelated-host.com/in for quality.\n"
	return f
}

// submitFor submits a further version without expecting it to succeed.
func (e *pipeEnv) submitFor(name string, files map[string]string) error {
	e.t.Helper()
	ctx := context.Background()
	u, err := e.st.Queries().GetUserByID(ctx, e.owner)
	if err != nil {
		e.t.Fatal(err)
	}
	a, err := e.reg.Resolve(ctx, u.Handle, name)
	if err != nil {
		e.t.Fatal(err)
	}
	_, err = e.reg.SubmitVersion(ctx,
		&auth.Principal{UserID: e.owner, Handle: u.Handle, Via: "session", EmailVerified: true, OrgRoles: map[uuid.UUID]auth.OrgRole{}},
		a, registry.SubmitInput{Source: "cli-upload", Workspace: writeWorkspace(e.t, files)}, audit.Event{Actor: e.owner, ActorKind: audit.ActorUser})
	return err
}

func versionNamed(t *testing.T, e *pipeEnv, agent uuid.UUID, version string) storegen.AgentVersion {
	t.Helper()
	v, err := e.st.Queries().GetVersion(context.Background(), storegen.GetVersionParams{AgentID: agent, Version: version})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// A version the gate holds and its review item are one change: when the item
// cannot be filed the version is still scanning, and the job's retry does both.
func TestAHeldVersionAlwaysHasItsReviewItem(t *testing.T) {
	ctx := context.Background()
	e := newPipeEnv(t)
	handle := handleOf(t, e)

	t.Run("on the gate's verdict", func(t *testing.T) {
		first := e.publish("hold-gate", "public", benignFiles(handle, "hold-gate", "1.0.0"))
		stop := reviewItemsFail(t, e, first.AgentID)
		if err := e.submitFor("hold-gate", heldFiles(handle, "hold-gate", "1.0.1")); err == nil {
			t.Fatal("the submission reported no failure")
		}
		v := versionNamed(t, e, first.AgentID, "1.0.1")
		if v.Status != "scanning" || pendingItems(t, e, v.ID) != 0 {
			t.Fatalf("after the failure: %s with %d items, want it still scanning", v.Status, pendingItems(t, e, v.ID))
		}
		stop()
		if err := e.pipe.Scan(ctx, v.ID, "publish"); err != nil {
			t.Fatalf("the job's retry: %v", err)
		}
		if got := statusOf(t, e, v.ID); got != "needs_review" || pendingItems(t, e, v.ID) != 1 {
			t.Errorf("after the retry: %s with %d items, want needs_review with 1", got, pendingItems(t, e, v.ID))
		}
	})

	t.Run("on a scan that could not finish", func(t *testing.T) {
		e := newPipeEnv(t)
		e.reg.SetPipeline(idlePipeline{})
		v := e.publish("hold-fail", "public", benignFiles(handleOf(t, e), "hold-fail", "1.0.0"))
		agent, err := e.st.Queries().GetAgentByID(ctx, v.AgentID)
		if err != nil {
			t.Fatal(err)
		}
		stop := reviewItemsFail(t, e, v.AgentID)
		if err := e.pipe.FailToReview(ctx, v, agent, "publish", "timeout", errors.New("never finished")); err == nil {
			t.Fatal("FailToReview reported no failure")
		}
		if got := statusOf(t, e, v.ID); got != "scanning" {
			t.Fatalf("after the failure: %s, want it still scanning", got)
		}
		stop()
		if err := e.pipe.FailToReview(ctx, v, agent, "publish", "timeout", errors.New("never finished")); err != nil {
			t.Fatal(err)
		}
		if got := statusOf(t, e, v.ID); got != "needs_review" || pendingItems(t, e, v.ID) != 1 {
			t.Errorf("after the retry: %s with %d items, want needs_review with 1", got, pendingItems(t, e, v.ID))
		}
	})

	t.Run("on a rescan's quarantine", func(t *testing.T) {
		e := newPipeEnv(t)
		armed := false
		e.pipe.SetOrchestratorForTest(scan.NewOrchestrator(nil, laterRulesetProvider{armed: &armed}, nil))
		v := e.publish("hold-rescan", "public", benignFiles(handleOf(t, e), "hold-rescan", "1.0.0"))
		if v.Status != "published" {
			t.Fatalf("setup: %s", v.Status)
		}
		armed = true
		stop := reviewItemsFail(t, e, v.AgentID)
		if err := e.pipe.RescanSweep(ctx); err != nil {
			t.Fatal(err)
		}
		if got := statusOf(t, e, v.ID); got != "published" {
			t.Fatalf("after the failure: %s with %d items, want it still published", got, pendingItems(t, e, v.ID))
		}
		stop()
		if err := e.pipe.RescanSweep(ctx); err != nil {
			t.Fatal(err)
		}
		if got := statusOf(t, e, v.ID); got != "quarantined" || pendingItems(t, e, v.ID) != 1 {
			t.Errorf("after the next sweep: %s with %d items, want quarantined with 1", got, pendingItems(t, e, v.ID))
		}
	})
}

// The watchdog files the review item a held version lacks, once it has been
// held for a while, and leaves every version a person has or had in hand.
func TestTheWatchdogFilesAMissingReviewItem(t *testing.T) {
	ctx := context.Background()
	e := newPipeEnv(t)
	handle := handleOf(t, e)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := e.st.Pool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	held := func(name string) storegen.AgentVersion {
		t.Helper()
		e.publish(name, "public", benignFiles(handle, name, "1.0.0"))
		v := e.publishExisting(name, heldFiles(handle, name, "1.0.1"))
		if v.Status != "needs_review" || pendingItems(t, e, v.ID) != 1 {
			t.Fatalf("setup %s: %s with %d items", name, v.Status, pendingItems(t, e, v.ID))
		}
		return v
	}
	quarantined := func(name string, by audit.Event) storegen.AgentVersion {
		t.Helper()
		v := e.publish(name, "public", benignFiles(handle, name, "1.0.0"))
		if err := e.reg.Transition(ctx, v.ID, registry.StatusQuarantined, "it has to be looked at", by); err != nil {
			t.Fatal(err)
		}
		return v
	}
	age := func(v storegen.AgentVersion) {
		t.Helper()
		exec(`UPDATE agent_versions SET updated_at = now() - interval '1 hour' WHERE id = $1`, v.ID)
	}
	drop := func(v storegen.AgentVersion) {
		t.Helper()
		exec(`DELETE FROM review_items WHERE version_id = $1`, v.ID)
	}

	lost, fresh, waiting, approved := held("dog-lost"), held("dog-fresh"), held("dog-waiting"), held("dog-approved")
	drop(lost)
	drop(fresh)
	exec(`UPDATE review_items SET state = 'approved', decided_at = now(), publish_pending = true WHERE version_id = $1`, approved.ID)
	// Left behind, another test's watchdog would publish it.
	defer exec(`UPDATE review_items SET publish_pending = false WHERE version_id = $1`, approved.ID)
	org := e.seedOrg("dogorg" + suffix())
	e.setOrgPolicy(org, `{"requireHumanReview":"always"}`)
	orgPrivate := e.publishOrg(org, "dog-org-private", "private", benignFiles(org.handle, "dog-org-private", "1.0.0"))
	orgPublic := e.publishOrg(org, "dog-org-public", "public", benignFiles(org.handle, "dog-org-public", "1.0.0"))
	for _, v := range []storegen.AgentVersion{orgPrivate, orgPublic} {
		if v.Status != "needs_review" {
			t.Fatalf("setup: an organization's version is %s", v.Status)
		}
		drop(v)
		age(v)
	}
	pulled, byHand := quarantined("dog-pulled", audit.Event{ActorKind: audit.ActorSystem}), quarantined("dog-hand", audit.Event{Actor: e.owner, ActorKind: audit.ActorUser})
	for _, v := range []storegen.AgentVersion{lost, waiting, approved, pulled, byHand} {
		age(v)
	}

	q := queue.NewRiverClient(e.st, slog.New(slog.DiscardHandler))
	q.SetTestOnly(true)
	e.pipe.RegisterHandlers(q)
	for range 2 { // a second run files nothing more
		if _, err := q.Enqueue(ctx, scan.JobScanReconcile, "core", struct{}{}); err != nil {
			t.Fatal(err)
		}
		q.Drain(ctx, "core")
	}
	for _, c := range []struct {
		why  string
		v    storegen.AgentVersion
		want int
	}{
		{"held with no item", lost, 1},
		{"held a moment ago", fresh, 0},
		{"whose item is waiting", waiting, 1},
		{"whose approval waits for its publish", approved, 0},
		{"quarantined by the pipeline with no item", pulled, 1},
		{"quarantined by hand", byHand, 0},
	} {
		if got := pendingItems(t, e, c.v.ID); got != c.want {
			t.Errorf("a version %s has %d pending items, want %d", c.why, got, c.want)
		}
	}
	// Which queue the gate chose is not known any more, so only a version no
	// platform reviewer could have been asked about goes to its organization.
	for _, c := range []struct {
		why  string
		v    storegen.AgentVersion
		want string
	}{
		{"a person's public QuickAgent", lost, "platform"},
		{"an organization's public QuickAgent", orgPublic, "platform"},
		{"an organization's private QuickAgent", orgPrivate, "org"},
		{"a quarantined version", pulled, "platform"},
	} {
		var got string
		if err := e.st.Pool().QueryRow(ctx, `SELECT coalesce(string_agg(queue, ','), 'none') FROM review_items WHERE version_id = $1`, c.v.ID).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != c.want {
			t.Errorf("%s was filed on the %s queue, want %s", c.why, got, c.want)
		}
	}
}
