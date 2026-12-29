package scan_test

// A new ruleset's sweep runs beside the submissions that arrive during it: as
// a chain of short jobs that carries its own progress, so no attempt has to
// hold the catalogue and no scan waits behind it. And the watchdog tells a
// submission waiting for its turn from one whose scan is lost.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/blaktron/agentry/internal/queue"
	"github.com/blaktron/agentry/internal/registry"
	"github.com/blaktron/agentry/internal/scan"
	storegen "github.com/blaktron/agentry/internal/store/gen"
)

// attemptLimit stands in for the queue's limit on one attempt, counted in
// versions so that no test depends on the clock: as the AI Review it ends the
// attempt under the first version past the limit.
type attemptLimit struct {
	versions int // what one attempt can scan; 0 is no limit
	asked    int
	end      context.CancelFunc
}

func (*attemptLimit) Name() string              { return "attempt-limit" }
func (*attemptLimit) RequiresHumanReview() bool { return false }
func (*attemptLimit) ModelID() string           { return "" }
func (*attemptLimit) InputLimit() int           { return 0 }
func (l *attemptLimit) Judge(ctx context.Context, _ scan.JudgeContent) (scan.JudgeVerdict, error) {
	l.asked++
	if l.versions > 0 && l.asked > l.versions {
		l.end()
		return scan.JudgeVerdict{}, ctx.Err()
	}
	return scan.JudgeVerdict{Scores: map[scan.JudgeCategory]int{}, Excerpts: map[scan.JudgeCategory]string{}, Model: "attempt-limit"}, nil
}

// attempt runs one attempt of a job under the limit.
func (l *attemptLimit) attempt(h queue.Handler) queue.Handler {
	return func(ctx context.Context, job queue.Job) error {
		ctx, l.end = context.WithCancel(ctx)
		defer l.end()
		l.asked = 0
		return h(ctx, job)
	}
}

// limitedWorker is a queue worker whose every attempt runs under the limit.
type limitedWorker struct {
	queue.Worker
	limit *attemptLimit
}

func (w limitedWorker) Register(kind string, h queue.Handler) {
	w.Worker.Register(kind, w.limit.attempt(h))
}

// emptyCatalogue takes every version of the shared test database out of the
// sweeps for the length of the test, so they cover what the test publishes.
func emptyCatalogue(t *testing.T, e *pipeEnv) {
	t.Helper()
	ctx := context.Background()
	rows, err := e.st.Pool().Query(ctx, `
		UPDATE agent_versions SET scan_status = 'skipped' WHERE scan_status = 'pipeline' RETURNING id`)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := e.st.Pool().Exec(ctx, `UPDATE agent_versions SET scan_status = 'pipeline' WHERE id = ANY($1)`, ids); err != nil {
			t.Error(err)
		}
	})
	if _, err := e.st.Pool().Exec(ctx, `DELETE FROM river_job`); err != nil {
		t.Fatal(err)
	}
}

// logLines are the messages of a JSON log, each with its attributes.
func logLines(t *testing.T, log *bytes.Buffer, msg string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for line := range strings.Lines(log.String()) {
		var l map[string]any
		if err := json.Unmarshal([]byte(line), &l); err != nil {
			t.Fatal(err)
		}
		if l["msg"] == msg {
			out = append(out, l)
		}
	}
	return out
}

// sweepEnv is a pipeline whose AI Review is limit, over an empty catalogue,
// logging to the buffer.
func sweepEnv(t *testing.T, limit *attemptLimit, opts ...func(*scan.PipelineDeps)) (*pipeEnv, string, *bytes.Buffer) {
	t.Helper()
	var log bytes.Buffer
	opts = append(opts, func(d *scan.PipelineDeps) { d.Log = slog.New(slog.NewJSONHandler(&log, nil)) })
	e := newPipeEnv(t, opts...)
	emptyCatalogue(t, e)
	e.pipe.SetOrchestratorForTest(scan.NewOrchestrator(nil, limit, nil))
	u, err := e.st.Queries().GetUserByID(context.Background(), e.owner)
	if err != nil {
		t.Fatal(err)
	}
	return e, u.Handle, &log
}

// TestASweepLargerThanOneAttemptLetsASubmissionThrough registers a ruleset
// over more versions than one attempt can scan, on the real queue with one
// worker. Every version is scanned under it, and a submission that arrives
// once the sweep is queued is scanned after one slice of it, not after the
// catalogue.
func TestASweepLargerThanOneAttemptLetsASubmissionThrough(t *testing.T) {
	ctx := context.Background()
	limit := &attemptLimit{}
	e, handle, log := sweepEnv(t, limit)
	var catalogue []uuid.UUID
	for _, n := range []string{"wide-a", "wide-b", "wide-c", "wide-d", "wide-e"} {
		v := e.publish(n, "public", benignFiles(handle, n, "1.0.0"))
		if v.Status != string(registry.StatusPublished) {
			t.Fatalf("setup %s: status %s", n, v.Status)
		}
		catalogue = append(catalogue, v.ID)
	}

	river := queue.NewRiverClient(e.st, slog.New(slog.DiscardHandler))
	river.SetTestOnly(true)
	limit.versions = 2
	e.pipe.SetSweepSliceForTest(0) // a slice is one version
	e.pipe.RegisterHandlers(limitedWorker{Worker: river, limit: limit})

	rid := nextRuleset(t, e)
	release, err := e.st.Queries().GetRulesetByID(ctx, rid)
	if err != nil {
		t.Fatal(err)
	}
	scan.EnqueueNewRulesetWork(ctx, river, nil, scan.RulesetRegistration{ID: rid, Semver: release.Semver, New: true})
	e.reg.SetPipeline(scan.QueuePipeline{Q: river})
	submitted := e.publish("during", "public", benignFiles(handle, "during", "1.0.0"))
	if submitted.Status != string(registry.StatusScanning) {
		t.Fatalf("setup: the submission is %s, want it scanning until a worker takes it", submitted.Status)
	}
	river.Drain(ctx, "sandbox")

	for _, id := range catalogue {
		if n := countRows(t, e, `
			SELECT count(*) FROM scan_runs
			WHERE version_id = $1 AND trigger = 'rescan' AND status <> 'running' AND ruleset_release_id = $2`, id, rid); n != 1 {
			t.Errorf("version %s has %d finished scans under the new ruleset, want 1", id, n)
		}
	}
	if got := statusOf(t, e, submitted.ID); got != string(registry.StatusPublished) {
		t.Fatalf("the submission is %s after the queue drained, want published", got)
	}
	if before := countRows(t, e, `
		SELECT count(*) FROM scan_runs
		WHERE trigger = 'rescan' AND ruleset_release_id = $1
		  AND started_at < (SELECT started_at FROM scan_runs WHERE version_id = $2 AND trigger = 'publish')`, rid, submitted.ID); before != 1 {
		t.Fatalf("%d of the %d published versions were rescanned before the submission was scanned, want one slice of one", before, len(catalogue))
	}

	// The log tells a slow sweep from a stuck one, and ends with the totals.
	progress := logLines(t, log, "rescan sweep in progress")
	if len(progress) != len(catalogue)-1 {
		t.Fatalf("%d progress lines, want one per slice but the last: %v", len(progress), progress)
	}
	for i, l := range progress {
		if l["scanned"] != float64(i+1) || l["remaining"] != float64(len(catalogue)-i-1) || l["ruleset"] != release.Semver {
			t.Errorf("progress line %d = %v, want %d scanned and %d remaining", i, l, i+1, len(catalogue)-i-1)
		}
	}
	done := logLines(t, log, "rescan sweep complete")
	if len(done) != 1 || done[0]["scanned"] != float64(len(catalogue)) || done[0]["failed"] != float64(0) {
		t.Fatalf("completion lines = %v, want one for %d scanned and none failed", done, len(catalogue))
	}
}

// TestAnInterruptedSliceIsRetriedFromItsStart: an attempt that ends under a
// version returns an error, so the queue tries again, and neither counts that
// version as judged nor hands on past it.
func TestAnInterruptedSliceIsRetriedFromItsStart(t *testing.T) {
	ctx := context.Background()
	limit := &attemptLimit{}
	e, handle, log := sweepEnv(t, limit)
	var catalogue []uuid.UUID
	for _, n := range []string{"cut-a", "cut-b", "cut-c"} {
		catalogue = append(catalogue, e.publish(n, "public", benignFiles(handle, n, "1.0.0")).ID)
	}
	rid := nextRuleset(t, e)
	release, err := e.st.Queries().GetRulesetByID(ctx, rid)
	if err != nil {
		t.Fatal(err)
	}
	hq := &handlerQueue{}
	e.pipe.RegisterHandlers(hq)
	sweep := limit.attempt(hq.handlers[scan.JobRescanSweep])
	job := rulesetJob(t, release.Semver)

	limit.versions = 1
	if err := sweep(ctx, job); !errors.Is(err, context.Canceled) {
		t.Fatalf("a slice cut short under its second version returned %v, want its context's end", err)
	}
	if len(hq.kinds) != 0 {
		t.Fatalf("a slice cut short handed on %v", hq.args)
	}
	limit.versions = 0
	if err := sweep(ctx, job); err != nil {
		t.Fatal(err)
	}
	for _, id := range catalogue {
		if n := countRows(t, e, `
			SELECT count(*) FROM scan_runs
			WHERE version_id = $1 AND status <> 'running' AND ruleset_release_id = $2`, id, rid); n == 0 {
			t.Errorf("version %s was never scanned under the new ruleset", id)
		}
	}
	if done := logLines(t, log, "rescan sweep complete"); len(done) != 1 || done[0]["scanned"] != float64(len(catalogue)) {
		t.Fatalf("completion lines = %v, want one for the %d versions", done, len(catalogue))
	}
}

// TestASweepHandsOnItsPlaceAndItsCounts follows both sweeps of a ruleset job
// by job: each job deals with one version, newest first, and names the next
// place, the counts so far, the ruleset and the queue it came from.
func TestASweepHandsOnItsPlaceAndItsCounts(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		kind   string
		held   bool
		counts func(scan.RescanSweepArgs) int
	}{
		{scan.JobRescanSweep, false, func(a scan.RescanSweepArgs) int { return a.Rescan.Scanned }},
		{scan.JobRedoReviewQueue, true, func(a scan.RescanSweepArgs) int { return a.Redo.Published }},
	} {
		t.Run(c.kind, func(t *testing.T) {
			e, handle, _ := sweepEnv(t, &attemptLimit{})
			scores := map[scan.JudgeCategory]int{}
			if c.held {
				scores[scan.CatDeception] = 3
			}
			e.pipe.SetOrchestratorForTest(scan.NewOrchestrator(nil, scoredProvider{scores: &scores}, nil))
			var newestFirst []uuid.UUID
			for _, n := range []string{"place-a", "place-b", "place-c"} {
				name := n + suffix()
				newestFirst = append([]uuid.UUID{e.publish(name, "public", benignFiles(handle, name, "1.0.0")).ID}, newestFirst...)
			}
			scores = map[scan.JudgeCategory]int{}
			release, err := e.st.Queries().GetRulesetByID(ctx, nextRuleset(t, e))
			if err != nil {
				t.Fatal(err)
			}
			hq := &handlerQueue{}
			e.pipe.RegisterHandlers(hq)
			e.pipe.SetSweepSliceForTest(0)

			job := rulesetJob(t, release.Semver)
			for i, id := range newestFirst {
				if err := hq.handlers[c.kind](ctx, job); err != nil {
					t.Fatal(err)
				}
				if last := i == len(newestFirst)-1; last {
					break
				}
				if len(hq.kinds) != i+1 || hq.kinds[i] != c.kind+"@sandbox" {
					t.Fatalf("after %d versions the chain is %v, want one more %s on the sandbox queue", i+1, hq.kinds, c.kind)
				}
				next, ok := hq.args[i].(scan.RescanSweepArgs)
				if !ok || next.After == nil || *next.After != id || c.counts(next) != i+1 || next.RulesetSemver != release.Semver {
					t.Fatalf("job %d carries %+v, want ruleset %s, the place %s and %d counted", i+1, hq.args[i], release.Semver, id, i+1)
				}
				if job.Args, err = json.Marshal(next); err != nil {
					t.Fatal(err)
				}
			}
			if len(hq.kinds) != len(newestFirst)-1 {
				t.Fatalf("the last version's job handed on again: %v", hq.args)
			}
			for _, id := range newestFirst {
				if n := countRows(t, e, `SELECT count(*) FROM scan_runs WHERE version_id = $1 AND trigger = 'rescan'`, id); n != 1 {
					t.Errorf("version %s was scanned %d times, want once", id, n)
				}
			}
		})
	}
}

// TestTheWatchdogLeavesASubmissionThatWaitsForAWorker: the cap is the scan's.
// A submission still in the queue is waiting, however long, and one whose
// scan began within the cap is being scanned; a scan begun before it, and a
// submission whose job is gone, are stuck.
func TestTheWatchdogLeavesASubmissionThatWaitsForAWorker(t *testing.T) {
	ctx := context.Background()
	var river *queue.RiverClient
	e, handle, _ := sweepEnv(t, &attemptLimit{}, func(d *scan.PipelineDeps) {
		river = queue.NewRiverClient(d.Store, slog.New(slog.DiscardHandler))
		d.Jobs = river
	})
	e.reg.SetPipeline(scan.QueuePipeline{Q: river})
	// submit queues a submission's scan and ages the submission past the cap.
	submit := func(name string) storegen.AgentVersion {
		t.Helper()
		v := e.publish(name, "public", benignFiles(handle, name, "1.0.0"))
		if v.Status != string(registry.StatusScanning) {
			t.Fatalf("setup %s: status %s, want scanning", name, v.Status)
		}
		if _, err := e.st.Pool().Exec(ctx, `UPDATE agent_versions SET updated_at = now() - interval '2 hours' WHERE id = $1`, v.ID); err != nil {
			t.Fatal(err)
		}
		return v
	}
	lose := func(v storegen.AgentVersion) {
		t.Helper()
		if _, err := e.st.Pool().Exec(ctx, `DELETE FROM river_job WHERE args->>'versionId' = $1`, v.ID.String()); err != nil {
			t.Fatal(err)
		}
	}
	started := func(v storegen.AgentVersion, ago time.Duration) {
		t.Helper()
		id := mustV7(t)
		if _, err := e.st.Queries().CreateScanRun(ctx, storegen.CreateScanRunParams{
			ID: id, VersionID: v.ID, Trigger: "publish", RulesetReleaseID: nextRuleset(t, e), PolicySnapshot: []byte(`{}`),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.st.Pool().Exec(ctx, `UPDATE scan_runs SET started_at = $2 WHERE id = $1`, id, time.Now().Add(-ago)); err != nil {
			t.Fatal(err)
		}
	}
	waiting := submit("dog-waiting")
	scanning := submit("dog-scanning")
	started(scanning, scan.StuckScanCap-time.Minute)
	overdue := submit("dog-overdue")
	started(overdue, scan.StuckScanCap+time.Minute)
	lost := submit("dog-lost")
	lose(lost)

	if _, err := e.pipe.ReconcileStuckScans(ctx); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		why  string
		v    storegen.AgentVersion
		want registry.Status
	}{
		{"still in the queue", waiting, registry.StatusScanning},
		{"whose scan began within the cap", scanning, registry.StatusScanning},
		{"whose scan began before the cap", overdue, registry.StatusNeedsReview},
		{"whose job is gone", lost, registry.StatusNeedsReview},
	} {
		if got := statusOf(t, e, c.v.ID); got != string(c.want) {
			t.Errorf("a submission %s is %s, want %s", c.why, got, c.want)
		}
	}

	// Once its job is gone too, the one that waited is not parked for good.
	lose(waiting)
	if _, err := e.pipe.ReconcileStuckScans(ctx); err != nil {
		t.Fatal(err)
	}
	if got := statusOf(t, e, waiting.ID); got != string(registry.StatusNeedsReview) {
		t.Errorf("a submission whose job was lost while it waited is %s, want needs_review", got)
	}
}
