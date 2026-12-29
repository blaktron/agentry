package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/blaktron/agentry/internal/queue"
)

// sweepSlice is how long one job of a ruleset sweep scans before it hands
// the rest to the next one. A submission's scan on the same queue waits for
// one slice of each sweep at most, never for the whole catalogue, and an
// attempt that is cut short loses a slice's work, never the sweep's. It is
// far under the queue's limit on one attempt, which leaves nearly all of
// that limit to the version a slice ends with.
const sweepSlice = time.Minute

// RescanSweepArgs names the ruleset whose arrival scheduled a sweep, and
// where the sweep stands. A sweep is a chain of jobs: each scans versions
// for one slice and enqueues the next with After and the counts moved on, so
// the arguments are the sweep's whole progress. A sweep starts with neither.
type RescanSweepArgs struct {
	RulesetSemver string `json:"rulesetSemver,omitempty"`
	// After is the last version the sweep has dealt with; the next slice
	// starts below it.
	After *uuid.UUID `json:"after,omitempty"`
	// Rescan and Redo are the counts so far, for the kind of sweep the job is.
	Rescan RescanSummary `json:"rescan,omitzero"`
	Redo   RedoSummary   `json:"redo,omitzero"`
}

// sweepPage is one page of the versions a sweep has left, and how many it
// has left from that page on, the page included.
type sweepPage struct {
	ids       []uuid.UUID
	remaining int64
}

// sweep is one kind of ruleset sweep.
type sweep struct {
	kind string // its job kind
	name string // what its log lines call it
	// failed words the versions it could not judge, for the log.
	failed string
	// page lists the versions below after, newest first.
	page func(ctx context.Context, after *uuid.UUID) (sweepPage, error)
	// visit deals with one version and counts the outcome in at.
	visit func(ctx context.Context, id uuid.UUID, at *RescanSweepArgs)
	// counts are at's counts as log attributes, and how many versions failed.
	counts func(at RescanSweepArgs) ([]any, int)
}

// run takes the sweep on from at until no version is left or, once it has
// dealt with one, until the time is reached (the zero time never is). It
// returns how many versions are left. When ctx ends under a version, that
// version was cut short, not judged: at stays before it.
func (s sweep) run(ctx context.Context, at *RescanSweepArgs, until time.Time) (int64, error) {
	for {
		page, err := s.page(ctx, at.After)
		if err != nil {
			return 0, err
		}
		if len(page.ids) == 0 {
			return 0, nil
		}
		for i, id := range page.ids {
			next := *at
			s.visit(ctx, id, &next)
			if err := ctx.Err(); err != nil {
				return 0, fmt.Errorf("scan: %s cut short at version %s: %w", s.name, id, err)
			}
			next.After = &id
			*at = next
			if left := page.remaining - int64(i) - 1; left > 0 && !until.IsZero() && !time.Now().Before(until) {
				return left, nil
			}
		}
	}
}

// sweepJob is the sweep's queue handler: one slice, then the next job of the
// chain. That job joins the queue behind every scan already waiting, so
// submissions and reinstates are taken between two slices. A job that is cut
// short is retried from where its slice began.
func (p *Pipeline) sweepJob(q queue.Client, s sweep) queue.Handler {
	return func(ctx context.Context, job queue.Job) error {
		var at RescanSweepArgs
		_ = json.Unmarshal(job.Args, &at) // a job with no ruleset runs
		if run, err := p.ownRulesetJob(ctx, job, at); !run {
			return err
		}
		left, err := s.run(ctx, &at, time.Now().Add(p.sweepSlice))
		if err != nil {
			return err
		}
		if left == 0 {
			p.logSwept(ctx, s, at)
			return nil
		}
		if _, err := q.Enqueue(ctx, s.kind, "sandbox", at, queue.WithMaxAttempts(rulesetJobAttempts)); err != nil {
			return fmt.Errorf("scan: hand on the %s: %w", s.name, err)
		}
		counts, _ := s.counts(at)
		p.log.InfoContext(ctx, s.name+" in progress",
			append([]any{"ruleset", p.rulesetVer, "remaining", left}, counts...)...)
		return nil
	}
}

// logSwept records a finished sweep, at error level when it could not judge
// every version. That is not an error of the sweep, which did its job for
// everything it could read, but it must be visible: a published version with
// no archive is the sign of a database restored to a point past its publish.
func (p *Pipeline) logSwept(ctx context.Context, s sweep, at RescanSweepArgs) {
	counts, failed := s.counts(at)
	attrs := append([]any{"ruleset", p.rulesetVer}, counts...)
	if failed > 0 {
		p.log.ErrorContext(ctx, s.name+" completed with "+s.failed, attrs...)
		return
	}
	p.log.InfoContext(ctx, s.name+" complete", attrs...)
}
