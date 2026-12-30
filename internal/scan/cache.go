package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	storegen "github.com/blaktron/agentry/internal/store/gen"
)

// The results cache, keyed (digest, scanner, ruleset).
//
// A ruleset bump re-runs the deterministic scanners over every published
// version. Archives are content-addressed, so the same bytes under the same
// scanner and the same rule bundle can only produce the same findings, and
// a sweep can skip unchanged rule/digest pairs. Without the cache a sweep
// re-does the entire catalogue's work on every bundle release, and the
// cost of shipping a rule grows with the size of the registry.

// One part of S8 is not a function of the bytes: its publisher signals say
// who submitted a version and how often they publish. They are never cached,
// and a rescan that answers S8 from the cache works them out for the version
// it scans.

// cacheable reports whether the results cache holds a stage's result.
func cacheable(scanner string) bool {
	for _, s := range CacheableStages() {
		if s == scanner {
			return true
		}
	}
	return false
}

// digestFindings is findings without S8's publisher signals: the part that
// is the same for every version with these bytes.
func digestFindings(findings []Finding) []Finding {
	return slices.DeleteFunc(slices.Clone(findings), isPublisherSignal)
}

// mergeCachedStages folds cache hits into a resume set. Stages the caller
// already decided to skip win: a completed stage of THIS run is at least as
// fresh as anything cached. A hit is persisted as the run's own stage
// result, as a stage that ran is, so the run's report lists its findings.
func (p *Pipeline) mergeCachedStages(ctx context.Context, runID uuid.UUID, digest string, in *Input, resume Resume) (Resume, error) {
	q := p.st.Queries()
	if resume.Skip == nil {
		resume.Skip = map[string]bool{}
	}
	for _, scanner := range CacheableStages() {
		if resume.Skip[scanner] {
			continue
		}
		row, err := q.GetScanResultCache(ctx, storegen.GetScanResultCacheParams{
			ArchiveDigest: digest, Scanner: scanner, RulesetReleaseID: p.rulesetID,
		})
		if err != nil {
			if !errors.Is(err, pgx.ErrNoRows) {
				// A broken cache must never change a verdict: log and scan.
				p.log.Warn("scan: results cache lookup", "scanner", scanner, "err", err)
			}
			continue
		}
		var findings []Finding
		if err := json.Unmarshal(row.Findings, &findings); err != nil {
			p.log.Warn("scan: results cache decode", "scanner", scanner, "err", err)
			continue
		}
		// Dropped on the way out as well as on the way in: a stored signal
		// is about the submission that stored it.
		findings = digestFindings(findings)
		if scanner == "S8" {
			findings = append(findings, s8PublisherSignals(in)...)
		}
		if err := p.persistStage(ctx, runID, StageResult{Scanner: scanner, Findings: findings}); err != nil {
			return Resume{}, fmt.Errorf("scan: persist cached stage result: %w", err)
		}
		resume.Skip[scanner] = true
		resume.Findings = append(resume.Findings, findings...)
	}
	return resume, nil
}

// storeCachedStage records a clean stage result for reuse by later sweeps.
// Best-effort: a cache write failure costs time on the next sweep, nothing more.
func (p *Pipeline) storeCachedStage(ctx context.Context, digest string, res StageResult) {
	payload, err := json.Marshal(digestFindings(res.Findings))
	if err != nil {
		p.log.Warn("scan: results cache encode", "scanner", res.Scanner, "err", err)
		return
	}
	if err := p.st.Queries().UpsertScanResultCache(ctx, storegen.UpsertScanResultCacheParams{
		ArchiveDigest: digest, Scanner: res.Scanner, RulesetReleaseID: p.rulesetID,
		Findings: payload,
	}); err != nil {
		p.log.Warn("scan: results cache write", "scanner", res.Scanner, "err", err)
	}
}
