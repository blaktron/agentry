package registry

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/blaktron/agentry/internal/audit"
	"github.com/blaktron/agentry/internal/auth"
	"github.com/blaktron/agentry/internal/entitlements"
	storegen "github.com/blaktron/agentry/internal/store/gen"
	"github.com/blaktron/agentry/pkg/manifest"
)

// Status is a publication state. The state machine lives on
// agent_versions.status; every transition is audited and executed under
// SELECT … FOR UPDATE (single writer).
type Status string

// Publication states.
const (
	StatusSubmitted   Status = "submitted"
	StatusScanning    Status = "scanning"
	StatusNeedsReview Status = "needs_review"
	// StatusApproved is RESERVED and never written: review collapses
	// approval and publication into one needs_review → published
	// transition so the "no path to published skips the gate" property is
	// one edge, and no version can be stranded between the two. It stays in the enum because narrowing it is a
	// breaking API change; readers must tolerate it and will not see it.
	StatusApproved    Status = "approved"
	StatusPublished   Status = "published"
	StatusRejected    Status = "rejected"
	StatusYanked      Status = "yanked"
	StatusQuarantined Status = "quarantined"
	StatusBlocked     Status = "blocked"
	// StatusWithdrawn is a version its publisher took back while it waited
	// in human review. Terminal: a withdrawn version is never installable,
	// and its number stays consumed.
	StatusWithdrawn Status = "withdrawn"
)

// allowedTransitions encodes the state diagram. Keys are from-states.
//
// submitted → published is the one edge that does not pass the gate
// taken only by a version an organization's administrator chose to have
// admitted unscanned — scan_status = skipped, which SubmitVersion sets
// before the edge and TransitionInTx checks under the row lock — and such
// a version exists only on a private agent of the organization's, which
// cannot become public while it is published. For public content the
// property is unchanged: nothing reaches published except from scanning,
// needs_review or quarantined (TestNoPathToPublishedSkipsTheGateForAPublicAgent).
var allowedTransitions = map[Status][]Status{
	StatusSubmitted:   {StatusScanning, StatusPublished},
	StatusScanning:    {StatusPublished, StatusNeedsReview, StatusRejected},
	StatusNeedsReview: {StatusPublished, StatusRejected, StatusWithdrawn},
	// published → blocked is not drawn in the base diagram, which reaches
	// blocked only via quarantined. T&S confirming a malicious PUBLISHED
	// package needs one atomic step, not a quarantine it must immediately
	// supersede.
	StatusPublished:   {StatusQuarantined, StatusYanked, StatusBlocked},
	StatusQuarantined: {StatusPublished, StatusYanked, StatusBlocked},
	StatusBlocked:     {StatusQuarantined}, // platform reinstate path
	// rejected, yanked and withdrawn are terminal (yank is permanent; the
	// fix is a new version)
}

func transitionAllowed(from, to Status) bool {
	for _, t := range allowedTransitions[from] {
		if t == to {
			return true
		}
	}
	return false
}

// The scan statuses a version carries (agent_versions.scan_status):
// admitted through the pipeline, or skipped — no run, no findings, no
// attestation, the verdict "unscanned".
const (
	ScanStatusPipeline = "pipeline"
	ScanStatusSkipped  = "skipped"
)

// skipsTheGate says whether an edge reaches published without the gate.
// One does; it is open only to a version marked skipped, and the marking
// is SubmitVersion's alone, for an agent whose administrator set the
// flag. Every other edge into published is the gate's.
func skipsTheGate(from, to Status) bool {
	return from == StatusSubmitted && to == StatusPublished
}

// ErrUnscannedOnPublic reports a version admitted unscanned about to be
// published on an agent that is not a private one of an organization's —
// the state that is ruled out at every layer.
var ErrUnscannedOnPublic = errors.New("registry: an unscanned version is published only on a private organization agent")

// unscannedMayPublish locks the agent's row and says whether a version
// admitted unscanned may be published on it now: the agent is private and
// an organization's; and on the gate-skipping edge the flag is still set,
// so a flag cleared, a visibility changed or a quarantine placed since the
// submission began is seen here, not after. The lock is held to the end of the caller's
// transaction, which is what keeps UpdateAgent's own locked decision and
// this one from crossing.
func unscannedMayPublish(ctx context.Context, q *storegen.Queries, agentID uuid.UUID, from Status) error {
	a, err := q.GetAgentForUpdate(ctx, agentID)
	if err != nil {
		return fmt.Errorf("registry: lock agent: %w", err)
	}
	if a.Visibility != "private" || a.NamespaceKind != "org" || (from == StatusSubmitted && (!a.PipelineSkip || a.QuarantineState != "none")) {
		return ErrUnscannedOnPublic
	}
	return nil
}

// publishUnscanned admits a submitted version without a scan: one
// transaction that marks the version skipped and takes the
// gate-skipping edge, the agent's row locked and re-read inside it. It
// reports whether the version was published; false with no error means
// the agent was no longer one that may skip — the flag cleared, the
// agent made public — and the caller sends the version through the
// pipeline instead.
func (s *Service) publishUnscanned(ctx context.Context, versionID uuid.UUID, reason string, actorEvent audit.Event) (bool, error) {
	var res TransitionResult
	err := s.st.WithTx(ctx, func(q *storegen.Queries) error {
		n, err := q.MarkVersionScanSkipped(ctx, versionID)
		if err != nil {
			return fmt.Errorf("registry: mark version unscanned: %w", err)
		}
		if n != 1 {
			// Not submitted any more: something moved it, and the
			// gate's own edges are the only way on from here.
			return fmt.Errorf("%w: the version is no longer submitted", ErrBadTransition)
		}
		var terr error
		res, terr = s.TransitionInTx(ctx, q, versionID, StatusPublished, reason, actorEvent)
		return terr
	})
	if errors.Is(err, ErrUnscannedOnPublic) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	s.EmitTransition(ctx, res)
	return true, nil
}

// ErrBadTransition reports a state-machine violation.
var ErrBadTransition = errors.New("registry: illegal state transition")

// ErrVersionMoved reports that a transition's precondition failed: the
// version was no longer in the state the caller decided from (a decision
// reached late, after the watchdog routed the version to review). The caller's decision is stale, not wrong; it stops.
var ErrVersionMoved = errors.New("registry: version moved before the transition")

// ErrNotInReview reports a withdrawal of a version that is not waiting in
// human review: still scanning, already decided, or never held.
var ErrNotInReview = errors.New("registry: the version is not waiting in review")

// Withdraw takes back a version waiting in human review on its publisher's
// word: the pending review item closes as withdrawn and the version moves
// to the terminal withdrawn state, in one transaction, so the two cannot
// disagree. The item is closed first, with the same "still pending" guard a
// reviewer's decision takes, so whichever of a decision and a withdrawal
// commits first wins and the other changes nothing. A version whose item a
// reviewer already decided (an approval waiting for its signature, say) is
// not withdrawn.
func (s *Service) Withdraw(ctx context.Context, versionID, by uuid.UUID, reason string, actorEvent audit.Event) error {
	var res TransitionResult
	err := s.st.WithTx(ctx, func(q *storegen.Queries) error {
		row, err := q.GetVersionByID(ctx, versionID)
		if err != nil {
			return fmt.Errorf("registry: load version: %w", err)
		}
		if Status(row.Status) != StatusNeedsReview {
			return fmt.Errorf("%w: %s is %s", ErrNotInReview, row.Version, row.Status)
		}
		rationale := "withdrawn by the publisher"
		if reason != "" {
			rationale += ": " + reason
		}
		itemID, err := q.WithdrawPendingReviewItem(ctx, storegen.WithdrawPendingReviewItemParams{
			VersionID: versionID, DecidedBy: &by, Rationale: &rationale,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: %s has no open review item", ErrNotInReview, row.Version)
		}
		if err != nil {
			return fmt.Errorf("registry: close review item: %w", err)
		}
		e := actorEvent
		e.Action = audit.ActionVersionWithdraw
		e.TargetKind, e.TargetID = "review_item", itemID
		e.Detail = map[string]any{"version_id": versionID.String(), "version": row.Version, "reason": reason}
		if err := s.aud.Write(ctx, q, e); err != nil {
			return err
		}
		res, err = s.TransitionInTx(ctx, q, versionID, StatusWithdrawn, rationale, actorEvent)
		if errors.Is(err, ErrBadTransition) {
			return fmt.Errorf("%w: %v", ErrNotInReview, err)
		}
		return err
	})
	if err != nil {
		return err
	}
	s.EmitTransition(ctx, res)
	return nil
}

// Version aliases the row type.
type Version = storegen.AgentVersion

// Pipeline is what happens after a version enters the machine: the scan
// orchestrator. Implementations run AFTER the submission transaction commits.
//
// The error return is load-bearing: a hand-off that fails (queue down, scan
// crashed) leaves the version parked in `scanning`, and a seam that cannot
// report that made the failure invisible to the submitter and to the logs.
type Pipeline interface {
	VersionSubmitted(ctx context.Context, versionID uuid.UUID) error
}

// SetPipeline wires the post-submission pipeline.
func (s *Service) SetPipeline(p Pipeline) { s.pipeline = p }

// ErrScanNotScheduled reports that a version was recorded but its scan could
// not be started. The version stays in `scanning`; the pipeline watchdog
// routes it to review once it passes the 30-minute cap.
var ErrScanNotScheduled = errors.New("registry: version recorded but its scan could not be scheduled")

// TransitionResult describes a committed transition. Event is the webhook name for the edge, or "" when the edge has no external event.
type TransitionResult struct {
	AgentID   uuid.UUID
	VersionID uuid.UUID
	Version   string
	From      Status
	To        Status
	Reason    string
	Event     string
	// Cause is what the pipeline said about a transition it made (zero for
	// every other actor), carried onto the event.
	Cause TransitionCause
}

// TransitionCause is the pipeline's account of a transition it made. A
// PipelineError is the platform's own fault — a stage error, a fatal
// report, a scan that never finished — routing the version to review with
// an S0/pipeline-error finding; an extension that charged for the
// submission refunds on it.
type TransitionCause struct {
	PipelineError bool
	ScanRunID     uuid.UUID
}

// Transition moves a version to a new status with full state-machine enforcement:
// row lock, edge validation, audit, and latest-published maintenance.
func (s *Service) Transition(ctx context.Context, versionID uuid.UUID, to Status, reason string, actorEvent audit.Event) error {
	return s.TransitionWith(ctx, versionID, to, reason, actorEvent, TransitionCause{})
}

// TransitionWith is Transition with the pipeline's cause on the event.
func (s *Service) TransitionWith(ctx context.Context, versionID uuid.UUID, to Status, reason string, actorEvent audit.Event, cause TransitionCause) error {
	return s.transitionWith(ctx, versionID, "", to, reason, actorEvent, cause, nil)
}

// TransitionFrom is TransitionWith with a precondition: the version must
// still be in `from` under the row lock, or nothing moves and
// ErrVersionMoved says so. A decision made about a version in one state
// must not be applied to it in another — a scan's verdict reaching a
// version the watchdog has since handed to a reviewer.
func (s *Service) TransitionFrom(ctx context.Context, versionID uuid.UUID, from, to Status, reason string, actorEvent audit.Event, cause TransitionCause) error {
	return s.transitionWith(ctx, versionID, from, to, reason, actorEvent, cause, nil)
}

// TransitionAlong is TransitionFrom with a step of the caller's own in the
// same transaction, for what must be true exactly when the version has moved:
// the review item of a version held for a person. When along fails, nothing
// moves.
func (s *Service) TransitionAlong(ctx context.Context, versionID uuid.UUID, from, to Status, reason string, actorEvent audit.Event, cause TransitionCause, along func(q *storegen.Queries) error) error {
	return s.transitionWith(ctx, versionID, from, to, reason, actorEvent, cause, along)
}

func (s *Service) transitionWith(ctx context.Context, versionID uuid.UUID, expectFrom, to Status, reason string, actorEvent audit.Event, cause TransitionCause, along func(q *storegen.Queries) error) error {
	var res TransitionResult
	err := s.st.WithTx(ctx, func(q *storegen.Queries) error {
		if expectFrom != "" {
			row, err := q.GetVersionForUpdate(ctx, versionID)
			if err != nil {
				return fmt.Errorf("registry: lock version: %w", err)
			}
			if Status(row.Status) != expectFrom {
				return fmt.Errorf("%w: %s is %s, the decision was made from %s", ErrVersionMoved, row.Version, row.Status, expectFrom)
			}
		}
		var terr error
		if res, terr = s.TransitionInTx(ctx, q, versionID, to, reason, actorEvent); terr != nil || along == nil {
			return terr
		}
		return along(q)
	})
	if err != nil {
		return err
	}
	res.Cause = cause
	s.EmitTransition(ctx, res)
	return nil
}

// TransitionInTx is Transition's body, executed inside a transaction the
// caller owns. It exists so a decision that must be atomic with its
// transition — a review verdict, say — commits as one unit instead of
// leaving the two halves able to disagree. Callers MUST pass the returned
// result to EmitTransition after their transaction commits.
func (s *Service) TransitionInTx(ctx context.Context, q *storegen.Queries, versionID uuid.UUID, to Status, reason string, actorEvent audit.Event) (TransitionResult, error) {
	row, err := q.GetVersionForUpdate(ctx, versionID)
	if err != nil {
		return TransitionResult{}, fmt.Errorf("registry: lock version: %w", err)
	}
	from := Status(row.Status)
	res := TransitionResult{
		AgentID: row.AgentID, VersionID: row.ID, Version: row.Version, From: from, To: to, Reason: reason,
		Event: transitionEvent(from, to),
	}
	if !transitionAllowed(from, to) {
		return TransitionResult{}, fmt.Errorf("%w: %s → %s", ErrBadTransition, from, to)
	}
	if skipsTheGate(from, to) && row.ScanStatus != ScanStatusSkipped {
		// The gate-skipping edge is for a version admitted unscanned and
		// nothing else: a submitted version that was not so marked goes
		// through scanning like every other.
		return TransitionResult{}, fmt.Errorf("%w: %s → %s without a skipped scan", ErrBadTransition, from, to)
	}
	if to == StatusPublished && row.ScanStatus == ScanStatusSkipped {
		// A version admitted unscanned is published only on a private
		// agent of an organization's — on the gate-skipping edge, and on
		// the edge from quarantine alike — read here under the
		// agent's row lock, so a visibility change racing this transition
		// cannot put an unscanned version on a public agent.
		if err := unscannedMayPublish(ctx, q, row.AgentID, from); err != nil {
			return TransitionResult{}, err
		}
	}
	var reasonPtr, yankPtr *string
	if reason != "" {
		reasonPtr = &reason
		if to == StatusYanked {
			yankPtr = &reason
		}
	}
	if err := q.SetVersionStatus(ctx, storegen.SetVersionStatusParams{
		ID: versionID, Status: string(to), StatusReason: reasonPtr, YankReason: yankPtr,
	}); err != nil {
		return TransitionResult{}, err
	}
	// A version that leaves `published` is no longer an installable
	// dependency risk: its open MCP dependency alerts close with the new
	// state as the reason.
	if from == StatusPublished && to != StatusPublished {
		r := "version-" + string(to)
		if _, err := q.ResolveMCPDependencyAlertsForVersion(ctx, storegen.ResolveMCPDependencyAlertsForVersionParams{
			VersionID: versionID, ResolvedReason: &r,
		}); err != nil {
			return TransitionResult{}, fmt.Errorf("resolve dependency alerts: %w", err)
		}
	}
	// Maintain agents.latest_published_version_id on entry/exit of
	// published (a denormalized pointer).
	if to == StatusPublished || from == StatusPublished {
		if err := q.RecomputeAgentLatestPublished(ctx, row.AgentID); err != nil {
			return TransitionResult{}, err
		}
	}
	// A publish is what makes a release's modes true of the agent: the
	// row's modes follow the manifest just published, the same
	// denormalisation as the pointer above. Yanks and blocks leave it;
	// the next publish sets it again. A snapshot with no modes (the
	// withdrawn kind) sets nothing.
	var publishedModes []string
	if to == StatusPublished {
		if m, err := manifest.Parse(row.Manifest); err == nil {
			for _, mode := range m.SupportedModes() {
				publishedModes = append(publishedModes, string(mode))
			}
		}
		if len(publishedModes) > 0 {
			if err := q.UpdateAgentSettings(ctx, storegen.UpdateAgentSettingsParams{ID: row.AgentID, Modes: publishedModes}); err != nil {
				return TransitionResult{}, fmt.Errorf("registry: agent modes on publish: %w", err)
			}
		}
	}
	e := actorEvent
	e.Action = audit.ActionVersionTransition
	e.TargetKind, e.TargetID = "agent_version", versionID
	e.Detail = map[string]any{"from": string(from), "to": string(to), "reason": reason, "version": row.Version}
	if publishedModes != nil {
		e.Detail["modes"] = publishedModes
	}
	if err := s.aud.Write(ctx, q, e); err != nil {
		return TransitionResult{}, err
	}
	return res, nil
}

// EmitTransition fans a committed transition out to the event sink.
// Best-effort: the sink logs its own errors and never affects the transition.
func (s *Service) EmitTransition(ctx context.Context, res TransitionResult) {
	if s.unpublished != nil && res.From == StatusPublished && res.To != StatusPublished {
		s.unpublished(ctx, res)
	}
	if s.eventSink == nil || res.Event == "" {
		return
	}
	payload := map[string]any{
		"version": res.Version, "versionId": res.VersionID.String(),
		"from": string(res.From), "to": string(res.To), "reason": res.Reason,
	}
	if res.Cause.PipelineError {
		payload["pipelineError"] = true
		payload["scanRunId"] = res.Cause.ScanRunID.String()
	}
	s.eventSink(ctx, res.AgentID, res.Event, payload)
}

// EmitAgentEvent publishes a non-transition agent event — today the
// advisory the rescan path drafts.
func (s *Service) EmitAgentEvent(ctx context.Context, agentID uuid.UUID, event string, payload map[string]any) {
	if s.eventSink == nil || event == "" {
		return
	}
	s.eventSink(ctx, agentID, event, payload)
}

// transitionEvent maps a state-machine edge to the webhook event, or ""
// when the edge has no external event.
func transitionEvent(from, to Status) string {
	switch to {
	case StatusPublished:
		if from == StatusQuarantined {
			return "agent.reinstated"
		}
		return "version.published"
	case StatusRejected:
		return "version.rejected"
	case StatusNeedsReview:
		return "version.needs_review"
	case StatusYanked:
		return "version.yanked"
	case StatusQuarantined:
		return "agent.quarantined"
	default:
		return ""
	}
}

// SubmitInput carries one publication submission. Workspace is a
// directory holding the exact tree to publish; the handler prepares it from
// `git archive` (git-tag source) or the uploaded archive (cli-upload).
type SubmitInput struct {
	Source        string // git-tag | cli-upload
	Tag           string // git-tag source: the vX.Y.Z tag
	CommitSHA     string
	Workspace     string
	ClaimedDigest string // cli-upload: client digest to cross-check (may be empty)
	// DraftRun is the hosted draft a cli-upload says it was published
	// from. A claim only: the scan asks the extension's DraftProvenance
	// whether it holds, and the client is never believed.
	DraftRun *uuid.UUID
	// KnowledgeShipping is the publisher's confirmation of the packs an
	// upload ships; a tag-built submission carries none.
	KnowledgeShipping *KnowledgeShipping
	// shippedVia names how a tag-built release's shipped packs are
	// recorded, in place of ShippedViaTagPush: a fork's first version is
	// copied, not pushed.
	shippedVia string
	// pipeline, when set, is where the version goes once recorded, in place
	// of the service's own: a fork's first version and a pushed tag are
	// submitted by a worker, whose service keeps no hand-off of its own.
	pipeline Pipeline
	// submitterIPHash, when set, is SubmitterIPHash as taken at the door: a
	// worker submitting a pushed tag has no request to take it from.
	submitterIPHash string
}

// skipsPipeline says whether a submission to the agent is admitted
// without a scan: the administrator's flag is set, the agent is a
// private one of an organization's, and the organization's tier includes
// unscanned agents now. A resolver that cannot answer is "no": the
// version is scanned.
func (s *Service) skipsPipeline(ctx context.Context, a Agent) bool {
	if !a.PipelineSkip || a.Visibility != "private" || a.NamespaceKind != "org" || a.QuarantineState != "none" {
		return false
	}
	f, err := s.Entitlements().Features(ctx, entitlements.ForOrg(a.NamespaceID))
	if err != nil {
		s.logger().Error("registry: unscanned agents: features", "agent", a.Namespace+"/"+a.Name, "err", err)
		return false
	}
	return f.UnscannedAgents
}

// The publish-velocity quota and the archive quotas both come from the
// entitlements Resolver. subjectFor maps an agent onto the subject
// whose plan governs it: the owning org, or the user whose personal namespace
// holds it.
func subjectFor(a Agent) entitlements.Subject {
	if a.NamespaceKind == "org" {
		return entitlements.ForOrg(a.NamespaceID)
	}
	return entitlements.ForUser(a.NamespaceID)
}

// ErrValidation carries manifest/validation failures to the API layer.
type ErrValidation struct{ Issues []error }

func (e *ErrValidation) Error() string {
	msgs := make([]string, 0, len(e.Issues))
	for _, i := range e.Issues {
		msgs = append(msgs, i.Error())
	}
	return "registry: validation failed: " + strings.Join(msgs, "; ")
}

// judged is a submission every gate of the core has passed, and what judging it
// read.
type judged struct {
	manifest  *manifest.Manifest
	canonical []byte
	files     []manifest.FileInfo
	shipped   *shippedKnowledge
}

// judge runs every gate of the core over a submission and records nothing. ahead
// is how many submissions of the same agent are certain to come before this
// one and are not recorded yet, for the daily quota.
func (s *Service) judge(ctx context.Context, p *auth.Principal, a Agent, in SubmitInput, ahead int) (judged, error) {
	if p == nil || p.Anonymous {
		return judged{}, auth.ErrUnauthorized
	}
	// A retired agent takes no submission until it is restored,
	// whichever door the submission came through.
	if a.RetiredAt != nil {
		return judged{}, ErrRetired
	}
	// The quotas for this agent's owner, resolved once and used for both the
	// publish-velocity check and the archive limits below.
	lim, err := s.Entitlements().Limits(ctx, subjectFor(a))
	if err != nil {
		return judged{}, fmt.Errorf("registry: entitlements: %w", err)
	}

	// Publish-velocity quota.
	today, err := s.st.Queries().CountVersionsToday(ctx, a.ID)
	if err != nil {
		return judged{}, err
	}
	if today+int64(ahead) >= lim.VersionsPerDay {
		return judged{}, fmt.Errorf("%w: this QuickAgent has reached its quota of %d versions a day. Submit this one tomorrow, or ask the server's administrator to raise the quota",
			ErrDenied, lim.VersionsPerDay)
	}

	// Inventory the workspace and validate the manifest against it.
	files, err := WalkWorkspace(in.Workspace)
	if err != nil {
		return judged{}, fmt.Errorf("registry: walk workspace: %w", err)
	}
	rawManifest, err := os.ReadFile(in.Workspace + "/agent.yaml") //nolint:gosec // server-created workspace
	if err != nil {
		return judged{}, &ErrValidation{Issues: []error{errors.New("the submission has no agent.yaml")}}
	}
	m, err := manifest.Parse(rawManifest)
	if err != nil {
		return judged{}, &ErrValidation{Issues: []error{err}}
	}
	existing, err := s.existingVersions(ctx, a.ID)
	if err != nil {
		return judged{}, err
	}
	// V8's archive quotas come from the resolver too, so an org on a larger
	// plan gets a larger archive without a second source of truth.
	quotas := manifest.Quotas{
		MaxArchiveBytes:   lim.Archive.MaxBytes,
		MaxFiles:          lim.Archive.MaxFiles,
		MaxFileBytes:      lim.Archive.MaxFileBytes,
		MaxImageFileBytes: lim.Archive.MaxImageFileBytes,
		MaxTextBytes:      lim.Archive.MaxTextBytes,
	}
	issues := manifest.ValidateInContext(m, manifest.Context{
		Namespace:        a.Namespace,
		Name:             a.Name,
		TagVersion:       in.Tag,
		ExistingVersions: existing,
		Public:           a.Visibility == "public",
		Files:            files,
		Quotas:           &quotas,
		// V9 reads the skill entrypoint out of the server-created
		// workspace; the path was validated repo-relative by V4.
		ReadFile: func(p string) ([]byte, error) {
			return os.ReadFile(filepath.Join(in.Workspace, filepath.FromSlash(p))) //nolint:gosec // validated repo-relative path in a server-created workspace
		},
	})
	if blocking := manifest.Blocking(issues); len(blocking) > 0 {
		return judged{}, &ErrValidation{Issues: blocking}
	}

	canonical, err := manifest.CanonicalJSON(m)
	if err != nil {
		return judged{}, err
	}

	// 2FA before public publish. Checked here rather than in a
	// handler so it covers BOTH sources: the CLI upload and the git-tag
	// auto-publish that a push triggers without any API call.
	if err := s.checkPublicPublish2FA(ctx, p, a); err != nil {
		return judged{}, err
	}
	// Policy knobs that reject at V-validation time: blocked
	// capabilities, disallowed licenses, missing evals.
	if s.policyGate != nil {
		if issues := s.policyGate.CheckSubmission(ctx, PolicySubmission{
			NamespaceKind: a.NamespaceKind,
			NamespaceID:   a.NamespaceID,
			Public:        a.Visibility == "public",
			License:       m.License,
			ManifestJSON:  canonical,
			Files:         files,
		}); len(issues) > 0 {
			return judged{}, &ErrValidation{Issues: issues}
		}
	}

	// The packs the release ships are confirmed by its publisher, and each
	// origin it claims is true, before anything is stored.
	shipped, err := s.checkKnowledgeShipping(ctx, p, a, m, in, time.Now().UTC())
	if err != nil {
		return judged{}, err
	}
	return judged{manifest: m, canonical: canonical, files: files, shipped: shipped}, nil
}

// SubmitVersion validates, archives, records, and hands the version to the
// pipeline: submitted→scanning.
func (s *Service) SubmitVersion(ctx context.Context, p *auth.Principal, a Agent, in SubmitInput, actorEvent audit.Event) (Version, error) {
	// A git-tag submission on a role that hands the archive write off
	// (the git role) builds the archive for its digest and leaves the
	// store to the worker.
	deferStore := s.archiveHandOff != nil && in.Source == SourceGitTag
	if s.blobs == nil && !deferStore {
		return Version{}, errors.New("registry: no blob store configured")
	}

	j, err := s.judge(ctx, p, a, in, 0)
	if err != nil {
		return Version{}, err
	}
	m, canonical, files, shipped := j.manifest, j.canonical, j.files, j.shipped

	// Admission (admission.go): after every core gate, before anything is
	// stored. From here on, a failure hands the ticket back.
	ticket, err := s.admit(ctx, Admission{
		Kind: AdmissionKindVersionSubmit, Subject: subjectFor(a), Submitter: p.UserID,
		AgentID: a.ID, Visibility: a.Visibility, Source: in.Source,
	})
	if err != nil {
		return Version{}, err
	}
	admitted := false
	defer func() {
		if !admitted {
			s.void(ctx, ticket)
		}
	}()

	// Deterministic archive from the allowlist.
	include := manifest.ResolveInclude(m.Publish.Include, files)
	// Stage through a temp buffer file: the key depends on the digest.
	tmp, err := os.CreateTemp("", "agentry-archive-*")
	if err != nil {
		return Version{}, err
	}
	defer func() { _ = os.Remove(tmp.Name()); _ = tmp.Close() }()
	info, err := stageArchive(in.Workspace, include, tmp)
	if err != nil {
		return Version{}, err
	}

	// cli-upload: never trust client packing — the server-built
	// digest is authoritative; a claimed digest must agree. The same files
	// packed by a client built with another release of the archive
	// compressor give another digest, so the message names that cause: the
	// person cannot fix anything but the client.
	if in.ClaimedDigest != "" && in.ClaimedDigest != info.Digest {
		return Version{}, &ErrValidation{Issues: []error{
			fmt.Errorf("the client packed this archive differently from the registry (client digest %s, registry digest %s): "+
				"update the client to a release that matches this registry, then publish again",
				in.ClaimedDigest, info.Digest)}}
	}

	key := ArchiveKey(info.Digest)
	if !deferStore {
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			return Version{}, err
		}
		if err := s.blobs.Put(ctx, key, tmp); err != nil {
			return Version{}, fmt.Errorf("registry: store archive: %w", err)
		}
	}

	// The contract a person consents to: the capabilities and the names of
	// the knowledge packs the release ships.
	caps, err := json.Marshal(m.Contract())
	if err != nil {
		return Version{}, err
	}

	var shippingRecord []byte
	if shipped != nil {
		shippingRecord = shipped.record
	}
	versionID := newUUID()
	// A version whose archive is stored enters the scan in the transaction
	// that records it: a version left in `submitted` is one nobody scans, and
	// its number is spent. The other two leave later, each by its own door.
	scanNow := !deferStore && !s.skipsPipeline(ctx, a)
	var entered TransitionResult
	err = s.st.WithTx(ctx, func(q *storegen.Queries) error {
		// The agent as it is now, under its row lock: a delete or a retire
		// that landed after this submission resolved the agent must not
		// have a version arrive behind it. Tombstone takes
		// the same lock and counts in-flight versions under it.
		locked, err := q.GetAgentForUpdate(ctx, a.ID)
		if err != nil {
			return fmt.Errorf("registry: lock agent: %w", err)
		}
		if locked.DeletedAt != nil {
			return ErrNotFound
		}
		if locked.RetiredAt != nil {
			return ErrRetired
		}
		// The submitting address, keyed and month-rotated:
		// the middleware resolved it once onto the context, for the API
		// upload and the git push alike.
		var ipHash *string
		if h := cmp.Or(in.submitterIPHash, s.SubmitterIPHash(ctx)); h != "" {
			ipHash = &h
		}
		v, err := q.CreateAgentVersion(ctx, storegen.CreateAgentVersionParams{
			ID: versionID, AgentID: a.ID, Version: m.Version,
			CommitSha: in.CommitSHA, Manifest: canonical, Capabilities: caps,
			Channel: string(m.EffectiveChannel()), SubmittedBy: p.UserID, Source: in.Source,
			SubmitterIpHash: ipHash, DraftRun: in.DraftRun, KnowledgeShipping: shippingRecord,
		})
		if err != nil {
			return err
		}
		// An agent created without a summary takes the manifest's, so a
		// published agent never lists as empty. A summary set on the agent
		// stays.
		if locked.Summary == "" {
			if err := q.SetAgentSummaryIfEmpty(ctx, storegen.SetAgentSummaryIfEmptyParams{
				ID: a.ID, Summary: truncateRunes(strings.TrimSpace(m.Summary), manifest.MaxSummaryChars),
			}); err != nil {
				return err
			}
		}
		if err := q.SetVersionArchive(ctx, storegen.SetVersionArchiveParams{
			ID: v.ID, ArchiveDigest: &info.Digest, ArchiveKey: &key, ArchiveSize: &info.Size,
		}); err != nil {
			return err
		}
		e := actorEvent
		e.Action = audit.ActionVersionSubmit
		if a.NamespaceKind == "org" {
			e.OrgID = a.NamespaceID
		}
		e.TargetKind, e.TargetID = "agent_version", v.ID
		e.Detail = map[string]any{
			"agent": a.Namespace + "/" + a.Name, "version": m.Version,
			"source": in.Source, "digest": info.Digest, "channel": string(m.EffectiveChannel()),
		}
		if err := s.aud.Write(ctx, q, e); err != nil {
			return err
		}
		if shipped != nil {
			if err := s.auditShippedOrgPacks(ctx, q, actorEvent, a, v, shipped.orgPacks); err != nil {
				return err
			}
		}
		if !scanNow {
			return nil
		}
		entered, err = s.TransitionInTx(ctx, q, v.ID, StatusScanning, enteredReason, actorEvent)
		return err
	})
	if err != nil {
		if isUniqueViolationErr(err) {
			return Version{}, fmt.Errorf("%w: version %s already exists; versions are immutable", ErrDenied, m.Version)
		}
		return Version{}, err
	}
	admitted = true // the row is committed; the ticket is spent

	// The submission itself is an event in the webhook catalog, before any
	// scan outcome.
	submitted := map[string]any{
		"version": m.Version, "source": in.Source, "channel": string(m.EffectiveChannel()),
	}
	if ticket.ID != "" {
		// The admission ticket lets the Admitter tie its debit to the
		// version the core created for it.
		submitted["admissionTicket"] = ticket.ID
		submitted["versionId"] = versionID.String()
	}
	sysEvent := actorEvent

	if deferStore {
		// The row records the digest and key; the object is not there yet.
		// The worker rebuilds the archive from the recorded commit, checks
		// it against the digest, stores it, and enters the machine
		// (StoreTagArchive). Until then the version is `submitted`, and a
		// store job that never succeeds is the watchdog's
		// (ReconcileStuckSubmissions). The submission event goes out now,
		// from here: it ties the admission ticket to the version, so a
		// version the watchdog rejects is refunded like any other
		// pipeline error.
		s.EmitAgentEvent(ctx, a.ID, "version.submitted", submitted)
		if err := s.archiveHandOff.StoreTagArchive(ctx, StoreTagArchiveArgs{VersionID: versionID}); err != nil {
			s.logger().Error("registry: archive hand-off failed; version left in submitted",
				"version", versionID, "agent", a.Namespace+"/"+a.Name, "err", err)
			v, gerr := s.st.Queries().GetVersionByID(ctx, versionID)
			if gerr != nil {
				return Version{}, gerr
			}
			return v, fmt.Errorf("%w: %v", ErrScanNotScheduled, err)
		}
		return s.st.Queries().GetVersionByID(ctx, versionID)
	}
	pipeline := s.pipeline
	if in.pipeline != nil {
		pipeline = in.pipeline
	}
	if scanNow {
		s.EmitTransition(ctx, entered)
		return s.handToPipeline(ctx, a, versionID, submitted, pipeline)
	}
	return s.enterPipeline(ctx, a, versionID, submitted, sysEvent, pipeline)
}

// enteredReason is the status reason of a version entering its scan.
const enteredReason = "archive built"

// enterPipeline takes a recorded version whose archive is in the store
// into the machine: published unscanned when its agent skips the pipeline,
// otherwise submitted → scanning and handed to the pipeline. submitted is
// the version.submitted event's payload, or nil when the event already
// went out (a handed-off git-tag submission, emitted where it was
// recorded).
func (s *Service) enterPipeline(ctx context.Context, a Agent, versionID uuid.UUID, submitted map[string]any, sysEvent audit.Event, pipeline Pipeline) (Version, error) {
	// An agent its organization's administrator took off the pipeline:
	// the version is published as submitted, marked skipped first so the
	// one gate-skipping edge will take it, with no scan run and no
	// attestation, and served everywhere as unscanned. Only while
	// the agent is still private, still an organization's, and the tier
	// still includes it — each read again here, since the flag was set
	// earlier and any of them may have changed; otherwise the version
	// goes through the pipeline like every other (fail closed).
	if s.skipsPipeline(ctx, a) {
		published, err := s.publishUnscanned(ctx, versionID, "published unscanned (pipeline: skip)", sysEvent)
		if err != nil {
			return Version{}, err
		}
		if published {
			if submitted != nil {
				submitted["scanStatus"] = ScanStatusSkipped
				s.EmitAgentEvent(ctx, a.ID, "version.submitted", submitted)
			}
			return s.st.Queries().GetVersionByID(ctx, versionID)
		}
		// The agent stopped being one that may skip between the
		// caller's read and the lock: through the pipeline it goes.
	}

	// Enter the machine: submitted → scanning, then hand off.
	if err := s.Transition(ctx, versionID, StatusScanning, enteredReason, sysEvent); err != nil {
		return Version{}, err
	}
	return s.handToPipeline(ctx, a, versionID, submitted, pipeline)
}

// handToPipeline hands a version in `scanning` to the pipeline. submitted is
// enterPipeline's.
func (s *Service) handToPipeline(ctx context.Context, a Agent, versionID uuid.UUID, submitted map[string]any, pipeline Pipeline) (Version, error) {
	if submitted != nil {
		s.EmitAgentEvent(ctx, a.ID, "version.submitted", submitted)
	}
	if pipeline != nil {
		if perr := pipeline.VersionSubmitted(ctx, versionID); perr != nil {
			// The version row is committed and sitting in `scanning`; there is
			// nothing to roll back. Report it instead of returning a 202 that
			// promises a scan nobody scheduled — the watchdog will route it to
			// review at the 30-minute cap.
			s.logger().Error("registry: pipeline hand-off failed; version left in scanning",
				"version", versionID, "agent", a.Namespace+"/"+a.Name, "err", perr)
			v, gerr := s.st.Queries().GetVersionByID(ctx, versionID)
			if gerr != nil {
				return Version{}, gerr
			}
			return v, fmt.Errorf("%w: %v", ErrScanNotScheduled, perr)
		}
	}

	return s.st.Queries().GetVersionByID(ctx, versionID)
}

// checkPublicPublish2FA enforces the 2FA gate: publishing to a public
// namespace requires a second factor the sign-in provider asserted for the
// submitting account. Enabled by the api/worker wiring under
// auth.requireIdpMFA outside dev mode; config validation already forbids
// devMode in a prod env.
func (s *Service) checkPublicPublish2FA(ctx context.Context, p *auth.Principal, a Agent) error {
	if !s.require2FAPublic || a.Visibility != "public" {
		return nil
	}
	u, err := s.st.Queries().GetUserByID(ctx, p.UserID)
	if err != nil {
		// Fail closed: we could not establish that 2FA is on.
		return fmt.Errorf("registry: verify two-factor enrollment: %w", err)
	}
	// A second factor the sign-in provider asserted (users.idp_mfa_at) is
	// the evidence.
	if u.IdpMfaAt == nil {
		return fmt.Errorf("%w: a public namespace needs two-factor authentication on the account: sign in with a second factor at your sign-in provider", ErrTwoFactorRequired)
	}
	return nil
}

// stageArchive builds the deterministic archive into dst and returns its
// identity. BuildArchive runs on its own goroutine because it writes to a
// pipe; the two rules that keep that safe are (a) the reader end is ALWAYS
// closed with an error, so a builder parked in pw.Write is released rather
// than blocking forever on a dst write failure, and (b) we wait for the
// builder before returning, so no goroutine outlives this call.
func stageArchive(root string, include []manifest.FileInfo, dst io.Writer) (ArchiveInfo, error) {
	pr, pw := io.Pipe()
	type built struct {
		info ArchiveInfo
		err  error
	}
	done := make(chan built, 1)
	go func() {
		info, err := BuildArchive(root, include, pw)
		_ = pw.CloseWithError(err)
		done <- built{info: info, err: err}
	}()

	_, copyErr := io.Copy(dst, pr)
	// Unblock the builder unconditionally: on a copy failure it is otherwise
	// asleep in pw.Write with nobody left to read.
	if copyErr != nil {
		_ = pr.CloseWithError(copyErr)
	} else {
		_ = pr.Close()
	}
	b := <-done

	// The build error is the more informative one when both fire: a copy
	// failure is usually just the pipe reporting the build's own abort.
	if b.err != nil {
		return ArchiveInfo{}, fmt.Errorf("registry: build archive: %w", b.err)
	}
	if copyErr != nil {
		return ArchiveInfo{}, fmt.Errorf("registry: stage archive: %w", copyErr)
	}
	return b.info, nil
}

// ErrTagSubmissionUnavailable reports that this process cannot read the
// git repositories (no repository storage), so it cannot build a package
// from a tag. A tag push to the git service, or an uploaded package, still
// publishes.
var ErrTagSubmissionUnavailable = errors.New("registry: git-tag submissions unavailable on this role (no repo storage)")

// SubmitTag prepares a workspace from a repo tag and submits it (git-tag
// source; used by POST /versions {tag} and the post-receive auto-publish).
func (s *Service) SubmitTag(ctx context.Context, p *auth.Principal, a Agent, tag string, actorEvent audit.Event) (Version, error) {
	if s.gitArchiver == nil {
		return Version{}, ErrTagSubmissionUnavailable
	}
	ws, err := os.MkdirTemp("", "agentry-ws-*")
	if err != nil {
		return Version{}, err
	}
	defer func() { _ = os.RemoveAll(ws) }()
	commit, err := s.gitArchiver.MaterializeTag(ctx, a.RepoID, tag, ws)
	if err != nil {
		return Version{}, &ErrValidation{Issues: []error{fmt.Errorf("tag %s: %v", tag, err)}}
	}
	return s.SubmitVersion(ctx, p, a, SubmitInput{
		Source: SourceGitTag, Tag: tag, CommitSHA: commit, Workspace: ws,
	}, actorEvent)
}

// existingVersions groups every recorded version string by channel (V3:
// version strings are burned forever, any status).
func (s *Service) existingVersions(ctx context.Context, agentID uuid.UUID) (map[manifest.Channel][]string, error) {
	rows, err := s.st.Queries().ListVersions(ctx, agentID)
	if err != nil {
		return nil, err
	}
	out := map[manifest.Channel][]string{}
	for _, r := range rows {
		ch := manifest.Channel(r.Channel)
		out[ch] = append(out[ch], r.Version)
	}
	return out, nil
}

func isUniqueViolationErr(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// truncateRunes cuts s to at most n Unicode code points.
func truncateRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}
