package registry

// The release tags of a push, submitted by a worker. The git role records
// them as one job before it is done with the push: building a tag's archive
// takes seconds, a push can carry hundreds, and what a deadline or a restart
// cut off would be tags the server accepted and never submitted.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/blaktron/agentry/internal/audit"
	"github.com/blaktron/agentry/internal/auth"
	"github.com/blaktron/agentry/internal/logevent"
	storegen "github.com/blaktron/agentry/internal/store/gen"
)

// JobSubmitTags is the worker's job that submits the release tags of a push.
// Each run submits the first and queues the rest as the next job, so every tag
// has its own attempts and a push of many does not hold a worker.
const JobSubmitTags = "registry.submit_tags"

// SubmitTagsAttempts is how many times a tag is tried before the job goes on
// without it. A refusal is final at once.
const SubmitTagsAttempts = 8

// SubmitTagsArgs are the job's arguments.
type SubmitTagsArgs struct {
	AgentID uuid.UUID `json:"agentId"`
	// ActorID is the account that pushed.
	ActorID uuid.UUID `json:"actorId"`
	// Tags are the tags left to submit, in ReleaseTagOrder.
	Tags []PushedTag `json:"tags"`
	// SubmitterIPHash is the pushing address as a version records it
	// (IPClusterHash), taken at the push; never the address.
	SubmitterIPHash string `json:"submitterIpHash,omitempty"`
}

// PushedTag is a release tag and the commit it pointed at when the push was
// accepted. The commit is what is submitted: a tag moved since cannot put
// someone else's content under the account that pushed.
type PushedTag struct {
	Tag    string `json:"tag"`
	Commit string `json:"commit"`
}

// ReleaseTagOrder sorts tags lowest version first. A version must be greater
// than every earlier one on its channel, and git sends a push's refs by name,
// where v1.0.10 comes before v1.0.9. A tag that is no version goes last.
func ReleaseTagOrder(tags []PushedTag) {
	version := func(t PushedTag) *semver.Version {
		v, err := semver.StrictNewVersion(strings.TrimPrefix(t.Tag, "v"))
		if err != nil {
			return nil
		}
		return v
	}
	slices.SortStableFunc(tags, func(a, b PushedTag) int {
		va, vb := version(a), version(b)
		switch {
		case va == nil && vb == nil:
			return 0
		case va == nil:
			return 1
		case vb == nil:
			return -1
		}
		return va.Compare(vb)
	})
}

// SubmitterIPHash is the hash a version submitted by this request records of
// its address, "" when the deployment records none.
func (s *Service) SubmitterIPHash(ctx context.Context) string {
	return IPClusterHash(s.ipClusterSecret, auth.ClientIPFrom(ctx), time.Now())
}

// CheckTag judges a pushed release tag as its submission would, and records
// nothing: nil when it would be taken as things stand, a refusal
// (IsSubmitRefusal) when it would not. ahead is how many tags of the same push
// go before it, for the daily quota. Admission is not asked: it charges.
func (s *Service) CheckTag(ctx context.Context, p *auth.Principal, a Agent, t PushedTag, ahead int) error {
	ws, done, err := s.materializePushed(ctx, a, t)
	if err != nil {
		return err
	}
	defer done()
	_, err = s.judge(ctx, p, a, SubmitInput{Source: SourceGitTag, Tag: t.Tag, CommitSHA: t.Commit, Workspace: ws}, ahead)
	return err
}

// materializePushed writes the commit t was pushed at to a new directory, which
// done removes.
func (s *Service) materializePushed(ctx context.Context, a Agent, t PushedTag) (ws string, done func(), err error) {
	if s.gitArchiver == nil {
		return "", nil, ErrTagSubmissionUnavailable
	}
	ws, err = os.MkdirTemp("", "agentry-ws-*")
	if err != nil {
		return "", nil, err
	}
	done = func() { _ = os.RemoveAll(ws) }
	if err := s.gitArchiver.MaterializeCommit(ctx, a.RepoID, t.Commit, ws); err != nil {
		done()
		return "", nil, fmt.Errorf("registry: tag %s: %w", t.Tag, err)
	}
	return ws, done, nil
}

// SubmitPushedTag submits the first of args.Tags as p, the account that pushed
// it as it stands now (nil when it no longer does), handing the scan to
// pipeline. The push was allowed to release when it was made; that is checked
// again, since a suspension, a lost role or a quarantine may have come
// between. It is idempotent: a tag that already became a version is done. An
// error is worth another attempt; a refusal is logged and is not one.
func (s *Service) SubmitPushedTag(ctx context.Context, args SubmitTagsArgs, p *auth.Principal, pipeline Pipeline) error {
	if len(args.Tags) == 0 {
		return nil
	}
	tag := args.Tags[0]
	refused := func(why error) error {
		s.LogTagRefused(ctx, args.AgentID, tag.Tag, why)
		return nil
	}
	if p == nil {
		return refused(auth.ErrUnauthorized)
	}
	row, err := s.st.Queries().GetAgentByID(ctx, args.AgentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return refused(ErrNotFound)
	}
	if err != nil {
		return err
	}
	a, err := s.Resolve(ctx, row.Namespace, row.Name)
	if errors.Is(err, ErrNotFound) {
		return refused(err)
	}
	if err != nil {
		return err
	}
	if a.QuarantineState != "none" {
		return refused(fmt.Errorf("%w: the QuickAgent is %s", ErrDenied, a.QuarantineState))
	}
	role, err := s.EffectiveRole(ctx, p, a)
	if err != nil {
		return err
	}
	if err := auth.CheckAgent(p, auth.AgentResource{Public: a.Visibility == "public", EffectiveRole: role}, auth.ActAgentPublish); err != nil {
		return refused(err)
	}
	v, err := s.st.Queries().GetVersion(ctx, storegen.GetVersionParams{AgentID: a.ID, Version: strings.TrimPrefix(tag.Tag, "v")})
	if err == nil && v.Source == SourceGitTag && v.CommitSha == tag.Commit {
		return nil // an earlier attempt
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	ws, done, err := s.materializePushed(ctx, a, tag)
	if err != nil {
		return err // another worker may hold the repositories
	}
	defer done()
	_, err = s.SubmitVersion(ctx, p, a, SubmitInput{
		Source: SourceGitTag, Tag: tag.Tag, CommitSHA: tag.Commit, Workspace: ws,
		pipeline: pipeline, submitterIPHash: args.SubmitterIPHash,
	}, audit.Event{Actor: args.ActorID, ActorKind: audit.ActorPAT})
	switch {
	case err == nil, errors.Is(err, ErrScanNotScheduled): // recorded; its watchdog has it
		return nil
	case IsSubmitRefusal(err):
		return refused(err)
	}
	return err
}

// LogTagRefused records a pushed release tag that did not become a version.
// The pusher was answered before the worker got to it, so this line and the
// absent version are where it shows.
func (s *Service) LogTagRefused(ctx context.Context, agentID uuid.UUID, tag string, why error) {
	s.logger().WarnContext(ctx, "auto-publish refused", logevent.GitPushRefused.Attr(), "agent", agentID, "tag", tag, "err", why)
}
