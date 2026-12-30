package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/blaktron/agentry/internal/audit"
	"github.com/blaktron/agentry/internal/auth"
	"github.com/blaktron/agentry/internal/knowledge"
	"github.com/blaktron/agentry/internal/registry"
	storegen "github.com/blaktron/agentry/internal/store/gen"
	"github.com/blaktron/agentry/internal/voice"
)

// Account deletion. PII is purged and the account row is
// pseudonymized so that audit events keep a stable opaque actor id and
// already-published immutable content keeps working for the people who
// installed it. Published public versions are NOT deleted: the caller
// chooses to yank them (default) or transfer the namespace's agents to an
// org, because deleting bytes consumers depend on would break installs and
// defeat the yank-not-delete semantics.

// DeleteCurrentUser implements DELETE /user.
func (s *Server) DeleteCurrentUser(w http.ResponseWriter, r *http.Request, params DeleteCurrentUserParams) {
	if !s.authorize(w, r, auth.ActUserSecurityManage, uuid.Nil) {
		return
	}
	if !s.requireDB(w, r) {
		return
	}
	p := principalFrom(r.Context())
	if p.Via != "session" {
		problemForbidden(w, r, "Deleting an account requires a session, not a token.")
		return
	}

	q := s.q()
	user, err := q.GetUserByID(r.Context(), p.UserID)
	if err != nil {
		problemInternal(w, r)
		return
	}

	// The last admin stays: an organization is never
	// left without someone who can act, and erasing its only admin would.
	// Promote another member first, or decommission the organization.
	if org, err := q.GetOrgWhereUserIsLastAdmin(r.Context(), p.UserID); err == nil {
		problemLastAdmin(w, r, org)
		return
	} else if !errors.Is(err, pgx.ErrNoRows) {
		s.log.ErrorContext(r.Context(), "last-admin guard", "err", err)
		problemInternal(w, r)
		return
	}

	// Published content chooser.
	publishedCount, err := q.CountPublishedVersionsByUser(r.Context(), p.UserID)
	if err != nil {
		problemInternal(w, r)
		return
	}
	// The chooser is EXPLICIT when there is published content. A default
	// of "yank" would make the guard below unreachable and
	// silently pull a user's published packages out from under everyone who
	// had installed them. With nothing published there is nothing to choose,
	// so the parameter stays optional in that case.
	disposition := ""
	if params.PublishedContent != nil {
		disposition = string(*params.PublishedContent)
	}
	if publishedCount > 0 && disposition == "" {
		problemBadRequest(w, r,
			fmt.Sprintf("This account has %d published public version(s). Pass publishedContent=yank to yank them, or publishedContent=transfer with transferOrg to hand them to an organization this account administers.", publishedCount))
		return
	}
	if disposition == "" {
		disposition = "yank"
	}

	agents, err := q.ListPersonalNamespaceAgents(r.Context(), p.UserID)
	if err != nil {
		problemInternal(w, r)
		return
	}

	// transfer: hand the personal namespace's agents to an org the caller
	// administers, so published content keeps a maintainer instead of being
	// yanked out from under its consumers. Done before the erasure
	// transaction: a transfer that fails
	// must leave the account intact rather than orphan the agents.
	var transferOrgID uuid.UUID
	if disposition == "transfer" {
		orgHandle := ""
		if params.TransferOrg != nil {
			orgHandle = strings.TrimSpace(*params.TransferOrg)
		}
		if orgHandle == "" {
			problemBadRequest(w, r, "Add transferOrg=<org handle>, an organization this account administers, to use publishedContent=transfer.")
			return
		}
		orgRow, ok := s.orgOrNotFound(w, r, orgHandle)
		if !ok {
			return
		}
		// Admin: transferring content into an org binds that org to
		// maintaining it, which is an administrative act, not a membership one.
		if p.Role(orgRow.ID) != auth.RoleAdmin {
			problemForbidden(w, r, "Transferring QuickAgents into "+orgRow.Handle+" requires the admin role there.")
			return
		}
		// Nothing moves into an organization in its decommission hold.
		if err := s.reg.OrgGate(r.Context(), orgRow.ID, auth.ActAgentCreate); err != nil {
			if !s.orgGateProblem(w, r, orgRow.Handle, err) {
				problemInternal(w, r)
			}
			return
		}
		// A deleted agent's tombstone stays in the erased namespace, holding
		// its name there: it has no maintainer to gain, and its name must not
		// collide with a live agent of the organization's.
		movable := agents[:0:0]
		for _, a := range agents {
			if a.DeletedAt == nil {
				movable = append(movable, a)
			}
		}
		agents = movable
		// The private-agent cap: the transfer door is one
		// more way private agents enter a namespace, and it respects the
		// cap the other two do. A retired agent holds no place under it.
		// Nothing is erased on a refusal.
		var private int64
		for _, a := range agents {
			if a.Visibility == "private" && a.RetiredAt == nil {
				private++
			}
		}
		if err := s.reg.CheckPrivateAgentCapFor(r.Context(), orgRow.ID, private); err != nil {
			if errors.Is(err, registry.ErrPrivateAgentCap) {
				problemPrivateAgentCap(w, r)
				return
			}
			s.log.ErrorContext(r.Context(), "gdpr transfer cap", "err", err)
			problemInternal(w, r)
			return
		}
		transferOrgID = orgRow.ID
		if err := s.transferAgents(r, agents, orgRow); err != nil {
			if isUniqueViolation(err) {
				problemConflict(w, r,
					"A QuickAgent of the same name already exists in "+orgRow.Handle+". Rename it and try again.")
				return
			}
			s.log.ErrorContext(r.Context(), "gdpr transfer", "err", err)
			problemInternal(w, r)
			return
		}
	}

	dir, err := s.eraseAccountNow(r, p.UserID, user.Email, agents, disposition, publishedCount, transferOrgID, nil)
	if err != nil {
		s.log.ErrorContext(r.Context(), "gdpr delete", "err", err)
		problemInternal(w, r)
		return
	}

	clearCookie(w, sessionCookieName, s.cfg.Auth.CookieSecure)
	// A header on the 204, not a body: the contract is additive-only.
	if dir != "" {
		w.Header().Set(directoryErasureHeader, dir)
	}
	w.WriteHeader(http.StatusNoContent)
}

// staffEraser is the staff member erasing an account through the account
// door (EraseAccount): who, through which extension, why, and the check of
// the actor that runs inside the erasure's own transaction.
type staffEraser struct {
	actor  uuid.UUID
	ext    string
	reason string
	check  func(tq *storegen.Queries) error
}

// eraseAccountNow is an account's erasure once its checks have passed: the
// published versions yanked (with disposition yank), the registry's half in
// one transaction with its user.delete row, the knowledge erasure finished,
// then the directory's half and account.erased. The person's own erasure
// and platform staff's (by, which also names the actor in the audit) are
// this one function, so what staff erase is exactly what the person would.
// It returns the directory half's outcome.
func (s *Server) eraseAccountNow(r *http.Request, userID uuid.UUID, email string, agents []storegen.ListPersonalNamespaceAgentsRow,
	disposition string, publishedCount int64, transferOrgID uuid.UUID, by *staffEraser) (string, error) {
	q := s.q()
	// Every row of a staff erasure names the staff member as its actor,
	// whatever principal the request carries.
	event := func(a audit.Action) audit.Event {
		e := auditEvent(r, a)
		if by != nil {
			e.Actor, e.ActorKind = by.actor, audit.ActorUser
		}
		return e
	}
	// Yank outside the erasure transaction: each yank is its own audited
	// state-machine transition and must not be rolled back by a later
	// failure — a yanked version is safe, a half-erased account is not.
	// Transferred agents are deliberately skipped: their whole point is that
	// the content survives with a new maintainer.
	// A version list that cannot be read, or a version that cannot be yanked,
	// stops the erasure before anything is erased: going on would leave a
	// version published under an erased account, with nothing left to retry.
	// The yanks already made stand, and a retry yanks the rest.
	var yanked int64
	if disposition == "yank" {
		for _, a := range agents {
			if a.LatestPublishedVersionID == nil {
				continue
			}
			versions, err := q.ListVersions(r.Context(), a.ID)
			if err != nil {
				s.log.ErrorContext(r.Context(), "gdpr yank: list versions", "agent", a.ID, "err", err)
				return "", fmt.Errorf("gdpr: list the versions of agent %s to yank: %w", a.ID, err)
			}
			for _, v := range versions {
				if v.Status != string(registry.StatusPublished) {
					continue
				}
				e := event(audit.ActionVersionYank)
				e.Detail = map[string]any{"reason": "author account deleted"}
				if err := s.reg.Transition(r.Context(), v.ID, registry.StatusYanked,
					"author account deleted", e); err != nil {
					s.log.ErrorContext(r.Context(), "gdpr yank", "version", v.ID, "err", err)
					return "", fmt.Errorf("gdpr: yank version %s: %w", v.ID, err)
				}
				yanked++
			}
		}
	}

	var erased erasedRows
	err := s.st.WithPgxTx(r.Context(), func(tx pgx.Tx, tq *storegen.Queries) error {
		if by != nil {
			if err := by.check(tq); err != nil {
				return err
			}
		}
		var err error
		reason := "user-requested erasure"
		if by != nil {
			reason = "erased by platform staff"
		}
		erased, err = s.eraseAccountIn(r.Context(), tx, tq, userID, email, reason, event(audit.ActionUserStaffSync))
		if err != nil {
			return err
		}
		e := event(audit.ActionUserDelete)
		e.TargetKind, e.TargetID = "user", userID
		e.Detail = map[string]any{
			"publishedContent":  disposition,
			"publishedVersions": publishedCount,
			"versionsYanked":    yanked,
			"desktopCodes":      erased.desktopCodes,
			"knowledgeObjects":  len(erased.knowledgeKeys),
		}
		if erased.extensions != nil {
			e.Detail["extensions"] = erased.extensions
		}
		if transferOrgID != uuid.Nil {
			e.OrgID = transferOrgID
		}
		if by != nil {
			e.Detail["via"], e.Detail["extension"], e.Detail["reason"] = "extension", by.ext, by.reason
		}
		return s.auditW.Write(r.Context(), tq, e)
	})
	if err != nil {
		return "", err
	}

	s.knowledge.FinishErasure(r.Context(), knowledge.User(userID), erased.knowledgeKeys)

	// The other half: with credentials in the directory service
	// the person's sign-in account — email, display name, password hash —
	// outlives the registry erasure and can sign in again to JIT-create a
	// fresh account. Delete it there too. Deliberately AFTER the registry
	// transaction: a directory deletion that succeeded before a failed
	// registry erasure would lock the person out of an account whose data
	// still exists. A failure here is audited and logged, never hidden, and
	// does not undo the erasure that already happened: a failed attempt is
	// handed to a retrying job, and the response says where the
	// directory step stands so the site can tell the person.
	e := event(audit.ActionUserDirectoryErase)
	if by == nil {
		e.Actor, e.ActorKind = userID, audit.ActorUser
	}
	dir := s.eraseInDirectory(r, e, userID, email)

	// The extensions hear it after the directory's first attempt, so one
	// that keeps a copy of the account elsewhere acts on an erasure that has
	// committed.
	s.fireAccountErased(r.Context(), userID, email)
	return dir, nil
}

// transferAgents moves every agent in a personal namespace to an org, in one
// transaction: a partial transfer would split an author's catalogue across
// two namespaces with no owner able to finish the job.
func (s *Server) transferAgents(r *http.Request, agents []storegen.ListPersonalNamespaceAgentsRow, orgRow storegen.GetOrgByHandleRow) error {
	if len(agents) == 0 {
		return nil
	}
	return s.st.WithTx(r.Context(), func(q *storegen.Queries) error {
		for _, a := range agents {
			if err := q.SetAgentNamespace(r.Context(), storegen.SetAgentNamespaceParams{
				ID: a.ID, NamespaceID: orgRow.ID,
			}); err != nil {
				return err
			}
			e := auditEvent(r, audit.ActionAgentTransfer)
			e.OrgID = orgRow.ID
			e.TargetKind, e.TargetID = "agent", a.ID
			e.Detail = map[string]any{
				"name": a.Name, "toNamespace": orgRow.Handle, "reason": "account erasure",
			}
			if err := s.auditW.Write(r.Context(), q, e); err != nil {
				return err
			}
		}
		return nil
	})
}

// hashForTombstone derives a keyed hash of an email for abuse-recurrence
// detection. Keyed with the sealing key so the tombstone alone
// cannot be brute-forced back to an address by anyone reading the database.
func (s *Server) hashForTombstone(email string) string {
	key := []byte(s.cfg.Auth.SealingKey)
	if len(key) == 0 {
		key = []byte("agentry-dev-tombstone-key")
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(email))
	return hex.EncodeToString(mac.Sum(nil))
}

// erasedRows is what eraseAccountIn removed, for the erasure's audit row.
type erasedRows struct {
	desktopCodes  int64
	knowledgeKeys []string
	extensions    map[string]int64
}

// eraseAccountIn erases an account's registry half inside the caller's
// transaction: pseudonymized, its handle retired, every credential,
// seat, knowledge pack and Writing Voice gone, and what extensions keep
// about it. The account's own erasure and the removal of an unactivated
// account a provider's verified address superseded both
// run it. The caller writes the audit row, finishes the knowledge erasure
// after the commit, and decides about the directory half.
func (s *Server) eraseAccountIn(ctx context.Context, tx pgx.Tx, tq *storegen.Queries, userID uuid.UUID, email, reason string, staffActor audit.Event) (erasedRows, error) {
	var out erasedRows
	tombstone, err := json.Marshal(map[string]any{
		"emailHash": s.hashForTombstone(email),
		"deletedAt": time.Now().UTC().Format(time.RFC3339),
		"reason":    reason,
	})
	if err != nil {
		return out, err
	}
	scrubbedEmail := fmt.Sprintf("deleted+%s@invalid.invalid", userID.String())
	// The retired handle carries the WHOLE user id, not a prefix of it. The
	// leading hex digits of a UUIDv7 are a millisecond timestamp, so any
	// truncation makes two accounts erased in the same window collide on the
	// handles unique index — and a collision here fails the erasure itself.
	// "del-" + 32 hex characters is 36, inside the 39-character handle limit.
	retiredHandle := "del-" + strings.ReplaceAll(userID.String(), "-", "")

	if err := tq.PseudonymizeUser(ctx, storegen.PseudonymizeUserParams{
		ID: userID, Email: scrubbedEmail, DeletedTombstone: tombstone,
	}); err != nil {
		return out, err
	}
	if err := tq.ReleaseHandle(ctx, storegen.ReleaseHandleParams{
		ID: userID, Handle: retiredHandle,
	}); err != nil {
		return out, err
	}
	if _, err := tq.RevokeUserSessions(ctx, userID); err != nil {
		return out, err
	}
	// Deleted rather than revoked, unlike deprovisioning: the erased
	// account cannot sign in again — PseudonymizeUser above set
	// state='deleted' and nulled the password hash — so a surviving record
	// is inert as a credential. What it still holds is an address and a
	// user agent belonging to a person whose account is gone, and the
	// users row survives erasure only because audit events and immutable
	// published content need a stable actor id. Nothing needs that of a
	// browser credential, and that one was issued is already in the audit
	// log.
	if _, err := tq.DeleteTrustedDevicesForUser(ctx, userID); err != nil {
		return out, err
	}
	// A desktop sign-in code another session minted moments before the
	// erasure would otherwise still exchange for a token afterwards:
	// ExchangeDesktopCode checks only the grant, not the
	// account's state. Consumed here, as clearing data does.
	if out.desktopCodes, err = tq.ConsumeDesktopGrantsForUser(ctx, userID); err != nil {
		return out, err
	}
	// An erased account holds no seat anywhere. Every caller
	// has refused an organization's last admin first, so nothing is left
	// headless by this.
	if _, err := tq.DeleteUserMemberships(ctx, userID); err != nil {
		return out, err
	}
	// An erased account is not staff: the account is
	// deleted and belongs to no organization, so the rule answers no.
	if err := s.syncStaffIn(ctx, tq, userID, registry.StaffSyncErasure, staffActor); err != nil {
		return out, err
	}
	// The account's knowledge packs go with it, and the
	// key that opens them once this commits.
	if out.knowledgeKeys, err = knowledge.EraseOwner(ctx, tq, knowledge.User(userID)); err != nil {
		return out, err
	}
	// And the Writing Voice, whose key went with the
	// knowledge store's erasure of the same person.
	if _, err = voice.Erase(ctx, tq, userID); err != nil {
		return out, err
	}
	// Its report designs and the images uploaded with them: an
	// image the person chose is theirs, not the record's.
	if _, err := tq.DeleteUserReportDesigns(ctx, userID); err != nil {
		return out, err
	}
	// Its activation links too: one followed afterwards would
	// confirm an address nobody holds.
	if err := tq.DeleteEmailVerificationsForUser(ctx, userID); err != nil {
		return out, err
	}
	// Every PAT dies with the account.
	pats, err := tq.ListPATs(ctx, userID)
	if err != nil {
		return out, err
	}
	for _, pat := range pats {
		if _, err := tq.RevokePAT(ctx, storegen.RevokePATParams{ID: pat.ID, UserID: userID}); err != nil {
			return out, err
		}
	}
	// An extension that must know the address again after this (a free
	// allowance renewed by erasing and signing up again) is given its key,
	// never the address, before the erasers run.
	if err := s.rememberErasedAddress(ctx, tx, userID, email); err != nil {
		return out, err
	}
	// What extensions keep about the account goes in this transaction
	// too, after every step of the core's own.
	if out.extensions, err = s.eraseInExtensions(ctx, tx, userID, AccountErased); err != nil {
		return out, err
	}
	return out, nil
}
