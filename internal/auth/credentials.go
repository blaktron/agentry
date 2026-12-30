package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	storegen "github.com/blaktron/agentry/internal/store/gen"
)

// notFoundIsUnauthorized is the error for a credential or an owner the store
// did not return: ErrUnauthorized when there is no such row, and the store's
// own error otherwise. A lookup that failed says nothing about the credential,
// so the caller must refuse the request as unavailable, never as invalid.
func notFoundIsUnauthorized(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUnauthorized
	}
	return fmt.Errorf("auth: look up the credential: %w", err)
}

// ResolvePAT authenticates a presented PAT string against the store and
// builds the Principal (shared by the API middleware and the git layer). The
// error is ErrUnauthorized for a token that is not valid, and anything else
// when that could not be found out.
func ResolvePAT(ctx context.Context, q *storegen.Queries, token string) (*Principal, error) {
	pat, err := q.GetPATByHash(ctx, HashToken(token))
	if err != nil {
		return nil, notFoundIsUnauthorized(err)
	}
	u, err := q.GetUserByID(ctx, pat.UserID)
	if err != nil {
		return nil, notFoundIsUnauthorized(err)
	}
	if u.State != "active" {
		return nil, ErrUnauthorized
	}
	_ = q.TouchPAT(ctx, pat.ID) // best-effort last_used tracking

	rows, err := q.ListUserMemberships(ctx, pat.UserID)
	if err != nil {
		return nil, err
	}
	orgRoles := make(map[uuid.UUID]OrgRole, len(rows))
	for _, m := range rows {
		orgRoles[m.OrgID] = OrgRole(m.Role)
	}
	p := &Principal{
		UserID:        pat.UserID,
		Handle:        u.Handle,
		Via:           "pat",
		Scopes:        pat.Scopes,
		OrgRoles:      orgRoles,
		EmailVerified: u.EmailVerifiedAt != nil,
		Unactivated:   Unactivated(u.EmailVerifiedAt, u.Email),
		PlatformStaff: u.PlatformStaff,
		PATID:         pat.ID,
	}
	if pat.OrgID != nil {
		p.PATOrgID = *pat.OrgID // org-bound PAT (enforced SSO)
	}
	return p, nil
}
