package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/blaktron/agentry/internal/auth"
	"github.com/blaktron/agentry/internal/ratelimit"
)

const (
	sessionCookieName = "agentry_session"
	// csrfCookieName is the CSRF cookie the site's double-submit check
	// reads; the API sets it only in browser-mode sign-in, where no JSON
	// body carries the token.
	csrfCookieName = "agentry_csrf"
	csrfHeader     = "X-Agentry-CSRF"
)

type principalKeyType struct{}

var principalKey principalKeyType

// principalFrom returns the resolved principal (never nil after middleware).
func principalFrom(ctx context.Context) *auth.Principal {
	p, _ := ctx.Value(principalKey).(*auth.Principal)
	if p == nil {
		return &auth.Principal{Anonymous: true}
	}
	return p
}

// principalMiddleware resolves the caller: PAT bearer token, else session
// cookie (with CSRF enforcement on mutations), else anonymous. It also
// applies the per-class rate limits so every /api/v1 route is covered.
func (s *Server) principalMiddleware(next http.Handler) http.Handler {
	return s.principalMiddlewareOpts(next, principalOpts{})
}

// principalOpts narrows what the middleware does for one mount.
type principalOpts struct {
	// unthrottled is a set of "METHOD /full/path" keys the anonymous rate
	// class does not apply to (an extension's webhook receiver, whose only
	// credential is a signature and whose sender must never be throttled
	// into a lost event). The authed class
	// and everything else still apply.
	unthrottled map[string]bool
	// tokens is the bearer token kind the mount's extension mints for its
	// own routes (SetExtensionTokens); nil everywhere else, so such a token
	// is unrecognized on any other path.
	tokens *extensionTokens
	// credits is the mount's credits-session routes
	// (SetExtensionCreditsSessions); nil everywhere else, so a
	// credits-only token is refused on any other path.
	credits *creditsRoutes
}

func (s *Server) principalMiddlewareOpts(next http.Handler, opts principalOpts) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := &auth.Principal{Anonymous: true}

		// PATs: Authorization: Bearer agy_…. Sessions are never
		// accepted from Authorization; PATs are never read from cookies.
		if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
			tok := strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
			if auth.IsPAT(tok) {
				pp, err := s.resolvePAT(r, tok)
				if err != nil && !errors.Is(err, auth.ErrUnauthorized) {
					s.credentialLookupFailed(w, r, "token", err)
					return
				}
				if err != nil {
					problemUnauthorized(w, r, "This token is invalid or expired. Sign in again from the program that sent it, or create a new token for it.")
					return
				}
				p = pp
			} else if opts.tokens != nil && strings.HasPrefix(tok, opts.tokens.prefix) {
				uid, ok, err := opts.tokens.resolve(r.Context(), tok)
				switch {
				case err != nil:
					s.log.Error("extension token", "path", r.URL.Path, "err", err)
					problemInternal(w, r)
					return
				case !ok || uid == uuid.Nil:
					problemUnauthorized(w, r, "This token is invalid or expired.")
					return
				}
				p = &auth.Principal{UserID: uid, Via: "extension"}
			} else {
				problemUnauthorized(w, r, "The bearer token was not recognized.")
				return
			}
		} else if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
			pp, csrf, err := s.resolveSession(r, c.Value)
			if err != nil && !errors.Is(err, auth.ErrUnauthorized) {
				s.credentialLookupFailed(w, r, "session", err)
				return
			}
			if err == nil {
				// CSRF: cookie-authenticated mutations must echo the token.
				// GET/HEAD/OPTIONS are exempt.
				switch r.Method {
				case http.MethodGet, http.MethodHead, http.MethodOptions:
					p = pp
				default:
					if r.Header.Get(csrfHeader) == csrf && csrf != "" {
						p = pp
					} else {
						problemForbidden(w, r, "The CSRF token is missing or does not match this session. Reload the page and retry.")
						return
					}
				}
			}
			// Invalid session cookie degrades to anonymous (stale cookies
			// on public pages must not 401).
		}

		// Rate limiting by class. The RateLimit-* headers are written on
		// every response, not only refusals, so a client can pace itself
		// before it is throttled.
		var res limitResult
		switch {
		case p.Anonymous && opts.unthrottled[r.Method+" "+r.URL.Path]:
			res = limitResult{OK: true}
		case p.Anonymous && s.modelInputJobRequest(r):
			// A hosted job's credential on a model-input route: every
			// sandbox host behind one NAT shares an address, so the route
			// draws the call from its job's budget and the address's larger
			// one instead (handlers_model_input.go).
			res = limitResult{OK: true}
		case p.Anonymous:
			res = s.limits.Allow(ratelimit.Anon, clientIP(r), s.classes.anon, s.classes.anonBurst)
		default:
			res = s.limits.Allow(ratelimit.Authed, p.UserID.String(), s.classes.authed, s.classes.authedBurst)
		}
		if res.Limit > 0 {
			writeRateLimitHeaders(w, res)
		}
		if !res.OK {
			if p.Anonymous {
				s.rateLimited(r, ratelimit.Anon.Attr())
				problemTooManyClass(w, r, rateClassAnonymous, "Anonymous requests have used up their rate limit. Wait for the Retry-After interval, or sign in.")
			} else {
				s.rateLimited(r, ratelimit.Authed.Attr())
				problemTooManyClass(w, r, rateClassAuthed, "This account has used up its rate limit. Wait for the Retry-After interval.")
			}
			return
		}

		// A credits-only token opens a credits session and nothing else:
		// refused on every path but the routes an extension declared for
		// its credits sessions, whatever a route would admit otherwise
		// (anonymous reads, routes that take any signed-in caller), and
		// revoking itself.
		if p.CreditsOnly() && !opts.credits.match(r) && !revokeOwnTokenPath(r, p) {
			problemForbidden(w, r, "This token can only open a credits session. Use a token with the scope this request needs.")
			return
		}

		// PAT scope gate for route families the generic chokepoint cannot
		// express (review:act, see authz_scope_routes.go).
		if !s.checkPathScope(w, r, p) {
			return
		}

		// An unactivated account reads but does not write.
		if refuseUnactivated(w, r, p) {
			return
		}

		// The access log names the actor (ids, never secrets);
		// the log line is emitted by the outer middleware, which sees only
		// the pre-auth request, so hand the identity back through the holder.
		recordActor(r.Context(), p)

		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey, p)))
	})
}

// credentialLookupFailed answers a request whose credential could not be looked
// up: 503, since nothing is known against the credential and a client that is
// told it is invalid throws it away.
func (s *Server) credentialLookupFailed(w http.ResponseWriter, r *http.Request, kind string, err error) {
	if r.Context().Err() == nil { // else the client left, and the lookup with it
		s.log.ErrorContext(r.Context(), "credential lookup", "credential", kind, "path", r.URL.Path, "err", err)
	}
	w.Header().Set("Retry-After", "5")
	problemUnavailable(w, r, "The server could not check this sign-in just now. Try again in a moment.")
}

// resolvePAT loads and validates a PAT credential.
func (s *Server) resolvePAT(r *http.Request, token string) (*auth.Principal, error) {
	if s.st == nil {
		return nil, auth.ErrUnauthorized
	}
	return auth.ResolvePAT(r.Context(), s.q(), token)
}

// resolveSession loads a session principal and returns its CSRF token. The
// error is auth.ErrUnauthorized for a session that is not valid, and anything
// else when that could not be found out.
func (s *Server) resolveSession(r *http.Request, token string) (*auth.Principal, string, error) {
	if s.st == nil {
		return nil, "", auth.ErrUnauthorized
	}
	ctx := r.Context()
	q := s.q()
	sess, err := q.GetSessionByHash(ctx, auth.HashToken(token))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", auth.ErrUnauthorized
	}
	if err != nil {
		return nil, "", fmt.Errorf("look up the session: %w", err)
	}
	u, err := q.GetUserByID(ctx, sess.UserID)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && u.State != "active" {
		return nil, "", auth.ErrUnauthorized
	}
	if err != nil {
		return nil, "", fmt.Errorf("look up the session's account: %w", err)
	}
	_ = q.TouchSession(ctx, sess.ID)
	roles, err := s.loadOrgRoles(ctx, sess.UserID)
	if err != nil {
		return nil, "", err
	}
	return &auth.Principal{
		UserID:        sess.UserID,
		Handle:        u.Handle,
		Via:           "session",
		OrgRoles:      roles,
		EmailVerified: u.EmailVerifiedAt != nil,
		Unactivated:   auth.Unactivated(u.EmailVerifiedAt, u.Email),
		PlatformStaff: u.PlatformStaff,
		SessionID:     sess.ID,
		SSOFresh:      parseSSOTags(sess.SsoTags),
	}, sess.CsrfToken, nil
}

// parseSSOTags decodes sessions.sso_tags ({"<org_id>":"<RFC3339 refreshed_at>"})
// into the per-org freshness map used by enforced SSO.
func parseSSOTags(raw []byte) map[uuid.UUID]time.Time {
	if len(raw) == 0 {
		return nil
	}
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil || len(m) == 0 {
		return nil
	}
	out := make(map[uuid.UUID]time.Time, len(m))
	for k, v := range m {
		id, err := uuid.Parse(k)
		if err != nil {
			continue
		}
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			continue
		}
		out[id] = t
	}
	return out
}

func (s *Server) loadOrgRoles(ctx context.Context, userID uuid.UUID) (map[uuid.UUID]auth.OrgRole, error) {
	rows, err := s.q().ListUserMemberships(ctx, userID)
	if err != nil {
		return nil, err
	}
	roles := make(map[uuid.UUID]auth.OrgRole, len(rows))
	for _, m := range rows {
		roles[m.OrgID] = auth.OrgRole(m.Role)
	}
	return roles, nil
}

// authorize runs the chokepoint for the request and writes the problem
// response on denial. orgID is uuid.Nil for self/public actions. For
// org-scoped actions it additionally enforces SSO freshness / org-bound PATs
// when the org has sso_required set — a second gate layered on top of
// RBAC, applied uniformly to every org route through this one chokepoint.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request, act auth.Action, orgID uuid.UUID) bool {
	p := principalFrom(r.Context())
	err := auth.Check(p, auth.Resource{OrgID: orgID}, act)
	switch err {
	case nil:
		// proceed to enforced-SSO gate below
	case auth.ErrUnauthorized:
		problemUnauthorized(w, r, "This request carried no valid session or token. Sign in and retry.")
		return false
	default:
		problemForbidden(w, r, forbiddenDetail(err))
		return false
	}
	if orgID != uuid.Nil && !p.Anonymous && !s.enforceSSO(r.Context(), p, orgID) {
		writeProblem(w, r, http.StatusForbidden, "sso-required",
			"SSO required", "This organization requires a fresh SSO session or an org-bound token. Sign in through SSO again.")
		return false
	}
	// The organization's state: a suspended organization
	// answers as absent, one in its decommission hold takes reads only.
	// The same gate guards agent routes, the git door and the membership
	// chokepoint; this is where every org-scoped route meets it.
	if orgID != uuid.Nil && s.st != nil {
		if err := s.reg.OrgGate(r.Context(), orgID, act); err != nil {
			if s.orgGateProblem(w, r, s.orgHandleOf(r.Context(), orgID), err) {
				return false
			}
			s.log.ErrorContext(r.Context(), "org gate", "org", orgID, "err", err)
			problemInternal(w, r)
			return false
		}
	}
	return true
}

// orgHandleOf names an organization for a refusal; "" when it cannot be
// read, which the refusal tolerates.
func (s *Server) orgHandleOf(ctx context.Context, orgID uuid.UUID) string {
	row, err := s.q().GetOrgByID(ctx, orgID)
	if err != nil {
		return ""
	}
	return row.Handle
}

// enforceSSO returns true when the caller may act on orgID's resources under
// the org's enforced-SSO policy. Non-enforcing orgs always pass. The
// gate is skipped without a database (dev-only) since it cannot be evaluated.
//
// The organization's subscription is not read: the flag is the
// organization's own policy, which only its administrators clear, and a
// billing change or an entitlement outage must never be what switches it
// off. A session satisfies it through a sign-in the organization's single
// sign-on asserted (the core's own SSO, or SignIn.AssertSSO from an
// extension's sign-in); a token, by being bound to the organization. The
// git transport reads the flag the same way, tier-blind, for the pushes and
// publishes it covers (gitsrv's ssoAllows).
func (s *Server) enforceSSO(ctx context.Context, p *auth.Principal, orgID uuid.UUID) bool {
	if s.st == nil {
		return true
	}
	org, err := s.q().GetOrgByID(ctx, orgID)
	if err != nil {
		return true // org lookup failure surfaces as a 404 in the handler
	}
	if !org.SsoRequired {
		return true
	}
	return p.SSOSatisfied(orgID, s.cfg.Auth.SSOMaxAge)
}

// revokeOwnTokenPath reports whether r revokes the very token p presented.
func revokeOwnTokenPath(r *http.Request, p *auth.Principal) bool {
	return r.Method == http.MethodDelete && p.PATID != uuid.Nil &&
		strings.TrimSuffix(r.URL.Path, "/") == "/api/v1/user/tokens/"+p.PATID.String()
}

// forbiddenDetail says why a credential was refused: by name, the scope a
// token lacks when that is the cause, else the role or scope in general.
func forbiddenDetail(err error) string {
	var se *auth.ScopeError
	if errors.As(err, &se) && len(se.Scopes) > 0 {
		names := make([]string, len(se.Scopes))
		for i, sc := range se.Scopes {
			names[i] = string(sc)
		}
		return fmt.Sprintf("This token does not carry the %s scope this action needs. Make a token that carries it, or use a signed-in session.", strings.Join(names, " or "))
	}
	return "This credential does not carry the role or scope this action needs."
}
