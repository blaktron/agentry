package api

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/google/uuid"

	"github.com/blaktron/agentry/internal/auth"
	"github.com/blaktron/agentry/internal/config"
	"github.com/blaktron/agentry/internal/store"
)

// TestAnUnreadSignInPolicyRefuses: an organization may require single
// sign-on, so an action on one whose policy cannot be read is refused. One
// that does not exist is left to the handler.
func TestAnUnreadSignInPolicyRefuses(t *testing.T) {
	url := os.Getenv("AGENTRY_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("AGENTRY_TEST_DATABASE_URL not set; skipping API integration test")
	}
	if err := store.Migrate(t.Context(), url); err != nil {
		t.Fatal(err)
	}
	st, err := store.Connect(t.Context(), url)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{st: st, cfg: config.Default(), log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	org := uuid.New()
	member := &auth.Principal{UserID: uuid.New(), Via: "session", EmailVerified: true,
		OrgRoles: map[uuid.UUID]auth.OrgRole{org: auth.RoleAdmin}}

	if allowed, err := s.OrgSSOAllows(t.Context(), member, org); err != nil || !allowed {
		t.Fatalf("an organization that does not exist: %v, %v, want it left to the handler", allowed, err)
	}
	st.Close() // no lookup is answered from here on
	if allowed, err := s.OrgSSOAllows(t.Context(), member, org); err == nil || allowed {
		t.Fatalf("a policy that could not be read: %v, %v, want an error", allowed, err)
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(context.WithValue(t.Context(), principalKey, member), http.MethodGet, "/api/v1/orgs/acme/members", nil)
	if s.authorize(w, r, auth.ActOrgMembersManage, org) || w.Code != http.StatusInternalServerError {
		t.Fatalf("an action under a policy that could not be read: answered %d, want 500", w.Code)
	}
}
