package api_test

// The desktop browser sign-in's code exchange. A signed-in
// session records a grant bound to the app's state nonce; the app exchanges
// the code — once — for a PAT that works; wrong state, reuse, and expiry all
// answer 403; the grant endpoint is session-only.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blaktron/agentry/internal/auth"
	"github.com/blaktron/agentry/internal/config"
)

func TestDesktopGrantExchange(t *testing.T) {
	env := newTestEnv(t)
	h := env.register("dsk-user")
	env.verifyEmail(h)
	sess := env.login(h)

	const state = "app-nonce-0123456789abcdef"
	var grant struct {
		Code      string `json:"code"`
		ExpiresAt string `json:"expiresAt"`
	}
	env.doJSON(sess, http.MethodPost, "/api/v1/user/tokens/desktop-grant",
		map[string]any{"state": state}, &grant, http.StatusCreated)
	if grant.Code == "" || grant.ExpiresAt == "" {
		t.Fatalf("grant lacks code or expiry: %+v", grant)
	}
	if !strings.HasPrefix(grant.Code, "agd_") {
		t.Fatalf("grant code %q lacks the agd_ prefix", grant.Code[:min(len(grant.Code), 6)])
	}
	// The code is good for a minute.
	expires, err := time.Parse(time.RFC3339Nano, grant.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(expires); left < 50*time.Second || left > 61*time.Second {
		t.Fatalf("grant expires in %s, want a minute", left)
	}
	// The app's state is a nonce of 8 to 128 letters, digits, hyphens and
	// underscores, the whole of it.
	for _, tc := range []struct {
		name, state string
		want        int
	}{
		{"seven characters", "abcdefg", http.StatusUnprocessableEntity},
		{"eight characters", "abcdefgh", http.StatusCreated},
		{"128 characters", strings.Repeat("a", 128), http.StatusCreated},
		{"129 characters", strings.Repeat("a", 129), http.StatusUnprocessableEntity},
		{"hyphen and underscore", "ab-cd_ef-gh_ij", http.StatusCreated},
		{"a space", "abcd efgh", http.StatusUnprocessableEntity},
		{"a punctuation mark", "abcdefgh!", http.StatusUnprocessableEntity},
		{"junk before it", "!!abcdefgh", http.StatusUnprocessableEntity},
		{"a newline after it", "abcdefgh\n", http.StatusUnprocessableEntity},
		{"empty", "", http.StatusUnprocessableEntity},
	} {
		res := env.do(sess, http.MethodPost, "/api/v1/user/tokens/desktop-grant", map[string]any{"state": tc.state})
		b, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode != tc.want {
			t.Errorf("state with %s: %d %s, want %d", tc.name, res.StatusCode, b, tc.want)
		}
		// The refusal names the field and states the rule the cases above
		// probe, never the pattern.
		if tc.want == http.StatusUnprocessableEntity && (!strings.Contains(string(b), `"state"`) ||
			!strings.Contains(string(b), "The state must be 8-128 ASCII letters, digits, hyphens and underscores.")) {
			t.Errorf("state with %s: the refusal does not name the state field and its rule: %s", tc.name, b)
		}
	}

	exchange := func(code, st string) (int, map[string]any) {
		res := env.do(anonymous, http.MethodPost, "/api/v1/auth/desktop/exchange",
			map[string]any{"code": code, "state": st})
		var out map[string]any
		b, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		_ = json.Unmarshal(b, &out)
		return res.StatusCode, out
	}

	// Wrong state: refused, and the grant is NOT consumed by the attempt.
	if code, _ := exchange(grant.Code, "someone-elses-nonce-1234"); code != http.StatusForbidden {
		t.Fatalf("wrong state: got %d want 403", code)
	}
	// The right pair mints a PAT with the desktop scope set.
	code, pat := exchange(grant.Code, state)
	if code != http.StatusCreated {
		t.Fatalf("exchange: got %d %v want 201", code, pat)
	}
	tok, _ := pat["token"].(string)
	if tok == "" {
		t.Fatal("exchange returned no token")
	}
	if !strings.HasPrefix(tok, auth.PATPrefix) {
		t.Fatalf("the exchanged token lacks the %q prefix", auth.PATPrefix)
	}
	if name, _ := pat["name"].(string); !strings.HasPrefix(name, "Agentry Desktop (") {
		t.Fatalf("the exchanged token is named %q, want an Agentry Desktop token", name)
	}
	// It lives as long as a token may.
	patExpires, err := time.Parse(time.RFC3339Nano, pat["expiresAt"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if off := time.Until(patExpires) - config.Default().Auth.PATMaxTTL; off < -time.Hour || off > time.Hour {
		t.Fatalf("the exchanged token expires %s from the maximum lifetime", off)
	}
	// The exchange is audited as the person, naming the grant it consumed.
	var auditActor, auditUser string
	var auditDetail []byte
	if err := env.st.Pool().QueryRow(context.Background(),
		`SELECT actor_kind, actor_id::text, detail FROM audit_events WHERE action = 'pat.create' AND target_id = $1::uuid`, pat["id"]).
		Scan(&auditActor, &auditUser, &auditDetail); err != nil {
		t.Fatalf("audit pat.create: %v", err)
	}
	var grantID string
	if err := env.st.Pool().QueryRow(context.Background(),
		`SELECT id::text FROM desktop_grants WHERE code_sha256 = $1`, auth.HashToken(grant.Code)).Scan(&grantID); err != nil {
		t.Fatal(err)
	}
	var auditBody map[string]any
	_ = json.Unmarshal(auditDetail, &auditBody)
	if auditActor != "user" || auditUser != env.selfID(sess) || auditBody["via"] != "desktop-exchange" || auditBody["grant"] != grantID {
		t.Fatalf("pat.create audit row: actor %s %s, detail %s", auditActor, auditUser, auditDetail)
	}
	scopes, _ := pat["scopes"].([]any)
	if len(scopes) != 14 {
		t.Fatalf("desktop PAT scopes = %v, want the fourteen desktop scopes", scopes)
	}
	var granted []string
	for _, sc := range scopes {
		granted = append(granted, sc.(string))
	}
	slices.Sort(granted)
	wantScopes := []string{
		"agent:manage", "agent:publish", "agent:read", "connection:broker", "knowledge:read", "knowledge:write",
		"repo:read", "repo:write", "run:read", "run:write", "secret:write",
		"user:profile", "voice:read", "voice:write",
	}
	if !slices.Equal(granted, wantScopes) {
		t.Fatalf("desktop PAT scopes = %v, want exactly %v", granted, wantScopes)
	}
	has := map[string]bool{}
	for _, sc := range scopes {
		if sc == "review:act" || sc == "org:admin" {
			t.Fatalf("desktop PAT carries %v", sc)
		}
		if s, ok := sc.(string); ok {
			has[s] = true
		}
	}
	// The hosted-run scopes ride on the desktop grant: In
	// Agentry on RunPanel creates and reads runs with this token.
	if !has["run:read"] || !has["run:write"] {
		t.Fatalf("desktop PAT lacks the hosted-run scopes: %v", scopes)
	}
	// The knowledge scopes too: the Knowledge panel wraps,
	// unwraps, uploads and downloads packs with this token.
	if !has["knowledge:read"] || !has["knowledge:write"] {
		t.Fatalf("desktop PAT lacks the knowledge scopes: %v", scopes)
	}
	// And secret:write: the hosted-run start sets
	// a secret the account does not keep, and deletes it if the create is
	// refused.
	if !has["secret:write"] {
		t.Fatalf("desktop PAT lacks secret:write: %v", scopes)
	}
	// And the voice scopes: the desktop's Voice panel submits
	// this computer's voice and downloads the account's.
	if !has["voice:read"] || !has["voice:write"] {
		t.Fatalf("desktop PAT lacks the voice scopes: %v", scopes)
	}
	// And agent:manage: the desktop's Publisher section makes
	// a QuickAgent private or public, retires, restores and deletes it.
	if !has["agent:manage"] {
		t.Fatalf("desktop PAT lacks agent:manage: %v", scopes)
	}
	// The PAT authenticates.
	var me struct {
		Handle string `json:"handle"`
	}
	env.doJSON(caller{name: "desktop-pat", pat: tok}, http.MethodGet, "/api/v1/user", nil, &me, http.StatusOK)
	if me.Handle != h {
		t.Fatalf("whoami via desktop PAT = %q want %q", me.Handle, h)
	}
	// Single use.
	if code, _ := exchange(grant.Code, state); code != http.StatusForbidden {
		t.Fatalf("reuse: got %d want 403", code)
	}
	// Garbage code: same answer, nothing leaks.
	if code, _ := exchange("agd_not-a-real-code", state); code != http.StatusForbidden {
		t.Fatalf("unknown code: got %d want 403", code)
	}

	// Expiry: a fresh grant aged past its TTL is refused.
	env.doJSON(sess, http.MethodPost, "/api/v1/user/tokens/desktop-grant",
		map[string]any{"state": state}, &grant, http.StatusCreated)
	if _, err := env.st.Pool().Exec(context.Background(),
		`UPDATE desktop_grants SET expires_at = now() - interval '1 second' WHERE consumed_at IS NULL`); err != nil {
		t.Fatal(err)
	}
	if code, _ := exchange(grant.Code, state); code != http.StatusForbidden {
		t.Fatalf("expired: got %d want 403", code)
	}

	// The grant endpoint is session-only: the desktop PAT itself cannot mint
	// further grants (SessionOnly decl), and anonymous callers are refused.
	res := env.do(caller{name: "pat", pat: tok}, http.MethodPost, "/api/v1/user/tokens/desktop-grant", map[string]any{"state": state})
	_ = res.Body.Close()
	if res.StatusCode != http.StatusForbidden && res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("grant via PAT: got %d want 401/403", res.StatusCode)
	}
	res = env.do(anonymous, http.MethodPost, "/api/v1/user/tokens/desktop-grant", map[string]any{"state": state})
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("grant anonymous: got %d want 401", res.StatusCode)
	}
}

// Erasure consumes the account's unconsumed desktop codes in its own
// transaction: a code minted by another session moments before
// the erasure cannot be exchanged for a token afterwards.
func TestErasureConsumesDesktopGrants(t *testing.T) {
	env := newTestEnv(t)
	h := env.register("dsk-erase")
	env.verifyEmail(h)
	sess := env.login(h)
	uid := env.selfID(sess)
	other := env.login(h) // the session that mints the code
	_, _ = env.mintPAT(sess, "dsk-erase-pat", "user:profile")

	const state = "app-nonce-erase-0123456789"
	var grant struct {
		Code string `json:"code"`
	}
	env.doJSON(other, http.MethodPost, "/api/v1/user/tokens/desktop-grant",
		map[string]any{"state": state}, &grant, http.StatusCreated)
	if grant.Code == "" {
		t.Fatal("grant lacks a code")
	}

	env.doJSON(sess, http.MethodPost, "/api/v1/user/delete", nil, nil, http.StatusNoContent)

	ctx := context.Background()
	var unconsumed int
	if err := env.st.Pool().QueryRow(ctx,
		`SELECT count(*) FROM desktop_grants WHERE user_id = $1 AND consumed_at IS NULL`, uid).Scan(&unconsumed); err != nil {
		t.Fatal(err)
	}
	if unconsumed != 0 {
		t.Fatalf("unconsumed desktop codes after erasure: %d, want 0", unconsumed)
	}

	res := env.do(anonymous, http.MethodPost, "/api/v1/auth/desktop/exchange",
		map[string]any{"code": grant.Code, "state": state})
	_ = res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("exchange after erasure: got %d, want 403", res.StatusCode)
	}
	var livePATs int
	if err := env.st.Pool().QueryRow(ctx,
		`SELECT count(*) FROM pats WHERE user_id = $1 AND revoked_at IS NULL`, uid).Scan(&livePATs); err != nil {
		t.Fatal(err)
	}
	if livePATs != 0 {
		t.Fatalf("live PATs for the erased account: %d, want 0", livePATs)
	}
	var allPATs, liveSessions int
	if err := env.st.Pool().QueryRow(ctx,
		`SELECT (SELECT count(*) FROM pats WHERE user_id = $1),
		        (SELECT count(*) FROM sessions WHERE user_id = $1 AND revoked_at IS NULL)`, uid).Scan(&allPATs, &liveSessions); err != nil {
		t.Fatal(err)
	}
	if allPATs != 1 || liveSessions != 0 {
		t.Fatalf("after erasure: %d PATs kept as revoked (want the one it had), %d live sessions (want 0)", allPATs, liveSessions)
	}

	var detail []byte
	if err := env.st.Pool().QueryRow(ctx,
		`SELECT detail FROM audit_events WHERE action = 'user.delete' AND target_id = $1`, uid).Scan(&detail); err != nil {
		t.Fatalf("audit user.delete: %v", err)
	}
	var d map[string]any
	_ = json.Unmarshal(detail, &d)
	if d["desktopCodes"] != float64(1) {
		t.Errorf("user.delete audit detail = %s, want desktopCodes 1", detail)
	}
}

// A runhost's grant mints a token with credits:session alone, named for the
// runhost; a token may revoke itself, and only itself.
func TestARunhostGrantMintsACreditsOnlyTokenThatRevokesItself(t *testing.T) {
	env := newTestEnv(t)
	h := env.register("rh-user")
	env.verifyEmail(h)
	sess := env.login(h)
	const state = "runhost-nonce-0123456789"
	exchange := func(code string) map[string]any {
		t.Helper()
		var pat map[string]any
		env.doJSON(anonymous, http.MethodPost, "/api/v1/auth/desktop/exchange",
			map[string]any{"code": code, "state": state}, &pat, http.StatusCreated)
		return pat
	}
	grant := func(body map[string]any) string {
		t.Helper()
		var g struct {
			Code string `json:"code"`
		}
		env.doJSON(sess, http.MethodPost, "/api/v1/user/tokens/desktop-grant", body, &g, http.StatusCreated)
		return g.Code
	}

	for _, bad := range []string{"", "Lab", "-lab", "lab-", "a_b", "a/b", strings.Repeat("a", 33)} {
		res := env.do(sess, http.MethodPost, "/api/v1/user/tokens/desktop-grant", map[string]any{"state": state, "runhost": bad})
		b, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(string(b), `"runhost"`) {
			t.Errorf("runhost %q: %d %s, want 422 naming the field", bad, res.StatusCode, b)
		}
	}

	pat := exchange(grant(map[string]any{"state": state, "runhost": "lab-1"}))
	if name, _ := pat["name"].(string); name != "Runhost lab-1 (credits only)" {
		t.Fatalf("the runhost's token is named %q", name)
	}
	scopes, _ := pat["scopes"].([]any)
	if len(scopes) != 1 || scopes[0] != string(auth.ScopeCreditsSession) {
		t.Fatalf("the runhost's token carries %v, want credits:session alone", scopes)
	}
	credits := caller{name: "credits", pat: pat["token"].(string)}
	creditsID := pat["id"].(string)

	// A sign-in token, from a grant without runhost, is unchanged.
	signIn := exchange(grant(map[string]any{"state": state}))
	if scopes, _ := signIn["scopes"].([]any); len(scopes) < 2 || slices.Contains(scopes, any(string(auth.ScopeCreditsSession))) {
		t.Fatalf("a sign-in grant's token carries %v", scopes)
	}
	signInTok := caller{name: "signin", pat: signIn["token"].(string)}
	signInID := signIn["id"].(string)

	status := func(c caller, method, path string) int {
		t.Helper()
		res := env.do(c, method, path, nil)
		_ = res.Body.Close()
		return res.StatusCode
	}
	// Neither token revokes another, and the credits-only token is still
	// refused elsewhere.
	if got := status(credits, http.MethodDelete, "/api/v1/user/tokens/"+signInID); got != http.StatusForbidden {
		t.Fatalf("the credits token revoking the sign-in token: %d, want 403", got)
	}
	if got := status(signInTok, http.MethodDelete, "/api/v1/user/tokens/"+creditsID); got != http.StatusForbidden {
		t.Fatalf("the sign-in token revoking the credits token: %d, want 403", got)
	}
	if got := status(credits, http.MethodGet, "/api/v1/user"); got != http.StatusForbidden {
		t.Fatalf("the credits token reading the account: %d, want 403", got)
	}
	// Each revokes itself, and is gone afterwards.
	for _, tc := range []struct {
		c  caller
		id string
	}{{credits, creditsID}, {signInTok, signInID}} {
		if got := status(tc.c, http.MethodDelete, "/api/v1/user/tokens/"+tc.id); got != http.StatusNoContent {
			t.Fatalf("%s revoking itself: %d, want 204", tc.c.name, got)
		}
		if got := status(tc.c, http.MethodDelete, "/api/v1/user/tokens/"+tc.id); got != http.StatusUnauthorized {
			t.Fatalf("%s after revoking itself: %d, want 401", tc.c.name, got)
		}
	}
}
