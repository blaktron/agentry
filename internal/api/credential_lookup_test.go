package api_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/blaktron/agentry/internal/api"
	"github.com/blaktron/agentry/internal/store"
)

// A credential that cannot be looked up is neither accepted nor called
// invalid: the caller is told to try again.
func TestCredentialsThatCannotBeLookedUpAre503(t *testing.T) {
	env := newTestEnv(t)
	user := env.register("lookup-down")
	env.verifyEmail(user)
	sess := env.login(user)
	_, pat := env.mintPAT(sess, "ci", "user:profile")

	// The same credentials, on a server whose database has gone away.
	st, err := store.Connect(context.Background(), env.st.Pool().Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	cfg.Signing.RotateWithoutHandover = true
	srv := httptest.NewServer(api.NewHandler(api.New(cfg, st, nil)))
	t.Cleanup(srv.Close)
	down := &testEnv{t: t, srv: srv, st: st, sfx: env.sfx}
	for name, c := range map[string]caller{"a token": {pat: pat}, "a session": sess} {
		if res := down.do(c, http.MethodGet, "/api/v1/user", nil); res.StatusCode != http.StatusOK {
			t.Fatalf("%s while the database is up: %d", name, res.StatusCode)
		}
	}
	st.Close()
	for name, c := range map[string]caller{"a token": {pat: pat}, "a session": sess} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			path := "/api/v1/user"
			if method == http.MethodPost {
				path = "/api/v1/agents"
			}
			res := down.do(c, method, path, nil)
			body, _ := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if res.StatusCode != http.StatusServiceUnavailable || res.Header.Get("Retry-After") == "" || !strings.Contains(string(body), "/unavailable") || strings.Contains(string(body), "closed pool") {
				t.Errorf("%s, %s %s with the database down: %d %s, want a 503 that says to try again and not why", name, method, path, res.StatusCode, body)
			}
		}
	}

	// A credential nobody issued is still told so.
	if res := env.do(caller{pat: "agy_" + strings.Repeat("x", 40)}, http.MethodGet, "/api/v1/user", nil); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("an unknown token: %d, want 401", res.StatusCode)
	}
	if res := env.do(caller{session: "nobody", csrf: "x"}, http.MethodGet, "/api/v1/agents", nil); res.StatusCode == http.StatusServiceUnavailable {
		t.Errorf("an unknown session: %d, want an anonymous caller's answer", res.StatusCode)
	}
}
