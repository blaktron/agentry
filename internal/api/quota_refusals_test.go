package api_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"testing"

	"github.com/blaktron/agentry/internal/config"
)

// detailOf does the request and returns its status and problem detail.
func detailOf(t *testing.T, env *testEnv, c caller, method, path string, body any) (int, string) {
	t.Helper()
	res := env.do(c, method, path, body)
	defer func() { _ = res.Body.Close() }()
	var p struct {
		Detail string `json:"detail"`
	}
	b, _ := io.ReadAll(res.Body)
	_ = json.Unmarshal(b, &p)
	return res.StatusCode, p.Detail
}

// TestQuotaRefusalsSayWhatToDo: a namespace at its agent quota and an agent
// at its daily version quota are refused with the number and the way on, and
// the clients that look for the word quota still find it.
func TestQuotaRefusalsSayWhatToDo(t *testing.T) {
	env := newTestEnvCfg(t, func(c *config.Config) {
		c.Limits.AgentsPerUserNamespace = 1
		c.Limits.VersionsPerDay = 1
	})
	owner := env.register("quota-own")
	env.verifyEmail(owner)
	sess := env.login(owner)
	pat := env.publishedAgent(sess, owner, "only")

	status, detail := detailOf(t, env, sess, http.MethodPost, "/api/v1/agents", map[string]any{
		"namespace": owner, "name": "second", "modes": []string{"autonomous"}, "visibility": "public",
	})
	if want := "This namespace has reached its quota of 1 QuickAgents. Delete one there, or ask the server's administrator to raise the quota."; status != http.StatusUnprocessableEntity || detail != want {
		t.Errorf("a second agent: %d %q, want 422 %q", status, detail, want)
	}

	code, body := env.uploadVersionCLI(owner, "only", pat, skillFiles(owner, "only", "1.0.1", nil))
	var p struct {
		Detail string `json:"detail"`
	}
	_ = json.Unmarshal([]byte(body), &p)
	if want := "This QuickAgent has reached its quota of 1 versions a day. Submit this one tomorrow, or ask the server's administrator to raise the quota."; code != http.StatusUnprocessableEntity || p.Detail != want {
		t.Errorf("a second version: %d %q, want 422 %q", code, p.Detail, want)
	}
}

// TestResolveRefusalsAreSentences: a reference and a range that do not parse
// are refused in words, with no package name in front.
func TestResolveRefusalsAreSentences(t *testing.T) {
	env := newTestEnv(t)
	owner := env.register("resolve-own")
	env.verifyEmail(owner)
	env.publishedAgent(env.login(owner), owner, "ranged")
	for ref, want := range map[string]string{
		"no-slash":                 `Invalid ref "no-slash" (want ns/name[@range]).`,
		owner + "/ranged@^^^":      `Invalid version range "^^^": improper constraint: "^^^".`,
		owner + "/ranged@one.dot0": `Invalid version range "one.dot0": improper constraint: "one.dot0".`,
	} {
		status, detail := detailOf(t, env, anonymous, http.MethodGet, "/api/v1/resolve?ref="+url.QueryEscape(ref), nil)
		if status != http.StatusUnprocessableEntity || detail != want {
			t.Errorf("resolve %s: %d %q, want 422 %q", ref, status, detail, want)
		}
	}
}
