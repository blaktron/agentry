package api_test

import (
	"net/http"
	"strings"
	"testing"
)

// A version published onto an agent that has no summary gives the agent the
// manifest's summary; an agent that has one keeps it.
func TestPublishFillsAnEmptyAgentSummaryFromTheManifest(t *testing.T) {
	env := newTestEnv(t)
	owner := env.register("sum-own")
	env.verifyEmail(owner)
	sess := env.login(owner)
	_, pat := env.mintPAT(sess, "pub-sum", "agent:publish", "agent:read")

	summaryOf := func(name string) string {
		var got struct {
			Summary string `json:"summary"`
		}
		env.doJSON(sess, http.MethodGet, "/api/v1/agents/"+owner+"/"+name, nil, &got, http.StatusOK)
		return got.Summary
	}
	publish := func(name, manifestSummary string) {
		files := skillFiles(owner, name, "1.0.0", nil)
		files["agent.yaml"] = strings.Replace(files["agent.yaml"], `summary: "test"`, `summary: "`+manifestSummary+`"`, 1)
		if code, body := env.uploadVersionCLI(owner, name, pat, files); code != http.StatusAccepted {
			t.Fatalf("publish %s: %d %s", name, code, body)
		}
	}

	env.doJSON(sess, http.MethodPost, "/api/v1/agents",
		map[string]any{"namespace": owner, "name": "bare", "modes": []string{"autonomous"}, "visibility": "public"}, nil, http.StatusCreated)
	env.doJSON(sess, http.MethodPost, "/api/v1/agents",
		map[string]any{"namespace": owner, "name": "described", "summary": "set on the agent", "modes": []string{"autonomous"}, "visibility": "public"}, nil, http.StatusCreated)

	publish("bare", "from the manifest")
	publish("described", "from the manifest")

	if got := summaryOf("bare"); got != "from the manifest" {
		t.Fatalf("agent created without a summary: summary %q, want the manifest's", got)
	}
	if got := summaryOf("described"); got != "set on the agent" {
		t.Fatalf("agent with a summary: summary %q, want it unchanged", got)
	}
}
