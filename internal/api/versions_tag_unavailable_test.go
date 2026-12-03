package api_test

import (
	"net/http"
	"testing"
)

// A process with no repository storage cannot build a package from a git
// tag, so a JSON {tag} submission is refused with its own problem that names
// the two ways to publish instead, and never a 500.
func TestSubmitTagWithoutRepositoryStorageIsRefused(t *testing.T) {
	env := newTestEnv(t)
	owner := env.seedCaller("tag-owner")
	env.doJSON(owner, http.MethodPost, "/api/v1/agents", map[string]any{"namespace": owner.name, "name": "tagged", "visibility": "private"}, nil, http.StatusCreated)

	res := env.do(owner, http.MethodPost, "/api/v1/agents/"+owner.name+"/tagged/versions", map[string]any{"tag": "v1.0.0"})
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("status %d, want 409", res.StatusCode)
	}
	if got := problemType(t, res); got != "tag-submission-unavailable" {
		t.Fatalf("problem type %q, want tag-submission-unavailable", got)
	}
}
