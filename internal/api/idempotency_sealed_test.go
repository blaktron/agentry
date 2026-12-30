package api_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

// TestASavedAnswerRestsSealed: the answer an Idempotency-Key replays is kept
// sealed and is replayed as it was. A row with its answer in response_body is
// replayed too, and the server's own pass seals it. An answer opens for the
// request it was given to and no other.
func TestASavedAnswerRestsSealed(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	admin := env.register("sealed-own")
	env.verifyEmail(admin)
	sess := env.login(admin)
	org := "sealedorg" + env.sfx
	env.createOrg(sess, org)
	path := "/api/v1/orgs/" + org + "/webhooks"

	create := func(key, url string) (int, string, string) {
		t.Helper()
		res := env.doWithHeaders(sess, http.MethodPost, path,
			map[string]any{"url": url, "events": []string{"version.published"}}, map[string]string{"Idempotency-Key": key})
		defer func() { _ = res.Body.Close() }()
		raw, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		var hook struct {
			Secret string `json:"secret"`
		}
		_ = json.Unmarshal(raw, &hook)
		return res.StatusCode, hook.Secret, string(raw)
	}
	atRest := func(key string) (row string, sealed bool) {
		t.Helper()
		if err := env.st.Pool().QueryRow(ctx,
			`SELECT idempotency_keys::text, response_sealed IS NOT NULL AND response_body IS NULL FROM idempotency_keys WHERE key = $1`, key).Scan(&row, &sealed); err != nil {
			t.Fatal(err)
		}
		return row, sealed
	}

	key := "sealed-" + env.sfx
	status, secret, body := create(key, "https://hooks.example.com/one")
	if status != http.StatusCreated || secret == "" {
		t.Fatalf("create: %d %s", status, body)
	}
	if row, sealed := atRest(key); !sealed || strings.Contains(row, secret) || strings.Contains(row, "hooks.example.com") {
		t.Fatal("the saved answer is not sealed")
	}
	if status, again, _ := create(key, "https://hooks.example.com/one"); status != http.StatusCreated || again != secret {
		t.Fatalf("the replay is %d with another secret", status)
	}

	// An answer in response_body.
	if _, err := env.st.Pool().Exec(ctx,
		`UPDATE idempotency_keys SET response_body = $2::jsonb, response_sealed = NULL WHERE key = $1`, key, body); err != nil {
		t.Fatal(err)
	}
	if status, again, _ := create(key, "https://hooks.example.com/one"); status != http.StatusCreated || again != secret {
		t.Fatalf("the replay of an answer in response_body is %d with another secret", status)
	}
	if n, err := env.srvObj.SealSavedAnswers(ctx); err != nil || n < 1 {
		t.Fatalf("sealing the answers in response_body: %d, %v", n, err)
	}
	if row, sealed := atRest(key); !sealed || strings.Contains(row, secret) {
		t.Fatal("the pass left the answer unsealed")
	}
	if status, again, _ := create(key, "https://hooks.example.com/one"); status != http.StatusCreated || again != secret {
		t.Fatalf("after the pass the replay is %d with another secret", status)
	}
	if n, err := env.srvObj.SealSavedAnswers(ctx); err != nil || n != 0 {
		t.Fatalf("a second pass sealed %d, %v", n, err)
	}

	// Another request's answer in this row's place is not handed out.
	other := "sealed-other-" + env.sfx
	if status, _, body := create(other, "https://hooks.example.com/two"); status != http.StatusCreated {
		t.Fatalf("second create: %d %s", status, body)
	}
	if _, err := env.st.Pool().Exec(ctx,
		`UPDATE idempotency_keys SET response_sealed = (SELECT response_sealed FROM idempotency_keys WHERE key = $1) WHERE key = $2`, key, other); err != nil {
		t.Fatal(err)
	}
	if status, got, body := create(other, "https://hooks.example.com/two"); status != http.StatusConflict || got != "" || !strings.Contains(body, "can no longer be read") {
		t.Fatalf("a replay of another request's answer: %d", status)
	}
}
