package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/blaktron/agentry/internal/api"
	"github.com/blaktron/agentry/internal/queue"
)

// A key never outlives its use: the answer is saved for a client that has
// gone, a claim past its expiry is anyone's again, and what has expired is
// removed.
func TestIdempotencyKeysAreNeverLockedForGood(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	user := env.register("idem-lock")
	env.verifyEmail(user)
	sess := env.login(user)
	org := "idem-lock-org" + env.sfx
	env.createOrg(sess, org)
	post := func(client *http.Client, key, target string) (int, string, bool, error) {
		t.Helper()
		b, err := json.Marshal(map[string]any{"url": target, "events": []string{"version.published"}})
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(http.MethodPost, env.srv.URL+"/api/v1/orgs/"+org+"/webhooks", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", key)
		env.authenticate(req, sess)
		res, err := client.Do(req)
		if err != nil {
			return 0, "", false, err
		}
		defer func() { _ = res.Body.Close() }()
		body, err := io.ReadAll(res.Body)
		return res.StatusCode, string(body), res.Header.Get("Idempotency-Replayed") == "true", err
	}
	endpoints := func(target string) (n int) {
		t.Helper()
		if err := env.st.Pool().QueryRow(ctx, `SELECT count(*) FROM webhook_endpoints WHERE url = $1`, target).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := env.st.Pool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	live := http.DefaultClient

	t.Run("a client that hangs up finds its answer on the retry", func(t *testing.T) {
		key, target := "gone-"+env.sfx, "https://hooks.example.com/gone-"+env.sfx
		// Saving this key's answer takes longer than the client waits.
		exec(`CREATE FUNCTION test_slow_answer() RETURNS trigger LANGUAGE plpgsql AS
			$$ BEGIN IF NEW.key LIKE 'gone-%' AND NEW.response_status IS NOT NULL THEN PERFORM pg_sleep(1); END IF; RETURN NEW; END $$`)
		exec(`CREATE TRIGGER test_slow_answer BEFORE UPDATE ON idempotency_keys FOR EACH ROW EXECUTE FUNCTION test_slow_answer()`)
		defer exec(`DROP FUNCTION test_slow_answer() CASCADE`)
		if code, body, _, err := post(&http.Client{Timeout: 500 * time.Millisecond}, key, target); err == nil {
			t.Fatalf("the first request was answered %d %s; the test needs its client to give up first", code, body)
		}
		var code int
		var body string
		var replayed bool
		for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(200 * time.Millisecond) {
			var err error
			if code, body, replayed, err = post(live, key, target); err != nil {
				t.Fatal(err)
			}
			if code != http.StatusConflict || time.Now().After(deadline) {
				break
			}
		}
		if code != http.StatusCreated || !replayed {
			t.Errorf("the retry: %d (replayed %v) %s, want the first request's 201 replayed", code, replayed, body)
		}
		if n := endpoints(target); n != 1 {
			t.Errorf("%d webhooks were created, want 1", n)
		}
	})

	t.Run("a claim that never finished holds the key until it expires", func(t *testing.T) {
		key, target := "lapsed-"+env.sfx, "https://hooks.example.com/lapsed-"+env.sfx
		if code, body, _, err := post(live, key, target); err != nil || code != http.StatusCreated {
			t.Fatalf("%d %s %v", code, body, err)
		}
		exec(`UPDATE idempotency_keys SET response_status = NULL, response_body = NULL WHERE key = $1`, key)
		if code, body, _, err := post(live, key, target); err != nil || code != http.StatusConflict || !strings.Contains(body, "still in flight") {
			t.Fatalf("before it expires: %d %s %v, want 409 still in flight", code, body, err)
		}
		exec(`UPDATE idempotency_keys SET expires_at = now() - interval '1 second' WHERE key = $1`, key)
		if code, body, replayed, err := post(live, key, target); err != nil || code != http.StatusCreated || replayed {
			t.Fatalf("after it expired: %d (replayed %v) %s %v, want a new 201", code, replayed, body, err)
		}
		// The new request owns the key: its answer is what a retry gets, for
		// another day.
		if code, _, replayed, err := post(live, key, target); err != nil || code != http.StatusCreated || !replayed {
			t.Errorf("a retry of the new request: %d (replayed %v) %v, want its 201 replayed", code, replayed, err)
		}
		var left time.Duration
		if err := env.st.Pool().QueryRow(ctx, `SELECT expires_at - now() FROM idempotency_keys WHERE key = $1`, key).Scan(&left); err != nil {
			t.Fatal(err)
		}
		if left < 23*time.Hour {
			t.Errorf("the key's new claim expires in %s, want 24h", left)
		}
	})

	t.Run("an expired answer is not replayed, and the key takes another body", func(t *testing.T) {
		key, target := "old-"+env.sfx, "https://hooks.example.com/old-"+env.sfx
		if code, body, _, err := post(live, key, target); err != nil || code != http.StatusCreated {
			t.Fatalf("%d %s %v", code, body, err)
		}
		exec(`UPDATE idempotency_keys SET expires_at = now() - interval '1 second' WHERE key = $1`, key)
		if code, body, replayed, err := post(live, key, target+"-other"); err != nil || code != http.StatusCreated || replayed {
			t.Errorf("another body under the expired key: %d (replayed %v) %s %v, want a new 201", code, replayed, body, err)
		}
	})

	t.Run("one of many requests takes over an expired claim", func(t *testing.T) {
		key, target := "race-"+env.sfx, "https://hooks.example.com/race-"+env.sfx
		if code, body, _, err := post(live, key, target); err != nil || code != http.StatusCreated {
			t.Fatalf("%d %s %v", code, body, err)
		}
		exec(`UPDATE idempotency_keys SET expires_at = now() - interval '1 second', response_status = NULL, response_body = NULL WHERE key = $1`, key)
		errs := make(chan error)
		const requests = 8
		for range requests {
			go func() { _, _, _, err := post(live, key, target); errs <- err }()
		}
		for range requests {
			if err := <-errs; err != nil {
				t.Error(err)
			}
		}
		if n := endpoints(target); n != 2 {
			t.Errorf("%d webhooks exist, want the first one and exactly one more", n)
		}
	})

	t.Run("the sweep removes what has expired, and seals the answers left", func(t *testing.T) {
		stale, fresh := "stale-"+env.sfx, "fresh-"+env.sfx
		for _, key := range []string{stale, fresh} {
			if code, body, _, err := post(live, key, "https://hooks.example.com/"+key); err != nil || code != http.StatusCreated {
				t.Fatalf("%d %s %v", code, body, err)
			}
		}
		exec(`UPDATE idempotency_keys SET expires_at = now() - interval '1 second' WHERE key = $1`, stale)
		exec(`UPDATE idempotency_keys SET response_body = '{"id": "unsealed"}', response_sealed = NULL WHERE key = $1`, fresh)
		q := queue.NewRiverClient(env.st, nil)
		q.SetTestOnly(true)
		env.srvObj.RegisterQueueHandlers(q)
		if _, err := q.Enqueue(ctx, api.JobIdempotencySweep, "core", struct{}{}); err != nil {
			t.Fatal(err)
		}
		q.Drain(ctx, "core")
		var left string
		if err := env.st.Pool().QueryRow(ctx, `SELECT coalesce(string_agg(key, ','), '') FROM idempotency_keys WHERE key IN ($1, $2)`, stale, fresh).Scan(&left); err != nil {
			t.Fatal(err)
		}
		if left != fresh {
			t.Errorf("left %q, want only %q", left, fresh)
		}
		var sealed bool
		if err := env.st.Pool().QueryRow(ctx, `SELECT response_sealed IS NOT NULL AND response_body IS NULL FROM idempotency_keys WHERE key = $1`, fresh).Scan(&sealed); err != nil {
			t.Fatal(err)
		}
		if !sealed {
			t.Error("the sweep left an answer unsealed")
		}
	})
}
