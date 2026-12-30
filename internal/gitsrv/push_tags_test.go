package gitsrv_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/blaktron/agentry/internal/queue"
	"github.com/blaktron/agentry/internal/registry"
	storegen "github.com/blaktron/agentry/internal/store/gen"
)

// pushReleases seeds a public QuickAgent and pushes a commit and a v* tag for
// each version, all in one push.
func (e *gitEnv) pushReleases(agent string, versions ...string) registry.Agent {
	e.t.Helper()
	a := e.seedAgent(agent, "public")
	work := seedWorkdir(e.t, kindFixture("skill", e.owner.handle, agent, versions[0]))
	for i, v := range versions {
		if i > 0 {
			path := filepath.Join(work, "agent.yaml")
			raw, err := os.ReadFile(path)
			if err != nil {
				e.t.Fatal(err)
			}
			next := strings.Replace(string(raw), "version: "+versions[i-1], "version: "+v, 1)
			if err := os.WriteFile(path, []byte(next), 0o600); err != nil {
				e.t.Fatal(err)
			}
			mustGit(e.t, work, "commit", "-qam", v)
		}
		mustGit(e.t, work, "tag", "v"+v)
	}
	mustGit(e.t, work, "push", e.cloneURL(agent, e.owner.patRW), "main", "--tags")
	return a
}

func (e *gitEnv) submittedVersions(agent uuid.UUID) (out []string) {
	e.t.Helper()
	rows, err := e.st.Queries().ListVersions(context.Background(), agent)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, v := range rows {
		out = append(out, v.Version)
	}
	slices.Sort(out)
	return out
}

func tagNames(a registry.SubmitTagsArgs) (out []string) {
	for _, t := range a.Tags {
		out = append(out, t.Tag)
	}
	return out
}

// tagJobs are the waiting jobs that submit an agent's tags, oldest first.
func (e *gitEnv) tagJobs(agent uuid.UUID) (out []registry.SubmitTagsArgs) {
	e.t.Helper()
	rows, err := e.st.Pool().Query(context.Background(), `SELECT args FROM river_job
		WHERE kind = $1 AND queue = 'sandbox' AND args->>'agentId' = $2 AND state <> 'completed' ORDER BY id`, registry.JobSubmitTags, agent.String())
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		var a registry.SubmitTagsArgs
		if err := rows.Scan(&raw); err != nil {
			e.t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &a); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, a)
	}
	return out
}

// Every release tag of a push becomes a version: the push records them as one
// job, lowest version first, and the worker submits them all. Git sends them by
// name, where 1.0.10 comes before 1.0.9 and would have it refused.
func TestEveryReleaseTagOfAPushIsSubmitted(t *testing.T) {
	env := newGitEnv(t)
	ctx := context.Background()
	w := env.worker(t.TempDir())
	env.git.SetQueue(w)
	versions := []string{"1.0.8", "1.0.9", "1.0.10", "1.0.11"}
	a := env.pushReleases("manytags", versions...)

	if got := env.submittedVersions(a.ID); len(got) != 0 {
		t.Errorf("the push itself submitted %v; it must not wait for archives", got)
	}
	jobs := env.tagJobs(a.ID)
	if len(jobs) != 1 || !slices.Equal(tagNames(jobs[0]), []string{"v1.0.8", "v1.0.9", "v1.0.10", "v1.0.11"}) || jobs[0].ActorID != env.owner.id {
		t.Fatalf("the push recorded %+v, want one job with its tags in version order", jobs)
	}
	w.Drain(ctx, "sandbox")
	want := slices.Clone(versions)
	slices.Sort(want)
	if got := env.submittedVersions(a.ID); !slices.Equal(got, want) {
		t.Errorf("after the worker: %v, want %v", got, want)
	}

	// The same job again, as a redelivery would have it, submits nothing more.
	if _, err := w.Enqueue(ctx, registry.JobSubmitTags, "sandbox", jobs[0]); err != nil {
		t.Fatal(err)
	}
	w.Drain(ctx, "sandbox")
	if got := env.submittedVersions(a.ID); !slices.Equal(got, want) {
		t.Errorf("after a redelivery: %v, want %v", got, want)
	}
}

// What a push was allowed to release is checked again when the worker gets to
// it, a failure is tried again, and one tag that keeps failing does not take
// the ones after it with it.
func TestAPushedTagIsSubmittedAsThingsStandThen(t *testing.T) {
	env := newGitEnv(t)
	ctx := context.Background()
	handlers := map[string]queue.Handler{}
	w := env.worker(t.TempDir())
	env.git.SetQueue(w)
	env.api.RegisterQueueHandlers(handlerCapture{Client: w, handlers: handlers})
	run := func(args registry.SubmitTagsArgs, attempt int) error {
		t.Helper()
		raw, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		return handlers[registry.JobSubmitTags](ctx, queue.Job{Kind: registry.JobSubmitTags, Queue: "sandbox", Args: raw, Attempt: attempt})
	}
	exec := func(sql string) {
		t.Helper()
		if _, err := env.st.Pool().Exec(ctx, sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	job := func(a registry.Agent) registry.SubmitTagsArgs {
		t.Helper()
		jobs := env.tagJobs(a.ID)
		if len(jobs) == 0 {
			t.Fatal("the push recorded no job")
		}
		return jobs[len(jobs)-1]
	}

	t.Run("a QuickAgent quarantined since", func(t *testing.T) {
		a := env.pushReleases("tagquar", "1.0.0")
		exec(fmt.Sprintf(`UPDATE agents SET quarantine_state = 'quarantined' WHERE id = '%s'`, a.ID))
		if err := run(job(a), 1); err != nil {
			t.Errorf("a refusal is retried: %v", err)
		}
		if got := env.submittedVersions(a.ID); len(got) != 0 {
			t.Errorf("submitted %v", got)
		}
	})
	t.Run("a failure, then a success", func(t *testing.T) {
		a := env.pushReleases("tagretry", "1.0.0", "1.0.1")
		fail := fmt.Sprintf(`test_fail_tag_%d`, len(a.ID.String()))
		exec(fmt.Sprintf(`CREATE FUNCTION %[1]s() RETURNS trigger LANGUAGE plpgsql AS
			$$ BEGIN IF NEW.agent_id = '%[2]s' AND NEW.version = '1.0.0' THEN RAISE EXCEPTION 'connection lost'; END IF; RETURN NEW; END $$`, fail, a.ID))
		exec(`CREATE TRIGGER ` + fail + ` BEFORE INSERT ON agent_versions FOR EACH ROW EXECUTE FUNCTION ` + fail + `()`)
		drop := func() { exec(`DROP FUNCTION IF EXISTS ` + fail + `() CASCADE`) }
		defer drop()
		args := job(a)
		if err := run(args, 1); err == nil {
			t.Error("a failure is not retried")
		}
		if got := job(a); len(got.Tags) != 2 {
			t.Errorf("a failed attempt went on to %v", tagNames(got))
		}
		// The last attempt gives the tag up and queues the ones after it.
		if err := run(args, registry.SubmitTagsAttempts); err != nil {
			t.Errorf("the last attempt: %v", err)
		}
		if got := job(a); !slices.Equal(tagNames(got), []string{"v1.0.1"}) {
			t.Errorf("after the last attempt the next job has %v, want v1.0.1", tagNames(got))
		}
		drop()
		if err := run(args, 2); err != nil {
			t.Fatal(err)
		}
		if err := run(job(a), 1); err != nil {
			t.Fatal(err)
		}
		if got := env.submittedVersions(a.ID); !slices.Equal(got, []string{"1.0.0", "1.0.1"}) {
			t.Errorf("submitted %v, want both", got)
		}
	})
	t.Run("a tag moved since", func(t *testing.T) {
		a := env.pushReleases("tagmoved", "1.0.0")
		args := job(a)
		pushed := args.Tags[0].Commit
		git := func(args ...string) string {
			t.Helper()
			return strings.TrimSpace(mustGit(t, env.repos.Path(a.RepoID), args...))
		}
		// Someone else's commit under the same tag, and an annotated one.
		other := git("-c", "user.name=other", "-c", "user.email=other@example.test", "commit-tree", pushed+"^{tree}", "-p", pushed, "-m", "moved")
		git("-c", "user.name=other", "-c", "user.email=other@example.test", "tag", "-f", "-a", "-m", "moved", "v1.0.0", other)
		if err := run(args, 1); err != nil {
			t.Fatal(err)
		}
		v, err := env.st.Queries().GetVersion(ctx, storegen.GetVersionParams{AgentID: a.ID, Version: "1.0.0"})
		if err != nil {
			t.Fatal(err)
		}
		if v.CommitSha != pushed || v.SubmittedBy != env.owner.id {
			t.Errorf("submitted %s by %s, want the commit that was pushed, %s", v.CommitSha, v.SubmittedBy, pushed)
		}
	})
	t.Run("an account suspended since", func(t *testing.T) {
		a := env.pushReleases("tagsusp", "1.0.0")
		args := job(a)
		exec(fmt.Sprintf(`UPDATE users SET state = 'suspended' WHERE id = '%s'`, env.owner.id))
		if err := run(args, 1); err != nil {
			t.Errorf("a refusal is retried: %v", err)
		}
		if got := env.submittedVersions(a.ID); len(got) != 0 {
			t.Errorf("submitted %v", got)
		}
	})
}

// handlerCapture keeps the handlers registered on it, so a test can run a job
// with the attempt it names; everything else is the client's.
type handlerCapture struct {
	queue.Client
	handlers map[string]queue.Handler
}

func (c handlerCapture) Register(kind string, h queue.Handler) { c.handlers[kind] = h }
