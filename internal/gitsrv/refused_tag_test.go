package gitsrv_test

// A tag push that submits a release tells the pusher when the release is
// refused, in the push's own output and on both transports. The push stands
// and no version is recorded.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blaktron/agentry/internal/config"
	"github.com/blaktron/agentry/internal/registry"
)

func (e *gitEnv) versionsOf(agent registry.Agent) int {
	e.t.Helper()
	var n int
	if err := e.st.Pool().QueryRow(context.Background(),
		`SELECT count(*) FROM agent_versions WHERE agent_id = $1`, agent.ID).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// The pusher reads the same whether the push submits its tags itself or judges
// them and leaves the submission to a worker.
func TestARefusedTagSubmissionIsToldToThePusher(t *testing.T) {
	t.Run("submitted by the push", func(t *testing.T) { testRefusedTagIsTold(t, false) })
	t.Run("submitted by a worker", func(t *testing.T) { testRefusedTagIsTold(t, true) })
}

func testRefusedTagIsTold(t *testing.T, queued bool) {
	env := newGitEnvCfg(t, func(c *config.Config) { c.Limits.VersionsPerDay = 1 })
	submitted := func() {}
	if queued {
		w := env.worker(t.TempDir())
		env.git.SetQueue(w)
		submitted = func() { w.Drain(context.Background(), "sandbox") }
	}
	sshSrv := env.startSSH(t)
	key := newSSHClient(t)
	env.seedSSHKey(env.owner.id, key)

	for _, door := range []struct {
		name string
		url  func(agent string) string
		env  []string
	}{
		{"https", func(agent string) string { return env.cloneURL(agent, env.owner.patRW) }, nil},
		{"ssh", func(agent string) string {
			return fmt.Sprintf("ssh://git@127.0.0.1:%d/%s/%s.git", sshPort(sshSrv), env.owner.handle, agent)
		}, []string{"GIT_SSH_COMMAND=" + key.gitSSHCommand()}},
	} {
		t.Run(door.name, func(t *testing.T) {
			agent := env.seedAgent("refused-"+door.name, "public")
			files := kindFixture("v2", env.owner.handle, agent.Name, "1.0.0")
			work := seedWorkdir(t, files)
			push := func(refs ...string) string {
				t.Helper()
				out, err := gitRunWithEnv(t, work, door.env, append([]string{"push", door.url(agent.Name)}, refs...)...)
				if err != nil {
					t.Fatalf("push %v: %v\n%s", refs, err, out)
				}
				return out
			}
			push("main")

			// A tag whose manifest says another version breaks a rule, and
			// the pusher reads which one.
			mustGit(t, work, "tag", "v9.9.9")
			out := push("v9.9.9")
			for _, want := range []string{
				"agentry: v9.9.9 is pushed, but no release was submitted from it.",
				"agentry: V3: version: ",
				"agentry: A version tag cannot be moved: fix this and push a new version.",
			} {
				if !strings.Contains(out, want) {
					t.Errorf("the push of a tag that is not its manifest's version does not say %q:\n%s", want, out)
				}
			}

			// So does an instruction file that names another QuickAgent.
			mustGit(t, work, "checkout", "-q", "-b", "renamed")
			for name, content := range map[string]string{
				"AGENT.md":   strings.Replace(files["AGENT.md"], "name: "+agent.Name, "name: another-name", 1),
				"agent.yaml": strings.Replace(files["agent.yaml"], "version: 1.0.0", "version: 0.9.0", 1),
			} {
				if err := os.WriteFile(filepath.Join(work, name), []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			mustGit(t, work, "commit", "-q", "-am", "another name")
			mustGit(t, work, "tag", "v0.9.0")
			mustGit(t, work, "checkout", "-q", "main")
			out = push("v0.9.0")
			for _, want := range []string{
				"agentry: v0.9.0 is pushed, but no release was submitted from it.",
				"agentry: V9: ",
				fmt.Sprintf("AGENT.md: frontmatter name %q contradicts the manifest name %q", "another-name", agent.Name),
			} {
				if !strings.Contains(out, want) {
					t.Errorf("the push of an instruction under another name does not say %q:\n%s", want, out)
				}
			}
			submitted()
			if n := env.versionsOf(agent); n != 0 {
				t.Fatalf("%d versions recorded from refused submissions, want none", n)
			}

			// An accepted release says nothing.
			mustGit(t, work, "tag", "v1.0.0")
			if out := push("v1.0.0"); strings.Contains(out, "agentry:") {
				t.Errorf("the push of an accepted release has remarks:\n%s", out)
			}
			submitted()
			if n := env.versionsOf(agent); n != 1 {
				t.Fatalf("%d versions after an accepted release, want 1", n)
			}

			// Past the daily quota: one push, two tags, both answered.
			mustGit(t, work, "tag", "v1.0.1")
			mustGit(t, work, "tag", "v1.0.2")
			out = push("v1.0.1", "v1.0.2")
			if strings.Count(out, "agentry: This QuickAgent has reached its quota of 1 versions a day.") != 2 ||
				!strings.Contains(out, "agentry: v1.0.1 is pushed") || !strings.Contains(out, "agentry: v1.0.2 is pushed") {
				t.Errorf("the push past the daily quota does not say so for both tags:\n%s", out)
			}
			submitted()
			if n := env.versionsOf(agent); n != 1 {
				t.Fatalf("%d versions after two refused releases, want 1", n)
			}
			if tags := mustGit(t, env.repos.Path(agent.RepoID), "tag"); !strings.Contains(tags, "v1.0.1") || !strings.Contains(tags, "v9.9.9") {
				t.Errorf("the pushed tags did not stay: %q", tags)
			}
		})
	}
}
