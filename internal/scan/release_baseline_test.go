package scan_test

// Which release a version is compared with: the one released just before it,
// whatever its publisher did with it since. One taken out of service by a
// rescan or a reviewer is compared with only when there is no other.

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/blaktron/agentry/internal/audit"
	"github.com/blaktron/agentry/internal/registry"
	storegen "github.com/blaktron/agentry/internal/store/gen"
)

const (
	plainReadme  = "# baseline\nSummarizes a support thread.\n"
	linkedReadme = "# baseline\nBackground reading: https://guide.invalid.example/intro\n"
)

func releaseWithReadme(ns, name, version, readme string) map[string]string {
	return map[string]string{
		"agent.yaml": skillManifest(ns, name, version),
		"README.md":  readme,
		"SKILL.md":   "Summarize the input politely.\n",
		"LICENSE":    "Apache-2.0\n",
	}
}

// mustMove takes a version to a status, as the publisher or the platform would.
func mustMove(t *testing.T, e *pipeEnv, id uuid.UUID, to registry.Status) {
	t.Helper()
	if err := e.reg.Transition(context.Background(), id, to, "test", audit.Event{Actor: e.owner, ActorKind: audit.ActorUser}); err != nil {
		t.Fatal(err)
	}
}

func ownerHandle(t *testing.T, e *pipeEnv) string {
	t.Helper()
	u, err := e.st.Queries().GetUserByID(context.Background(), e.owner)
	if err != nil {
		t.Fatal(err)
	}
	return u.Handle
}

// TestReleaseDiffComparesWithTheLastRelease: a patch whose README names a new
// host is held for a person, and it makes no difference whether the release
// before it is still published or was yanked.
func TestReleaseDiffComparesWithTheLastRelease(t *testing.T) {
	e := newPipeEnv(t)
	ns := ownerHandle(t, e)
	for name, yank := range map[string]bool{"stillpublished": false, "yankedsince": true} {
		t.Run(name, func(t *testing.T) {
			first := e.publish(name, "public", releaseWithReadme(ns, name, "1.0.0", plainReadme))
			if first.Status != "published" {
				t.Fatalf("setup: 1.0.0 is %s", first.Status)
			}
			if yank {
				mustMove(t, e, first.ID, registry.StatusYanked)
			}
			patch := e.publishExisting(name, releaseWithReadme(ns, name, "1.0.1", linkedReadme))
			if patch.Status != "needs_review" {
				t.Fatalf("1.0.1 is %s, want needs_review", patch.Status)
			}
			if fs := e.findings(patch); !has(fs, "S9/new-egress-content", "README.md") {
				t.Fatalf("the diff did not report the new host: %v", scannersOf(fs))
			}
		})
	}
}

// TestReleaseDiffComparesWithAYankedReleaseBeforeAnOlderOne: the last release
// is the one compared with even when it was yanked and an older one is still
// published, so what the last release already had is not new again.
func TestReleaseDiffComparesWithAYankedReleaseBeforeAnOlderOne(t *testing.T) {
	e := newPipeEnv(t)
	const name = "yankedlast"
	ns := ownerHandle(t, e)
	e.publish(name, "public", releaseWithReadme(ns, name, "1.0.0", linkedReadme))
	last := e.publishExisting(name, releaseWithReadme(ns, name, "1.0.1", plainReadme))
	if last.Status != "published" {
		t.Fatalf("setup: 1.0.1 is %s", last.Status)
	}
	mustMove(t, e, last.ID, registry.StatusYanked)
	next := e.publishExisting(name, releaseWithReadme(ns, name, "1.0.2", linkedReadme))
	if fs := e.findings(next); next.Status != "needs_review" || !has(fs, "S9/new-egress-content", "README.md") {
		t.Fatalf("1.0.2 is %s with %v, want it compared with 1.0.1", next.Status, scannersOf(fs))
	}
}

// TestRescanComparesWithTheReleaseBefore: a rescan compares each version with
// the release before it, never with a later one, so a patch that dropped a
// link leaves the release that had it published.
func TestRescanComparesWithTheReleaseBefore(t *testing.T) {
	e := newPipeEnv(t)
	ctx := context.Background()
	const name = "droppedlink"
	ns := ownerHandle(t, e)
	first := e.publish(name, "public", releaseWithReadme(ns, name, "1.0.0", linkedReadme))
	second := e.publishExisting(name, releaseWithReadme(ns, name, "1.0.1", plainReadme))
	for _, v := range []storegen.AgentVersion{first, second} {
		if v.Status != "published" {
			t.Fatalf("setup: %s is %s", v.Version, v.Status)
		}
	}
	nextRuleset(t, e)
	if err := e.pipe.RescanSweep(ctx); err != nil {
		t.Fatalf("rescan sweep: %v", err)
	}
	for _, v := range []storegen.AgentVersion{first, second} {
		after := versionStatus(t, e, v.ID)
		if after.Status != "published" {
			t.Errorf("after the rescan %s is %s (%v): %v", v.Version, after.Status, *after.StatusReason, scannersOf(e.findings(v)))
		}
	}
	advisories, err := e.st.Queries().ListAdvisoriesForAgent(ctx, first.AgentID)
	if err != nil {
		t.Fatal(err)
	}
	if len(advisories) != 0 {
		t.Errorf("the rescan published an advisory: %q", advisories[0].Summary)
	}
}

// TestReleaseDiffPassesOverAReleaseTakenOutOfService: what a release brought
// in that a rescan or the platform then took out of service is still new to
// the next one, also when its publisher yanked it before a reviewer decided.
// With no other release to compare with, it is compared with after all.
func TestReleaseDiffPassesOverAReleaseTakenOutOfService(t *testing.T) {
	e := newPipeEnv(t)
	ctx := context.Background()
	ns := ownerHandle(t, e)
	for name, yank := range map[string]bool{"outofservice": false, "thenyanked": true} {
		t.Run(name, func(t *testing.T) {
			e.publish(name, "public", releaseWithReadme(ns, name, "1.0.0", plainReadme))
			// A minor release may name a new host without being held.
			second := e.publishExisting(name, releaseWithReadme(ns, name, "1.1.0", linkedReadme))
			if second.Status != "published" {
				t.Fatalf("setup: 1.1.0 is %s", second.Status)
			}
			mustMove(t, e, second.ID, registry.StatusQuarantined)
			if _, err := e.st.Queries().CreateReviewItem(ctx, storegen.CreateReviewItemParams{
				ID: mustV7(t), VersionID: second.ID, Queue: "platform",
			}); err != nil {
				t.Fatal(err)
			}
			if yank {
				mustMove(t, e, second.ID, registry.StatusYanked)
			}
			third := e.publishExisting(name, releaseWithReadme(ns, name, "1.1.1", linkedReadme))
			if fs := e.findings(third); !has(fs, "S9/new-egress-content", "README.md") {
				t.Fatalf("1.1.1 was not compared with 1.0.0: %v", scannersOf(fs))
			}
		})
	}
	t.Run("no other release", func(t *testing.T) {
		const name = "onlyone"
		first := e.publish(name, "public", releaseWithReadme(ns, name, "1.0.0", plainReadme))
		mustMove(t, e, first.ID, registry.StatusQuarantined)
		second := e.publishExisting(name, releaseWithReadme(ns, name, "1.0.1", linkedReadme))
		if fs := e.findings(second); second.Status != "needs_review" || !has(fs, "S9/new-egress-content", "README.md") {
			t.Fatalf("1.0.1 is %s with %v, want it compared with 1.0.0", second.Status, scannersOf(fs))
		}
	})
}
