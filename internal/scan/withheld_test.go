package scan_test

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

	storegen "github.com/blaktron/agentry/internal/store/gen"
)

// setWithheld records what trust & safety decided about a QuickAgent.
func setWithheld(t *testing.T, e *pipeEnv, agent uuid.UUID, state string) {
	t.Helper()
	if err := e.st.Queries().SetAgentQuarantineState(context.Background(), storegen.SetAgentQuarantineStateParams{ID: agent, QuarantineState: state}); err != nil {
		t.Fatal(err)
	}
}

// TestAPersonDecidesTheVersionsOfAWithheldAgent: while trust & safety has a
// QuickAgent quarantined or blocked, a new version whose scan is clean waits
// for a person, and a new ruleset's pass over the review queue leaves it
// there. Once the QuickAgent is reinstated a clean version is published again.
func TestAPersonDecidesTheVersionsOfAWithheldAgent(t *testing.T) {
	e := newPipeEnv(t)
	ctx := context.Background()
	u, err := e.st.Queries().GetUserByID(ctx, e.owner)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"quarantined", "blocked"} {
		t.Run(state, func(t *testing.T) {
			name := "withheld" + state
			first := e.publish(name, "public", benignFiles(u.Handle, name, "1.0.0"))
			if first.Status != "published" {
				t.Fatalf("setup: 1.0.0 is %s", first.Status)
			}
			setWithheld(t, e, first.AgentID, state)

			held := e.publishExisting(name, benignFiles(u.Handle, name, "1.0.1"))
			if held.Status != "needs_review" || held.StatusReason == nil || !strings.Contains(*held.StatusReason, state) {
				t.Fatalf("a clean version is %s (%v), want it held and the reason named", held.Status, held.StatusReason)
			}
			pending := `SELECT count(*) FROM review_items WHERE version_id = $1 AND state = 'pending' AND queue = 'platform'`
			if n := countRows(t, e, pending, held.ID); n != 1 {
				t.Fatalf("%d open platform review items for the held version, want 1", n)
			}

			nextRuleset(t, e)
			redo(t, e)
			if after := versionStatus(t, e, held.ID); after.Status != "needs_review" {
				t.Fatalf("a new ruleset's pass left the version %s, want it still held", after.Status)
			}
			if n := countRows(t, e, pending, held.ID); n != 1 {
				t.Fatalf("%d open platform review items after the pass, want 1", n)
			}

			setWithheld(t, e, first.AgentID, "none")
			if next := e.publishExisting(name, benignFiles(u.Handle, name, "1.0.2")); next.Status != "published" {
				t.Fatalf("after the reinstate a clean version is %s", next.Status)
			}
		})
	}
}
