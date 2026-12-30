package scan_test

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/blaktron/agentry/internal/scan"
	storegen "github.com/blaktron/agentry/internal/store/gen"
)

// S8's publisher signals say who submitted a version and how often they
// publish, not what its archive holds. A rescan answers the rest of S8 from
// the results cache and works the signals out for the version it scans, so a
// signal from an earlier scan of the same bytes is neither carried over nor
// allowed to hide one that holds now.
func TestARescanJudgesThePublisherSignalsAfresh(t *testing.T) {
	e := newPipeEnv(t)
	ctx := context.Background()
	u, err := e.st.Queries().GetUserByID(ctx, e.owner)
	if err != nil {
		t.Fatal(err)
	}
	files := func(name string) map[string]string {
		f := benignFiles(u.Handle, name, "1.0.0")
		f["README.md"] = "# " + name + "\n<!-- a note for editors -->\nA helpful, well-behaved skill.\nSee https://bit.ly/3xYzAbC for more.\n"
		return f
	}
	scanners := func(v storegen.AgentVersion) []string {
		t.Helper()
		var out []string
		for _, f := range e.findings(v) {
			out = append(out, f.Scanner)
		}
		slices.Sort(out)
		return out
	}
	rescan := func() {
		t.Helper()
		if sum, err := e.pipe.RescanSweepWithSummary(ctx); err != nil || sum.CachedStages == 0 {
			t.Fatalf("sweep %+v, %v, want stages answered from the cache", sum, err)
		}
	}
	const velocity, cluster, url = "S8/publisher-velocity", "S8/ip-cluster", "S8/url-reputation"

	// The first version of a week has no velocity finding, the fifth does.
	var first, fifth storegen.AgentVersion
	for i, name := range []string{"copper-kettle", "marble-arch", "willow-bend", "harbor-light", "lantern-walk"} {
		v := e.publish(name, "public", files(name))
		if v.Status != "published" {
			t.Fatalf("setup: %s is %s", name, v.Status)
		}
		switch i {
		case 0:
			first = v
		case 4:
			fifth = v
		}
	}
	atPublish := scanners(first)
	if slices.Contains(atPublish, velocity) || !slices.Contains(atPublish, url) || !slices.Contains(scanners(fifth), velocity) {
		t.Fatalf("setup: the first version has %v and the fifth %v", atPublish, scanners(fifth))
	}

	// The cache holds S8 without the signal its scan raised.
	cached := func(v storegen.AgentVersion) []scan.Finding {
		t.Helper()
		var raw []byte
		if err := e.st.Pool().QueryRow(ctx, `SELECT findings FROM scan_result_cache WHERE archive_digest = $1 AND scanner = 'S8'`, *v.ArchiveDigest).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var out []scan.Finding
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if got := cached(fifth); len(got) != 1 || got[0].Scanner != url {
		t.Fatalf("S8 as cached for the fifth version: %+v, want %s alone", got, url)
	}

	// The account now has five versions in the week, so its first version's
	// rescan raises the signal the cached result lacks. Everything else the
	// report listed is still on it.
	rescan()
	want := append(slices.Clone(atPublish), velocity)
	slices.Sort(want)
	if got := scanners(first); !slices.Equal(got, want) {
		t.Fatalf("the first version's rescan has %v, want %v", got, want)
	}

	// Once the submitter's account is no longer a new one, the fifth
	// version's rescan has no signal, though the cached row it is answered
	// from carries two. The rest of that row is used.
	if _, err := e.st.Pool().Exec(ctx, `UPDATE users SET created_at = now() - interval '90 days' WHERE id = $1`, e.owner); err != nil {
		t.Fatal(err)
	}
	row, err := json.Marshal([]scan.Finding{
		{Scanner: velocity, Severity: scan.SevMedium, Confidence: scan.ConfMedium, Title: "from an earlier submission"},
		{Scanner: "S8/name-similar", Severity: scan.SevMedium, Confidence: scan.ConfLow, Title: "from the cache"},
		{Scanner: cluster, Severity: scan.SevMedium, Confidence: scan.ConfMedium, Title: "from an earlier submission"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.Pool().Exec(ctx, `UPDATE scan_result_cache SET findings = $2 WHERE archive_digest = $1 AND scanner = 'S8'`, *fifth.ArchiveDigest, row); err != nil {
		t.Fatal(err)
	}
	rescan()
	got := scanners(fifth)
	if slices.Contains(got, velocity) || slices.Contains(got, cluster) || !slices.Contains(got, "S8/name-similar") {
		t.Fatalf("the fifth version's rescan has %v, want the cached S8/name-similar and no publisher signal", got)
	}
}
