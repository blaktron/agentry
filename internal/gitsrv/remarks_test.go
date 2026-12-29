package gitsrv

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/blaktron/agentry/internal/registry"
	"github.com/blaktron/agentry/pkg/manifest"
)

func TestSubmissionRemarksSayWhy(t *testing.T) {
	const refused = "v1.2.3 is pushed, but no release was submitted from it."
	for _, c := range []struct {
		name string
		err  error
		want []string
	}{
		{"a quota", fmt.Errorf("%w: the quota is reached", registry.ErrDenied), []string{refused, "The quota is reached."}},
		{"rules", &registry.ErrValidation{Issues: []error{
			&manifest.Issue{Rule: "V10", Path: "intake[0].id", Message: "names no secret"},
			&manifest.Issue{Rule: "V1", Message: "no agent.yaml"},
			errors.New("manifest: agent.yaml: line 3: not YAML"),
		}}, []string{refused, "V10: intake[0].id: names no secret", "V1: no agent.yaml", "agent.yaml: line 3: not YAML",
			"A version tag cannot be moved: fix this and push a new version."}},
		{"admission", &registry.ErrAdmissionRefused{Refusal: registry.Refusal{Status: 402, Slug: "credits-exhausted", Title: "No credits left", Detail: "They renew on 1 March."}},
			[]string{refused, "No credits left: They renew on 1 March."}},
		{"a retired agent", registry.ErrRetired, []string{refused, "A retired QuickAgent takes no new versions. Restore it first."}},
		{"a scan that did not start", fmt.Errorf("%w: queue down", registry.ErrScanNotScheduled),
			[]string{"v1.2.3 is submitted, but its scan did not start. It goes to human review."}},
		{"the server's own trouble keeps its text", errors.New("dial tcp 10.0.0.7:5432: connection refused"),
			[]string{refused, "The registry failed while it submitted the release. This is a fault of the server, not of the push."}},
	} {
		if got := submissionRemarks("v1.2.3", c.err); !slices.Equal(got, c.want) {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

func TestARemarkIsOneCleanLine(t *testing.T) {
	esc := string(rune(0x1b))
	if got, want := remarkLine("a\nb"+esc+"[31mc\xff"), "agentry: a b [31mc?\n"; got != want {
		t.Errorf("remarkLine = %q, want %q", got, want)
	}
	long := remarkLine(strings.Repeat("\u00e9", 2000))
	if len(long)+5 > 1000 || !strings.HasSuffix(long, "\u00e9...\n") {
		t.Errorf("a long remark is %d bytes ending %q, want one side-band packet cut at a character", len(long), long[len(long)-8:])
	}
}

// TestRemarksGoBeforeTheAnswersFlush: git's answer is unchanged but for the
// side-band packets in front of its last flush-pkt, however git's writes
// fall, and a push that cannot carry them gets git's answer as it was.
func TestRemarksGoBeforeTheAnswersFlush(t *testing.T) {
	commands := func(caps string) []byte {
		line := zeroOID + " " + strings.Repeat("a", 40) + " refs/tags/v1.0.0\x00" + caps
		shallow := "shallow " + strings.Repeat("b", 40)
		return fmt.Appendf(nil, "%04x%s%04x%s0000PACK", len(shallow)+4, shallow, len(line)+4, line)
	}
	const report = "0010\x01000eunpack0000"
	const remark = "001c\x02agentry: not submitted\n"
	for _, c := range []struct {
		name, caps, answer, want string
	}{
		{"side-band-64k", " report-status side-band-64k agent=git/2.50.0000", report, "0010\x01000eunpack" + remark + "0000"},
		{"side-band", " report-status side-band", report, "0010\x01000eunpack" + remark + "0000"},
		{"no side band", " report-status", report, report},
		{"a name that only starts like one", " side-band-65k", report, report},
		{"an answer with no flush", " side-band-64k", "0010\x01000eunpack", "0010\x01000eunpack"},
		{"an answer shorter than a flush", " side-band-64k", "00", "00"},
	} {
		for _, size := range []int{1, 3, 5, len(c.answer)} {
			var got strings.Builder
			hold := &tailHold{w: &got}
			for chunk := range slices.Chunk([]byte(c.answer), size) {
				if n, err := hold.Write(chunk); err != nil || n != len(chunk) {
					t.Fatalf("%s: Write = %d, %v", c.name, n, err)
				}
			}
			hold.finish(commands(c.caps), []string{"not submitted"})
			if got.String() != c.want {
				t.Errorf("%s in writes of %d:\n got %q\nwant %q", c.name, size, got.String(), c.want)
			}
		}
	}
}
