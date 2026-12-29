package gitsrv

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/blaktron/agentry/internal/auth"
	"github.com/blaktron/agentry/internal/registry"
	"github.com/blaktron/agentry/pkg/manifest"
)

// submissionRemarks is what a pusher is told when the release a version tag
// submits was refused: the tag's fate on the first line, then why. The push
// itself has succeeded and stands. An error that is no refusal is the
// server's own trouble, and its text stays in the log.
func submissionRemarks(tag string, err error) []string {
	refused := fmt.Sprintf("%s is pushed, but no release was submitted from it.", tag)
	var invalid *registry.ErrValidation
	var shipping *registry.ErrKnowledgeShipping
	var admission *registry.ErrAdmissionRefused
	switch {
	case errors.As(err, &invalid):
		out := []string{refused}
		for _, issue := range invalid.Issues {
			out = append(out, issueRemark(issue))
		}
		return append(out, "A version tag cannot be moved: fix this and push a new version.")
	case errors.As(err, &shipping):
		return []string{refused, shipping.Detail}
	case errors.As(err, &admission):
		return []string{refused, admission.Refusal.Title + ": " + admission.Refusal.Detail}
	case errors.Is(err, registry.ErrNotFound):
		return []string{refused, "The QuickAgent was deleted while the push was on its way."}
	case errors.Is(err, registry.ErrRetired):
		return []string{refused, "A retired QuickAgent takes no new versions. Restore it first."}
	case errors.Is(err, registry.ErrTwoFactorRequired):
		return []string{refused, "Sign in with a second factor at your sign-in provider before publishing to a public namespace."}
	case errors.Is(err, registry.ErrScanNotScheduled):
		return []string{fmt.Sprintf("%s is submitted, but its scan did not start. It goes to human review.", tag)}
	case errors.Is(err, registry.ErrAdmissionUnavailable):
		return []string{refused, "The registry could not check whether this account may submit."}
	case errors.Is(err, registry.ErrDenied):
		return []string{refused, sentenceOf(strings.TrimPrefix(err.Error(), registry.ErrDenied.Error()+": "))}
	case errors.Is(err, auth.ErrForbidden), errors.Is(err, auth.ErrUnauthorized):
		return []string{refused, "Publishing here needs publish permission on this QuickAgent."}
	}
	return []string{refused, "The registry failed while it submitted the release. This is a fault of the server, not of the push."}
}

// issueRemark is one validation issue on a line: its rule, where in
// agent.yaml it is, and what is wrong.
func issueRemark(err error) string {
	issue, ok := manifest.AsIssue(err)
	if !ok {
		return strings.TrimPrefix(err.Error(), "manifest: ")
	}
	if issue.Path == "" {
		return issue.Rule + ": " + issue.Message
	}
	return issue.Rule + ": " + issue.Path + ": " + issue.Message
}

// sentenceOf makes an error's lowercase fragment a sentence.
func sentenceOf(s string) string {
	r, size := utf8.DecodeRuneInString(s)
	return string(unicode.ToUpper(r)) + strings.TrimSuffix(s[size:], ".") + "."
}

// remarkMax bounds one remark's text, so a line fits the smallest side-band
// packet (1000 bytes) with its header.
const remarkMax = 900

// remarkLine is a remark as the pusher reads it: labelled as the registry's
// word like the hook's own lines, on one line, with no control character in
// it, since a manifest's text can be part of it.
func remarkLine(remark string) string {
	clean := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(remark, "?"))
	if len(clean) > remarkMax {
		cut := remarkMax
		for !utf8.RuneStart(clean[cut]) {
			cut--
		}
		clean = clean[:cut] + "..."
	}
	return "agentry: " + clean + "\n"
}

const flushPkt = "0000"

// tailHold passes a stream on but for its last four bytes. In a push over
// smart HTTP those are the flush-pkt that ends git's answer, and what the
// registry has to add goes in front of it.
type tailHold struct {
	w    io.Writer
	tail []byte
}

func (t *tailHold) Write(p []byte) (int, error) {
	t.tail = append(t.tail, p...)
	if n := len(t.tail) - len(flushPkt); n > 0 {
		if _, err := t.w.Write(t.tail[:n]); err != nil {
			return 0, err
		}
		t.tail = append(t.tail[:0], t.tail[n:]...)
	}
	return len(p), nil
}

// finish ends the stream: the remarks as side-band messages, which git shows
// as "remote:" lines, and then the bytes held back. Without a side band to
// carry them, or a flush-pkt to put them in front of, the remarks are
// dropped and the stream ends as git wrote it.
func (t *tailHold) finish(commands []byte, remarks []string) {
	if string(t.tail) == flushPkt && sideBandAsked(commands) {
		for _, r := range remarks {
			line := remarkLine(r)
			_, _ = fmt.Fprintf(t.w, "%04x\x02%s", len(line)+5, line)
		}
	}
	_, _ = t.w.Write(t.tail)
	t.tail = nil
}

// sideBandAsked reports whether the pusher's first command asks for a side
// band: the capability list follows a NUL on that line.
func sideBandAsked(commands []byte) bool {
	for line := range pktLines(commands) {
		if _, caps, ok := strings.Cut(line, "\x00"); ok {
			asked := strings.Fields(caps)
			return slices.Contains(asked, "side-band-64k") || slices.Contains(asked, "side-band")
		}
	}
	return false
}
