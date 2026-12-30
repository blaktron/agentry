package api

// sentence() is the seam where a Go error's text becomes a problem detail.
// It is in-package because the style it
// enforces — capitalised, punctuated, no internal sentinel prefix — is the
// wire contract of every detail built from an error, and the handlers that
// call it are Postgres-gated.

import (
	"errors"
	"fmt"
	"testing"

	"github.com/blaktron/agentry/internal/registry"
	"github.com/blaktron/agentry/internal/scan"
)

func TestSentence(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"sentinel prefix stripped", fmt.Errorf("%w: visibility must be public or private", registry.ErrDenied).Error(),
			"Visibility must be public or private."},
		{"lowercase fragment capitalised", "an oidc connection needs an issuer and a clientId",
			"An oidc connection needs an issuer and a clientId."},
		{"period appended", "the submission has no agent.yaml", "The submission has no agent.yaml."},
		{"terminal period kept", "Must be an https:// URL.", "Must be an https:// URL."},
		{"terminal question mark kept", "which namespace?", "Which namespace?"},
		{"terminal exclamation kept", "Stop!", "Stop!"},
		{"surrounding space trimmed", "  needs a rationale  ", "Needs a rationale."},
		{"empty stays empty", "", ""},
		{"bare sentinel stays empty", registry.ErrDenied.Error(), ""},
		{"already capitalised is untouched apart from the period", "The gate rejected this version",
			"The gate rejected this version."},
		{"digits and code spans survive", "manifest V1: kind: unknown kind \"tool\"",
			"Manifest V1: kind: unknown kind \"tool\"."},
		{"a non-ASCII initial is capitalised whole", "\u00fcber the limit", "\u00dcber the limit."},
		{"the sentinel's words inside a message stay", "kind: " + registry.ErrDenied.Error() + ": nope",
			"Kind: " + registry.ErrDenied.Error() + ": nope."},
		{"a sentinel prefix with no colon after it is stripped", registry.ErrDenied.Error() + " visibility must be public",
			"Visibility must be public."},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := sentence(c.in); got != c.want {
				t.Fatalf("sentence(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

// The sentinel prefix must come from the sentinel, not from a literal: a
// change to ErrDenied's own text must not leave the prefix on the wire.
func TestSentenceStripsWhateverErrDeniedSays(t *testing.T) {
	wrapped := fmt.Errorf("%w: %s", registry.ErrDenied, "the daily version quota is reached")
	if got, want := sentence(wrapped.Error()), "The daily version quota is reached."; got != want {
		t.Fatalf("sentence(%q) = %q, want %q", wrapped, got, want)
	}
	// A different sentinel keeps its own words: only ErrDenied's label is a
	// pure prefix with no information in it.
	other := fmt.Errorf("%w: published → yanked", errors.New("registry: illegal state transition"))
	if got, want := sentence(other.Error()), "Registry: illegal state transition: published → yanked."; got != want {
		t.Fatalf("sentence(%q) = %q, want %q", other, got, want)
	}
}

// refusalSentence takes the label off the errors the handlers hand it: the
// message is the package's own, so a package that changes its label fails
// here rather than on the wire.
func TestRefusalSentenceDropsThePackageLabel(t *testing.T) {
	_, badRef := registry.ParseRef("no-slash")
	policy := func(doc string) error {
		_, err := scan.ParsePolicy([]byte(doc))
		return err
	}
	for _, c := range []struct {
		name, label string
		err         error
		want        string
	}{
		{"a reference that is not one", "manifest: ", badRef, `Invalid ref "no-slash" (want ns/name[@range]).`},
		{"an unknown severity", "scan: policy: ", policy(`{"maxAutoPublishSeverity":"bogus"}`), `Bad maxAutoPublishSeverity "bogus".`},
		{"an unknown review mode", "scan: policy: ", policy(`{"requireHumanReview":"sometimes"}`), `Bad requireHumanReview "sometimes".`},
		{"a blocklist entry with no ecosystem", "scan: policy: ", policy(`{"blockedMcpServers":["server-github"]}`),
			`The blockedMcpServers entry "server-github" must be prefixed with npm, pypi or url.`},
		{"a document that is not one", "scan: policy: ", policy(`{`), "The document does not parse: unexpected end of JSON input."},
	} {
		if c.err == nil {
			t.Errorf("%s: no error", c.name)
			continue
		}
		if got := refusalSentence(c.err, c.label); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
