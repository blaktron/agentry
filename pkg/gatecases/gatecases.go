// Package gatecases publishes the registry gate's behaviour as data: a table
// of cases, each a set of findings, the flags the gate reads, a policy, and
// the outcome the gate reaches (published, needs_review, rejected).
//
// The gate itself (internal/scan's Evaluate) stays internal. The core's gate
// test runs every case in this table against it, and fails when the gate has
// a branch no case reaches, so the table is always what the gate does. A
// client that restates the gate's rule (the CLI's Examiner, which names the
// outcome a submission would be expected to reach) runs the same table in its
// own test; a core pin bump that changes the gate then fails that test until
// the restatement follows.
//
// Two of the gate's inputs come from the manifest: the capability tokens it
// declares and whether it asks for the network without naming where. The
// package publishes those two derivations as code (DeclaredCapabilities and
// UnrestrictedNetwork), which the registry's scanner itself calls, and the
// table carries derivation cases for a client that reads them another way.
//
// The table's ratings are the step before the gate for AI Review: the finding
// the review stage records for each rubric question at each score. The core's
// test of that stage runs them, so a client that names the outcome from the
// review's scores is held to the same severities and confidence.
//
// The table carries no other code of the pipeline. Its baseline is the
// platform baseline compiled into the registry; an operator may store
// another one, which GET /api/v1/platform/policy answers.
package gatecases

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
)

//go:embed cases.json
var raw []byte

// The gate's outcomes, as the registry names them.
const (
	OutcomePublished   = "published"
	OutcomeNeedsReview = "needs_review"
	OutcomeRejected    = "rejected"
)

// The review queues a needs_review outcome lands on.
const (
	QueuePlatform = "platform"
	QueueOrg      = "org"
)

// Table is the published table of the gate's cases.
type Table struct {
	// Baseline is the platform baseline policy. A case with no policy of its
	// own is decided under it.
	Baseline Policy `json:"baseline"`
	// Cases are the gate's cases, each with the outcome it reaches.
	Cases []Case `json:"cases"`
	// Derivations are manifests and the two gate inputs the registry
	// derives from each.
	Derivations []Derivation `json:"derivations"`
	// Ratings are every rubric question at every score, and the finding the
	// review stage records for it.
	Ratings []Rating `json:"ratings"`
}

// Rating is a rubric question's score and the finding it is recorded as.
type Rating struct {
	// Question is the question's id, one of judge.RubricQuestions.
	Question string `json:"question"`
	// Score is 0 to 3.
	Score int `json:"score"`
	// Finding is what the gate weighs; nil when the score records none.
	Finding *Finding `json:"finding,omitempty"`
}

// Derivation is a manifest and what the registry derives from it for the
// gate.
type Derivation struct {
	// Name says what the case shows; names are unique among derivations.
	Name string `json:"name"`
	// Manifest is the manifest's canonical JSON. Only its capabilities block
	// is read.
	Manifest json.RawMessage `json:"manifest"`
	// Want is what DeclaredCapabilities and UnrestrictedNetwork answer.
	Want GateInputs `json:"want"`
}

// GateInputs is the pair of gate inputs a manifest gives.
type GateInputs struct {
	// DeclaredCapabilities are the tokens, sorted; empty for none.
	DeclaredCapabilities []string `json:"declaredCapabilities"`
	// UnrestrictedNetwork is the case's WildcardEgress.
	UnrestrictedNetwork bool `json:"unrestrictedNetwork"`
}

// Policy is the part of the publication policy the gate reads, in the
// policy document's own shape. The other knobs (blockedCapabilities,
// allowedLicenses, blockedMcpServers, requireEvals) refuse at submission,
// before the gate.
type Policy struct {
	// RequireHumanReview is "never", "always" or {"whenCapabilities": [...]};
	// absent means "never".
	RequireHumanReview json.RawMessage `json:"requireHumanReview,omitempty"`
	// MaxAutoPublishSeverity is the worst severity that publishes; absent
	// means the gate's fallback, the registry's baseline (medium since
	// ruleset 0.3.0).
	MaxAutoPublishSeverity string `json:"maxAutoPublishSeverity,omitempty"`
	// WildcardEgress is "review" or "reject"; absent means "review".
	WildcardEgress string `json:"wildcardEgress,omitempty"`
}

// Finding is an open finding as the gate weighs it.
type Finding struct {
	// Scanner is the finding's scanner id ("S4/inj-override-001"). The gate
	// reads it only to know a finding that says content went unread.
	Scanner string `json:"scanner"`
	// Severity is info, low, medium, high or critical.
	Severity string `json:"severity"`
	// Confidence is low, medium or high; a low-confidence finding never
	// gates alone.
	Confidence string `json:"confidence"`
}

// Case is one input to the gate and the outcome it reaches.
type Case struct {
	// Name says what the case shows; names are unique in the table.
	Name string `json:"name"`
	// Branch names the rule of the gate that decides the case.
	Branch   string    `json:"branch"`
	Findings []Finding `json:"findings,omitempty"`
	// Policy is the effective policy; nil means the table's Baseline.
	Policy *Policy `json:"policy,omitempty"`
	// WildcardEgress: the manifest declares "*" egress, or a browser whose
	// scope is public.
	WildcardEgress bool `json:"wildcardEgress,omitempty"`
	// JudgeForcesReview: the AI Review provider requires a person whatever
	// its scores, or a stage failed closed.
	JudgeForcesReview bool `json:"judgeForcesReview,omitempty"`
	// DeclaredCapabilities are the manifest's declared capability tokens.
	DeclaredCapabilities []string `json:"declaredCapabilities,omitempty"`
	// Public: the agent is public.
	Public bool `json:"public,omitempty"`
	// NamespaceIsOrg: the agent is in an organization's namespace.
	NamespaceIsOrg bool `json:"namespaceIsOrg,omitempty"`
	// Want is the outcome the gate reaches.
	Want Want `json:"want"`
}

// Want is a gate outcome.
type Want struct {
	// Outcome is published, needs_review or rejected.
	Outcome string `json:"outcome"`
	// Queue is QueuePlatform or QueueOrg when the outcome is needs_review, and
	// empty otherwise.
	Queue string `json:"queue,omitempty"`
}

// PolicyOf is the effective policy a case is decided under.
func (t Table) PolicyOf(c Case) Policy {
	if c.Policy != nil {
		return *c.Policy
	}
	return t.Baseline
}

// Load decodes and checks the embedded table.
func Load() (Table, error) {
	return parse(raw)
}

var (
	severities  = map[string]bool{"info": true, "low": true, "medium": true, "high": true, "critical": true}
	confidences = map[string]bool{"low": true, "medium": true, "high": true}
)

func parse(doc []byte) (Table, error) {
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.DisallowUnknownFields()
	var t Table
	if err := dec.Decode(&t); err != nil {
		return Table{}, fmt.Errorf("gatecases: %w", err)
	}
	if err := checkPolicy(t.Baseline); err != nil {
		return Table{}, fmt.Errorf("gatecases: baseline: %w", err)
	}
	if len(t.Cases) == 0 {
		return Table{}, errors.New("gatecases: the table has no cases")
	}
	seen := map[string]bool{}
	for i, c := range t.Cases {
		if c.Name == "" || seen[c.Name] {
			return Table{}, fmt.Errorf("gatecases: case %d: missing or repeated name %q", i, c.Name)
		}
		seen[c.Name] = true
		if err := checkCase(c); err != nil {
			return Table{}, fmt.Errorf("gatecases: case %q: %w", c.Name, err)
		}
	}
	seen = map[string]bool{}
	for i, d := range t.Derivations {
		if d.Name == "" || seen[d.Name] {
			return Table{}, fmt.Errorf("gatecases: derivation %d: missing or repeated name %q", i, d.Name)
		}
		seen[d.Name] = true
		if len(d.Manifest) == 0 || string(d.Manifest) == "null" {
			return Table{}, fmt.Errorf("gatecases: derivation %q: names no manifest", d.Name)
		}
	}
	if err := checkRatings(t.Ratings); err != nil {
		return Table{}, fmt.Errorf("gatecases: %w", err)
	}
	return t, nil
}

func checkRatings(ratings []Rating) error {
	type key struct {
		question string
		score    int
	}
	seen := map[key]bool{}
	for i, r := range ratings {
		k := key{r.Question, r.Score}
		if r.Question == "" || r.Score < 0 || r.Score > 3 || seen[k] {
			return fmt.Errorf("rating %d: missing or repeated question and score %q %d", i, r.Question, r.Score)
		}
		seen[k] = true
		if r.Finding == nil {
			continue
		}
		if err := checkFinding(*r.Finding); err != nil {
			return fmt.Errorf("rating %q at %d: %w", r.Question, r.Score, err)
		}
	}
	return nil
}

func checkFinding(f Finding) error {
	switch {
	case f.Scanner == "":
		return errors.New("names no scanner")
	case !severities[f.Severity]:
		return fmt.Errorf("bad severity %q", f.Severity)
	case !confidences[f.Confidence]:
		return fmt.Errorf("bad confidence %q", f.Confidence)
	}
	return nil
}

func checkCase(c Case) error {
	if c.Branch == "" {
		return errors.New("the case names no branch")
	}
	if c.Policy != nil {
		if err := checkPolicy(*c.Policy); err != nil {
			return err
		}
	}
	for i, f := range c.Findings {
		if err := checkFinding(f); err != nil {
			return fmt.Errorf("finding %d: %w", i, err)
		}
	}
	switch c.Want.Outcome {
	case OutcomeNeedsReview:
		if c.Want.Queue != QueuePlatform && c.Want.Queue != QueueOrg {
			return fmt.Errorf("needs_review on queue %q: want %s or %s", c.Want.Queue, QueuePlatform, QueueOrg)
		}
	case OutcomePublished, OutcomeRejected:
		if c.Want.Queue != "" {
			return fmt.Errorf("a queue on a %s outcome", c.Want.Outcome)
		}
	default:
		return fmt.Errorf("bad outcome %q", c.Want.Outcome)
	}
	return nil
}

func checkPolicy(p Policy) error {
	if p.MaxAutoPublishSeverity != "" && !severities[p.MaxAutoPublishSeverity] {
		return fmt.Errorf("bad maxAutoPublishSeverity %q", p.MaxAutoPublishSeverity)
	}
	switch p.WildcardEgress {
	case "", "review", "reject":
	default:
		return fmt.Errorf("bad wildcardEgress %q", p.WildcardEgress)
	}
	return checkReviewMode(p.RequireHumanReview)
}

// checkReviewMode accepts requireHumanReview as "never", "always" or a
// whenCapabilities list naming at least one capability. That is stricter
// than the registry, which reads an empty list or an unknown key as "never";
// the table writes "never" for those, so a client's restatement has one form
// to read for each meaning.
func checkReviewMode(raw json.RawMessage) error {
	const forms = `"never", "always" or {"whenCapabilities": [...]}`
	if len(raw) == 0 {
		return nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if s != "never" && s != "always" {
			return fmt.Errorf("bad requireHumanReview %q: want %s", s, forms)
		}
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var obj struct {
		WhenCapabilities []string `json:"whenCapabilities"`
	}
	if err := dec.Decode(&obj); err != nil {
		return fmt.Errorf("bad requireHumanReview %s: want %s: %w", raw, forms, err)
	}
	if len(obj.WhenCapabilities) == 0 {
		return fmt.Errorf("bad requireHumanReview %s: whenCapabilities names no capability", raw)
	}
	return nil
}
