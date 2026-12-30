package registry

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Masterminds/semver/v3"

	storegen "github.com/blaktron/agentry/internal/store/gen"
	"github.com/blaktron/agentry/pkg/manifest"
)

// Resolution semantics: ranges resolve over PUBLISHED versions
// of the requested channel; yanked versions resolve only by exact pin (with
// a warning flag); quarantined versions never resolve; blocked agents 410
// at download.

// Ref and ParseRef live in pkg/manifest so the CLI (a separate module)
// parses references identically; aliases keep internal call sites.
type Ref = manifest.Ref

// ParseRef parses "ns/name[@range]" (see manifest.ParseRef).
var ParseRef = manifest.ParseRef

// ErrNoMatch means no published version satisfies the request.
var ErrNoMatch = errors.New("registry: no version matches")

// ErrInvalidRange means the requested version range does not parse.
var ErrInvalidRange = errors.New("registry: invalid version range")

// Resolved is the outcome of a resolution.
type Resolved struct {
	Version Version
	Yanked  bool
}

// ErrBlocked reports that trust & safety has disabled the agent.
var ErrBlocked = errors.New("registry: agent blocked by trust & safety")

// ResolveVersion picks the version for a ref within an agent.
func (s *Service) ResolveVersion(ctx context.Context, a Agent, rangeStr, channel string) (Resolved, error) {
	// A blocked agent resolves to nothing, whatever its version rows say.
	// Blocking walks the versions too, but this is the check that holds if a
	// scan finishes and publishes a version after the block landed.
	if a.QuarantineState == "blocked" {
		return Resolved{}, ErrBlocked
	}
	if channel == "" {
		channel = "stable"
	}
	rows, err := s.st.Queries().ListResolvableVersions(ctx, a.ID)
	if err != nil {
		return Resolved{}, err
	}

	// Exact pin? Yanked versions stay pinnable with a warning.
	if exact, err := semver.StrictNewVersion(strings.TrimPrefix(rangeStr, "v")); err == nil {
		for _, row := range rows {
			if row.Version == exact.String() {
				switch Status(row.Status) {
				case StatusPublished:
					return Resolved{Version: row}, nil
				case StatusYanked:
					return Resolved{Version: row, Yanked: true}, nil
				}
			}
		}
		return Resolved{}, ErrNoMatch
	}

	var constraint *semver.Constraints
	if rangeStr != "" {
		c, err := semver.NewConstraint(rangeStr)
		if err != nil {
			return Resolved{}, fmt.Errorf("%w %q: %w", ErrInvalidRange, rangeStr, err)
		}
		constraint = c
	}

	var best *storegen.AgentVersion
	var bestV *semver.Version
	for i := range rows {
		row := &rows[i]
		if Status(row.Status) != StatusPublished || row.Channel != channel {
			continue
		}
		v, err := semver.StrictNewVersion(row.Version)
		if err != nil {
			continue
		}
		if constraint != nil && !constraint.Check(v) {
			continue
		}
		if bestV == nil || v.GreaterThan(bestV) {
			best, bestV = row, v
		}
	}
	if best == nil {
		return Resolved{}, ErrNoMatch
	}
	return Resolved{Version: *best}, nil
}
