package ratelimit

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestAllowKnowsOnlyTheClasses: a class that is not one of the constants is a
// bucket nobody declared a budget for, so using one fails at once.
func TestAllowKnowsOnlyTheClasses(t *testing.T) {
	b := New(time.Hour)
	t.Cleanup(func() { _ = b.Close() })
	for _, c := range Classes {
		if !b.Allow(c, "k", PerHour(1), 1).OK {
			t.Errorf("the first request of class %q was refused", c)
		}
	}
	for _, c := range []Class{"", "logn", Class(AbuseReports), Class(GitConcurrent)} {
		func() {
			defer func() {
				if r, _ := recover().(string); !strings.Contains(r, "no such class") {
					t.Errorf("Allow(%q) did not stop on a class that does not exist (recovered %q)", c, r)
				}
			}()
			b.Allow(c, "k", PerHour(1), 1)
		}()
	}
	if b.Len() != len(Classes) {
		t.Errorf("%d buckets held for %d classes", b.Len(), len(Classes))
	}
}

// TestTheLogContractNamesEveryClassThatRefuses holds the http.rate_limited
// row of docs/logging.md and the lists here to each other, in both
// directions.
func TestTheLogContractNamesEveryClassThatRefuses(t *testing.T) {
	// The classes that never write the registry's http.rate_limited line.
	silent := []Class{WebhookDelivery, // a delivery waits; no request is refused
		RelayWebhook, RelayDeviceDial, RelayDeviceAuth, RelayRestoreNotice, RelayRestoreNoticeAll, RelayOffer,
		RelaySendMinute, RelaySendHour, RelayBoundPairTry, RelayNotRunning, RelayInbound, RelayPairTry, RelaySMSRegistration}
	var logged []string
	for _, c := range Classes {
		if !slices.Contains(silent, c) {
			logged = append(logged, string(c))
		}
	}
	for _, c := range Ceilings {
		logged = append(logged, string(c))
	}
	all := slices.Sorted(slices.Values(logged))
	if len(slices.Compact(all)) != len(logged) {
		t.Errorf("a name is used twice: %v", logged)
	}

	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "logging.md"))
	if err != nil {
		t.Fatal(err)
	}
	var row string
	for line := range strings.Lines(string(doc)) {
		if strings.HasPrefix(line, "| `http.rate_limited` |") {
			row = line
		}
	}
	if row == "" {
		t.Fatal("docs/logging.md has no http.rate_limited row")
	}
	attributes := []string{"http.rate_limited", "class", "route", "agent", "source"}
	var documented []string
	for _, m := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(row, -1) {
		if !slices.Contains(attributes, m[1]) {
			documented = append(documented, m[1])
		}
	}
	for _, name := range logged {
		if !slices.Contains(documented, name) {
			t.Errorf("the http.rate_limited row does not name class %q", name)
		}
	}
	for _, name := range documented {
		if !slices.Contains(logged, name) {
			t.Errorf("the http.rate_limited row names %q, which no constant defines", name)
		}
	}
}

func TestAClassAndACeilingLogUnderOneAttribute(t *testing.T) {
	if a := Push.Attr(); a.Key != "class" || a.Value.String() != "push" {
		t.Errorf("Push.Attr() = %v, want class=push", a)
	}
	if a := AbuseReports.Attr(); a.Key != "class" || a.Value.String() != "abuse_reports" {
		t.Errorf("AbuseReports.Attr() = %v, want class=abuse_reports", a)
	}
}
