package messengerrelay

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestKeySetRefreshRules(t *testing.T) {
	clock := time.Unix(1_700_000_000, 0)
	fetches := 0
	fail := false
	keys := map[string]keyInfo{"a": {key: 1}}
	ks := newKeySet(func(context.Context) (map[string]keyInfo, error) {
		fetches++
		if fail {
			return nil, errors.New("down")
		}
		return keys, nil
	})
	ks.now = func() time.Time { return clock }
	ctx := context.Background()

	if _, err := ks.get(ctx, "a"); err != nil || fetches != 1 {
		t.Fatalf("first get: %v, %d fetches", err, fetches)
	}
	if _, err := ks.get(ctx, "a"); err != nil || fetches != 1 {
		t.Fatalf("a cached key caused a fetch (%d)", fetches)
	}
	// An unknown key refetches, but not more than once a minute.
	if _, err := ks.get(ctx, "b"); !errors.Is(err, errUnknownKey) || fetches != 1 {
		t.Fatalf("an unknown key right after a fetch fetched again (%d)", fetches)
	}
	clock = clock.Add(61 * time.Second)
	if _, err := ks.get(ctx, "b"); !errors.Is(err, errUnknownKey) || fetches != 2 {
		t.Fatalf("unknown key: %v, %d fetches", err, fetches)
	}
	if _, err := ks.get(ctx, "b"); !errors.Is(err, errUnknownKey) || fetches != 2 {
		t.Fatalf("a second unknown key fetched again (%d)", fetches)
	}
	clock = clock.Add(61 * time.Second)
	keys = map[string]keyInfo{"a": {key: 1}, "b": {key: 2}}
	if k, err := ks.get(ctx, "b"); err != nil || k.key != 2 || fetches != 3 {
		t.Fatalf("a rotated-in key: %v %v %d", k, err, fetches)
	}
	// Past its age the set refreshes; a withdrawn key goes with it.
	clock = clock.Add(7 * time.Hour)
	keys = map[string]keyInfo{"b": {key: 2}}
	if _, err := ks.get(ctx, "a"); !errors.Is(err, errUnknownKey) {
		t.Fatalf("a withdrawn key was still trusted: %v", err)
	}
	// A vendor that stops answering: the keys held are used for a day, then refused.
	fail = true
	clock = clock.Add(7 * time.Hour)
	if _, err := ks.get(ctx, "b"); err != nil {
		t.Fatalf("held keys were refused while the vendor was briefly down: %v", err)
	}
	clock = clock.Add(25 * time.Hour)
	if _, err := ks.get(ctx, "b"); err == nil {
		t.Fatal("keys older than a day were trusted with the vendor down")
	}
}
