package messengerrelay

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// maxKeyDoc bounds a vendor's key document.
const maxKeyDoc = 1 << 20

// keyInfo is one signing key of a vendor, with the channels the vendor
// endorses it for (Bot Framework keys carry these).
type keyInfo struct {
	key          any
	endorsements []string
}

// keySet is a vendor's published signing keys, cached.
//
// A set past its age (ttl) is refreshed before a key from it is trusted, so
// a withdrawn key stops being accepted as soon as the vendor can be reached.
// A token that names a key the set does not hold refreshes it once more, at
// most every minRefetch, which is how a rotation is followed. Exactly one
// fetch runs at a time and it never holds the set's lock: a request that
// finds a fetch under way does not wait for it unless the set is empty.
//
// When a fetch fails, the next attempt waits (30 s, doubling to 10 min) and
// the keys already held are used meanwhile, but only until maxStale has
// passed since the last good fetch: Microsoft's documentation asks for a
// refresh at least every 24 hours and calls its keys stable between
// refreshes, so a day is the longest a key set is trusted without one. After
// that the set refuses everything rather than trust a key that may have been
// withdrawn.
type keySet struct {
	fetch      func(ctx context.Context) (map[string]keyInfo, error)
	ttl        time.Duration
	maxStale   time.Duration
	minRefetch time.Duration
	now        func() time.Time

	mu          sync.Mutex
	keys        map[string]keyInfo
	fetchedAt   time.Time
	lastAttempt time.Time
	failures    int
	nextTry     time.Time
	flight      *keyFlight
}

// keyFlight is the fetch under way; done closes when it ends.
type keyFlight struct{ done chan struct{} }

const (
	keyBackoffStart = 30 * time.Second
	keyBackoffMax   = 10 * time.Minute
	keyFetchLimit   = 25 * time.Second
)

func newKeySet(fetch func(ctx context.Context) (map[string]keyInfo, error)) *keySet {
	return &keySet{fetch: fetch, ttl: 6 * time.Hour, maxStale: 24 * time.Hour, minRefetch: time.Minute, now: time.Now}
}

var (
	errUnknownKey      = errors.New("the token is signed with a key the vendor does not publish")
	errKeysUnavailable = errors.New("the vendor's signing keys are not available")
)

// start begins a fetch unless one is under way (join returns that one), the
// back-off has not passed, or minGap has not passed since the last attempt.
// The caller holds s.mu.
func (s *keySet) start(now time.Time, minGap time.Duration, join bool) *keyFlight {
	if s.flight != nil {
		if join {
			return s.flight
		}
		return nil
	}
	if now.Before(s.nextTry) || (minGap > 0 && now.Sub(s.lastAttempt) < minGap) {
		return nil
	}
	f := &keyFlight{done: make(chan struct{})}
	s.flight, s.lastAttempt = f, now
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), keyFetchLimit)
		defer cancel()
		ks, err := s.fetch(ctx)
		s.mu.Lock()
		at := s.now()
		if err != nil || len(ks) == 0 {
			s.failures++
			back := keyBackoffStart << min(s.failures-1, 5)
			s.nextTry = at.Add(min(back, keyBackoffMax))
		} else {
			s.keys, s.fetchedAt, s.failures, s.nextTry = ks, at, 0, time.Time{}
		}
		s.flight = nil
		s.mu.Unlock()
		close(f.done)
	}()
	return f
}

// get returns the key named kid.
func (s *keySet) get(ctx context.Context, kid string) (keyInfo, error) {
	refreshed := false
	for {
		s.mu.Lock()
		now := s.now()
		held := s.keys != nil
		age := now.Sub(s.fetchedAt)
		var wait *keyFlight
		if !refreshed && (!held || age > s.ttl) {
			wait = s.start(now, 0, !held)
		}
		if wait == nil {
			if !held || age > s.maxStale {
				s.mu.Unlock()
				return keyInfo{}, errKeysUnavailable
			}
			if k, ok := s.keys[kid]; ok {
				s.mu.Unlock()
				return k, nil
			}
			if !refreshed {
				wait = s.start(now, s.minRefetch, false)
			}
			if wait == nil {
				s.mu.Unlock()
				return keyInfo{}, errUnknownKey
			}
		}
		s.mu.Unlock()
		select {
		case <-wait.done:
		case <-ctx.Done():
			return keyInfo{}, errKeysUnavailable
		}
		refreshed = true
	}
}

// getJSON reads a vendor's JSON document at an https address, bounded in
// size and time, never following a redirect.
func getJSON(ctx context.Context, c *http.Client, rawURL string, into any) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("a vendor address is not https")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return errors.New("a vendor's key document could not be fetched")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("a vendor's key document answered HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxKeyDoc+1))
	if err != nil || len(body) > maxKeyDoc {
		return errors.New("a vendor's key document is unreadable or too large")
	}
	return json.Unmarshal(body, into)
}

// botFrameworkKeys fetches Bot Framework's keys: the OpenID metadata names
// the key document, whose keys carry endorsements.
func botFrameworkKeys(c *http.Client, metadataURL string) func(context.Context) (map[string]keyInfo, error) {
	return func(ctx context.Context) (map[string]keyInfo, error) {
		var meta struct {
			Issuer  string `json:"issuer"`
			JWKSURI string `json:"jwks_uri"`
		}
		if err := getJSON(ctx, c, metadataURL, &meta); err != nil {
			return nil, err
		}
		var doc struct {
			Keys []json.RawMessage `json:"keys"`
		}
		if err := getJSON(ctx, c, meta.JWKSURI, &doc); err != nil {
			return nil, err
		}
		out := map[string]keyInfo{}
		for _, raw := range doc.Keys {
			var jwk jose.JSONWebKey
			var extra struct {
				Endorsements []string `json:"endorsements"`
			}
			if json.Unmarshal(raw, &jwk) != nil || json.Unmarshal(raw, &extra) != nil || jwk.KeyID == "" || !jwk.Valid() {
				continue
			}
			out[jwk.KeyID] = keyInfo{key: jwk.Key, endorsements: extra.Endorsements}
		}
		return out, nil
	}
}

// jwksKeys fetches a standard JSON Web Key Set.
func jwksKeys(c *http.Client, keysURL string) func(context.Context) (map[string]keyInfo, error) {
	return func(ctx context.Context) (map[string]keyInfo, error) {
		var set jose.JSONWebKeySet
		if err := getJSON(ctx, c, keysURL, &set); err != nil {
			return nil, err
		}
		out := map[string]keyInfo{}
		for _, k := range set.Keys {
			if k.KeyID != "" && k.Valid() && k.IsPublic() {
				out[k.KeyID] = keyInfo{key: k.Key}
			}
		}
		return out, nil
	}
}

// x509Keys fetches a document of PEM certificates by key id, the form a
// Google service account's public keys are published in.
func x509Keys(c *http.Client, keysURL string) func(context.Context) (map[string]keyInfo, error) {
	return func(ctx context.Context) (map[string]keyInfo, error) {
		var doc map[string]string
		if err := getJSON(ctx, c, keysURL, &doc); err != nil {
			return nil, err
		}
		out := map[string]keyInfo{}
		for kid, p := range doc {
			blk, _ := pem.Decode([]byte(p))
			if blk == nil {
				continue
			}
			cert, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				continue
			}
			out[kid] = keyInfo{key: cert.PublicKey}
		}
		return out, nil
	}
}
