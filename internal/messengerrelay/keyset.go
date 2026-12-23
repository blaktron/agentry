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

// keySet is a vendor's published signing keys, cached. It is refreshed when
// older than ttl, and once more, at most every minRefetch, when a token
// names a key it does not hold, which is how a rotation is followed. A
// refresh that fails keeps the keys already held until maxStale has passed;
// after that the set refuses everything rather than trust a key that may
// have been withdrawn.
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
}

func newKeySet(fetch func(ctx context.Context) (map[string]keyInfo, error)) *keySet {
	return &keySet{fetch: fetch, ttl: 6 * time.Hour, maxStale: 24 * time.Hour, minRefetch: time.Minute, now: time.Now}
}

var errUnknownKey = errors.New("the token is signed with a key the vendor does not publish")

// get returns the key named kid.
func (s *keySet) get(ctx context.Context, kid string) (keyInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.keys == nil || now.Sub(s.fetchedAt) > s.ttl {
		s.refresh(ctx, now)
	}
	if s.keys == nil || now.Sub(s.fetchedAt) > s.maxStale {
		return keyInfo{}, errors.New("the vendor's signing keys are not available")
	}
	if k, ok := s.keys[kid]; ok {
		return k, nil
	}
	if now.Sub(s.lastAttempt) >= s.minRefetch {
		s.refresh(ctx, now)
		if k, ok := s.keys[kid]; ok {
			return k, nil
		}
	}
	return keyInfo{}, errUnknownKey
}

// refresh replaces the keys; on failure the held keys stay.
func (s *keySet) refresh(ctx context.Context, now time.Time) {
	s.lastAttempt = now
	ks, err := s.fetch(ctx)
	if err != nil || len(ks) == 0 {
		return
	}
	s.keys = ks
	s.fetchedAt = now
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
