package messengerrelay

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// acctAuth checks a device's account token with the account service: a
// token is good when GET {url}/user answers 200 with the account's id. The
// answer is remembered, by the token's digest and in memory only, for a
// short while, so a reconnecting device does not cost a call each time.
type acctAuth struct {
	url    string
	client *http.Client
	now    func() time.Time

	mu    sync.Mutex
	cache map[string]acctEntry
}

type acctEntry struct {
	id  string
	ok  bool
	end time.Time
}

const (
	acctPositiveTTL = time.Minute
	acctNegativeTTL = 10 * time.Second
	acctCacheMax    = 10000
)

func newAcctAuth(url string, c *http.Client) *acctAuth {
	return &acctAuth{url: strings.TrimRight(url, "/"), client: c, now: time.Now, cache: map[string]acctEntry{}}
}

func (a *acctAuth) check(ctx context.Context, token string) (string, error) {
	sum := sha256.Sum256([]byte(token))
	key := hex.EncodeToString(sum[:])
	a.mu.Lock()
	if e, ok := a.cache[key]; ok && a.now().Before(e.end) {
		a.mu.Unlock()
		if e.ok {
			return e.id, nil
		}
		return "", errUnauthorized
	}
	a.mu.Unlock()

	id, err := a.ask(ctx, token)
	e := acctEntry{id: id, ok: err == nil}
	if e.ok {
		e.end = a.now().Add(acctPositiveTTL)
	} else if errors.Is(err, errUnauthorized) {
		e.end = a.now().Add(acctNegativeTTL)
	} else {
		return "", err // the service did not answer: nothing is remembered
	}
	a.mu.Lock()
	if len(a.cache) >= acctCacheMax {
		a.cache = map[string]acctEntry{}
	}
	a.cache[key] = e
	a.mu.Unlock()
	if !e.ok {
		return "", errUnauthorized
	}
	return id, nil
}

// verify asks the account service now, whatever the cache holds, and
// remembers the answer.
func (a *acctAuth) verify(ctx context.Context, token string) (string, error) {
	sum := sha256.Sum256([]byte(token))
	key := hex.EncodeToString(sum[:])
	a.mu.Lock()
	delete(a.cache, key)
	a.mu.Unlock()
	return a.check(ctx, token)
}

func (a *acctAuth) ask(ctx context.Context, token string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.url+"/user", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return "", errors.New("the account service did not answer")
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return "", errUnauthorized
	case resp.StatusCode != http.StatusOK:
		return "", errors.New("the account service answered an error")
	}
	var u struct {
		ID string `json:"id"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&u) != nil || u.ID == "" || len(u.ID) > 64 {
		return "", errors.New("the account service's answer is not an account")
	}
	return u.ID, nil
}
