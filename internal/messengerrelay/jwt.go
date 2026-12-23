package messengerrelay

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// clockSkew is the leeway a token's validity period is given.
const clockSkew = 5 * time.Minute

// jwtClaims are the claims every vendor's token is checked on.
type jwtClaims struct {
	Issuer    string
	Audience  []string
	Expiry    time.Time
	NotBefore time.Time
	Raw       map[string]any
}

// parseJWT verifies the signature of an RS256 token against ks and checks
// its validity period. It decides nothing about issuer or audience: each
// vendor's verifier states its own. The algorithm is fixed to RS256 before
// the token is read, so a token cannot choose a weaker one or "none".
func parseJWT(ctx context.Context, tok string, ks *keySet, now time.Time) (*jwtClaims, keyInfo, error) {
	if strings.Count(tok, ".") != 2 || len(tok) > 8192 {
		return nil, keyInfo{}, errors.New("not a signed token")
	}
	sig, err := jose.ParseSignedCompact(tok, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || len(sig.Signatures) != 1 {
		return nil, keyInfo{}, errors.New("not a token signed with RS256")
	}
	kid := sig.Signatures[0].Header.KeyID
	if kid == "" {
		return nil, keyInfo{}, errors.New("the token names no key")
	}
	info, err := ks.get(ctx, kid)
	if err != nil {
		return nil, keyInfo{}, err
	}
	payload, err := sig.Verify(info.key)
	if err != nil {
		return nil, keyInfo{}, errors.New("the token's signature is not valid")
	}
	var raw map[string]any
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	dec.UseNumber()
	if dec.Decode(&raw) != nil {
		return nil, keyInfo{}, errors.New("the token's claims are not an object")
	}
	c := &jwtClaims{Raw: raw}
	c.Issuer, _ = raw["iss"].(string)
	switch a := raw["aud"].(type) {
	case string:
		c.Audience = []string{a}
	case []any:
		for _, x := range a {
			if s, ok := x.(string); ok {
				c.Audience = append(c.Audience, s)
			}
		}
	}
	exp, ok := numDate(raw["exp"])
	if !ok {
		return nil, keyInfo{}, errors.New("the token has no expiry")
	}
	c.Expiry = exp
	if now.After(exp.Add(clockSkew)) {
		return nil, keyInfo{}, errors.New("the token has expired")
	}
	if nbf, ok := numDate(raw["nbf"]); ok {
		c.NotBefore = nbf
		if now.Add(clockSkew).Before(nbf) {
			return nil, keyInfo{}, errors.New("the token is not valid yet")
		}
	} else if raw["nbf"] != nil {
		return nil, keyInfo{}, errors.New("the token's start is not a date")
	}
	return c, info, nil
}

func numDate(v any) (time.Time, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return time.Time{}, false
	}
	f, err := n.Float64()
	if err != nil || f <= 0 || f > 1e12 {
		return time.Time{}, false
	}
	return time.Unix(int64(f), 0), true
}

func (c *jwtClaims) hasAudience(want string) bool {
	for _, a := range c.Audience {
		if a == want {
			return true
		}
	}
	return false
}

// bearer returns the token of an "Authorization: Bearer" header.
func bearer(h string) (string, bool) {
	const p = "bearer "
	if len(h) <= len(p) || !strings.EqualFold(h[:len(p)], p) {
		return "", false
	}
	t := strings.TrimSpace(h[len(p):])
	return t, t != ""
}
