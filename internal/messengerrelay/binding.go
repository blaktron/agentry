package messengerrelay

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/blaktron/agentry/pkg/relayproto"
)

// bindingData is what a binding token seals: one messenger account of one
// person, the device identity it belongs to, and where a message to the
// person goes.
type bindingData struct {
	ID       string `json:"i"`
	Kind     string `json:"k"`
	App      string `json:"a"` // the bot, project or number the person talks to
	External string `json:"u"` // the person's id on the messenger
	Conv     string `json:"c"` // conversation or space
	Service  string `json:"s"` // Teams service URL
	Device   string `json:"d"` // device identity
	// KeyFP is the fingerprint of the device key the binding was made for,
	// empty for an account device: the same name with another key is another
	// device, and its tokens are not taken.
	KeyFP   string `json:"f,omitempty"`
	Agent   string `json:"g"`
	Display string `json:"n"`
	// Issued is the pairing's epoch, in Unix milliseconds: a renewal keeps
	// it, a newer pairing of the same messenger account has a larger one.
	Issued int64 `json:"t"`
	// Renewed is when the token was last renewed, in Unix seconds; the
	// token ends one binding lifetime later.
	Renewed int64 `json:"r"`
}

// lookupKey is how an inbound message finds its binding.
func lookupKey(kind, app, external string) string {
	return kind + "\x00" + app + "\x00" + external
}

func (b *bindingData) key() string { return lookupKey(b.Kind, b.App, b.External) }

// tokenKeys signs and verifies binding tokens.
type tokenKeys struct {
	ids  []string
	keys map[string][]byte
}

const tokenTag = "agentry-relay-binding/1\n"

// mint seals b under the first key: "<kid>.<payload>.<mac>".
func (k *tokenKeys) mint(b *bindingData) string {
	kid := k.ids[0]
	raw, _ := json.Marshal(b)
	p := base64.RawURLEncoding.EncodeToString(raw)
	return kid + "." + p + "." + k.mac(kid, p)
}

func (k *tokenKeys) mac(kid, payload string) string {
	m := hmac.New(sha256.New, k.keys[kid])
	m.Write([]byte(tokenTag + kid + "." + payload))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

var errBadToken = errors.New("the binding token is not one this relay issued")

// open verifies a token and returns what it seals.
func (k *tokenKeys) open(tok string) (*bindingData, error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, errBadToken
	}
	if _, ok := k.keys[parts[0]]; !ok {
		return nil, errBadToken
	}
	want, err := base64.RawURLEncoding.DecodeString(k.mac(parts[0], parts[1]))
	got, err2 := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || err2 != nil || !hmac.Equal(want, got) {
		return nil, errBadToken
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errBadToken
	}
	var b bindingData
	if json.Unmarshal(raw, &b) != nil || b.ID == "" || b.Kind == "" || b.External == "" || b.Device == "" {
		return nil, errBadToken
	}
	return &b, nil
}

// randomID returns n random bytes as unpadded base64url.
func randomID(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("messengerrelay: no randomness: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// seenCache remembers vendor message ids for a while, so a call replayed
// inside the window of validity (or retried by the vendor) is delivered
// once. It is bounded: when full, the oldest entries go first.
type seenCache struct {
	mu    sync.Mutex
	ttl   time.Duration
	max   int
	now   func() time.Time
	at    map[string]time.Time
	order []seenEntry
}

type seenEntry struct {
	id string
	at time.Time
}

func newSeenCache(ttl time.Duration, max int) *seenCache {
	return &seenCache{ttl: ttl, max: max, now: time.Now, at: map[string]time.Time{}}
}

// firstSeen reports whether id is new, and records it.
func (c *seenCache) firstSeen(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if t, ok := c.at[id]; ok && now.Sub(t) < c.ttl {
		return false
	}
	for len(c.order) > 0 && (len(c.at) >= c.max || now.Sub(c.order[0].at) >= c.ttl) {
		e := c.order[0]
		c.order = c.order[1:]
		if t, ok := c.at[e.id]; ok && t.Equal(e.at) {
			delete(c.at, e.id)
		}
	}
	c.at[id] = now
	c.order = append(c.order, seenEntry{id, now})
	return true
}

// newPairingCode makes a code from the cryptographic random source, a
// character at a time without modulo bias.
func newPairingCode() (string, error) {
	out := make([]byte, 0, relayproto.CodeLen)
	buf := make([]byte, 32)
	// 248 is the largest multiple of 31 below 256.
	for len(out) < relayproto.CodeLen {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, v := range buf {
			if v >= 248 || len(out) == relayproto.CodeLen {
				continue
			}
			out = append(out, relayproto.CodeAlphabet[int(v)%len(relayproto.CodeAlphabet)])
		}
	}
	return string(out), nil
}

// codeKey is how the relay keys an open offer: the digest of the code.
func codeKey(code string) string {
	sum := sha256.Sum256([]byte("agentry-relay-offer/1\n" + relayproto.NormalizeCode(code)))
	return hex.EncodeToString(sum[:])
}

// keyFingerprint names a device key in a binding token without carrying it.
func keyFingerprint(pub ed25519.PublicKey) string {
	if len(pub) == 0 {
		return ""
	}
	sum := sha256.Sum256(append([]byte("agentry-relay-key/1\n"), pub...))
	return hex.EncodeToString(sum[:8])
}
