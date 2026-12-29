package messengerrelay

import (
	"context"
	"crypto/subtle"
	"strings"
	"sync"
	"time"

	"github.com/blaktron/agentry/internal/ratelimit"
	"github.com/blaktron/agentry/pkg/relayproto"
	"golang.org/x/time/rate"
)

// maxBindingsHeld bounds the bindings the relay keeps in memory, and
// maxFloors the records of bindings it has replaced or ended.
const (
	maxBindingsHeld = 50000
	maxFloors       = 100000
)

// Texts the relay itself sends a person.
const (
	textNotRunning = "Your agent is not running right now. Start it and try again."
	textBusy       = "Your agent is busy. Try again in a moment."
	textPaired     = "Paired. You can talk to your agent here."
	textMoved      = "Paired with a new device. Your agent on the previous device no longer receives your messages here."
	textRestored   = "A device reconnected to this account after the relay restarted. If that was not you, pair again from your own device: the new pairing replaces it."
)

// inbound is one verified message from a messenger.
type inbound struct {
	Kind     string
	App      string
	External string
	Display  string
	Conv     string
	Service  string
	Text     string
}

func (in *inbound) key() string { return lookupKey(in.Kind, in.App, in.External) }

// active is a binding the relay holds in memory.
type active struct {
	data     bindingData
	conn     *devConn // nil while the device is away
	lastSeen time.Time
	// pairedHere is true for a binding a person made while this process ran:
	// it is newer than any token an earlier process issued.
	pairedHere bool
}

// offer is a pairing code a device is waiting for.
type offer struct {
	id      string
	kind    string
	agent   string
	digest  string
	conn    *devConn
	expires time.Time
}

// floor records that a messenger account's bindings up to an epoch have been
// replaced or ended: a token of that epoch or older is not accepted again
// while the record lasts.
type floor struct {
	epoch int64
	until time.Time
}

// hub holds the live connections, the bindings and the open offers. All of
// it is memory: a restart empties it.
type hub struct {
	s        *Server
	mu       sync.Mutex
	conns    map[*devConn]struct{}
	perDev   map[string]int
	perIP    map[string]int
	pending  int                // connections admitted that have not signed in
	bindings map[string]*active // by lookup key
	byID     map[string]*active
	offers   map[string]*offer // by the digest of the normalised code
	floors   map[string]floor  // by lookup key
}

func newHub(s *Server) *hub {
	return &hub{
		s:        s,
		conns:    map[*devConn]struct{}{},
		perDev:   map[string]int{},
		perIP:    map[string]int{},
		bindings: map[string]*active{},
		byID:     map[string]*active{},
		offers:   map[string]*offer{},
		floors:   map[string]floor{},
	}
}

// slot is the place one connection holds while it is admitted.
type slot struct {
	h        *hub
	ip       string
	promoted bool
}

// admit counts a new, unauthenticated connection against its own bound and
// the per-address one, or refuses it. Connections that have not signed in
// have a bound of their own, so they cannot use up the places of devices
// that have.
func (h *hub) admit(ip string) *slot {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pending >= h.s.cfg.Limits.MaxUnauthenticated || h.perIP[ip] >= h.s.cfg.Limits.MaxConnsPerIP {
		return nil
	}
	h.perIP[ip]++
	h.pending++
	return &slot{h: h, ip: ip}
}

func (sl *slot) release() {
	h := sl.h
	h.mu.Lock()
	defer h.mu.Unlock()
	if !sl.promoted {
		h.pending--
	}
	if h.perIP[sl.ip] > 1 {
		h.perIP[sl.ip]--
	} else {
		delete(h.perIP, sl.ip)
	}
}

// register adds an authenticated connection, refusing it when the relay
// holds as many devices as it may, or a fifth for one device.
func (h *hub) register(c *devConn, sl *slot) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	// A key that was removed or replaced between the check of the signature
	// and now is not let in: a reload closes the connections it finds here,
	// and one that registers after it must not slip past.
	if c.keyID != "" && !h.s.deviceKeyIs(c.keyID, c.pub) {
		return false
	}
	if len(h.conns) >= h.s.cfg.Limits.MaxDevices || h.perDev[c.device] >= maxConnsPerDevice {
		return false
	}
	h.perDev[c.device]++
	h.conns[c] = struct{}{}
	if !sl.promoted {
		sl.promoted = true
		h.pending--
	}
	return true
}

// maxConnsPerDevice is the most connections one device identity may hold.
const maxConnsPerDevice = 4

// drop removes a connection and what hangs on it: its offers, and its hold
// on its bindings, which stay for a while as offline.
func (h *hub) drop(c *devConn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.conns[c]; !ok {
		return
	}
	delete(h.conns, c)
	if h.perDev[c.device] > 1 {
		h.perDev[c.device]--
	} else {
		delete(h.perDev, c.device)
	}
	for d, o := range h.offers {
		if o.conn == c {
			delete(h.offers, d)
		}
	}
	now := h.s.now()
	for _, a := range h.bindings {
		if a.conn == c {
			a.conn = nil
			a.lastSeen = now
		}
	}
	h.s.sms.dropConn(c)
	h.expireLocked(now)
}

// dropDevice removes every binding of a device identity the relay no longer
// accepts, and closes its connections.
func (h *hub) dropDevice(match func(device string) bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.conns {
		if match(c.device) {
			c.cancel()
		}
	}
	for k, a := range h.bindings {
		if match(a.data.Device) {
			delete(h.bindings, k)
			delete(h.byID, a.data.ID)
		}
	}
}

// expireLocked forgets bindings whose device has been away longer than a
// token lives, records that have run out, and the oldest bindings when the
// table is full.
func (h *hub) expireLocked(now time.Time) {
	ttl := h.s.bindingTTL()
	for k, a := range h.bindings {
		if a.conn == nil && now.Sub(a.lastSeen) > ttl {
			delete(h.bindings, k)
			delete(h.byID, a.data.ID)
		}
	}
	for k, f := range h.floors {
		if !now.Before(f.until) {
			delete(h.floors, k)
		}
	}
	for len(h.floors) > maxFloors {
		var oldestK string
		var oldest time.Time
		for k, f := range h.floors {
			if oldestK == "" || f.until.Before(oldest) {
				oldestK, oldest = k, f.until
			}
		}
		delete(h.floors, oldestK)
	}
	for len(h.bindings) > maxBindingsHeld {
		var oldestK string
		var oldest time.Time
		for k, a := range h.bindings {
			if a.conn == nil && (oldestK == "" || a.lastSeen.Before(oldest)) {
				oldestK, oldest = k, a.lastSeen
			}
		}
		if oldestK == "" {
			return
		}
		a := h.bindings[oldestK]
		delete(h.bindings, oldestK)
		delete(h.byID, a.data.ID)
	}
}

// attachResult is what attach did.
type attachResult struct {
	reason   string // non-empty: the binding was not accepted
	restored bool   // no binding for the account was held before
	replaced bool   // a different pairing of the account was replaced
}

// attach puts a binding presented in an auth frame on conn.
func (h *hub) attach(c *devConn, b *bindingData) attachResult {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.attachLocked(c, b, true)
}

// attachLocked puts a binding on conn. A token (fromToken) was issued by
// some process, possibly an earlier one; a pairing was made just now.
func (h *hub) attachLocked(c *devConn, b *bindingData, fromToken bool) attachResult {
	// A connection that has dropped holds nothing: a binding put on it
	// would answer "busy" for good.
	if _, ok := h.conns[c]; !ok {
		return attachResult{reason: "connection closed"}
	}
	now := h.s.now()
	k := b.key()
	if f, ok := h.floors[k]; ok && now.Before(f.until) && b.Issued <= f.epoch {
		return attachResult{reason: "revoked"}
	}
	cur := h.bindings[k]
	if cur != nil && (cur.data.Issued > b.Issued || (cur.data.Issued == b.Issued && cur.data.ID != b.ID)) {
		return attachResult{reason: "superseded"}
	}
	// A token last renewed before this process started is older than a pairing
	// made since, whatever the wall clock says of their epochs.
	if fromToken && cur != nil && cur.pairedHere && cur.data.ID != b.ID && b.Renewed < h.s.started.Unix() {
		return attachResult{reason: "superseded"}
	}
	if _, mine := c.bindings[b.ID]; !mine && len(c.bindings) >= relayproto.MaxBindings {
		return attachResult{reason: "too many bindings"}
	}
	res := attachResult{restored: cur == nil}
	if cur != nil {
		if cur.data.ID != b.ID {
			res.replaced = true
			h.floors[k] = floor{epoch: cur.data.Issued, until: now.Add(h.s.bindingTTL())}
			if cur.conn != nil && cur.conn != c {
				cur.conn.notify(&relayproto.Frame{Type: relayproto.TypeUnbound, Binding: &relayproto.Binding{ID: cur.data.ID, Kind: cur.data.Kind}, Reason: "superseded"})
			}
		}
		if cur.conn != nil && cur.conn != c {
			delete(cur.conn.bindings, cur.data.ID)
		}
		delete(h.byID, cur.data.ID)
	}
	a := &active{data: *b, conn: c, lastSeen: now, pairedHere: !fromToken}
	if fromToken && cur != nil && cur.data.ID == b.ID {
		a.pairedHere = cur.pairedHere
	}
	h.bindings[k] = a
	h.byID[b.ID] = a
	c.bindings[b.ID] = a
	h.expireLocked(now)
	return res
}

// unbind removes a binding the device no longer wants, and records that
// tokens of its pairing are not to be accepted again.
func (h *hub) unbind(c *devConn, id string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	a := h.byID[id]
	if a == nil || a.conn != c {
		return false
	}
	h.floors[a.data.key()] = floor{epoch: a.data.Issued, until: h.s.now().Add(h.s.bindingTTL())}
	delete(h.bindings, a.data.key())
	delete(h.byID, id)
	delete(c.bindings, id)
	return true
}

// binding returns the device's own binding by id.
func (h *hub) binding(c *devConn, id string) *bindingData {
	h.mu.Lock()
	defer h.mu.Unlock()
	if a := h.byID[id]; a != nil && a.conn == c {
		d := a.data
		return &d
	}
	return nil
}

// renewals returns a renew frame, with a fresh token, for each binding the
// connection holds.
func (h *hub) renewals(c *devConn) []*relayproto.Frame {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []*relayproto.Frame
	for _, a := range c.bindings {
		if h.byID[a.data.ID] != a {
			continue
		}
		out = append(out, &relayproto.Frame{Type: relayproto.TypeRenew,
			Binding: &relayproto.Binding{ID: a.data.ID, Kind: a.data.Kind, Agent: a.data.Agent, Display: a.data.Display},
			Token:   h.s.mintToken(&a.data)})
	}
	return out
}

// addOffer opens a pairing offer for a device and returns the code the
// person is to send. The relay makes the code, so nothing a device can send
// tells it about another device's offer.
func (h *hub) addOffer(c *devConn, o *offer) (string, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.s.now()
	n := 0
	for d, x := range h.offers {
		if now.After(x.expires) {
			delete(h.offers, d)
			continue
		}
		if x.conn == c {
			n++
		}
	}
	if n >= relayproto.MaxPendingOffers {
		return "", relayproto.CodeTooMany
	}
	if _, ok := h.conns[c]; !ok {
		return "", relayproto.CodeBadFrame
	}
	for range 8 {
		code, err := newPairingCode()
		if err != nil {
			return "", relayproto.CodeBadFrame
		}
		d := codeKey(code)
		if _, dup := h.offers[d]; dup {
			continue
		}
		o.digest = d
		h.offers[d] = o
		return code, ""
	}
	return "", relayproto.CodeBadFrame
}

func (h *hub) cancelOffer(c *devConn, id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for d, o := range h.offers {
		if o.conn == c && o.id == id {
			delete(h.offers, d)
		}
	}
}

// dispatch decides what becomes of one verified inbound message and returns
// the text, if any, the relay answers the sender with. A sender that is not
// paired and does not send a pairing code gets no answer at all.
func (h *hub) dispatch(ctx context.Context, in *inbound) string {
	h.mu.Lock()
	a := h.bindings[in.key()]
	var conn *devConn
	var b bindingData
	if a != nil {
		conn, b = a.conn, a.data
	}
	h.mu.Unlock()

	if a != nil {
		// A paired person may pair again, to move to another device: a
		// message that is exactly an open offer's code does that.
		if h.s.allow(ratelimit.RelayBoundPairTry, b.ID, rate.Every(3*time.Second), 20) && h.isOpenCode(in) {
			return h.tryPair(ctx, in)
		}
		return h.deliver(conn, &b, in)
	}
	return h.tryPair(ctx, in)
}

func (h *hub) deliver(conn *devConn, b *bindingData, in *inbound) string {
	if conn == nil {
		if h.s.allow(ratelimit.RelayNotRunning, b.ID, rate.Every(10*time.Minute), 1) {
			return textNotRunning
		}
		return ""
	}
	if !h.s.allow(ratelimit.RelayInbound, b.ID, relayRate(h.s.cfg.Limits.InboundPerMinute), h.s.cfg.Limits.InboundPerMinute) {
		h.s.event("inbound dropped", "kind", b.Kind, "reason", "rate")
		return ""
	}
	f := &relayproto.Frame{
		Type:         relayproto.TypeInbound,
		ID:           randomID(9),
		Binding:      &relayproto.Binding{ID: b.ID, Kind: b.Kind, Agent: b.Agent},
		Text:         in.Text,
		ReceivedUnix: h.s.now().Unix(),
	}
	if !conn.notify(f) {
		h.s.event("inbound dropped", "kind", b.Kind, "reason", "queue")
		return textBusy
	}
	h.s.event("inbound passed", "kind", b.Kind)
	return ""
}

// codeFrom is the pairing code a message may be, or "" when its length or
// characters are not a code's.
func codeFrom(text string) string {
	code := relayproto.NormalizeCode(text)
	if len(code) != relayproto.CodeLen || strings.Trim(code, relayproto.CodeAlphabet) != "" {
		return ""
	}
	return code
}

// isOpenCode reports whether the message is the code of an open offer for
// its kind.
func (h *hub) isOpenCode(in *inbound) bool {
	code := codeFrom(in.Text)
	if code == "" {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	o := h.offers[codeKey(code)]
	return o != nil && o.kind == in.Kind && !h.s.now().After(o.expires)
}

// tryPair treats the message of an unbound sender as a pairing code.
func (h *hub) tryPair(_ context.Context, in *inbound) string {
	code := codeFrom(in.Text)
	if code == "" {
		h.s.event("inbound dropped", "kind", in.Kind, "reason", "unpaired")
		return ""
	}
	// Few guesses per sender, however fast they come. The code's own
	// entropy, not a limit shared by every sender, is what protects it, so
	// one sender's guesses never lock the others out.
	if !h.s.allow(ratelimit.RelayPairTry, in.key(), rate.Every(2*time.Minute), 5) {
		h.s.event("inbound dropped", "kind", in.Kind, "reason", "pairing attempts")
		return ""
	}
	digest := codeKey(code)
	h.mu.Lock()
	o := h.offers[digest]
	now := h.s.now()
	if o == nil || o.kind != in.Kind || now.After(o.expires) || subtle.ConstantTimeCompare([]byte(o.digest), []byte(digest)) != 1 {
		h.mu.Unlock()
		h.s.event("inbound dropped", "kind", in.Kind, "reason", "unpaired")
		return ""
	}
	delete(h.offers, digest)
	c := o.conn
	// The epoch is the clock, but never at or below that of the pairing it
	// replaces or of the one that ended: a clock set back does not hide it.
	epoch := now.UnixMilli()
	lk := lookupKey(in.Kind, in.App, in.External)
	if cur := h.bindings[lk]; cur != nil && cur.data.Issued >= epoch {
		epoch = cur.data.Issued + 1
	}
	if f, ok := h.floors[lk]; ok && now.Before(f.until) && f.epoch >= epoch {
		epoch = f.epoch + 1
	}
	b := &bindingData{
		ID: randomID(12), Kind: in.Kind, App: in.App, External: in.External, Conv: in.Conv,
		Service: in.Service, Device: c.device, KeyFP: keyFingerprint(c.pub), Agent: o.agent, Display: in.Display, Issued: epoch,
	}
	res := h.attachLocked(c, b, false)
	var token string
	if res.reason == "" {
		token = h.s.mintToken(b)
	}
	h.mu.Unlock()
	if res.reason != "" {
		return ""
	}
	c.notify(&relayproto.Frame{
		Type:    relayproto.TypeBound,
		ID:      o.id,
		Binding: &relayproto.Binding{ID: b.ID, Kind: b.Kind, Agent: b.Agent, Display: b.Display},
		Token:   token,
	})
	h.s.event("paired", "kind", in.Kind, "replaced", res.replaced)
	if res.replaced {
		return textMoved
	}
	return textPaired
}

func relayRate(perMinute int) rate.Limit { return rate.Limit(float64(perMinute) / 60) }

func perHour(n int) rate.Limit { return rate.Limit(float64(n) / 3600) }

// offerFromFrame validates a pair_offer and builds the offer.
func (h *hub) offerFromFrame(c *devConn, f *relayproto.Frame) (*offer, string) {
	if f.ID == "" || f.Agent == "" || !h.s.kindEnabled(f.Kind) {
		return nil, relayproto.CodeBadFrame
	}
	ttl := f.TTLSeconds
	if ttl < 1 || ttl > relayproto.MaxOfferSeconds {
		return nil, relayproto.CodeBadFrame
	}
	return &offer{
		id: f.ID, kind: f.Kind, agent: f.Agent, conn: c,
		expires: h.s.now().Add(time.Duration(ttl) * time.Second),
	}, ""
}

// sweepOffers drops expired offers; run from the server's ticker.
func (h *hub) sweepOffers() {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.s.now()
	for d, o := range h.offers {
		if now.After(o.expires) {
			delete(h.offers, d)
		}
	}
	h.expireLocked(now)
}
