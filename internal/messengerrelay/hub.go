package messengerrelay

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"sync"
	"time"

	"github.com/blaktron/agentry/pkg/relayproto"
	"golang.org/x/time/rate"
)

// A binding that its device has left is kept in memory this long, so a
// message for it is answered "not running"; after that, or after a restart,
// the person is unknown again until the device reconnects.
const offlineBindingTTL = 7 * 24 * time.Hour

// maxBindingsHeld bounds the bindings the relay keeps in memory.
const maxBindingsHeld = 50000

// Texts the relay itself sends a person.
const (
	textNotRunning = "Your agent is not running right now. Start it and try again."
	textBusy       = "Your agent is busy. Try again in a moment."
	textPaired     = "Paired. You can talk to your agent here."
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

// hub holds the live connections, the bindings and the open offers. All of
// it is memory: a restart empties it.
type hub struct {
	s        *Server
	mu       sync.Mutex
	conns    map[*devConn]struct{}
	perDev   map[string]int
	perIP    map[string]int
	total    int                // connections admitted, authenticated or not
	bindings map[string]*active // by lookup key
	byID     map[string]*active
	offers   map[string]*offer // by code digest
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
	}
}

// admit counts a new connection against the limits, or refuses it.
func (h *hub) admit(ip string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.total >= h.s.cfg.Limits.MaxDevices || h.perIP[ip] >= h.s.cfg.Limits.MaxConnsPerIP {
		return false
	}
	h.perIP[ip]++
	h.total++
	return true
}

func (h *hub) release(ip string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.total--
	if h.perIP[ip] > 1 {
		h.perIP[ip]--
	} else {
		delete(h.perIP, ip)
	}
}

// register adds an authenticated connection, refusing a fifth for one device.
func (h *hub) register(c *devConn) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.perDev[c.device] >= maxConnsPerDevice {
		return false
	}
	h.perDev[c.device]++
	h.conns[c] = struct{}{}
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

// expireLocked forgets bindings whose device has been away too long, and
// the oldest of them when the table is full.
func (h *hub) expireLocked(now time.Time) {
	for k, a := range h.bindings {
		if a.conn == nil && now.Sub(a.lastSeen) > offlineBindingTTL {
			delete(h.bindings, k)
			delete(h.byID, a.data.ID)
		}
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

// attach puts a binding presented in a hello (or just made by pairing) on
// conn. It returns the reason when the binding is not accepted.
func (h *hub) attach(c *devConn, b *bindingData) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	k := b.key()
	if cur := h.bindings[k]; cur != nil {
		if cur.data.Issued > b.Issued {
			return "superseded"
		}
		if cur.conn != nil && cur.conn != c && cur.data.ID != b.ID {
			cur.conn.notify(&relayproto.Frame{Type: relayproto.TypeUnbound, Binding: &relayproto.Binding{ID: cur.data.ID, Kind: cur.data.Kind}, Reason: "superseded"})
		}
		if cur.conn != nil && cur.conn != c {
			delete(cur.conn.bindings, cur.data.ID)
		}
		delete(h.byID, cur.data.ID)
	}
	if len(c.bindings) >= relayproto.MaxBindings {
		return "too many bindings"
	}
	a := &active{data: *b, conn: c, lastSeen: h.s.now()}
	h.bindings[k] = a
	h.byID[b.ID] = a
	c.bindings[b.ID] = a
	h.expireLocked(h.s.now())
	return ""
}

// unbind removes a binding the device no longer wants.
func (h *hub) unbind(c *devConn, id string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	a := h.byID[id]
	if a == nil || a.conn != c {
		return false
	}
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

// addOffer opens a pairing offer for a device.
func (h *hub) addOffer(c *devConn, o *offer) string {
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
		return relayproto.CodeTooMany
	}
	if _, dup := h.offers[o.digest]; dup {
		return relayproto.CodeBadFrame
	}
	h.offers[o.digest] = o
	return ""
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
		if h.s.allow("boundpairtry", b.ID, rate.Every(3*time.Second), 20) && h.isOpenCode(in) {
			return h.tryPair(ctx, in)
		}
		return h.deliver(conn, &b, in)
	}
	return h.tryPair(ctx, in)
}

func (h *hub) deliver(conn *devConn, b *bindingData, in *inbound) string {
	if conn == nil {
		if h.s.allow("notrunning", b.ID, rate.Every(10*time.Minute), 1) {
			return textNotRunning
		}
		return ""
	}
	if !h.s.allow("inbound", b.ID, relayRate(h.s.cfg.Limits.InboundPerMinute), h.s.cfg.Limits.InboundPerMinute) {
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

// isOpenCode reports whether the message is the code of an open offer for
// its kind.
func (h *hub) isOpenCode(in *inbound) bool {
	code := relayproto.NormalizeCode(in.Text)
	if len(code) < relayproto.MinCodeLen || len(code) > relayproto.MaxCodeLen {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	o := h.offers[relayproto.CodeDigest(code)]
	return o != nil && o.kind == in.Kind && !h.s.now().After(o.expires)
}

// tryPair treats the message of an unbound sender as a pairing code.
func (h *hub) tryPair(_ context.Context, in *inbound) string {
	code := relayproto.NormalizeCode(in.Text)
	if len(code) < relayproto.MinCodeLen || len(code) > relayproto.MaxCodeLen {
		h.s.event("inbound dropped", "kind", in.Kind, "reason", "unpaired")
		return ""
	}
	// Few guesses per sender, however fast they come.
	if !h.s.allow("pairtry", in.key(), rate.Every(2*time.Minute), 5) || !h.s.allow("pairtry-kind", in.Kind, rate.Every(time.Second), 20) {
		h.s.event("inbound dropped", "kind", in.Kind, "reason", "pairing attempts")
		return ""
	}
	digest := relayproto.CodeDigest(code)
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
	b := &bindingData{
		ID: randomID(12), Kind: in.Kind, App: in.App, External: in.External, Conv: in.Conv,
		Service: in.Service, Device: c.device, Agent: o.agent, Display: in.Display, Issued: now.Unix(),
	}
	h.mu.Unlock()

	if reason := h.attach(c, b); reason != "" {
		return ""
	}
	c.notify(&relayproto.Frame{
		Type:    relayproto.TypeBound,
		ID:      o.id,
		Binding: &relayproto.Binding{ID: b.ID, Kind: b.Kind, Agent: b.Agent, Display: b.Display},
		Token:   h.s.tokens.mint(b),
	})
	h.s.event("paired", "kind", in.Kind)
	return textPaired
}

func relayRate(perMinute int) rate.Limit { return rate.Limit(float64(perMinute) / 60) }

func perHour(n int) rate.Limit { return rate.Limit(float64(n) / 3600) }

// offerFromFrame validates a pair_offer and builds the offer.
func (h *hub) offerFromFrame(c *devConn, f *relayproto.Frame) (*offer, string) {
	if f.ID == "" || f.Agent == "" || !h.s.kindEnabled(f.Kind) {
		return nil, relayproto.CodeBadFrame
	}
	raw, err := base64.StdEncoding.DecodeString(f.CodeSHA256)
	if err != nil || len(raw) != 32 {
		return nil, relayproto.CodeBadFrame
	}
	ttl := f.TTLSeconds
	if ttl < 1 || ttl > relayproto.MaxOfferSeconds {
		return nil, relayproto.CodeBadFrame
	}
	return &offer{
		id: f.ID, kind: f.Kind, agent: f.Agent, digest: f.CodeSHA256, conn: c,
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
