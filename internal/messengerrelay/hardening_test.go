package messengerrelay

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blaktron/agentry/internal/ratelimit"
	"github.com/blaktron/agentry/pkg/relayproto"
	"github.com/coder/websocket"
)

// wipe is what a restart does to the relay: the memory is gone.
func (r *testRelay) wipe() {
	h := r.s.hub
	h.mu.Lock()
	h.bindings = map[string]*active{}
	h.byID = map[string]*active{}
	h.floors = map[string]floor{}
	h.offers = map[string]*offer{}
	h.mu.Unlock()
}

func (r *testRelay) advance(d time.Duration) {
	r.skew.Store(int64(d))
}

func (d *testDevice) gone() {
	d.cancel()
	_ = d.ws.CloseNow()
	time.Sleep(150 * time.Millisecond)
}

// ---- a binding that ended or moved stays ended ----

func TestAnUnboundTokenIsNotAcceptedAgain(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	bound := r.pairTeams(d, "user-1")
	d.send(&relayproto.Frame{Type: relayproto.TypeUnbind, ID: "u", Binding: &relayproto.Binding{ID: bound.Binding.ID}})
	d.next(relayproto.TypeAck)
	d.gone()
	d2 := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]), bound.Token)
	if len(d2.welcome.Accepted) != 0 || len(d2.welcome.Rejected) != 1 || d2.welcome.Rejected[0].Reason != "revoked" {
		t.Fatalf("the unbound token was taken again: %+v", d2.welcome)
	}
	r.teams(teamsMsg{id: "m", text: "anyone?", user: "user-1"})
	if f := d2.maybe(relayproto.TypeInbound, 300*time.Millisecond); f != nil {
		t.Fatal("a message reached a device whose binding ended")
	}
}

func TestASupersededTokenIsNotAcceptedAfterTheNewDeviceLeft(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	a := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	boundA := r.pairTeams(a, "user-1")
	b := r.connect("phone", keyAuth("phone", r.devs["phone"]))
	boundB := r.pairTeams(b, "user-1")
	a.gone()
	// The person left the second device too.
	b.send(&relayproto.Frame{Type: relayproto.TypeUnbind, ID: "u", Binding: &relayproto.Binding{ID: boundB.Binding.ID}})
	b.next(relayproto.TypeAck)
	b.gone()
	a2 := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]), boundA.Token)
	if len(a2.welcome.Accepted) != 0 {
		t.Fatalf("a token that was replaced was taken again: %+v", a2.welcome)
	}
}

func TestTokensEndAfterTheirLifetimeAndRenewalKeepsThemAlive(t *testing.T) {
	r := newTestRelay(t, relayOpts{limits: func(l *Limits) { l.BindingTTL = 72 * time.Hour }})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	bound := r.pairTeams(d, "user-1")
	if d.welcome == nil || bound.Token == "" {
		t.Fatal("no token")
	}
	d.gone()

	// 60 hours away: still good, and the relay hands a renewed token over.
	r.advance(60 * time.Hour)
	d2 := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]), bound.Token)
	if len(d2.welcome.Accepted) != 1 {
		t.Fatalf("a token inside its lifetime was refused: %+v", d2.welcome)
	}
	renew := d2.next(relayproto.TypeRenew)
	if renew.Token == "" || renew.Token == bound.Token || renew.Binding.ID != bound.Binding.ID {
		t.Fatalf("renew: %+v", renew)
	}
	d2.gone()

	// 60 hours more: the first token is 120 hours old and ended, the renewed one is not.
	r.advance(120 * time.Hour)
	d3 := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]), bound.Token, renew.Token)
	if len(d3.welcome.Accepted) != 1 || len(d3.welcome.Rejected) != 1 || d3.welcome.Rejected[0].Reason != "expired" {
		t.Fatalf("lifetimes: %+v", d3.welcome)
	}
	d3.gone()

	// Away longer than a lifetime: the device has to pair again.
	r.advance(400 * time.Hour)
	d4 := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]), renew.Token)
	if len(d4.welcome.Accepted) != 0 {
		t.Fatalf("a token past its lifetime was taken: %+v", d4.welcome)
	}
}

func TestTheChallengeStatesTheTokenLifetime(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, ch := r.rawConn(ctx)
	if ch.Limits == nil || ch.Limits.BindingSeconds != int((72*time.Hour)/time.Second) {
		t.Fatalf("limits: %+v", ch.Limits)
	}
}

func TestConnectedDevicesTokensAreRenewedOnATimer(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	r.s.renewEvery = 100 * time.Millisecond
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	bound := r.pairTeams(d, "user-1")
	f := d.next(relayproto.TypeRenew)
	if f.Binding.ID != bound.Binding.ID || f.Token == "" {
		t.Fatalf("renew: %+v", f)
	}
	// A renewal keeps the pairing's epoch: it cannot outrank a newer pairing.
	old, _ := r.s.tokens.open(bound.Token)
	renewed, err := r.s.tokens.open(f.Token)
	if err != nil || renewed.Issued != old.Issued {
		t.Fatalf("a renewal changed the pairing epoch: %v %v", renewed, err)
	}
}

func TestAnotherDeviceTakingOverIsToldToThePersonAndTheOldDevice(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	a := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	b := r.connect("phone", keyAuth("phone", r.devs["phone"]))
	r.pairTeams(a, "user-1")
	r.pairTeams(b, "user-1")
	if f := a.next(relayproto.TypeUnbound); f.Reason != "superseded" {
		t.Fatalf("%+v", f)
	}
	calls := r.v.callsTo("/teams/v3/conversations/")
	if len(calls) != 2 || !strings.Contains(calls[0].Body, "Paired.") || !strings.Contains(calls[1].Body, "new device") || !strings.Contains(calls[1].Body, "previous device no longer") {
		t.Fatalf("what the person was told: %+v", calls)
	}
}

func TestADeviceTakingUpABindingAfterARestartIsToldToThePerson(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	bound := r.pairTeams(d, "user-1")
	d.gone()
	r.wipe() // the restart

	before := len(r.v.callsTo("/teams/v3/conversations/"))
	d2 := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]), bound.Token)
	if len(d2.welcome.Accepted) != 1 {
		t.Fatalf("%+v", d2.welcome)
	}
	deadline := time.Now().Add(3 * time.Second)
	for len(r.v.callsTo("/teams/v3/conversations/")) == before {
		if time.Now().After(deadline) {
			t.Fatal("the person was not told")
		}
		time.Sleep(20 * time.Millisecond)
	}
	calls := r.v.callsTo("/teams/v3/conversations/")
	if !strings.Contains(calls[len(calls)-1].Body, "reconnected") || !strings.Contains(calls[len(calls)-1].Body, "pair again") {
		t.Fatalf("what the person was told: %s", calls[len(calls)-1].Body)
	}
	// Told once, not at every reconnect.
	d2.gone()
	r.wipe()
	n := len(r.v.callsTo("/teams/v3/conversations/"))
	r.connect("laptop", keyAuth("laptop", r.devs["laptop"]), bound.Token)
	time.Sleep(300 * time.Millisecond)
	if len(r.v.callsTo("/teams/v3/conversations/")) != n {
		t.Fatal("the person was told again within minutes")
	}
}

// The window a relay that keeps nothing cannot close, stated as a test so
// that the documentation and the code agree: after a restart, a token that
// was unbound before it is taken again until its lifetime ends, because the
// record that it was unbound was memory.
func TestTheWindowThatRemainsAfterARestart(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	bound := r.pairTeams(d, "user-1")
	d.send(&relayproto.Frame{Type: relayproto.TypeUnbind, ID: "u", Binding: &relayproto.Binding{ID: bound.Binding.ID}})
	d.next(relayproto.TypeAck)
	d.gone()
	r.wipe()
	d2 := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]), bound.Token)
	if len(d2.welcome.Accepted) != 1 {
		t.Fatal("the documented window is not what the relay does")
	}
	// It ends with the token's lifetime.
	d2.gone()
	r.advance(80 * time.Hour)
	d3 := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]), bound.Token)
	if len(d3.welcome.Accepted) != 0 {
		t.Fatal("the window outlived the token")
	}
}

func TestAnAttachOnADroppedConnectionHoldsNothing(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	_ = d
	var c *devConn
	r.s.hub.mu.Lock()
	for k := range r.s.hub.conns {
		c = k
	}
	r.s.hub.mu.Unlock()
	r.s.hub.drop(c)
	b := &bindingData{ID: "x", Kind: "teams", App: "a", External: "u", Device: "key:laptop", Issued: time.Now().UnixMilli()}
	if res := r.s.hub.attach(c, b); res.reason == "" {
		t.Fatal("a binding was put on a connection that had dropped")
	}
	r.s.hub.mu.Lock()
	defer r.s.hub.mu.Unlock()
	if len(r.s.hub.bindings) != 0 || len(r.s.hub.byID) != 0 {
		t.Fatal("the relay holds a binding that no connection will ever release")
	}
}

func TestAPairingThatLosesItsConnectionLeavesNoBinding(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	code := d.offer(relayproto.KindTeams)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); d.gone() }()
	go func() {
		defer wg.Done()
		r.teams(teamsMsg{id: "p", text: code, user: "user-1"})
	}()
	wg.Wait()
	time.Sleep(200 * time.Millisecond)
	r.s.hub.mu.Lock()
	for _, a := range r.s.hub.bindings {
		if a.conn != nil {
			r.s.hub.mu.Unlock()
			t.Fatal("a binding is held by a connection that is gone")
		}
	}
	r.s.hub.mu.Unlock()
	// Whatever raced, the person is not stuck on "busy": the next message is
	// answered as for a device that is away or as a stranger's.
	r.teams(teamsMsg{id: "after", text: "hello?", user: "user-1"})
	for _, c := range r.v.callsTo("/teams/v3/conversations/") {
		if strings.Contains(c.Body, "busy") {
			t.Fatal("the person was told the agent is busy for a connection that is gone")
		}
	}
}

// ---- account sign-in and device keys can end ----

// accountA signs in as the first fake account.
func accountA() authFn {
	return func(string, string) *relayproto.Auth {
		return &relayproto.Auth{Method: relayproto.AuthAccount, Token: "acct-token-A"}
	}
}

func waitClosed(t *testing.T, d *testDevice, within time.Duration) bool {
	t.Helper()
	timer := time.After(within)
	for {
		select {
		case _, ok := <-d.frames:
			if !ok {
				return true
			}
		case <-timer:
			return false
		}
	}
}

func TestARevokedAccountLosesItsConnection(t *testing.T) {
	r := newTestRelay(t, relayOpts{limits: func(l *Limits) { l.AccountRecheck = 100 * time.Millisecond }})
	d := r.connect("a", accountA())
	r.v.mu.Lock()
	delete(r.v.accounts, "acct-token-A")
	r.v.mu.Unlock()
	if !waitClosed(t, d, 5*time.Second) {
		t.Fatal("a connection of a revoked account stayed open")
	}
	if _, err := r.tryConnect("a", accountA()); err == nil {
		t.Fatal("the revoked account signed in again")
	}
}

func TestAnAccountServiceThatIsDownIsToleratedForTheGraceOnly(t *testing.T) {
	r := newTestRelay(t, relayOpts{limits: func(l *Limits) { l.AccountRecheck = 100 * time.Millisecond; l.AccountGrace = 700 * time.Millisecond }})
	d := r.connect("a", accountA())
	r.v.mu.Lock()
	r.v.acctDown = true
	r.v.mu.Unlock()
	if waitClosed(t, d, 300*time.Millisecond) {
		t.Fatal("a short outage of the account service closed the connection")
	}
	if !waitClosed(t, d, 5*time.Second) {
		t.Fatal("the connection outlived the grace period of an unreachable account service")
	}
}

func TestAnAccountThatStaysValidKeepsItsConnection(t *testing.T) {
	r := newTestRelay(t, relayOpts{limits: func(l *Limits) { l.AccountRecheck = 100 * time.Millisecond }})
	d := r.connect("a", accountA())
	if waitClosed(t, d, 700*time.Millisecond) {
		t.Fatal("a valid account lost its connection")
	}
	if len(r.v.callsTo("/acct/user")) < 3 {
		t.Fatal("the account was not asked again")
	}
}

func TestARemovedDeviceKeyLosesItsConnectionWithoutARestart(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	a := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	b := r.connect("phone", keyAuth("phone", r.devs["phone"]))
	bound := r.pairTeams(a, "user-1")

	var keep []Device
	for _, d := range r.cfg.Devices {
		if d.ID == "phone" {
			keep = append(keep, d)
		}
	}
	if err := r.s.ReloadDevices(keep); err != nil {
		t.Fatal(err)
	}
	if !waitClosed(t, a, 5*time.Second) {
		t.Fatal("a removed device kept its connection")
	}
	if waitClosed(t, b, 300*time.Millisecond) {
		t.Fatal("a device that stayed lost its connection")
	}
	if _, err := r.tryConnect("laptop", keyAuth("laptop", r.devs["laptop"]), bound.Token); err == nil {
		t.Fatal("a removed device signed in again")
	}
	// Its binding is gone: the person's messages go nowhere.
	r.teams(teamsMsg{id: "m", text: "anyone?", user: "user-1"})
	if f := b.maybe(relayproto.TypeInbound, 300*time.Millisecond); f != nil {
		t.Fatal("a message went to the wrong device")
	}
}

func TestAChangedDeviceKeyClosesTheOldKeysConnection(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	a := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	var next []Device
	for _, d := range r.cfg.Devices {
		if d.ID == "laptop" {
			d.PublicKey = base64.StdEncoding.EncodeToString(pub)
		}
		next = append(next, d)
	}
	if err := r.s.ReloadDevices(next); err != nil {
		t.Fatal(err)
	}
	if !waitClosed(t, a, 5*time.Second) {
		t.Fatal("the connection of a replaced key stayed open")
	}
	if _, err := r.tryConnect("laptop", keyAuth("laptop", r.devs["laptop"])); err == nil {
		t.Fatal("the old key signed in")
	}
	r.connect("laptop", keyAuth("laptop", priv))
}

func TestAnInvalidDeviceListChangesNothing(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	a := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	if err := r.s.ReloadDevices([]Device{{ID: "x", PublicKey: "not a key"}}); err == nil {
		t.Fatal("an invalid list was taken")
	}
	if waitClosed(t, a, 300*time.Millisecond) {
		t.Fatal("a failed reload closed a connection")
	}
}

// ---- callers and limits ----

func TestWithoutProxiesForwardedForIsIgnored(t *testing.T) {
	s := &Server{cfg: &Config{}}
	req := func(xff string) *http.Request {
		r, _ := http.NewRequest("GET", "/", nil)
		r.RemoteAddr = "10.0.0.9:5555"
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		return r
	}
	if got := s.clientIP(req("1.2.3.4")); got != "10.0.0.9" {
		t.Fatalf("an unproxied relay read the header: %s", got)
	}
	s.cfg.TrustedProxies = 1
	if got := s.clientIP(req("6.6.6.6, 1.2.3.4")); got != "1.2.3.4" {
		t.Fatalf("one hop: %s", got)
	}
	s.cfg.TrustedProxies = 2
	if got := s.clientIP(req("6.6.6.6, 1.2.3.4")); got != "6.6.6.6" {
		t.Fatalf("two hops: %s", got)
	}
	// A header with fewer entries than hops is the connection's own address.
	s.cfg.TrustedProxies = 3
	if got := s.clientIP(req("1.2.3.4")); got != "10.0.0.9" {
		t.Fatalf("too few entries: %s", got)
	}
}

func TestTheDefaultConfigurationTrustsNoProxy(t *testing.T) {
	c := &Config{}
	c.defaults()
	if c.TrustedProxies != 0 {
		t.Fatal("the default trusts a proxy")
	}
	r := newTestRelay(t, relayOpts{})
	c = r.cfg
	c.TrustedProxies = 9
	if err := c.validate(); err == nil || !strings.Contains(err.Error(), "trustedProxies") {
		t.Fatalf("an absurd hop count was taken: %v", err)
	}
}

func TestTheLimiterStoreIsBounded(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	r.s.rl.SetMaxKeys(50)
	for i := 0; i < 5000; i++ {
		r.s.allow(ratelimit.RelayWebhook, "10.1."+string(rune('A'+i%26))+string(rune('a'+i/26%26))+string(rune('0'+i/676)), relayRate(10), 10)
	}
	if n := r.s.rl.Len(); n > 60 {
		t.Fatalf("the store grew to %d buckets", n)
	}
	if r.s.rl == nil || maxLimiterKeys < 1000 {
		t.Fatal("the production bound is missing")
	}
}

func TestConnectionsThatHaveNotSignedInHaveABoundOfTheirOwn(t *testing.T) {
	r := newTestRelay(t, relayOpts{limits: func(l *Limits) {
		l.MaxDevices = 2
		l.MaxUnauthenticated = 4
		l.MaxConnsPerIP = 100
	}})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// Four half-open sockets use the unauthenticated bound, not the devices'.
	var half []*websocket.Conn
	for i := 0; i < 4; i++ {
		ws, _ := r.rawConn(ctx)
		half = append(half, ws)
	}
	if _, _, err := websocket.Dial(ctx, r.wsURL(), nil); err == nil {
		t.Fatal("a fifth unauthenticated connection was admitted")
	}
	for _, ws := range half {
		_ = ws.CloseNow()
	}
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		r.s.hub.mu.Lock()
		p := r.s.hub.pending
		r.s.hub.mu.Unlock()
		if p == 0 {
			break
		}
	}
	// A device that has signed in no longer counts against it.
	a := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	b := r.connect("phone", keyAuth("phone", r.devs["phone"]))
	var half2 []*websocket.Conn
	for i := 0; i < 4; i++ {
		ws, _ := r.rawConn(ctx)
		half2 = append(half2, ws)
	}
	defer func() {
		for _, ws := range half2 {
			_ = ws.CloseNow()
		}
	}()
	if waitClosed(t, a, 200*time.Millisecond) || waitClosed(t, b, 10*time.Millisecond) {
		t.Fatal("half-open sockets disturbed signed-in devices")
	}
	r.s.hub.mu.Lock()
	pending, conns := r.s.hub.pending, len(r.s.hub.conns)
	r.s.hub.mu.Unlock()
	if pending != 4 || conns != 2 {
		t.Fatalf("pending %d, signed in %d", pending, conns)
	}
	for _, ws := range half2 {
		_ = ws.CloseNow()
	}
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		r.s.hub.mu.Lock()
		p := r.s.hub.pending
		r.s.hub.mu.Unlock()
		if p == 0 {
			break
		}
	}
	// The device places are full: a third device is refused.
	if _, err := r.tryConnect("x", keyAuth("laptop", r.devs["laptop"])); err == nil {
		t.Fatal("a third device was admitted past MaxDevices")
	}
}

// ---- the key set ----

func TestAKeySetFetchNeverHoldsUpARequestThatHasKeys(t *testing.T) {
	clock := time.Unix(1_700_000_000, 0)
	release := make(chan struct{})
	var mu sync.Mutex
	n := 0
	ks := newKeySet(func(ctx context.Context) (map[string]keyInfo, error) {
		mu.Lock()
		n++
		c := n
		mu.Unlock()
		if c > 1 {
			<-release
			return nil, errors.New("down")
		}
		return map[string]keyInfo{"a": {key: 1}}, nil
	})
	ks.now = func() time.Time { return clock }
	if _, err := ks.get(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(7 * time.Hour)
	first := make(chan struct{})
	go func() { _, _ = ks.get(context.Background(), "a"); close(first) }()
	time.Sleep(50 * time.Millisecond)
	done := make(chan error, 1)
	go func() { _, err := ks.get(context.Background(), "a"); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("a request with held keys failed during a fetch: %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("a request waited on another request's vendor fetch")
	}
	close(release)
	<-first
	mu.Lock()
	defer mu.Unlock()
	if n != 2 {
		t.Fatalf("%d fetches for two concurrent requests, want one fetch past the first", n)
	}
}

func TestAKeySetWhoseVendorIsDownBacksOff(t *testing.T) {
	clock := time.Unix(1_700_000_000, 0)
	n := 0
	ks := newKeySet(func(ctx context.Context) (map[string]keyInfo, error) {
		n++
		if n > 1 {
			return nil, errors.New("down")
		}
		return map[string]keyInfo{"a": {key: 1}}, nil
	})
	ks.now = func() time.Time { return clock }
	_, _ = ks.get(context.Background(), "a")
	clock = clock.Add(7 * time.Hour)
	for i := 0; i < 100; i++ {
		clock = clock.Add(time.Second)
		if _, err := ks.get(context.Background(), "a"); err != nil {
			t.Fatalf("held keys were refused inside the stale limit: %v", err)
		}
	}
	// 100 seconds of requests: attempts at 0 s, then after 30 s, then after 60 s more.
	if n > 4 || n < 2 {
		t.Fatalf("%d fetches in 100 s of a vendor that is down", n)
	}
	// The wait doubles and is capped.
	ks.mu.Lock()
	failures, wait := ks.failures, ks.nextTry.Sub(clock)
	ks.mu.Unlock()
	if failures < 2 || wait > keyBackoffMax {
		t.Fatalf("failures %d, next attempt in %s", failures, wait)
	}
	// A request for a key the set does not hold does not defeat the back-off.
	before := n
	for i := 0; i < 20; i++ {
		_, _ = ks.get(context.Background(), "zzz")
	}
	if n != before {
		t.Fatal("unknown key ids made the relay hammer a vendor that is down")
	}
}

func TestAKeySetIsNotTrustedPastADayWithoutARefresh(t *testing.T) {
	clock := time.Unix(1_700_000_000, 0)
	ok := true
	ks := newKeySet(func(ctx context.Context) (map[string]keyInfo, error) {
		if !ok {
			return nil, errors.New("down")
		}
		return map[string]keyInfo{"a": {key: 1}}, nil
	})
	ks.now = func() time.Time { return clock }
	_, _ = ks.get(context.Background(), "a")
	ok = false
	clock = clock.Add(23 * time.Hour)
	if _, err := ks.get(context.Background(), "a"); err != nil {
		t.Fatalf("held keys refused inside a day: %v", err)
	}
	clock = clock.Add(2 * time.Hour)
	if _, err := ks.get(context.Background(), "a"); err == nil {
		t.Fatal("keys past a day without a refresh were trusted")
	}
	ok = true
	clock = clock.Add(time.Hour)
	if _, err := ks.get(context.Background(), "a"); err != nil {
		t.Fatalf("the set did not recover when the vendor came back: %v", err)
	}
}

// ---- Teams ----

func TestTeamsActivityDatedInTheFutureIsDropped(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	r.pairTeams(d, "user-1")
	r.teams(teamsMsg{id: "future", text: "from tomorrow", user: "user-1", ts: time.Now().Add(6 * time.Minute)})
	if f := d.maybe(relayproto.TypeInbound, 300*time.Millisecond); f != nil {
		t.Fatal("an activity dated six minutes ahead was delivered")
	}
	r.teams(teamsMsg{id: "skew", text: "a little ahead", user: "user-1", ts: time.Now().Add(3 * time.Minute)})
	if f := d.next(relayproto.TypeInbound); f.Text != "a little ahead" {
		t.Fatal("ordinary clock skew was refused")
	}
}

func TestTeamsRepliesGoOnlyToTheConfiguredServiceHosts(t *testing.T) {
	// The fake connector's host is not on the list: its call is refused
	// before anything is paired or answered.
	r := newTestRelay(t, relayOpts{serviceHost: []string{"smba.trafficmanager.net", "*.teams.microsoft.us"}})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	d.offer(relayproto.KindTeams)
	resp := r.teams(teamsMsg{id: "x", text: "hello", user: "user-1"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("a service URL off the list answered %d", resp.StatusCode)
	}
	// A binding that carries a host off the list cannot be written to either.
	b := &bindingData{Kind: relayproto.KindTeams, Service: "https://evil.example/", Conv: "c"}
	if err := r.s.teams.send(context.Background(), b, "x"); err == nil {
		t.Fatal("a reply was sent to a host off the list")
	}
}

func TestServiceHostPatterns(t *testing.T) {
	list := []string{"smba.trafficmanager.net", "*.teams.microsoft.us"}
	for host, want := range map[string]bool{
		"smba.trafficmanager.net":           true,
		"SMBA.trafficmanager.net":           true,
		"evil.smba.trafficmanager.net":      false,
		"smba.trafficmanager.net.evil.com":  false,
		"smba.infra.gcc.teams.microsoft.us": true,
		"teams.microsoft.us":                false,
		"xteams.microsoft.us":               false,
	} {
		if got := hostAllowed(list, host); got != want {
			t.Errorf("%s: %v, want %v", host, got, want)
		}
	}
	if !hostAllowed(nil, "anything.example") {
		t.Error("no list should allow every host")
	}
	c := &Config{Teams: &TeamsConfig{ServiceHosts: []string{"https://x"}}}
	c.defaults()
	c.PublicURL, c.IdentityKeyFile = "https://r.example", "x"
	for _, bad := range []string{"https://x", "*", "a b", "localhost", "*.", ""} {
		if validHostPattern(bad) {
			t.Errorf("%q accepted as a host pattern", bad)
		}
	}
}

func goodNonce(s string) string { return relayproto.EncodeNonce([]byte("0123456789abcdef-" + s)) }

// ---- a clock set back, a key name reused, a reload racing a sign-in ----

func TestARepairingAfterAnUnbindAndAClockSetBackStillTakes(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	bound := r.pairTeams(d, "user-1")
	d.send(&relayproto.Frame{Type: relayproto.TypeUnbind, ID: "u", Binding: &relayproto.Binding{ID: bound.Binding.ID}})
	d.next(relayproto.TypeAck)
	r.advance(-time.Minute)
	again := r.pairTeams(d, "user-1")
	first, _ := r.s.tokens.open(bound.Token)
	second, err := r.s.tokens.open(again.Token)
	if err != nil || second.Issued <= first.Issued {
		t.Fatalf("the new pairing's epoch %d is not above the ended one's %d", second.Issued, first.Issued)
	}
	d.gone()
	d2 := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]), again.Token)
	if len(d2.welcome.Accepted) != 1 {
		t.Fatalf("the new pairing was refused: %+v", d2.welcome)
	}
}

func TestAnOldTokenDoesNotSupersedeANewerPairingAfterARestartAndAClockSetBack(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	a := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	boundA := r.pairTeams(a, "user-1")
	a.gone()
	r.wipe()
	r.s.started = time.Now().Add(2 * time.Second) // the restart: A's token is older than the process
	r.advance(-time.Minute)
	b := r.connect("phone", keyAuth("phone", r.devs["phone"]))
	r.pairTeams(b, "user-1")
	a2 := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]), boundA.Token)
	if len(a2.welcome.Accepted) != 0 || len(a2.welcome.Rejected) != 1 || a2.welcome.Rejected[0].Reason != "superseded" {
		t.Fatalf("an older token took the newer pairing: %+v", a2.welcome)
	}
	r.teams(teamsMsg{id: "m", text: "to the new one", user: "user-1"})
	b.next(relayproto.TypeInbound)
}

func TestAReusedKeyNameDoesNotTakeTheOldKeysTokens(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	a := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	bound := r.pairTeams(a, "user-1")
	var keep []Device
	for _, d := range r.cfg.Devices {
		if d.ID != "laptop" {
			keep = append(keep, d)
		}
	}
	if err := r.s.ReloadDevices(keep); err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := r.s.ReloadDevices(append(keep, Device{ID: "laptop", PublicKey: base64.StdEncoding.EncodeToString(pub)})); err != nil {
		t.Fatal(err)
	}
	r.wipe() // even a relay that has forgotten everything
	n := r.connect("laptop", keyAuth("laptop", priv), bound.Token)
	if len(n.welcome.Accepted) != 0 || len(n.welcome.Rejected) != 1 || n.welcome.Rejected[0].Reason != "not this device's" {
		t.Fatalf("a new key took the old key's token: %+v", n.welcome)
	}
}

func TestAKeyRemovedBetweenTheSignatureAndTheRegistrationIsNotLetIn(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	pub, _ := r.s.deviceKey("laptop")
	c := &devConn{device: "key:laptop", keyID: "laptop", pub: pub, bindings: map[string]*active{}, closed: make(chan struct{}), cancel: func() {}}
	var keep []Device
	for _, d := range r.cfg.Devices {
		if d.ID != "laptop" {
			keep = append(keep, d)
		}
	}
	sl := r.s.hub.admit("1.2.3.4")
	if err := r.s.ReloadDevices(keep); err != nil { // the reload lands after the signature was checked
		t.Fatal(err)
	}
	if r.s.hub.register(c, sl) {
		t.Fatal("a device whose key was revoked was registered")
	}
	// A key that is still paired registers.
	pub2, _ := r.s.deviceKey("phone")
	c2 := &devConn{device: "key:phone", keyID: "phone", pub: pub2, bindings: map[string]*active{}, closed: make(chan struct{}), cancel: func() {}}
	if !r.s.hub.register(c2, sl) {
		t.Fatal("a paired device was refused")
	}
}

func TestAShortClientNonceIsRefused(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for name, n := range map[string]string{
		"15 bytes":   relayproto.EncodeNonce(make([]byte, 15)),
		"not base64": "!!!!!!!!!!!!!!!!!!!!!!!!!!!!",
		"empty":      "",
	} {
		ws, _ := r.rawConn(ctx)
		sendFrame(ctx, t, ws, &relayproto.Frame{Type: relayproto.TypeHello, ClientNonce: n, Audience: testPublicURL})
		_, b, err := ws.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if f, _ := relayproto.Decode(b); f == nil || f.Type != relayproto.TypeError {
			t.Errorf("%s: answered %s", name, b)
		}
	}
	ws, _ := r.rawConn(ctx)
	sendFrame(ctx, t, ws, &relayproto.Frame{Type: relayproto.TypeHello, ClientNonce: relayproto.EncodeNonce(make([]byte, 16)), Audience: testPublicURL})
	_, b, _ := ws.Read(ctx)
	if f, _ := relayproto.Decode(b); f == nil || f.Type != relayproto.TypeProof {
		t.Fatalf("16 bytes were refused: %s", b)
	}
}

// ---- the notice to the person ----

func (r *testRelay) restoreNotices() int {
	n := 0
	for _, c := range r.v.callsTo("/teams/v3/conversations/") {
		if strings.Contains(c.Body, "reconnected") {
			n++
		}
	}
	return n
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestTheRestoreNoticeIsTriedAgainUntilTheMessengerTakesIt(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	bound := r.pairTeams(d, "user-1")
	d.gone()
	r.wipe()
	r.v.mu.Lock()
	r.v.failSend = true
	r.v.mu.Unlock()
	d2 := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]), bound.Token)
	time.Sleep(40 * time.Millisecond) // the first try fails
	r.v.mu.Lock()
	r.v.failSend = false
	r.v.mu.Unlock()
	waitFor(t, "the notice", func() bool { return r.restoreNotices() == 1 })
	if len(d2.welcome.Accepted) != 1 {
		t.Fatal("the restore was refused")
	}
}

func TestAnUndeliverableRestoreNoticeDoesNotRefuseTheRestore(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	bound := r.pairTeams(d, "user-1")
	d.gone()
	r.wipe()
	r.v.mu.Lock()
	r.v.failSend = true
	r.v.mu.Unlock()
	d2 := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]), bound.Token)
	if len(d2.welcome.Accepted) != 1 {
		t.Fatalf("the restore was refused: %+v", d2.welcome)
	}
	waitFor(t, "the log line", func() bool { return strings.Contains(r.logs.String(), "restore notice not delivered") })
}

func TestTheRestoreNoticeWaitsForTheGlobalLimiterInsteadOfDroppingIt(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	bound := r.pairTeams(d, "user-1")
	d.gone()
	r.wipe()
	for i := 0; i < 100; i++ { // a mass restart has used the global budget
		r.s.allow(ratelimit.RelayRestoreNoticeAll, "*", 20, 50)
	}
	r.connect("laptop", keyAuth("laptop", r.devs["laptop"]), bound.Token)
	waitFor(t, "the notice", func() bool { return r.restoreNotices() == 1 })
}

func TestNoNoticeIsSentForABindingThatLeftTheConnection(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	bound := r.pairTeams(d, "user-1")
	d.gone()
	r.wipe()
	r.s.noticeDelays = []time.Duration{300 * time.Millisecond}
	d2 := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]), bound.Token)
	d2.gone()
	time.Sleep(600 * time.Millisecond)
	if r.restoreNotices() != 0 {
		t.Fatal("a notice was sent after the device left")
	}
}
