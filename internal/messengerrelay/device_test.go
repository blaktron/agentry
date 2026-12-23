package messengerrelay

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/blaktron/agentry/pkg/relayproto"
	"github.com/coder/websocket"
)

func TestDeviceAuthenticatesWithItsKeyAndTheRelayProvesItself(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	if d.welcome.DeviceID != "key:laptop" {
		t.Fatalf("device id %q", d.welcome.DeviceID)
	}
	// A device paired with another relay's key refuses this relay.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if relayproto.VerifyWelcome(otherPub, d.welcome.RelaySignature, "n", "c", testPublicURL, d.welcome.DeviceID) {
		t.Fatal("a stranger's key accepted the relay's proof")
	}
}

func TestDeviceAuthenticatesWithAnAccount(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	acct := func(tok string) authFn {
		return func(string, string) *relayproto.Auth {
			return &relayproto.Auth{Method: relayproto.AuthAccount, Token: tok}
		}
	}
	d := r.connect("a", acct("acct-token-A"))
	if !strings.HasPrefix(d.welcome.DeviceID, "acct:11111111-aaaa") {
		t.Fatalf("device id %q", d.welcome.DeviceID)
	}
	if _, err := r.tryConnect("x", acct("wrong-token")); err == nil {
		t.Fatal("a wrong account token signed in")
	}
	if _, err := r.tryConnect("x", acct("")); err == nil {
		t.Fatal("an empty account token signed in")
	}
	// Remembered for a moment: no second call to the account service.
	before := len(r.v.callsTo("/acct/user"))
	r.connect("a2", acct("acct-token-A"))
	if got := len(r.v.callsTo("/acct/user")); got != before {
		t.Fatalf("the account service was asked again (%d calls)", got-before)
	}
}

func TestAccountSignInCanBeLeftOff(t *testing.T) {
	r := newTestRelay(t, relayOpts{noAccounts: true})
	_, err := r.tryConnect("a", func(string, string) *relayproto.Auth {
		return &relayproto.Auth{Method: relayproto.AuthAccount, Token: "acct-token-A"}
	})
	if err == nil {
		t.Fatal("account sign-in worked on a relay that has it off")
	}
}

func TestDeviceAuthRefusals(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	cases := map[string]authFn{
		"unknown key id":       keyAuth("nobody", r.devs["laptop"]),
		"wrong private key":    keyAuth("laptop", otherPriv),
		"another device's key": keyAuth("laptop", r.devs["phone"]),
		"no method":            func(string, string) *relayproto.Auth { return &relayproto.Auth{} },
		"garbage signature": func(string, string) *relayproto.Auth {
			return &relayproto.Auth{Method: relayproto.AuthKey, KeyID: "laptop", Signature: "AAAA"}
		},
	}
	for name, a := range cases {
		if _, err := r.tryConnect("x", a); err == nil {
			t.Errorf("%s signed in", name)
		}
	}
	// Signed for a different relay address.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, ch := r.rawConn(ctx)
	cn := "cn"
	sendFrame(ctx, t, ws, &relayproto.Frame{Type: relayproto.TypeHello, ClientNonce: cn, Audience: "https://other-relay.example",
		Auth: &relayproto.Auth{Method: relayproto.AuthKey, KeyID: "laptop", Signature: relayproto.SignHello(r.devs["laptop"], ch.Nonce, cn, "https://other-relay.example")}})
	if _, _, err := ws.Read(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ws.Read(ctx); err == nil {
		t.Fatal("a hello made for another relay was taken")
	}
}

func TestAHelloCannotBeReplayedOnAnotherConnection(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// A legitimate hello, captured from one connection.
	ws1, ch1 := r.rawConn(ctx)
	cn := "captured-client-nonce"
	hello := &relayproto.Frame{Type: relayproto.TypeHello, ClientNonce: cn, Audience: testPublicURL,
		Auth: &relayproto.Auth{Method: relayproto.AuthKey, KeyID: "laptop", Signature: relayproto.SignHello(r.devs["laptop"], ch1.Nonce, cn, testPublicURL)}}
	_ = ws1.CloseNow()
	// Played on a new connection, whose challenge differs.
	ws2, _ := r.rawConn(ctx)
	sendFrame(ctx, t, ws2, hello)
	_, b, err := ws2.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := relayproto.Decode(b)
	if f == nil || f.Type != relayproto.TypeError || f.Code != relayproto.CodeUnauthorized {
		t.Fatalf("the replayed hello was answered %s", b)
	}
}

func TestSlowToSayHelloIsDropped(t *testing.T) {
	r := newTestRelay(t, relayOpts{limits: func(l *Limits) { l.HelloTimeout = 200 * time.Millisecond }})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _ := r.rawConn(ctx)
	start := time.Now()
	for {
		if _, _, err := ws.Read(ctx); err != nil {
			break
		}
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("the idle connection was kept")
	}
}

func TestBadFramesCloseTheConnection(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	for name, raw := range map[string][]byte{
		"not json":         []byte("hello"),
		"unknown field":    []byte(`{"v":1,"type":"send","surprise":1}`),
		"wrong version":    []byte(`{"v":2,"type":"send"}`),
		"two objects":      []byte(`{"v":1,"type":"ack"}{"v":1,"type":"ack"}`),
		"server-only type": []byte(`{"v":1,"type":"inbound"}`),
	} {
		d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if err := d.ws.Write(ctx, websocket.MessageText, raw); err != nil {
			t.Fatal(err)
		}
		cancel()
		if f := d.maybe("never", 2*time.Second); f != nil {
			t.Fatalf("%s: unexpected frame", name)
		}
		if _, open := <-d.frames; open {
			t.Errorf("%s: the connection stayed open", name)
		}
	}
}

func TestOversizeFramesCloseTheConnection(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = d.ws.Write(ctx, websocket.MessageText, []byte(`{"v":1,"type":"send","text":"`+strings.Repeat("x", relayproto.MaxFrameBytes)+`"}`))
	if _, open := <-d.frames; open {
		t.Fatal("an oversize frame was accepted")
	}
}

func TestBinaryFramesAreRefused(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = d.ws.Write(ctx, websocket.MessageBinary, []byte{1, 2, 3})
	if _, open := <-d.frames; open {
		t.Fatal("a binary frame was accepted")
	}
}

func TestADeviceReceivesOnlyItsOwnMessages(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	a := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	b := r.connect("phone", keyAuth("phone", r.devs["phone"]))
	bindA := r.pairTeams(a, "user-A", "AAAA-1111")
	bindB := r.pairTeams(b, "user-B", "BBBB-2222")
	r.teams(teamsMsg{id: "ma", text: "for A", user: "user-A"})
	r.teams(teamsMsg{id: "mb", text: "for B", user: "user-B"})
	if in := a.next(relayproto.TypeInbound); in.Text != "for A" {
		t.Fatalf("A got %q", in.Text)
	}
	if in := b.next(relayproto.TypeInbound); in.Text != "for B" {
		t.Fatalf("B got %q", in.Text)
	}
	if f := a.maybe(relayproto.TypeInbound, 300*time.Millisecond); f != nil {
		t.Fatalf("A also got %+v", f)
	}
	if f := b.maybe(relayproto.TypeInbound, 300*time.Millisecond); f != nil {
		t.Fatalf("B also got %+v", f)
	}
	// B cannot write through A's binding.
	b.send(&relayproto.Frame{Type: relayproto.TypeSend, ID: "x", Binding: &relayproto.Binding{ID: bindA.Binding.ID}, Text: "as A"})
	if f := b.next(relayproto.TypeError); f.Code != relayproto.CodeNoBinding {
		t.Fatalf("%+v", f)
	}
	// B cannot present A's binding token on a new connection.
	b2 := r.connect("phone", keyAuth("phone", r.devs["phone"]), bindA.Token, bindB.Token)
	if len(b2.welcome.Rejected) != 1 || b2.welcome.Rejected[0].Index != 0 || len(b2.welcome.Accepted) != 1 || b2.welcome.Accepted[0].ID != bindB.Binding.ID {
		t.Fatalf("welcome: %+v", b2.welcome)
	}
	if n := len(r.v.callsTo("/teams/v3/conversations/")); n != 2 { // the two pairing confirmations
		t.Fatalf("B's attempt reached Teams: %d calls", n)
	}
}

func TestBindingTokensSurviveAReconnectAndCannotBeForged(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	bound := r.pairTeams(d, "user-1", "ABCD-EFGH")
	d.cancel()
	_ = d.ws.CloseNow()
	time.Sleep(100 * time.Millisecond)

	forged := bound.Token[:len(bound.Token)-3] + "AAA"
	parts := strings.Split(bound.Token, ".")
	swapped := parts[0] + "." + parts[1] + "x." + parts[2]
	unknownKid := "k9." + parts[1] + "." + parts[2]
	d2 := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]), bound.Token, forged, swapped, unknownKid, "nonsense")
	if len(d2.welcome.Accepted) != 1 || len(d2.welcome.Rejected) != 4 {
		t.Fatalf("welcome: %+v", d2.welcome)
	}
	r.teams(teamsMsg{id: "after", text: "still me", user: "user-1"})
	if in := d2.next(relayproto.TypeInbound); in.Text != "still me" {
		t.Fatal("not delivered after reconnect")
	}
}

func TestPairingCodeRules(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	// At most three offers open.
	for i, c := range []string{"CODE-0001", "CODE-0002", "CODE-0003"} {
		d.offer(relayproto.KindTeams, c)
		_ = i
	}
	d.send(&relayproto.Frame{Type: relayproto.TypePairOffer, ID: "o4", Kind: relayproto.KindTeams, Agent: "a", CodeSHA256: relayproto.CodeDigest("CODE-0004"), TTLSeconds: 60})
	if f := d.next(relayproto.TypeError); f.Code != relayproto.CodeTooMany {
		t.Fatalf("%+v", f)
	}
	// A code is for the kind it was offered for.
	r.chat(chatMsg{name: "spaces/AAAA1/messages/wrongkind", text: "CODE-0001", user: "users/1"})
	if f := d.maybe(relayproto.TypeBound, 300*time.Millisecond); f != nil {
		t.Fatal("a code offered for Teams paired a Chat user")
	}
	// A code works once.
	r.teams(teamsMsg{id: "p1", text: "code-0001", user: "first"})
	d.next(relayproto.TypeBound)
	r.teams(teamsMsg{id: "p2", text: "CODE-0001", user: "second"})
	if f := d.maybe(relayproto.TypeBound, 300*time.Millisecond); f != nil {
		t.Fatal("a code paired two people")
	}
	// A cancelled offer is gone.
	d.send(&relayproto.Frame{Type: relayproto.TypePairCancel, ID: "offer-CODE-0002"})
	d.next(relayproto.TypeAck)
	r.teams(teamsMsg{id: "p3", text: "CODE-0002", user: "third"})
	if f := d.maybe(relayproto.TypeBound, 300*time.Millisecond); f != nil {
		t.Fatal("a cancelled offer paired")
	}
	if n := len(r.v.callsTo("/teams/v3/")); n != 1 { // only the one confirmation; strangers get no reply
		t.Fatalf("%d replies went to Teams", n)
	}
}

func TestPairingOffersExpire(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	d.offer(relayproto.KindTeams, "SOON-GONE")
	clock := time.Now().Add(11 * time.Minute)
	r.s.now = func() time.Time { return clock }
	r.teams(teamsMsg{id: "late", text: "SOON-GONE", user: "u", ts: clock})
	if f := d.maybe(relayproto.TypeBound, 300*time.Millisecond); f != nil {
		t.Fatal("an expired offer paired")
	}
}

func TestPairingGuessesAreLimited(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	d.offer(relayproto.KindTeams, "REAL-CODE")
	for i := 0; i < 8; i++ {
		r.teams(teamsMsg{id: "g" + string(rune('a'+i)), text: "GUESS-00" + string(rune('A'+i)), user: "guesser"})
	}
	// The sixth attempt on, even the right code is ignored for that sender.
	r.teams(teamsMsg{id: "right", text: "REAL-CODE", user: "guesser"})
	if f := d.maybe(relayproto.TypeBound, 300*time.Millisecond); f != nil {
		t.Fatal("a sender past the guess limit paired")
	}
}

func TestANewPairingSupersedesTheOldDevice(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	a := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	b := r.connect("phone", keyAuth("phone", r.devs["phone"]))
	r.pairTeams(a, "user-1", "AAAA-1111")
	r.pairTeams(b, "user-1", "BBBB-2222")
	if f := a.next(relayproto.TypeUnbound); f.Reason != "superseded" {
		t.Fatalf("%+v", f)
	}
	r.teams(teamsMsg{id: "m", text: "to the new one", user: "user-1"})
	b.next(relayproto.TypeInbound)
	if f := a.maybe(relayproto.TypeInbound, 300*time.Millisecond); f != nil {
		t.Fatal("the old device still received")
	}
}

func TestUnbindStopsDelivery(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	bound := r.pairTeams(d, "user-1", "ABCD-EFGH")
	d.send(&relayproto.Frame{Type: relayproto.TypeUnbind, ID: "u", Binding: &relayproto.Binding{ID: bound.Binding.ID}})
	d.next(relayproto.TypeAck)
	r.teams(teamsMsg{id: "m", text: "anyone?", user: "user-1"})
	if f := d.maybe(relayproto.TypeInbound, 300*time.Millisecond); f != nil {
		t.Fatal("delivered after unbind")
	}
}

func TestSendRateIsLimited(t *testing.T) {
	r := newTestRelay(t, relayOpts{limits: func(l *Limits) { l.SendPerMinute = 3; l.SendPerHour = 100 }})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	bound := r.pairTeams(d, "user-1", "ABCD-EFGH")
	limited := 0
	for i := 0; i < 8; i++ {
		d.send(&relayproto.Frame{Type: relayproto.TypeSend, ID: string(rune('a' + i)), Binding: &relayproto.Binding{ID: bound.Binding.ID}, Text: "x"})
	}
	for i := 0; i < 8; i++ {
		select {
		case f := <-d.frames:
			if f.Type == relayproto.TypeError && f.Code == relayproto.CodeRate && f.RetryAfterSeconds > 0 {
				limited++
			}
		case <-time.After(3 * time.Second):
			t.Fatal("missing answer")
		}
	}
	if limited != 5 {
		t.Fatalf("%d sends were limited, want 5", limited)
	}
}

func TestSendValidationAndVendorFailure(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	bound := r.pairTeams(d, "user-1", "ABCD-EFGH")
	send := func(id, text string) *relayproto.Frame {
		d.send(&relayproto.Frame{Type: relayproto.TypeSend, ID: id, Binding: &relayproto.Binding{ID: bound.Binding.ID}, Text: text})
		select {
		case f := <-d.frames:
			return f
		case <-time.After(3 * time.Second):
			t.Fatal("no answer")
			return nil
		}
	}
	if f := send("e", ""); f.Code != relayproto.CodeBadFrame {
		t.Fatalf("%+v", f)
	}
	r2 := newTestRelay(t, relayOpts{})
	d2 := r2.connect("laptop", keyAuth("laptop", r2.devs["laptop"]))
	b2 := r2.pairTeams(d2, "user-1", "ABCD-EFGH")
	r2.v.mu.Lock()
	r2.v.failSend = true
	r2.v.mu.Unlock()
	d2.send(&relayproto.Frame{Type: relayproto.TypeSend, ID: "f", Binding: &relayproto.Binding{ID: b2.Binding.ID}, Text: "hi"})
	f := d2.next(relayproto.TypeError)
	if f.Code != relayproto.CodeSendFailed || strings.Contains(f.Message, "secret") || f.Message != "" {
		t.Fatalf("the vendor's failure leaked into the answer: %+v", f)
	}
	if strings.Contains(r2.logs.String(), "secret internal detail") {
		t.Fatal("the vendor's failure text reached the logs")
	}
}

func TestConnectionLimits(t *testing.T) {
	r := newTestRelay(t, relayOpts{limits: func(l *Limits) { l.MaxConnsPerIP = 2 }})
	r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, resp, err := websocket.Dial(ctx, r.wsURL(), nil)
	if err == nil || resp == nil || resp.StatusCode != 503 {
		t.Fatalf("a third connection from one address was taken (err %v)", err)
	}
}

func TestOneDeviceMayHoldFewConnections(t *testing.T) {
	r := newTestRelay(t, relayOpts{limits: func(l *Limits) { l.MaxConnsPerIP = 50 }})
	for i := 0; i < maxConnsPerDevice; i++ {
		r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	}
	if _, err := r.tryConnect("laptop", keyAuth("laptop", r.devs["laptop"])); err == nil {
		t.Fatal("a fifth connection of one device was taken")
	}
}

func TestInboundQueueIsBoundedAndTheSenderIsTold(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	c := &devConn{device: "key:x", out: make(chan []byte, 2), closed: make(chan struct{}), bindings: map[string]*active{}}
	b := &bindingData{ID: "b1", Kind: relayproto.KindTeams, App: "a", External: "u", Device: "key:x"}
	var replies []string
	for i := 0; i < 5; i++ {
		replies = append(replies, r.s.hub.deliver(c, b, &inbound{Text: "m"}))
	}
	if len(c.out) != 2 || replies[0] != "" || replies[1] != "" || replies[2] != textBusy {
		t.Fatalf("queue %d, replies %q", len(c.out), replies)
	}
}

func TestInboundRateIsLimitedPerBinding(t *testing.T) {
	r := newTestRelay(t, relayOpts{limits: func(l *Limits) { l.InboundPerMinute = 3; l.QueuePerDevice = 100 }})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	r.pairTeams(d, "user-1", "ABCD-EFGH")
	for i := 0; i < 8; i++ {
		r.teams(teamsMsg{id: "rate" + string(rune('a'+i)), text: "m", user: "user-1"})
	}
	n := 0
	for d.maybe(relayproto.TypeInbound, 300*time.Millisecond) != nil {
		n++
	}
	if n != 3 {
		t.Fatalf("%d messages delivered, want 3", n)
	}
}
