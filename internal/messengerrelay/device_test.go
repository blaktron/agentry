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
}

func TestDeviceSendsNoCredentialUntilTheRelayHasProvedItself(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, ch := r.rawConn(ctx)
	cn := goodNonce("proof")
	sendFrame(ctx, t, ws, &relayproto.Frame{Type: relayproto.TypeHello, ClientNonce: cn, Audience: testPublicURL})
	_, b, err := ws.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p, err := relayproto.Decode(b)
	if err != nil || p.Type != relayproto.TypeProof {
		t.Fatalf("the relay answered %s", b)
	}
	// The proof is the relay's, for this connection and this address.
	if !relayproto.VerifyProof(r.relayK, p.RelaySignature, ch.Nonce, cn, testPublicURL) {
		t.Fatal("the proof does not verify against the relay's key")
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if relayproto.VerifyProof(otherPub, p.RelaySignature, ch.Nonce, cn, testPublicURL) {
		t.Fatal("a stranger's key accepted the relay's proof")
	}
	if relayproto.VerifyProof(r.relayK, p.RelaySignature, ch.Nonce, "another-nonce", testPublicURL) {
		t.Fatal("the proof can be replayed against another client nonce")
	}
}

func TestACredentialBeforeTheProofClosesTheConnection(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, ch := r.rawConn(ctx)
	cn := goodNonce("cn")
	// A hello that carries a credential is refused: the relay has not proved itself.
	sendFrame(ctx, t, ws, &relayproto.Frame{Type: relayproto.TypeHello, ClientNonce: cn, Audience: testPublicURL,
		Auth: &relayproto.Auth{Method: relayproto.AuthKey, KeyID: "laptop", Signature: relayproto.SignHello(r.devs["laptop"], ch.Nonce, cn, testPublicURL)}})
	_, b, err := ws.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if f, _ := relayproto.Decode(b); f == nil || f.Type != relayproto.TypeError {
		t.Fatalf("a hello with a credential was answered %s", b)
	}
	// An auth frame with no hello first is refused as well.
	ws2, ch2 := r.rawConn(ctx)
	sendFrame(ctx, t, ws2, &relayproto.Frame{Type: relayproto.TypeAuth,
		Auth: &relayproto.Auth{Method: relayproto.AuthKey, KeyID: "laptop", Signature: relayproto.SignHello(r.devs["laptop"], ch2.Nonce, cn, testPublicURL)}})
	_, b, err = ws2.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if f, _ := relayproto.Decode(b); f == nil || f.Type != relayproto.TypeError {
		t.Fatalf("an auth frame before the hello was answered %s", b)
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
	cn := goodNonce("cn")
	_ = ch
	sendFrame(ctx, t, ws, &relayproto.Frame{Type: relayproto.TypeHello, ClientNonce: cn, Audience: "https://other-relay.example"})
	_, b, err := ws.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if f, _ := relayproto.Decode(b); f == nil || f.Type != relayproto.TypeError {
		t.Fatalf("a hello made for another relay was answered %s", b)
	}
}

func TestAnAuthCannotBeReplayedOnAnotherConnection(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// A legitimate hello and auth, captured from one connection.
	ws1, ch1 := r.rawConn(ctx)
	cn := goodNonce("captured")
	hello := &relayproto.Frame{Type: relayproto.TypeHello, ClientNonce: cn, Audience: testPublicURL}
	auth := &relayproto.Frame{Type: relayproto.TypeAuth,
		Auth: &relayproto.Auth{Method: relayproto.AuthKey, KeyID: "laptop", Signature: relayproto.SignHello(r.devs["laptop"], ch1.Nonce, cn, testPublicURL)}}
	_ = ws1.CloseNow()
	// Played on a new connection, whose challenge differs.
	ws2, _ := r.rawConn(ctx)
	sendFrame(ctx, t, ws2, hello)
	if _, _, err := ws2.Read(ctx); err != nil { // the proof
		t.Fatal(err)
	}
	sendFrame(ctx, t, ws2, auth)
	_, b, err := ws2.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := relayproto.Decode(b)
	if f == nil || f.Type != relayproto.TypeError || f.Code != relayproto.CodeUnauthorized {
		t.Fatalf("the replayed auth was answered %s", b)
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
	bindA := r.pairTeams(a, "user-A")
	bindB := r.pairTeams(b, "user-B")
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
	bound := r.pairTeams(d, "user-1")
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
	codes := []string{d.offer(relayproto.KindTeams), d.offer(relayproto.KindTeams), d.offer(relayproto.KindTeams)}
	d.send(&relayproto.Frame{Type: relayproto.TypePairOffer, ID: "o4", Kind: relayproto.KindTeams, Agent: "a", TTLSeconds: 60})
	if f := d.next(relayproto.TypeError); f.Code != relayproto.CodeTooMany {
		t.Fatalf("%+v", f)
	}
	// A code is for the kind it was offered for.
	r.chat(chatMsg{name: "spaces/AAAA1/messages/wrongkind", text: codes[0], user: "users/1"})
	if f := d.maybe(relayproto.TypeBound, 300*time.Millisecond); f != nil {
		t.Fatal("a code offered for Teams paired a Chat user")
	}
	// A code works once, however the person types it.
	r.teams(teamsMsg{id: "p1", text: strings.ToLower(strings.ReplaceAll(codes[0], "-", " ")), user: "first"})
	d.next(relayproto.TypeBound)
	r.teams(teamsMsg{id: "p2", text: codes[0], user: "second"})
	if f := d.maybe(relayproto.TypeBound, 300*time.Millisecond); f != nil {
		t.Fatal("a code paired two people")
	}
	// A cancelled offer is gone.
	d.send(&relayproto.Frame{Type: relayproto.TypePairCancel, ID: "offer-cancelled"})
	d.next(relayproto.TypeAck)
	id := "to-cancel"
	d.send(&relayproto.Frame{Type: relayproto.TypePairOffer, ID: id, Kind: relayproto.KindTeams, Agent: "a", TTLSeconds: 60})
	f := d.next(relayproto.TypeAck)
	d.send(&relayproto.Frame{Type: relayproto.TypePairCancel, ID: id})
	d.next(relayproto.TypeAck)
	r.teams(teamsMsg{id: "p3", text: f.PairCode, user: "third"})
	if g := d.maybe(relayproto.TypeBound, 300*time.Millisecond); g != nil {
		t.Fatal("a cancelled offer paired")
	}
	if n := len(r.v.callsTo("/teams/v3/")); n != 1 { // only the one confirmation; strangers get no reply
		t.Fatalf("%d replies went to Teams", n)
	}
}

func TestThePairingCodeIsMadeByTheRelayWithEnoughEntropy(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	a := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	b := r.connect("phone", keyAuth("phone", r.devs["phone"]))
	seen := map[string]bool{}
	for i := 0; i < 6; i++ {
		d := a
		if i%2 == 1 {
			d = b
		}
		// Each cancel frees the device's place, and the pace limit allows a burst of six.
		id := "o" + string(rune('a'+i))
		d.send(&relayproto.Frame{Type: relayproto.TypePairOffer, ID: id, Kind: relayproto.KindTeams, Agent: "a", TTLSeconds: 60})
		f := d.next(relayproto.TypeAck)
		code := relayproto.NormalizeCode(f.PairCode)
		if len(code) != relayproto.CodeLen || strings.Trim(code, relayproto.CodeAlphabet) != "" || relayproto.FormatCode(code) != f.PairCode {
			t.Fatalf("not a code of the alphabet and length: %q", f.PairCode)
		}
		if seen[code] {
			t.Fatalf("code %q was made twice", code)
		}
		seen[code] = true
		if f.ExpiresUnix < time.Now().Unix() {
			t.Fatalf("the offer's end is in the past: %d", f.ExpiresUnix)
		}
		d.send(&relayproto.Frame{Type: relayproto.TypePairCancel, ID: id})
		d.next(relayproto.TypeAck)
	}
	// The old frame that carried a digest is no part of the protocol.
	if _, err := relayproto.Decode([]byte(`{"v":1,"type":"pair_offer","id":"x","kind":"teams","agent":"a","ttl_seconds":60,"code_sha256":"AAAA"}`)); err == nil {
		t.Fatal("a device can still choose the code")
	}
}

func TestOneDevicesOffersTellAnotherNothing(t *testing.T) {
	// Whatever a device sends, the answer is the same shape: there is nothing
	// of another device's open offer to probe for.
	r := newTestRelay(t, relayOpts{})
	a := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	b := r.connect("phone", keyAuth("phone", r.devs["phone"]))
	a.offer(relayproto.KindTeams)
	for i := 0; i < 3; i++ {
		b.send(&relayproto.Frame{Type: relayproto.TypePairOffer, ID: "p" + string(rune('a'+i)), Kind: relayproto.KindTeams, Agent: "a", TTLSeconds: 60})
		if f := b.next(relayproto.TypeAck); f.PairCode == "" {
			t.Fatalf("%+v", f)
		}
	}
}

func TestPairingOffersArePaced(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	limited := 0
	for i := 0; i < 40; i++ {
		d.send(&relayproto.Frame{Type: relayproto.TypePairOffer, ID: "o" + string(rune('A'+i%26)) + string(rune('a'+i/26)), Kind: relayproto.KindTeams, Agent: "a", TTLSeconds: 60})
		select {
		case f := <-d.frames:
			if f.Code == relayproto.CodeRate {
				limited++
				if f.RetryAfterSeconds == 0 {
					t.Fatal("a rate-limited offer says nothing of when to retry")
				}
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no answer")
		}
	}
	if limited < 30 {
		t.Fatalf("only %d of 40 offers in a burst were limited", limited)
	}
}

func TestOnePendingSendersGuessesDoNotLockPairingForOthers(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	code := d.offer(relayproto.KindTeams)
	// Many different senders guess; no limit shared by all senders closes pairing.
	for i := 0; i < 60; i++ {
		r.teams(teamsMsg{id: "g" + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + string(rune('A'+i/26)), text: "GUESSGUESS" + string(rune('A'+i%26)), user: "guesser-" + string(rune('A'+i))})
	}
	r.teams(teamsMsg{id: "real", text: code, user: "the-person"})
	d.next(relayproto.TypeBound)
}

func TestPairingOffersExpire(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	code := d.offer(relayproto.KindTeams)
	clock := time.Now().Add(11 * time.Minute)
	r.s.now = func() time.Time { return clock }
	r.teams(teamsMsg{id: "late", text: code, user: "u", ts: clock})
	if f := d.maybe(relayproto.TypeBound, 300*time.Millisecond); f != nil {
		t.Fatal("an expired offer paired")
	}
}

func TestPairingGuessesAreLimited(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	code := d.offer(relayproto.KindTeams)
	for i := 0; i < 8; i++ {
		r.teams(teamsMsg{id: "g" + string(rune('a'+i)), text: "GUESSAAAA" + string(rune('A'+i)) + "B", user: "guesser"})
	}
	// Past the limit, even the right code is ignored for that sender.
	r.teams(teamsMsg{id: "right", text: code, user: "guesser"})
	if f := d.maybe(relayproto.TypeBound, 300*time.Millisecond); f != nil {
		t.Fatal("a sender past the guess limit paired")
	}
}

func TestANewPairingSupersedesTheOldDevice(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	a := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	b := r.connect("phone", keyAuth("phone", r.devs["phone"]))
	r.pairTeams(a, "user-1")
	r.pairTeams(b, "user-1")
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
	bound := r.pairTeams(d, "user-1")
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
	bound := r.pairTeams(d, "user-1")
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
	bound := r.pairTeams(d, "user-1")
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
	b2 := r2.pairTeams(d2, "user-1")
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
	r.pairTeams(d, "user-1")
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
