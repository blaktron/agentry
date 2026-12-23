package messengerrelay

import (
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"
	"time"

	"github.com/blaktron/agentry/pkg/relayproto"
)

func TestGoogleChatPairsPassesAndSends(t *testing.T) {
	for _, project := range []bool{false, true} {
		name := "endpoint url audience"
		if project {
			name = "project number audience"
		}
		t.Run(name, func(t *testing.T) {
			r := newTestRelay(t, relayOpts{chatProject: project})
			d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
			bound := r.pairChat(d)
			if bound.Binding.Kind != relayproto.KindGoogleChat {
				t.Fatalf("%+v", bound)
			}
			resp := r.chat(chatMsg{name: "spaces/AAAA1/messages/m1", text: "hello agent", user: "users/42"})
			if resp.StatusCode != 200 {
				t.Fatalf("status %d", resp.StatusCode)
			}
			if in := d.next(relayproto.TypeInbound); in.Text != "hello agent" {
				t.Fatalf("%+v", in)
			}
			d.send(&relayproto.Frame{Type: relayproto.TypeSend, ID: "s1", Binding: &relayproto.Binding{ID: bound.Binding.ID}, Text: "reply text"})
			d.next(relayproto.TypeAck)
			calls := r.v.callsTo("/g/v1/spaces/AAAA1/messages")
			if len(calls) != 1 || calls[0].Auth != "Bearer g-access-token" || !strings.Contains(calls[0].Body, "reply text") {
				t.Fatalf("chat api call: %+v", calls)
			}
			// The token request carried a signed assertion for the service account.
			tok := r.v.callsTo("/g/token")
			if len(tok) != 1 || tok[0].Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" || strings.Count(tok[0].Form.Get("assertion"), ".") != 2 {
				t.Fatalf("token request: %+v", tok)
			}
		})
	}
}

func TestGoogleChatRefusesABadCall(t *testing.T) {
	for _, project := range []bool{false, true} {
		r := newTestRelay(t, relayOpts{chatProject: project})
		body := r.chatBody(chatMsg{name: "spaces/AAAA1/messages/x", text: "hi", user: "users/1"})
		other, _ := rsa.GenerateKey(rand.Reader, 2048)
		cases := map[string]string{
			"no token":       "",
			"garbage":        "x.y.z",
			"wrong key":      signJWT(t, other, r.v.gKID, claimsFor(r)),
			"wrong audience": r.chatToken(map[string]any{"aud": "https://other.example/endpoint"}),
			"wrong issuer":   r.chatToken(map[string]any{"iss": "https://evil.example"}),
			"expired":        r.chatToken(map[string]any{"exp": time.Now().Add(-time.Hour).Unix()}),
			"no expiry":      r.chatToken(map[string]any{"exp": nil}),
			"alg none":       unsigned(map[string]any{"iss": "https://accounts.google.com", "aud": testChatURL}),
			"unknown key id": signJWT(t, r.v.gKey, "other-kid", claimsFor(r)),
		}
		if !project {
			cases["other email"] = r.chatToken(map[string]any{"email": "someone@example.com"})
			cases["email unverified"] = r.chatToken(map[string]any{"email_verified": false})
			cases["no email"] = r.chatToken(map[string]any{"email": nil})
		} else {
			cases["id token issuer"] = r.chatToken(map[string]any{"iss": "https://accounts.google.com"})
		}
		for name, tok := range cases {
			h := map[string]string{"Content-Type": "application/json"}
			if tok != "" {
				h["Authorization"] = "Bearer " + tok
			}
			if resp := r.post("/googlechat/events", h, body); resp.StatusCode != 401 {
				t.Errorf("project=%v %s: status %d, want 401", project, name, resp.StatusCode)
			}
		}
	}
}

func claimsFor(r *testRelay) map[string]any {
	if r.cfg.GoogleChat.AudienceType == "project" {
		return map[string]any{"iss": chatServiceAccount, "aud": testProject, "exp": time.Now().Add(time.Hour).Unix()}
	}
	return map[string]any{"iss": "https://accounts.google.com", "aud": testChatURL, "email": chatServiceAccount, "email_verified": true, "exp": time.Now().Add(time.Hour).Unix()}
}

func TestGoogleChatNotRunningAndUnpaired(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	r.pairChat(d)
	// A stranger gets nothing: no pairing reply, no hint the bot exists here.
	resp := r.chat(chatMsg{name: "spaces/AAAA1/messages/s1", text: "let me in", user: "users/999"})
	if body := readBody(t, resp); strings.TrimSpace(body) != "{}" {
		t.Fatalf("a stranger was answered: %s", body)
	}
	// The device leaves: the paired person is told the agent is not running.
	d.cancel()
	_ = d.ws.CloseNow()
	deadline := time.Now().Add(3 * time.Second)
	for {
		resp = r.chat(chatMsg{name: "spaces/AAAA1/messages/n" + time.Now().Format("150405.000000"), text: "anyone?", user: "users/42"})
		body := readBody(t, resp)
		if strings.Contains(body, "not running") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the paired person was never told the agent is not running (last: %s)", body)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestGoogleChatIgnoresRoomsAndReplays(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	r.pairChat(d)
	r.chat(chatMsg{name: "spaces/AAAA1/messages/room", text: "in a room", user: "users/42", spaceType: "ROOM"})
	if f := d.maybe(relayproto.TypeInbound, 300*time.Millisecond); f != nil {
		t.Fatal("a room message was delivered")
	}
	for i := 0; i < 3; i++ {
		r.chat(chatMsg{name: "spaces/AAAA1/messages/dup", text: "once", user: "users/42"})
	}
	d.next(relayproto.TypeInbound)
	if f := d.maybe(relayproto.TypeInbound, 300*time.Millisecond); f != nil {
		t.Fatal("a replayed event was delivered twice")
	}
}

func TestGoogleChatKeysAreRefetchedForANewKey(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	r.chat(chatMsg{name: "spaces/AAAA1/messages/a", text: "hi", user: "users/1"})
	if r.v.fetches("g-certs") != 1 {
		t.Fatalf("fetches: %d", r.v.fetches("g-certs"))
	}
	// A key the set does not hold forces one refetch, which still fails.
	tok := signJWT(t, r.v.gKey, "rotated", claimsFor(r))
	resp := r.post("/googlechat/events", map[string]string{"Authorization": "Bearer " + tok, "Content-Type": "application/json"}, []byte("{}"))
	if resp.StatusCode != 401 || r.v.fetches("g-certs") != 2 {
		t.Fatalf("status %d, fetches %d", resp.StatusCode, r.v.fetches("g-certs"))
	}
}
