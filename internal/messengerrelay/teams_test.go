package messengerrelay

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/blaktron/agentry/pkg/relayproto"
)

func TestTeamsPairsAndPassesAMessage(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	bound := r.pairTeams(d, "user-1", "ABCD-EFGH")
	if bound.Binding.Kind != relayproto.KindTeams || bound.Token == "" || bound.Binding.Agent != "assistant" {
		t.Fatalf("bound frame: %+v", bound)
	}
	// The sender is told the pairing worked, through the connector.
	if got := r.v.callsTo("/teams/v3/conversations/"); len(got) != 1 || !strings.Contains(got[0].Body, "Paired") || got[0].Auth != "Bearer ms-access-token" {
		t.Fatalf("pairing confirmation: %+v", got)
	}
	if resp := r.teams(teamsMsg{id: "m1", text: "what is on tomorrow?", user: "user-1"}); resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	in := d.next(relayproto.TypeInbound)
	if in.Text != "what is on tomorrow?" || in.Binding.ID != bound.Binding.ID {
		t.Fatalf("inbound: %+v", in)
	}
	// The agent answers through the binding.
	d.send(&relayproto.Frame{Type: relayproto.TypeSend, ID: "s1", Binding: &relayproto.Binding{ID: bound.Binding.ID}, Text: "Nothing at all."})
	if ack := d.next(relayproto.TypeAck); ack.Ref != "s1" {
		t.Fatalf("ack: %+v", ack)
	}
	calls := r.v.callsTo("/teams/v3/conversations/")
	last := calls[len(calls)-1]
	if !strings.Contains(last.Path, "a:1conversation/activities") || !strings.Contains(last.Body, "Nothing at all.") {
		t.Fatalf("the reply went to %s: %s", last.Path, last.Body)
	}
	// The token request used the app's credentials.
	tok := r.v.callsTo("/ms/token")
	if len(tok) != 1 || tok[0].Form.Get("client_id") != testAppID || tok[0].Form.Get("scope") != "https://api.botframework.com/.default" {
		t.Fatalf("token request: %+v", tok)
	}
}

func TestTeamsRefusesABadCall(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	body := r.teamsBody(teamsMsg{id: "x1", text: "hi", user: "u"})
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	hdr := func(tok string) map[string]string {
		h := map[string]string{"Content-Type": "application/json"}
		if tok != "" {
			h["Authorization"] = "Bearer " + tok
		}
		return h
	}
	cases := []struct {
		name string
		hdr  map[string]string
		want int
	}{
		{"missing token", hdr(""), 401},
		{"not a bearer", map[string]string{"Authorization": "Basic abc", "Content-Type": "application/json"}, 401},
		{"garbage token", hdr("a.b.c"), 401},
		{"wrong signing key", hdr(signJWT(t, otherKey, r.v.msKID, map[string]any{"iss": teamsIssuer, "aud": testAppID, "exp": time.Now().Add(time.Hour).Unix(), "serviceurl": r.v.srv.URL + "/teams/"})), 401},
		{"unknown key id", hdr(signJWT(t, r.v.msKey, "nope", map[string]any{"iss": teamsIssuer, "aud": testAppID, "exp": time.Now().Add(time.Hour).Unix(), "serviceurl": r.v.srv.URL + "/teams/"})), 401},
		{"wrong issuer", hdr(r.teamsToken(map[string]any{"iss": "https://evil.example"})), 401},
		{"wrong audience", hdr(r.teamsToken(map[string]any{"aud": "someone-elses-bot"})), 401},
		{"expired", hdr(r.teamsToken(map[string]any{"exp": time.Now().Add(-time.Hour).Unix()})), 401},
		{"not yet valid", hdr(r.teamsToken(map[string]any{"nbf": time.Now().Add(time.Hour).Unix()})), 401},
		{"no expiry", hdr(r.teamsToken(map[string]any{"exp": nil})), 401},
		{"serviceUrl claim differs", hdr(r.teamsToken(map[string]any{"serviceurl": "https://elsewhere.example/"})), 401},
		{"no serviceUrl claim", hdr(r.teamsToken(map[string]any{"serviceurl": nil})), 401},
		{"alg none", hdr(unsigned(map[string]any{"iss": teamsIssuer, "aud": testAppID, "exp": time.Now().Add(time.Hour).Unix()})), 401},
		{"HS256", hdr(hs256(r)), 401},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp := r.post("/teams/messages", c.hdr, body)
			if resp.StatusCode != c.want {
				t.Fatalf("status %d, want %d", resp.StatusCode, c.want)
			}
		})
	}
	if n := len(r.v.callsTo("/teams/v3/")); n != 0 {
		t.Fatalf("a refused call caused %d calls out", n)
	}
}

func unsigned(claims map[string]any) string {
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"ms-key-1"}`))
	p, _ := json.Marshal(claims)
	return h + "." + base64.RawURLEncoding.EncodeToString(p) + "."
}

func hs256(r *testRelay) string {
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","kid":"` + r.v.msKID + `"}`))
	p, _ := json.Marshal(map[string]any{"iss": teamsIssuer, "aud": testAppID, "exp": time.Now().Add(time.Hour).Unix()})
	return h + "." + base64.RawURLEncoding.EncodeToString(p) + "." + base64.RawURLEncoding.EncodeToString([]byte("sig"))
}

func TestTeamsActivityMustBeTheTokensOwn(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	// A valid token for the real serviceUrl, an activity naming another one.
	body := strings.Replace(string(r.teamsBody(teamsMsg{id: "x", text: "hi", user: "u"})), r.v.srv.URL+"/teams/", "https://attacker.example/", 1)
	resp := r.post("/teams/messages", map[string]string{"Authorization": "Bearer " + r.teamsToken(nil), "Content-Type": "application/json"}, []byte(body))
	if resp.StatusCode != 401 {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestTeamsNeedsTheChannelEndorsement(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	r.v.mu.Lock()
	r.v.msEndorse = []string{"webchat"}
	r.v.mu.Unlock()
	if resp := r.teams(teamsMsg{id: "e1", text: "hi", user: "u"}); resp.StatusCode != 403 {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestTeamsReplayIsDeliveredOnce(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	r.pairTeams(d, "user-1", "ABCD-EFGH")
	msg := teamsMsg{id: "same-id", text: "once", user: "user-1"}
	for i := 0; i < 3; i++ {
		r.teams(msg)
	}
	d.next(relayproto.TypeInbound)
	if f := d.maybe(relayproto.TypeInbound, 300*time.Millisecond); f != nil {
		t.Fatalf("the replayed call was delivered again: %+v", f)
	}
}

func TestTeamsStaleActivityIsDropped(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	r.pairTeams(d, "user-1", "ABCD-EFGH")
	r.teams(teamsMsg{id: "old", text: "old news", user: "user-1", ts: time.Now().Add(-time.Hour)})
	if f := d.maybe(relayproto.TypeInbound, 300*time.Millisecond); f != nil {
		t.Fatalf("a stale activity was delivered")
	}
}

func TestTeamsIgnoresWhatIsNotADirectMessage(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	r.pairTeams(d, "user-1", "ABCD-EFGH")
	body := strings.Replace(string(r.teamsBody(teamsMsg{id: "g1", text: "in a group", user: "user-1"})), `"personal"`, `"groupChat"`, 1)
	r.post("/teams/messages", map[string]string{"Authorization": "Bearer " + r.teamsToken(nil), "Content-Type": "application/json"}, []byte(body))
	if f := d.maybe(relayproto.TypeInbound, 300*time.Millisecond); f != nil {
		t.Fatal("a group message was delivered")
	}
}

func TestTeamsSingleTenantServesItsTenantOnly(t *testing.T) {
	r := newTestRelay(t, relayOpts{tenant: "tenant-1"})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	r.pairTeams(d, "user-1", "ABCD-EFGH")
	r.teams(teamsMsg{id: "t-other", text: "from another tenant", user: "user-1", tenant: "tenant-2"})
	if f := d.maybe(relayproto.TypeInbound, 300*time.Millisecond); f != nil {
		t.Fatal("another tenant's message was delivered")
	}
}

func TestTeamsRejectsLargeBodiesAndWrongTypes(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	big := make([]byte, int(r.cfg.Limits.BodyBytes)+1)
	if resp := r.post("/teams/messages", map[string]string{"Authorization": "Bearer " + r.teamsToken(nil), "Content-Type": "application/json"}, big); resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("big body: %d", resp.StatusCode)
	}
	if resp := r.post("/teams/messages", map[string]string{"Authorization": "Bearer " + r.teamsToken(nil), "Content-Type": "text/plain"}, []byte("{}")); resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("content type: %d", resp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, r.ts.URL+"/teams/messages", nil)
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET: %d", resp.StatusCode)
	}
}

func TestTeamsKeysFollowARotation(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	if resp := r.teams(teamsMsg{id: "r1", text: "hi", user: "u"}); resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	before := r.v.fetches("bf-keys")
	// Microsoft publishes a second key and signs with it.
	newKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	r.v.mu.Lock()
	r.v.extraMS["ms-key-2"] = newKey
	r.v.mu.Unlock()
	tok := signJWT(t, newKey, "ms-key-2", map[string]any{"iss": teamsIssuer, "aud": testAppID, "exp": time.Now().Add(time.Hour).Unix(), "serviceurl": r.v.srv.URL + "/teams/"})
	resp := r.post("/teams/messages", map[string]string{"Authorization": "Bearer " + tok, "Content-Type": "application/json"}, r.teamsBody(teamsMsg{id: "r2", text: "hi", user: "u"}))
	if resp.StatusCode != 200 {
		t.Fatalf("a token under a rotated-in key was refused: %d", resp.StatusCode)
	}
	if r.v.fetches("bf-keys") != before+1 {
		t.Fatalf("key document fetched %d times, want one more than %d", r.v.fetches("bf-keys"), before)
	}
}

func TestTeamsUnknownKeysDoNotHammerTheVendor(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	r.s.teams.keys.minRefetch = time.Hour
	r.teams(teamsMsg{id: "k0", text: "hi", user: "u"})
	before := r.v.fetches("bf-keys")
	for i := 0; i < 5; i++ {
		tok := signJWT(t, r.v.msKey, "made-up", map[string]any{"iss": teamsIssuer, "aud": testAppID, "exp": time.Now().Add(time.Hour).Unix()})
		r.post("/teams/messages", map[string]string{"Authorization": "Bearer " + tok, "Content-Type": "application/json"}, []byte("{}"))
	}
	if got := r.v.fetches("bf-keys"); got != before {
		t.Fatalf("unknown key ids caused %d fetches", got-before)
	}
}

func TestTeamsKeyFetchIsBoundedByTheCallsDeadline(t *testing.T) {
	r := newTestRelay(t, relayOpts{limits: func(l *Limits) { l.WebhookTimeout = 150 * time.Millisecond }})
	r.v.mu.Lock()
	r.v.hangKeys = true
	r.v.mu.Unlock()
	start := time.Now()
	resp := r.teams(teamsMsg{id: "h1", text: "hi", user: "u"})
	if resp.StatusCode != 401 || time.Since(start) > 2*time.Second {
		t.Fatalf("status %d after %v", resp.StatusCode, time.Since(start))
	}
}

func TestTeamsReplyNeverGoesToAPrivateAddress(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	r.cfg.Teams.AllowedServiceHosts = nil
	r.s.teams.hosts = map[string]bool{}
	// The service URL passes the token check (the token names it), but it is
	// loopback and not on the allowed list, so nothing is posted to it.
	if err := r.s.teams.post(t.Context(), r.v.srv.URL+"/teams/", "a:1", "hello"); err == nil {
		t.Fatal("a reply was posted to a loopback service URL")
	}
	if n := len(r.v.callsTo("/teams/v3/")); n != 0 {
		t.Fatalf("%d calls reached the private address", n)
	}
	for _, u := range []string{"http://smba.trafficmanager.net/", "https://user:pw@smba.trafficmanager.net/", "ftp://x/", "https://smba.trafficmanager.net/?x=1"} {
		if err := r.s.teams.post(t.Context(), u, "a:1", "hello"); err == nil {
			t.Fatalf("service URL %q was accepted", u)
		}
	}
}
