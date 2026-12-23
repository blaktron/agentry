package messengerrelay

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"

	"github.com/blaktron/agentry/pkg/relayproto"
)

// Nothing a person wrote, no credential and no vendor text reaches a log
// line, on the paths a message takes and on the paths that fail.
func TestLogsCarryNoMessageTextOrCredential(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	acct := func(string, string) *relayproto.Auth {
		return &relayproto.Auth{Method: relayproto.AuthAccount, Token: "acct-token-A"}
	}
	a := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	b := r.connect("acct", acct)
	_, _ = r.tryConnect("x", func(string, string) *relayproto.Auth {
		return &relayproto.Auth{Method: relayproto.AuthAccount, Token: "wrong-account-token-ZZ"}
	})

	const inText = "MSG-TEXT-SECRET-7731"
	const outText = "REPLY-SECRET-5512"
	teamsBound := r.pairTeams(a, "user-1")
	chatBound := r.pairChat(a)
	smsBound := r.pairSMS(b)

	teamsTok := r.teamsToken(nil)
	r.post("/teams/messages", map[string]string{"Authorization": "Bearer " + teamsTok, "Content-Type": "application/json"}, r.teamsBody(teamsMsg{id: "L1", text: inText, user: "user-1"}))
	r.post("/teams/messages", map[string]string{"Authorization": "Bearer " + teamsTok + "tampered", "Content-Type": "application/json"}, r.teamsBody(teamsMsg{id: "L2", text: inText, user: "user-1"}))
	r.chat(chatMsg{name: "spaces/AAAA1/messages/L3", text: inText, user: "users/42"})
	r.smsCall(smsParams("SML4", inText), testAuthToken, "")
	r.smsCall(smsParams("SML5", inText), "wrong-twilio-token-QQ", "")
	r.teams(teamsMsg{id: "L6", text: inText + " from a stranger", user: "stranger"})
	for _, f := range []struct {
		d *testDevice
		b string
	}{{a, teamsBound.Binding.ID}, {a, chatBound.Binding.ID}, {b, smsBound.Binding.ID}} {
		f.d.send(&relayproto.Frame{Type: relayproto.TypeSend, ID: "s-" + f.b, Binding: &relayproto.Binding{ID: f.b}, Text: outText})
		f.d.next(relayproto.TypeAck)
	}
	r.v.mu.Lock()
	r.v.failSend = true
	r.v.mu.Unlock()
	a.send(&relayproto.Frame{Type: relayproto.TypeSend, ID: "fail", Binding: &relayproto.Binding{ID: teamsBound.Binding.ID}, Text: outText})
	a.next(relayproto.TypeError)
	b.send(&relayproto.Frame{Type: relayproto.TypeSMSAccount, ID: "reg", SMS: &relayproto.SMSAccount{AccountSID: testDevSID, AuthToken: "device-twilio-token-LL", Number: "+15557770000"}})
	b.next(relayproto.TypeAck)

	logs := r.logs.String()
	if !strings.Contains(logs, "inbound passed") || !strings.Contains(logs, "send passed") {
		t.Fatalf("the log has none of the expected events:\n%s", logs)
	}
	priv := base64.StdEncoding.EncodeToString(r.devs["laptop"])
	forbidden := []string{
		inText, outText, "from a stranger", "Pat", // message text and a person's name
		testPassword, testAuthToken, "wrong-twilio-token-QQ", "device-twilio-token-LL", // app and Twilio credentials
		"acct-token-A", "wrong-account-token-ZZ", // account tokens
		teamsTok, teamsBound.Token, chatBound.Token, smsBound.Token, // vendor and binding tokens
		"ms-access-token", "g-access-token", // vendors' access tokens
		priv,                                                                         // a device's private key
		"+15551230000", "user-1", "users/42", "stranger", "a:1conversation", "AAAA1", // who the people are
		"secret internal detail", // vendor error text
		url.QueryEscape(inText),
	}
	forbidden = append(forbidden, r.codes...) // the pairing codes the relay made
	if len(r.codes) < 6 {
		t.Fatal("the test made no pairing codes")
	}
	for _, f := range forbidden {
		if strings.Contains(logs, f) {
			t.Errorf("the log carries %q", f)
		}
	}
	// A key id is a name the operator chose; the log holds a hash, not the name.
	if strings.Contains(logs, "key:laptop") {
		t.Error("the log carries a device identity in the clear")
	}
}
