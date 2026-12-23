package messengerrelay

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/blaktron/agentry/pkg/relayproto"
)

func TestTwilioSignatureMatchesTheDocumentedAlgorithm(t *testing.T) {
	// Twilio's own worked example for its request validator.
	params := url.Values{"CallSid": {"CA1234567890ABCDE"}, "Caller": {"+14158675310"}, "Digits": {"1234"}, "From": {"+14158675310"}, "To": {"+18005551212"}}
	got := twilioSignature("12345", "https://mycompany.com/myapp.php?foo=1&bar=2", params)
	if got != "GvWf1cFY/Q7PnoempGyD5oXAezc=" {
		t.Fatalf("signature %q does not match the reference vector", got)
	}
}

func TestSMSPairsPassesAndSends(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	bound := r.pairSMS(d)
	resp := r.smsCall(smsParams("SM100", "hello by text"), testAuthToken, "")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if in := d.next(relayproto.TypeInbound); in.Text != "hello by text" || in.Binding.ID != bound.Binding.ID {
		t.Fatalf("%+v", in)
	}
	d.send(&relayproto.Frame{Type: relayproto.TypeSend, ID: "s1", Binding: &relayproto.Binding{ID: bound.Binding.ID}, Text: "reply by text"})
	d.next(relayproto.TypeAck)
	calls := r.v.callsTo("/tw/Accounts/" + testSID + "/Messages.json")
	if len(calls) != 1 || calls[0].Form.Get("To") != "+15551230000" || calls[0].Form.Get("From") != testNumber || calls[0].Form.Get("Body") != "reply by text" {
		t.Fatalf("twilio call: %+v", calls)
	}
	if calls[0].Auth == "" || !strings.HasPrefix(calls[0].Auth, "Basic ") {
		t.Fatalf("auth %q", calls[0].Auth)
	}
}

func TestSMSRefusesABadSignature(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	p := smsParams("SM200", "hi")
	cases := map[string]func() int{
		"signed with another token": func() int { return r.smsCall(p, "not-the-token", "").StatusCode },
		"signed for another url":    func() int { return r.smsCall(p, testAuthToken, "https://evil.example/sms/twilio").StatusCode },
		"signed for http":           func() int { return r.smsCall(p, testAuthToken, "http://relay.test/sms/twilio").StatusCode },
		"no signature": func() int {
			return r.post(smsPath, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, []byte(p.Encode())).StatusCode
		},
		"parameter changed after signing": func() int {
			q := smsParams("SM201", "hi")
			sig := twilioSignature(testAuthToken, testPublicURL+smsPath, q)
			q.Set("Body", "something else")
			return r.post(smsPath, map[string]string{"X-Twilio-Signature": sig, "Content-Type": "application/x-www-form-urlencoded"}, []byte(q.Encode())).StatusCode
		},
		"unknown number": func() int {
			q := smsParams("SM202", "hi")
			q.Set("To", "+15559998888")
			return r.smsCall(q, testAuthToken, "").StatusCode
		},
		"account sid differs": func() int {
			q := smsParams("SM203", "hi")
			q.Set("AccountSid", "AC"+strings.Repeat("0", 32))
			return r.smsCall(q, testAuthToken, "").StatusCode
		},
		"json body": func() int {
			return r.post(smsPath, map[string]string{"X-Twilio-Signature": "x", "Content-Type": "application/json"}, []byte("{}")).StatusCode
		},
	}
	for name, f := range cases {
		if got := f(); got != 403 && got != 415 {
			t.Errorf("%s: status %d", name, got)
		}
	}
}

func TestSMSAcceptsTheDefaultPortForm(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	r.pairSMS(d)
	resp := r.smsCall(smsParams("SM300", "with a port"), testAuthToken, "https://relay.test:443/sms/twilio")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if in := d.next(relayproto.TypeInbound); in.Text != "with a port" {
		t.Fatal("not delivered")
	}
}

func TestSMSReplayAndNotRunning(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	r.pairSMS(d)
	for i := 0; i < 3; i++ {
		r.smsCall(smsParams("SM400", "once"), testAuthToken, "")
	}
	d.next(relayproto.TypeInbound)
	if f := d.maybe(relayproto.TypeInbound, 300*time.Millisecond); f != nil {
		t.Fatal("a replayed call was delivered twice")
	}
	d.cancel()
	_ = d.ws.CloseNow()
	deadline := time.Now().Add(3 * time.Second)
	for i := 0; ; i++ {
		resp := r.smsCall(smsParams("SM5"+string(rune('0'+i%10))+time.Now().Format("050405.000"), "ping"), testAuthToken, "")
		body := readBody(t, resp)
		if strings.Contains(body, "<Message>Your agent is not running") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no not-running answer: %s", body)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestSMSDeviceRegistersItsOwnAccountOnlyIfItOwnsTheNumber(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	reg := func(id, number string) *relayproto.Frame {
		d.send(&relayproto.Frame{Type: relayproto.TypeSMSAccount, ID: id, SMS: &relayproto.SMSAccount{AccountSID: testDevSID, AuthToken: "device-twilio-token", Number: number}})
		select {
		case f := <-d.frames:
			return f
		case <-time.After(3 * time.Second):
			t.Fatal("no answer")
			return nil
		}
	}
	if f := reg("a", "+15556660000"); f.Type != relayproto.TypeError || f.Code != relayproto.CodeUnauthorized {
		t.Fatalf("a number the account does not own was registered: %+v", f)
	}
	if f := reg("b", "+15557770000"); f.Type != relayproto.TypeAck {
		t.Fatalf("an owned number was refused: %+v", f)
	}
	// The registered account verifies calls signed with the device's token.
	p := url.Values{"MessageSid": {"SM900"}, "AccountSid": {testDevSID}, "From": {"+15551230000"}, "To": {"+15557770000"}, "Body": {"hi"}}
	if resp := r.smsCall(p, "device-twilio-token", ""); resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	// Another device cannot take the number over.
	d2 := r.connect("phone", keyAuth("phone", r.devs["phone"]))
	d2.send(&relayproto.Frame{Type: relayproto.TypeSMSAccount, ID: "c", SMS: &relayproto.SMSAccount{AccountSID: testDevSID, AuthToken: "other-token", Number: "+15557770000"}})
	if f := d2.next(relayproto.TypeError); f.Code != relayproto.CodeUnauthorized {
		t.Fatalf("%+v", f)
	}
	// The operator's own number cannot be taken over either.
	d2.send(&relayproto.Frame{Type: relayproto.TypeSMSAccount, ID: "d", SMS: &relayproto.SMSAccount{AccountSID: testSID, AuthToken: "x", Number: testNumber}})
	if f := d2.next(relayproto.TypeError); f.Code != relayproto.CodeUnauthorized {
		t.Fatalf("%+v", f)
	}
}

func TestSMSDeviceAccountsCanBeSwitchedOff(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	r.cfg.SMS.AllowDeviceAccounts = false
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	d.send(&relayproto.Frame{Type: relayproto.TypeSMSAccount, ID: "a", SMS: &relayproto.SMSAccount{AccountSID: testSID, AuthToken: "x", Number: "+15557770000"}})
	if f := d.next(relayproto.TypeError); f.Code != relayproto.CodeNotConfigured {
		t.Fatalf("%+v", f)
	}
}
