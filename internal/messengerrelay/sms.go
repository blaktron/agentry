package messengerrelay

import (
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // Twilio's request signature is an HMAC-SHA1; the key is the account's auth token
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/blaktron/agentry/internal/ratelimit"
	"github.com/blaktron/agentry/pkg/relayproto"
)

// SMS, through Twilio. Twilio signs each webhook call: X-Twilio-Signature is
// the base64 of an HMAC-SHA1, keyed with the account's auth token, over the
// full URL Twilio called followed by each POST parameter's name and value,
// the parameters sorted by name. The relay recomputes it over its public
// URL, also with and without the default port, as Twilio's own helper
// libraries do, and compares in constant time.

const (
	smsPath     = "/sms/twilio"
	smsMaxRunes = 1600
	e164Pattern = `^\+[1-9][0-9]{6,14}$`
	sidPattern  = `^AC[0-9a-fA-F]{32}$`
)

var (
	e164 = regexp.MustCompile(e164Pattern)
	sid  = regexp.MustCompile(sidPattern)
)

// twilioAcct is a Twilio account the relay verifies calls for.
type twilioAcct struct {
	sid    string
	token  string
	number string
	device string   // the device identity that registered it; "" for the operator's
	conn   *devConn // the registering connection; nil for the operator's
}

type smsApp struct {
	s   *Server
	cfg *SMSConfig

	mu   sync.Mutex
	byNo map[string]*twilioAcct
}

func newSMS(s *Server, cfg *SMSConfig) *smsApp {
	return &smsApp{s: s, cfg: cfg, byNo: map[string]*twilioAcct{}}
}

func (a *smsApp) load() error {
	for _, ac := range a.cfg.Accounts {
		tok, err := readSecret(ac.AuthTokenFile)
		if err != nil {
			return err
		}
		if !sid.MatchString(ac.AccountSID) || !e164.MatchString(ac.Number) {
			return failed("an sms account needs a Twilio account SID and an E.164 number")
		}
		a.byNo[ac.Number] = &twilioAcct{sid: ac.AccountSID, token: string(tok), number: ac.Number}
	}
	return nil
}

func (a *smsApp) account(number string) *twilioAcct {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.byNo[number]
}

// dropConn forgets the accounts a closing connection registered.
func (a *smsApp) dropConn(c *devConn) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for n, ac := range a.byNo {
		if ac.conn == c {
			delete(a.byNo, n)
		}
	}
}

// signatureURLs are the URLs a call may have been signed over.
func (a *smsApp) signatureURLs(rawQuery string) []string {
	base := strings.TrimRight(a.s.cfg.PublicURL, "/") + smsPath
	if rawQuery != "" {
		base += "?" + rawQuery
	}
	u, err := url.Parse(base)
	if err != nil {
		return []string{base}
	}
	out := []string{base}
	def := map[string]string{"https": "443", "http": "80"}[u.Scheme]
	if u.Port() == "" {
		v := *u
		v.Host = u.Hostname() + ":" + def
		out = append(out, v.String())
	} else if u.Port() == def {
		v := *u
		v.Host = u.Hostname()
		out = append(out, v.String())
	}
	return out
}

// twilioSignature is the signature of a call: HMAC-SHA1 over the URL and
// the sorted parameters' names and values, base64.
func twilioSignature(token, fullURL string, params url.Values) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(fullURL)
	for _, k := range keys {
		vs := append([]string(nil), params[k]...)
		sort.Strings(vs)
		for _, v := range vs {
			b.WriteString(k)
			b.WriteString(v)
		}
	}
	m := hmac.New(sha1.New, []byte(token)) //nolint:gosec // as above
	m.Write([]byte(b.String()))
	return base64.StdEncoding.EncodeToString(m.Sum(nil))
}

type twiml struct {
	XMLName xml.Name `xml:"Response"`
	Message string   `xml:"Message,omitempty"`
}

func (a *smsApp) handle(w http.ResponseWriter, r *http.Request, body []byte) {
	s := a.s
	refuse := func(code int, reason string) {
		s.event("sms call refused", "reason", reason)
		http.Error(w, http.StatusText(code), code)
	}
	if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/x-www-form-urlencoded") {
		refuse(http.StatusUnsupportedMediaType, "content type")
		return
	}
	params, err := url.ParseQuery(string(body))
	if err != nil {
		refuse(http.StatusBadRequest, "form")
		return
	}
	sig := r.Header.Get("X-Twilio-Signature")
	acct := a.account(params.Get("To"))
	if sig == "" || acct == nil {
		// An unknown number and a missing signature look the same to the caller.
		refuse(http.StatusForbidden, "signature")
		return
	}
	ok := false
	for _, u := range a.signatureURLs(r.URL.RawQuery) {
		if subtle.ConstantTimeCompare([]byte(sig), []byte(twilioSignature(acct.token, u, params))) == 1 {
			ok = true
		}
	}
	if !ok || params.Get("AccountSid") != acct.sid {
		refuse(http.StatusForbidden, "signature")
		return
	}

	reply := func(text string) {
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		out, _ := xml.Marshal(twiml{Message: text})
		_, _ = w.Write([]byte(xml.Header))
		_, _ = w.Write(out)
	}
	msgSid := params.Get("MessageSid")
	from := params.Get("From")
	text := strings.TrimSpace(params.Get("Body"))
	if msgSid == "" || !e164.MatchString(from) || text == "" || utf8.RuneCountInString(text) > relayproto.MaxTextRunes {
		reply("")
		return
	}
	if !s.seen.firstSeen("sms\x00" + msgSid) {
		s.event("sms call dropped", "reason", "replay")
		reply("")
		return
	}
	in := &inbound{Kind: relayproto.KindSMS, App: acct.number, External: from, Display: from, Conv: from, Text: text}
	reply(s.hub.dispatch(r.Context(), in))
}

func (a *smsApp) send(ctx context.Context, b *bindingData, text string) error {
	if utf8.RuneCountInString(text) > smsMaxRunes {
		return errTooLong
	}
	acct := a.account(b.App)
	if acct == nil || (acct.device != "" && acct.device != b.Device) {
		return failed("no account")
	}
	form := url.Values{"From": {acct.number}, "To": {b.External}, "Body": {text}}
	u := strings.TrimRight(a.cfg.APIURL, "/") + "/Accounts/" + acct.sid + "/Messages.json"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(form.Encode()))
	if err != nil {
		return failed("request")
	}
	req.SetBasicAuth(acct.sid, acct.token)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := a.s.vendor.Do(req)
	if err != nil {
		return failed("unreachable")
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode/100 != 2 {
		return failed(statusClass(resp.StatusCode))
	}
	return nil
}

// handleSMSAccount registers a device's own Twilio account: the relay asks
// Twilio whether the account owns the number, with the token the device
// sent, so a device cannot claim a number it does not own. The token stays
// in memory for the connection's life.
func (s *Server) handleSMSAccount(ctx context.Context, c *devConn, f *relayproto.Frame) {
	if s.cfg.SMS == nil || !s.cfg.SMS.AllowDeviceAccounts {
		s.answer(c, f, relayproto.CodeNotConfigured)
		return
	}
	a := f.SMS
	if f.ID == "" || a == nil || !sid.MatchString(a.AccountSID) || !e164.MatchString(a.Number) || a.AuthToken == "" || len(a.AuthToken) > 128 {
		s.answer(c, f, relayproto.CodeBadFrame)
		return
	}
	if !s.allow(ratelimit.RelaySMSRegistration, c.device, relayRate(6), 3) {
		s.answer(c, f, relayproto.CodeRate)
		return
	}
	s.sms.mu.Lock()
	cur := s.sms.byNo[a.Number]
	s.sms.mu.Unlock()
	if cur != nil && (cur.device == "" || cur.device != c.device) {
		s.answer(c, f, relayproto.CodeUnauthorized)
		return
	}
	if !s.sms.ownsNumber(ctx, a) {
		s.answer(c, f, relayproto.CodeUnauthorized)
		return
	}
	s.sms.mu.Lock()
	s.sms.byNo[a.Number] = &twilioAcct{sid: a.AccountSID, token: a.AuthToken, number: a.Number, device: c.device, conn: c}
	s.sms.mu.Unlock()
	s.event("sms account registered")
	s.answer(c, f, "")
}

// ownsNumber asks Twilio whether the account holds the number.
func (a *smsApp) ownsNumber(ctx context.Context, acct *relayproto.SMSAccount) bool {
	u := strings.TrimRight(a.cfg.APIURL, "/") + "/Accounts/" + acct.AccountSID + "/IncomingPhoneNumbers.json?PhoneNumber=" + url.QueryEscape(acct.Number)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return false
	}
	req.SetBasicAuth(acct.AccountSID, acct.AuthToken)
	resp, err := a.s.vendor.Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var out struct {
		Numbers []struct {
			PhoneNumber string `json:"phone_number"`
		} `json:"incoming_phone_numbers"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<18)).Decode(&out) != nil {
		return false
	}
	for _, n := range out.Numbers {
		if n.PhoneNumber == acct.Number {
			return true
		}
	}
	return false
}
