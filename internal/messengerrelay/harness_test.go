package messengerrelay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blaktron/agentry/internal/logx"
	"github.com/blaktron/agentry/pkg/relayproto"
	"github.com/coder/websocket"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

var (
	testSID    = "AC" + strings.Repeat("0123456789abcdef", 2)
	testDevSID = "AC" + strings.Repeat("1", 32)
)

const (
	testPublicURL = "https://relay.test"
	testAppID     = "11111111-2222-3333-4444-555555555555"
	testProject   = "1234567890"
	testChatURL   = "https://relay.test/googlechat/events"
	testNumber    = "+15550001111"
	testAuthToken = "twilio-auth-token-SECRET"
	testPassword  = "bot-app-password-SECRET"
)

// call records one request a fake vendor received.
type call struct {
	Method, Path, Auth, Body string
	Form                     url.Values
}

// vendors is the fake Microsoft, Google, Twilio and account service, on one
// TLS server.
type vendors struct {
	t   *testing.T
	srv *httptest.Server

	mu         sync.Mutex
	msKey      *rsa.PrivateKey
	msKID      string
	msEndorse  []string
	extraMS    map[string]*rsa.PrivateKey // kids added later, for a rotation
	gKey       *rsa.PrivateKey
	gKID       string
	gCert      []byte
	saKey      *rsa.PrivateKey
	calls      []call
	keyFetches map[string]int
	failSend   bool
	hangKeys   bool
	acctDown   bool
	accounts   map[string]string // access token -> account id
	owned      map[string]bool   // twilio numbers an account owns
}

func newVendors(t *testing.T) *vendors {
	t.Helper()
	v := &vendors{t: t, msKID: "ms-key-1", gKID: "g-key-1", msEndorse: []string{"msteams"}, extraMS: map[string]*rsa.PrivateKey{},
		keyFetches: map[string]int{}, accounts: map[string]string{"acct-token-A": "11111111-aaaa-bbbb-cccc-000000000001", "acct-token-B": "11111111-aaaa-bbbb-cccc-000000000002"},
		owned: map[string]bool{"+15557770000": true}}
	var err error
	if v.msKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	if v.gKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	if v.saKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "chat"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &v.gKey.PublicKey, v.gKey)
	if err != nil {
		t.Fatal(err)
	}
	v.gCert = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	v.srv = httptest.NewTLSServer(http.HandlerFunc(v.serve))
	t.Cleanup(v.srv.Close)
	return v
}

func (v *vendors) record(r *http.Request, body []byte) {
	c := call{Method: r.Method, Path: r.URL.Path, Auth: r.Header.Get("Authorization"), Body: string(body)}
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		c.Form, _ = url.ParseQuery(string(body))
	}
	v.mu.Lock()
	v.calls = append(v.calls, c)
	v.mu.Unlock()
}

func (v *vendors) callsTo(prefix string) []call {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []call
	for _, c := range v.calls {
		if strings.HasPrefix(c.Path, prefix) {
			out = append(out, c)
		}
	}
	return out
}

func (v *vendors) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	v.record(r, body)
	v.mu.Lock()
	defer v.mu.Unlock()
	base := v.srv.URL
	switch {
	case r.URL.Path == "/bf/openid":
		v.keyFetches["bf-openid"]++
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": teamsIssuer, "jwks_uri": base + "/bf/keys"})
	case r.URL.Path == "/bf/keys":
		v.keyFetches["bf-keys"]++
		if v.hangKeys {
			v.mu.Unlock()
			time.Sleep(3 * time.Second)
			v.mu.Lock()
		}
		keys := []map[string]any{v.jwk(&v.msKey.PublicKey, v.msKID, v.msEndorse)}
		for kid, k := range v.extraMS {
			keys = append(keys, v.jwk(&k.PublicKey, kid, v.msEndorse))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	case r.URL.Path == "/ms/token":
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "ms-access-token", "expires_in": 3600})
	case strings.HasPrefix(r.URL.Path, "/teams/v3/conversations/"):
		if v.failSend {
			http.Error(w, "vendor says: secret internal detail", 500)
			return
		}
		w.WriteHeader(201)
	case r.URL.Path == "/g/certs":
		v.keyFetches["g-certs"]++
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{v.jwk(&v.gKey.PublicKey, v.gKID, nil)}})
	case r.URL.Path == "/g/x509":
		v.keyFetches["g-x509"]++
		_ = json.NewEncoder(w).Encode(map[string]string{v.gKID: string(v.gCert)})
	case r.URL.Path == "/g/token":
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "g-access-token", "expires_in": 3600})
	case strings.HasPrefix(r.URL.Path, "/g/v1/spaces/"):
		if v.failSend {
			http.Error(w, "vendor says: secret internal detail", 500)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"name": "x"})
	case strings.HasSuffix(r.URL.Path, "/Messages.json"):
		if v.failSend {
			http.Error(w, "vendor says: secret internal detail", 500)
			return
		}
		w.WriteHeader(201)
	case strings.HasSuffix(r.URL.Path, "/IncomingPhoneNumbers.json"):
		num := r.URL.Query().Get("PhoneNumber")
		out := map[string]any{"incoming_phone_numbers": []any{}}
		if v.owned[num] {
			out["incoming_phone_numbers"] = []any{map[string]string{"phone_number": num}}
		}
		_ = json.NewEncoder(w).Encode(out)
	case r.URL.Path == "/acct/user":
		if v.acctDown {
			http.Error(w, "down", 500)
			return
		}
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		id, ok := v.accounts[tok]
		if !ok {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id": id})
	default:
		http.NotFound(w, r)
	}
}

func (v *vendors) jwk(pub *rsa.PublicKey, kid string, endorse []string) map[string]any {
	j := jose.JSONWebKey{Key: pub, KeyID: kid, Algorithm: "RS256", Use: "sig"}
	raw, _ := j.MarshalJSON()
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	if endorse != nil {
		m["endorsements"] = endorse
	}
	return m
}

func (v *vendors) fetches(k string) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.keyFetches[k]
}

func signJWT(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid)
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	s, err := jwt.Signed(sig).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// relayOpts vary the relay a test builds.
type relayOpts struct {
	chatProject bool
	noAccounts  bool
	limits      func(*Limits)
	tenant      string
	serviceHost []string
}

// testRelay is a relay under test with its fake vendors and its logs.
type testRelay struct {
	t      *testing.T
	s      *Server
	ts     *httptest.Server
	v      *vendors
	cfg    *Config
	logs   *syncBuf
	codes  []string
	skew   atomic.Int64 // nanoseconds the relay's clock is ahead
	relayK ed25519.PublicKey
	devs   map[string]ed25519.PrivateKey
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// testConfig is the relay's configuration against the fake vendors, with the
// files it names written under dir.
func testConfig(t *testing.T, v *vendors, dir string, o relayOpts) (*Config, ed25519.PrivateKey, map[string]ed25519.PrivateKey) {
	t.Helper()
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: v.srv.Certificate().Raw})
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	idKey := ed25519.NewKeyFromSeed(seed)
	devs := map[string]ed25519.PrivateKey{}
	var devCfg []Device
	for _, id := range []string{"laptop", "phone"} {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		devs[id] = priv
		devCfg = append(devCfg, Device{ID: id, PublicKey: base64.StdEncoding.EncodeToString(pub)})
	}
	bk := make([]byte, 32)
	_, _ = rand.Read(bk)
	sa, _ := json.Marshal(map[string]string{"client_email": "chat-app@project.iam.gserviceaccount.com", "private_key_id": "sa-1",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: mustPKCS8(t, v.saKey)}))})

	cfg := &Config{
		Listen: "127.0.0.1:0", PublicURL: testPublicURL,
		IdentityKeyFile: writeFile(t, dir, "identity", base64.StdEncoding.EncodeToString(seed)),
		BindingKeys:     []SecretFile{{ID: "k1", File: writeFile(t, dir, "bk1", base64.StdEncoding.EncodeToString(bk))}},
		Devices:         devCfg,
		VendorCAFile:    writeFile(t, dir, "ca.pem", string(caPEM)),
		Teams: &TeamsConfig{AppID: testAppID, AppPasswordFile: writeFile(t, dir, "tpw", testPassword), TenantID: o.tenant,
			AllowedServiceHosts: []string{strings.TrimPrefix(v.srv.URL, "https://")}, ServiceHosts: o.serviceHost,
			OpenIDMetadataURL: v.srv.URL + "/bf/openid", TokenURL: v.srv.URL + "/ms/token"},
		GoogleChat: &GoogleChatConfig{AudienceType: "url", Audience: testChatURL, ServiceAccountFile: writeFile(t, dir, "sa.json", string(sa)),
			KeysURL: v.srv.URL + "/g/certs", TokenURL: v.srv.URL + "/g/token", ChatAPIURL: v.srv.URL + "/g/v1"},
		SMS: &SMSConfig{Accounts: []TwilioAccount{{AccountSID: testSID, AuthTokenFile: writeFile(t, dir, "twtok", testAuthToken), Number: testNumber}},
			AllowDeviceAccounts: true, APIURL: v.srv.URL + "/tw"},
	}
	if o.chatProject {
		cfg.GoogleChat.AudienceType, cfg.GoogleChat.Audience, cfg.GoogleChat.KeysURL = "project", testProject, v.srv.URL+"/g/x509"
	}
	if !o.noAccounts {
		cfg.Accounts.URL = v.srv.URL + "/acct"
	}
	cfg.defaults()
	if o.limits != nil {
		o.limits(&cfg.Limits)
	}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	return cfg, idKey, devs
}

func newTestRelay(t *testing.T, o relayOpts) *testRelay {
	t.Helper()
	v := newVendors(t)
	cfg, idKey, devs := testConfig(t, v, t.TempDir(), o)
	logs := &syncBuf{}
	s, err := New(cfg, logx.New(logx.Options{Level: "debug", W: logs}))
	if err != nil {
		t.Fatal(err)
	}
	tr := &testRelay{}
	s.now = func() time.Time { return time.Now().Add(time.Duration(tr.skew.Load())) }
	s.noticeDelays = []time.Duration{20 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond}
	s.teams.keys.minRefetch = 0
	s.chat.keys.minRefetch = 0
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(func() { _ = s.rl.Close() })
	tr.t, tr.s, tr.ts, tr.v, tr.cfg, tr.logs, tr.relayK, tr.devs = t, s, ts, v, cfg, logs, idKey.Public().(ed25519.PublicKey), devs
	return tr
}

func mustPKCS8(t *testing.T, k *rsa.PrivateKey) []byte {
	b, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ---- a device ----

type testDevice struct {
	t       *testing.T
	ws      *websocket.Conn
	id      string
	frames  chan *relayproto.Frame
	welcome *relayproto.Frame
	cancel  context.CancelFunc
	rel     *testRelay
}

type authFn func(nonce, clientNonce string) *relayproto.Auth

func keyAuth(id string, priv ed25519.PrivateKey) authFn {
	return func(n, c string) *relayproto.Auth {
		return &relayproto.Auth{Method: relayproto.AuthKey, KeyID: id, Signature: relayproto.SignHello(priv, n, c, testPublicURL)}
	}
}

func (r *testRelay) wsURL() string {
	return "ws" + strings.TrimPrefix(r.ts.URL, "http") + relayproto.Path
}

// rawConn dials and returns the connection with the challenge read.
func (r *testRelay) rawConn(ctx context.Context) (*websocket.Conn, *relayproto.Frame) {
	r.t.Helper()
	ws, _, err := websocket.Dial(ctx, r.wsURL(), nil)
	if err != nil {
		r.t.Fatalf("dial: %v", err)
	}
	_, b, err := ws.Read(ctx)
	if err != nil {
		r.t.Fatalf("challenge: %v", err)
	}
	ch, err := relayproto.Decode(b)
	if err != nil || ch.Type != relayproto.TypeChallenge {
		r.t.Fatalf("not a challenge: %v %s", err, b)
	}
	return ws, ch
}

func sendFrame(ctx context.Context, t *testing.T, ws *websocket.Conn, f *relayproto.Frame) {
	t.Helper()
	b, err := relayproto.Encode(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.Write(ctx, websocket.MessageText, b); err != nil {
		t.Fatalf("write: %v", err)
	}
}

// connect signs a device in and returns it after the welcome.
func (r *testRelay) connect(id string, auth authFn, tokens ...string) *testDevice {
	r.t.Helper()
	d, err := r.tryConnect(id, auth, tokens...)
	if err != nil {
		r.t.Fatalf("connect %s: %v", id, err)
	}
	return d
}

func (r *testRelay) tryConnect(id string, auth authFn, tokens ...string) (*testDevice, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	ws, ch := r.rawConn(ctx)
	cn := relayproto.EncodeNonce([]byte("client-nonce-0123456789-" + id))
	sendFrame(ctx, r.t, ws, &relayproto.Frame{Type: relayproto.TypeHello, ClientNonce: cn, Audience: testPublicURL})
	_, b, err := ws.Read(ctx)
	if err != nil {
		cancel()
		return nil, err
	}
	p, err := relayproto.Decode(b)
	if err != nil || p.Type != relayproto.TypeProof {
		cancel()
		return nil, fmt.Errorf("answered %s", b)
	}
	// The device checks the relay before it sends a credential.
	if !relayproto.VerifyProof(r.relayK, p.RelaySignature, ch.Nonce, cn, testPublicURL) {
		cancel()
		return nil, fmt.Errorf("the proof is not the relay's")
	}
	sendFrame(ctx, r.t, ws, &relayproto.Frame{Type: relayproto.TypeAuth, Auth: auth(ch.Nonce, cn), Bindings: tokens})
	_, b, err = ws.Read(ctx)
	if err != nil {
		cancel()
		return nil, err
	}
	w, err := relayproto.Decode(b)
	if err != nil || w.Type != relayproto.TypeWelcome {
		cancel()
		return nil, fmt.Errorf("answered %s", b)
	}
	d := &testDevice{t: r.t, rel: r, ws: ws, id: id, frames: make(chan *relayproto.Frame, 64), welcome: w, cancel: cancel}
	go func() {
		for {
			_, b, err := ws.Read(ctx)
			if err != nil {
				close(d.frames)
				return
			}
			if f, err := relayproto.Decode(b); err == nil {
				d.frames <- f
			}
		}
	}()
	r.t.Cleanup(func() { cancel(); _ = ws.CloseNow() })
	return d, nil
}

func (d *testDevice) send(f *relayproto.Frame) {
	d.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sendFrame(ctx, d.t, d.ws, f)
}

// next waits for a frame of a type.
func (d *testDevice) next(typ string) *relayproto.Frame {
	d.t.Helper()
	f := d.maybe(typ, 5*time.Second)
	if f == nil {
		d.t.Fatalf("no %s frame arrived", typ)
	}
	return f
}

func (d *testDevice) maybe(typ string, wait time.Duration) *relayproto.Frame {
	timer := time.After(wait)
	for {
		select {
		case f, ok := <-d.frames:
			if !ok {
				return nil
			}
			if f.Type == typ {
				return f
			}
		case <-timer:
			return nil
		}
	}
}

// offer opens a pairing on the device and returns the code the relay made.
func (d *testDevice) offer(kind string) string {
	d.t.Helper()
	id := "offer-" + relayproto.EncodeNonce([]byte(time.Now().String()))[:12]
	d.send(&relayproto.Frame{Type: relayproto.TypePairOffer, ID: id, Kind: kind, Agent: "assistant", TTLSeconds: 300})
	f := d.next(relayproto.TypeAck)
	if f.Ref != id || f.PairCode == "" {
		d.t.Fatalf("ack for %q without a code: %+v", f.Ref, f)
	}
	d.rel.codes = append(d.rel.codes, f.PairCode, relayproto.NormalizeCode(f.PairCode))
	return f.PairCode
}

// ---- vendor calls ----

type teamsMsg struct {
	id, text, user, conv, tenant string
	ts                           time.Time
}

func (r *testRelay) teamsToken(claims map[string]any) string {
	base := map[string]any{"iss": teamsIssuer, "aud": testAppID, "exp": time.Now().Add(time.Hour).Unix(), "nbf": time.Now().Add(-time.Minute).Unix(), "serviceurl": r.v.srv.URL + "/teams/"}
	for k, v := range claims {
		if v == nil {
			delete(base, k)
		} else {
			base[k] = v
		}
	}
	return signJWT(r.t, r.v.msKey, r.v.msKID, base)
}

func (r *testRelay) teamsBody(m teamsMsg) []byte {
	if m.ts.IsZero() {
		m.ts = time.Now()
	}
	if m.conv == "" {
		m.conv = "a:1conversation"
	}
	if m.tenant == "" {
		m.tenant = "tenant-1"
	}
	b, _ := json.Marshal(map[string]any{
		"type": "message", "id": m.id, "timestamp": m.ts.UTC().Format(time.RFC3339), "channelId": "msteams", "serviceUrl": r.v.srv.URL + "/teams/",
		"text": m.text, "from": map[string]any{"id": "29:" + m.user, "name": "Pat", "aadObjectId": m.user},
		"conversation": map[string]any{"id": m.conv, "conversationType": "personal", "tenantId": m.tenant},
		"channelData":  map[string]any{"tenant": map[string]any{"id": m.tenant}},
	})
	return b
}

func (r *testRelay) post(path string, header map[string]string, body []byte) *http.Response {
	r.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, r.ts.URL+path, bytes.NewReader(body))
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func (r *testRelay) teams(m teamsMsg) *http.Response {
	return r.post("/teams/messages", map[string]string{"Authorization": "Bearer " + r.teamsToken(nil), "Content-Type": "application/json"}, r.teamsBody(m))
}

func (r *testRelay) chatToken(claims map[string]any) string {
	base := map[string]any{"iss": "https://accounts.google.com", "aud": testChatURL, "email": chatServiceAccount, "email_verified": true, "exp": time.Now().Add(time.Hour).Unix()}
	if r.cfg.GoogleChat.AudienceType == "project" {
		base = map[string]any{"iss": chatServiceAccount, "aud": testProject, "exp": time.Now().Add(time.Hour).Unix()}
	}
	for k, v := range claims {
		if v == nil {
			delete(base, k)
		} else {
			base[k] = v
		}
	}
	return signJWT(r.t, r.v.gKey, r.v.gKID, base)
}

type chatMsg struct{ name, text, user, space, spaceType string }

func (r *testRelay) chatBody(m chatMsg) []byte {
	if m.space == "" {
		m.space = "spaces/AAAA1"
	}
	if m.spaceType == "" {
		m.spaceType = "DM"
	}
	b, _ := json.Marshal(map[string]any{"type": "MESSAGE", "eventTime": time.Now().UTC().Format(time.RFC3339), "space": map[string]any{"name": m.space, "type": m.spaceType, "singleUserBotDm": m.spaceType == "DM"},
		"message": map[string]any{"name": m.name, "text": m.text}, "user": map[string]any{"name": m.user, "displayName": "Pat", "type": "HUMAN"}})
	return b
}

func (r *testRelay) chat(m chatMsg) *http.Response {
	return r.post("/googlechat/events", map[string]string{"Authorization": "Bearer " + r.chatToken(nil), "Content-Type": "application/json"}, r.chatBody(m))
}

// sms posts a Twilio call signed as Twilio signs it.
func (r *testRelay) smsCall(params url.Values, sigToken, signedURL string) *http.Response {
	if signedURL == "" {
		signedURL = testPublicURL + smsPath
	}
	sig := twilioSignature(sigToken, signedURL, params)
	return r.post(smsPath, map[string]string{"X-Twilio-Signature": sig, "Content-Type": "application/x-www-form-urlencoded"}, []byte(params.Encode()))
}

func smsParams(sid, body string) url.Values {
	return url.Values{"MessageSid": {sid}, "AccountSid": {testSID}, "From": {"+15551230000"}, "To": {testNumber}, "Body": {body}}
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

// pairVia pairs the device with a person on a kind by sending the code the
// way that kind's vendor would, and returns the binding token.
func (r *testRelay) pairTeams(d *testDevice, user string) *relayproto.Frame {
	r.t.Helper()
	code := d.offer(relayproto.KindTeams)
	if resp := r.teams(teamsMsg{id: "pair-" + code, text: code, user: user}); resp.StatusCode != 200 {
		r.t.Fatalf("pairing call answered %d", resp.StatusCode)
	}
	return d.next(relayproto.TypeBound)
}

func (r *testRelay) pairChat(d *testDevice) *relayproto.Frame {
	r.t.Helper()
	code := d.offer(relayproto.KindGoogleChat)
	r.chat(chatMsg{name: "spaces/AAAA1/messages/pair-" + code, text: code, user: "users/42"})
	return d.next(relayproto.TypeBound)
}

func (r *testRelay) pairSMS(d *testDevice) *relayproto.Frame {
	r.t.Helper()
	code := d.offer(relayproto.KindSMS)
	r.smsCall(smsParams("SM"+code, code), testAuthToken, "")
	return d.next(relayproto.TypeBound)
}

var _ = tls.VersionTLS12
