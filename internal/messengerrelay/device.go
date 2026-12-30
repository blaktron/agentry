package messengerrelay

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/blaktron/agentry/internal/ratelimit"
	"github.com/blaktron/agentry/pkg/relayproto"
	"github.com/coder/websocket"
	"golang.org/x/time/rate"
)

// devConn is one authenticated device connection.
type devConn struct {
	device   string // the device identity: "key:<id>" or "acct:<id>"
	keyID    string // the key's name for a key device
	pub      ed25519.PublicKey
	fp       string // the key's fingerprint, sealed into its binding tokens
	ws       *websocket.Conn
	out      chan []byte
	cancel   context.CancelFunc
	bindings map[string]*active // guarded by the hub's mutex
	closed   chan struct{}
}

// notify queues a frame for the device without blocking; false means the
// device's queue is full or the connection is closing.
func (c *devConn) notify(f *relayproto.Frame) bool {
	b, err := relayproto.Encode(f)
	if err != nil {
		return false
	}
	select {
	case <-c.closed:
		return false
	default:
	}
	select {
	case c.out <- b:
		return true
	default:
		return false
	}
}

// serveDevice is the handler of the device connection.
func (s *Server) serveDevice(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if !s.allow(ratelimit.RelayDeviceDial, ip, relayRate(60), 20) {
		http.Error(w, "slow down", http.StatusTooManyRequests)
		return
	}
	sl := s.hub.admit(ip)
	if sl == nil {
		http.Error(w, "too many connections", http.StatusServiceUnavailable)
		return
	}
	defer sl.release()

	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return
	}
	ws.SetReadLimit(relayproto.MaxFrameBytes)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	defer func() { _ = ws.CloseNow() }()

	c := &devConn{ws: ws, out: make(chan []byte, s.cfg.Limits.QueuePerDevice), cancel: cancel, bindings: map[string]*active{}, closed: make(chan struct{})}
	defer close(c.closed)

	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	nonceB := relayproto.EncodeNonce(nonce)
	ch := &relayproto.Frame{Type: relayproto.TypeChallenge, Nonce: nonceB, Versions: []int{relayproto.Version}, Methods: s.authMethods(),
		Limits: &relayproto.Limits{SendPerMinute: s.cfg.Limits.SendPerMinute, SendPerHour: s.cfg.Limits.SendPerHour, MaxTextRunes: relayproto.MaxTextRunes,
			BindingSeconds: int(s.bindingTTL() / time.Second)}}
	if !s.writeFrame(ctx, ws, ch) {
		return
	}

	// One deadline covers the whole sign-in: the device's hello, the relay's
	// proof, and the device's auth.
	hctx, hcancel := context.WithTimeout(ctx, s.cfg.Limits.HelloTimeout)
	defer hcancel()
	f, err := readFrame(hctx, ws)
	if err != nil || f.Type != relayproto.TypeHello || f.Auth != nil || len(f.Bindings) > 0 || !validClientNonce(f.ClientNonce) {
		s.fail(ctx, ws, relayproto.CodeBadFrame)
		return
	}
	if !s.allow(ratelimit.RelayDeviceAuth, ip, relayRate(30), 10) {
		s.fail(ctx, ws, relayproto.CodeRate)
		return
	}
	if f.Audience != s.cfg.PublicURL && f.Audience != strings.TrimRight(s.cfg.PublicURL, "/") {
		s.fail(ctx, ws, relayproto.CodeUnauthorized)
		return
	}
	clientNonce, audience := f.ClientNonce, f.Audience
	if !s.writeFrame(ctx, ws, &relayproto.Frame{Type: relayproto.TypeProof, RelaySignature: relayproto.SignProof(s.identity, nonceB, clientNonce, audience)}) {
		return
	}
	f, err = readFrame(hctx, ws)
	if err != nil || f.Type != relayproto.TypeAuth {
		s.fail(ctx, ws, relayproto.CodeBadFrame)
		return
	}
	id, pub, err := s.authenticate(hctx, f.Auth, nonceB, clientNonce, audience)
	if err != nil {
		s.fail(ctx, ws, relayproto.CodeUnauthorized)
		return
	}
	c.device = id
	if pub != nil {
		c.keyID, c.pub, c.fp = f.Auth.KeyID, pub, keyFingerprint(pub)
	}
	if !s.hub.register(c, sl) {
		s.fail(ctx, ws, relayproto.CodeTooMany)
		return
	}
	defer s.hub.drop(c)

	w2 := &relayproto.Frame{Type: relayproto.TypeWelcome, DeviceID: id}
	var restored []bindingData
	for i, tok := range f.Bindings {
		b, err := s.tokens.open(tok)
		reason := ""
		now := s.now()
		switch {
		case err != nil:
			reason = "invalid"
		case b.Device != id || b.KeyFP != c.fp:
			reason = "not this device's"
		case !s.kindEnabled(b.Kind):
			reason = "kind not served"
		case now.Sub(time.Unix(b.Renewed, 0)) > s.bindingTTL() || time.Unix(b.Renewed, 0).Sub(now) > 5*time.Minute:
			reason = "expired"
		default:
			res := s.hub.attach(c, b)
			reason = res.reason
			if reason == "" && res.restored {
				restored = append(restored, *b)
			}
		}
		if reason != "" {
			w2.Rejected = append(w2.Rejected, relayproto.Rejected{Index: i, Reason: reason})
			continue
		}
		w2.Accepted = append(w2.Accepted, relayproto.Binding{ID: b.ID, Kind: b.Kind, Agent: b.Agent, Display: b.Display})
	}
	if !s.writeFrame(ctx, ws, w2) {
		return
	}
	hcancel()
	s.event("device connected", "device", shortID(id))
	for _, rf := range s.hub.renewals(c) {
		c.notify(rf)
	}
	for _, b := range restored {
		go s.noticeRestored(c, b)
	}
	if f.Auth.Method == relayproto.AuthAccount {
		go s.watchAccount(ctx, c, f.Auth.Token)
	}

	go s.writer(ctx, c)
	for {
		f, err := readFrame(ctx, ws)
		if err != nil {
			if errors.Is(err, errBadFrame) {
				_ = ws.Close(websocket.StatusPolicyViolation, "bad frame")
			}
			s.event("device disconnected", "device", shortID(id))
			return
		}
		if !s.handleFrame(ctx, c, f) {
			_ = ws.Close(websocket.StatusPolicyViolation, "unexpected frame")
			return
		}
	}
}

// noticeRestored tells a person that a device took up their messenger
// account again after the relay lost its memory. It goes after what sending
// needs exists (a device's own SMS account is registered after it signs in)
// and is tried again, a few times over about twenty minutes, when the
// messenger or the limiter does not take it; it stops when the binding is no
// longer the connection's. A notice that cannot be delivered does not refuse
// the restore: the restore is authenticated by the device and the sealed
// token, the notice is for the person to notice a device they do not know,
// and refusing would make every device pair again whenever a messenger is
// down at a restart. An undeliverable notice is logged.
func (s *Server) noticeRestored(c *devConn, b bindingData) {
	if !s.allow(ratelimit.RelayRestoreNotice, b.key(), rate.Every(10*time.Minute), 1) {
		return
	}
	var last error
	for _, wait := range s.noticeDelays {
		select {
		case <-time.After(wait):
		case <-c.closed:
			return
		}
		if s.hub.binding(c, b.ID) == nil {
			return
		}
		if !s.allow(ratelimit.RelayRestoreNoticeAll, "*", 20, 50) {
			last = failed("limiter")
			continue
		}
		if last = s.sendTo(context.Background(), &b, textRestored); last == nil {
			return
		}
	}
	s.event("restore notice not delivered", "kind", b.Kind, "reason", classify(last))
}

// watchAccount asks the account service again, now and then, whether the
// token a device signed in with still belongs to the same account, and
// closes the connection when it does not, or when the service has not
// answered for longer than the grace period.
func (s *Server) watchAccount(ctx context.Context, c *devConn, token string) {
	t := time.NewTicker(s.cfg.Limits.AccountRecheck)
	defer t.Stop()
	lastOK := s.now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		id, err := s.acct.verify(ctx, token)
		switch {
		case err == nil && "acct:"+id == c.device:
			lastOK = s.now()
		case err == nil || errors.Is(err, errUnauthorized):
			s.event("device closed", "reason", "account no longer valid")
			c.cancel()
			return
		case s.now().Sub(lastOK) > s.cfg.Limits.AccountGrace:
			s.event("device closed", "reason", "account service unreachable")
			c.cancel()
			return
		}
	}
}

var errBadFrame = errors.New("bad frame")

// readFrame reads one text message and decodes it.
func readFrame(ctx context.Context, ws *websocket.Conn) (*relayproto.Frame, error) {
	typ, b, err := ws.Read(ctx)
	if err != nil {
		return nil, err
	}
	if typ != websocket.MessageText {
		return nil, errBadFrame
	}
	f, err := relayproto.Decode(b)
	if err != nil {
		return nil, errBadFrame
	}
	return f, nil
}

func (s *Server) writeFrame(ctx context.Context, ws *websocket.Conn, f *relayproto.Frame) bool {
	b, err := relayproto.Encode(f)
	if err != nil {
		return false
	}
	wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return ws.Write(wctx, websocket.MessageText, b) == nil
}

// fail answers a refused connection with a code alone and closes it.
func (s *Server) fail(ctx context.Context, ws *websocket.Conn, code string) {
	s.writeFrame(ctx, ws, &relayproto.Frame{Type: relayproto.TypeError, Code: code})
	_ = ws.Close(websocket.StatusPolicyViolation, code)
	s.event("device refused", "code", code)
}

// writer is the connection's one writer: queued frames and pings.
func (s *Server) writer(ctx context.Context, c *devConn) {
	t := time.NewTicker(s.cfg.Limits.PingInterval)
	defer t.Stop()
	rn := time.NewTicker(s.renewEvery)
	defer rn.Stop()
	defer c.cancel()
	for {
		select {
		case <-ctx.Done():
			return
		case b := <-c.out:
			wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := c.ws.Write(wctx, websocket.MessageText, b)
			cancel()
			if err != nil {
				return
			}
		case <-rn.C:
			for _, rf := range s.hub.renewals(c) {
				c.notify(rf)
			}
		case <-t.C:
			pctx, cancel := context.WithTimeout(ctx, s.cfg.Limits.PingInterval)
			err := c.ws.Ping(pctx)
			cancel()
			if err != nil {
				return
			}
		}
	}
}

// handleFrame acts on one frame from an authenticated device; false closes
// the connection.
func (s *Server) handleFrame(ctx context.Context, c *devConn, f *relayproto.Frame) bool {
	switch f.Type {
	case relayproto.TypePairOffer:
		if !s.allow(ratelimit.RelayOffer, c.device, rate.Every(10*time.Second), 6) {
			c.notify(&relayproto.Frame{Type: relayproto.TypeError, Ref: f.ID, Code: relayproto.CodeRate, RetryAfterSeconds: 10})
			break
		}
		o, code := s.hub.offerFromFrame(c, f)
		pair := ""
		if code == "" {
			pair, code = s.hub.addOffer(c, o)
		}
		if code != "" {
			s.answer(c, f, code)
			break
		}
		c.notify(&relayproto.Frame{Type: relayproto.TypeAck, Ref: f.ID, PairCode: relayproto.FormatCode(pair), ExpiresUnix: o.expires.Unix()})
	case relayproto.TypePairCancel:
		s.hub.cancelOffer(c, f.ID)
		s.answer(c, f, "")
	case relayproto.TypeUnbind:
		id := ""
		if f.Binding != nil {
			id = f.Binding.ID
		}
		if s.hub.unbind(c, id) {
			s.answer(c, f, "")
		} else {
			s.answer(c, f, relayproto.CodeNoBinding)
		}
	case relayproto.TypeSend:
		s.handleSend(ctx, c, f)
	case relayproto.TypeSMSAccount:
		s.handleSMSAccount(ctx, c, f)
	default:
		return false
	}
	return true
}

// answer sends the ack or error for a device frame. A message names only a
// code and a fixed explanation, never anything the vendors returned.
func (s *Server) answer(c *devConn, f *relayproto.Frame, code string) {
	r := &relayproto.Frame{Ref: f.ID}
	if code == "" {
		r.Type = relayproto.TypeAck
	} else {
		r.Type, r.Code = relayproto.TypeError, code
	}
	c.notify(r)
}

func (s *Server) handleSend(ctx context.Context, c *devConn, f *relayproto.Frame) {
	if f.ID == "" || f.Binding == nil || f.Text == "" || utf8.RuneCountInString(f.Text) > relayproto.MaxTextRunes {
		s.answer(c, f, relayproto.CodeBadFrame)
		return
	}
	b := s.hub.binding(c, f.Binding.ID)
	if b == nil {
		s.answer(c, f, relayproto.CodeNoBinding)
		return
	}
	lim := s.cfg.Limits
	if !s.allow(ratelimit.RelaySendMinute, c.device, relayRate(lim.SendPerMinute), lim.SendPerMinute) || !s.allow(ratelimit.RelaySendHour, c.device, perHour(lim.SendPerHour), lim.SendPerHour) {
		r := &relayproto.Frame{Type: relayproto.TypeError, Ref: f.ID, Code: relayproto.CodeRate, RetryAfterSeconds: 30}
		c.notify(r)
		return
	}
	if err := s.sendTo(ctx, b, f.Text); err != nil {
		if errors.Is(err, errTooLong) {
			s.answer(c, f, relayproto.CodeTooLarge)
			return
		}
		s.event("send failed", "kind", b.Kind, "reason", classify(err))
		s.answer(c, f, relayproto.CodeSendFailed)
		return
	}
	s.event("send passed", "kind", b.Kind)
	s.answer(c, f, "")
}

// authMethods lists the sign-in methods this relay takes.
func (s *Server) authMethods() []string {
	var m []string
	if s.hasDevices() {
		m = append(m, relayproto.AuthKey)
	}
	if s.acct != nil {
		m = append(m, relayproto.AuthAccount)
	}
	return m
}

var errUnauthorized = errors.New("unauthorized")

// authenticate checks the device's credential and returns its identity.
func (s *Server) authenticate(ctx context.Context, a *relayproto.Auth, nonce, clientNonce, audience string) (string, ed25519.PublicKey, error) {
	if a == nil {
		return "", nil, errUnauthorized
	}
	switch a.Method {
	case relayproto.AuthKey:
		pub, ok := s.deviceKey(a.KeyID)
		if !ok || !relayproto.VerifyHello(pub, a.Signature, nonce, clientNonce, audience) {
			return "", nil, errUnauthorized
		}
		return "key:" + a.KeyID, pub, nil
	case relayproto.AuthAccount:
		if s.acct == nil || a.Token == "" {
			return "", nil, errUnauthorized
		}
		id, err := s.acct.check(ctx, a.Token)
		if err != nil {
			return "", nil, errUnauthorized
		}
		return "acct:" + id, nil, nil
	}
	return "", nil, errUnauthorized
}

// shortID is a stable short form of a device identity for log lines: the
// identity is an account id or a key name, never a credential, but a hash
// keeps account ids out of the logs.
func shortID(id string) string {
	sum := sha256.Sum256([]byte(id))
	return strings.TrimRight(relayproto.EncodeNonce(sum[:6]), "=")
}

func classify(err error) string {
	var ce *classedError
	if errors.As(err, &ce) {
		return ce.class
	}
	return "error"
}

// classedError is an error whose class is safe to log: it was chosen by this
// program, and carries nothing a vendor returned.
type classedError struct{ class string }

func (e *classedError) Error() string { return e.class }

func failed(class string) error { return &classedError{class: class} }

func (s *Server) hasDevices() bool {
	s.devMu.RLock()
	defer s.devMu.RUnlock()
	return len(s.devKeys) > 0
}

// validClientNonce reports whether n is a device's nonce as the protocol
// writes one: base64 of at least 16 bytes, at most 96.
func validClientNonce(n string) bool {
	b, err := base64.StdEncoding.DecodeString(n)
	return err == nil && len(b) >= 16 && len(b) <= 96
}
