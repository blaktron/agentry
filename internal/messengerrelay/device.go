package messengerrelay

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/blaktron/agentry/pkg/relayproto"
	"github.com/coder/websocket"
)

// devConn is one authenticated device connection.
type devConn struct {
	device   string // the device identity: "key:<id>" or "acct:<id>"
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
	if !s.allow("device-dial", ip, relayRate(60), 20) {
		http.Error(w, "slow down", http.StatusTooManyRequests)
		return
	}
	if !s.hub.admit(ip) {
		http.Error(w, "too many connections", http.StatusServiceUnavailable)
		return
	}
	defer s.hub.release(ip)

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
		Limits: &relayproto.Limits{SendPerMinute: s.cfg.Limits.SendPerMinute, SendPerHour: s.cfg.Limits.SendPerHour, MaxTextRunes: relayproto.MaxTextRunes}}
	if !s.writeFrame(ctx, ws, ch) {
		return
	}

	hctx, hcancel := context.WithTimeout(ctx, s.cfg.Limits.HelloTimeout)
	f, err := readFrame(hctx, ws)
	hcancel()
	if err != nil || f.Type != relayproto.TypeHello {
		s.fail(ctx, ws, ip, relayproto.CodeBadFrame, "")
		return
	}
	if !s.allow("device-auth", ip, relayRate(30), 10) {
		s.fail(ctx, ws, ip, relayproto.CodeRate, "")
		return
	}
	if f.Audience != s.cfg.PublicURL && f.Audience != strings.TrimRight(s.cfg.PublicURL, "/") {
		s.fail(ctx, ws, ip, relayproto.CodeUnauthorized, "")
		return
	}
	id, err := s.authenticate(ctx, f, nonceB)
	if err != nil {
		s.fail(ctx, ws, ip, relayproto.CodeUnauthorized, "")
		return
	}
	c.device = id
	if !s.hub.register(c) {
		s.fail(ctx, ws, ip, relayproto.CodeTooMany, "")
		return
	}
	defer s.hub.drop(c)

	w2 := &relayproto.Frame{Type: relayproto.TypeWelcome, DeviceID: id,
		RelaySignature: relayproto.SignWelcome(s.identity, nonceB, f.ClientNonce, f.Audience, id)}
	for i, tok := range f.Bindings {
		b, err := s.tokens.open(tok)
		reason := ""
		switch {
		case err != nil:
			reason = "invalid"
		case b.Device != id:
			reason = "not this device's"
		case !s.kindEnabled(b.Kind):
			reason = "kind not served"
		case s.now().Sub(time.Unix(b.Issued, 0)) > 400*24*time.Hour:
			reason = "expired"
		default:
			reason = s.hub.attach(c, b)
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
	s.event("device connected", "device", shortID(id))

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
func (s *Server) fail(ctx context.Context, ws *websocket.Conn, ip, code, _ string) {
	s.writeFrame(ctx, ws, &relayproto.Frame{Type: relayproto.TypeError, Code: code})
	_ = ws.Close(websocket.StatusPolicyViolation, code)
	s.event("device refused", "code", code)
	_ = ip
}

// writer is the connection's one writer: queued frames and pings.
func (s *Server) writer(ctx context.Context, c *devConn) {
	t := time.NewTicker(s.cfg.Limits.PingInterval)
	defer t.Stop()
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
		o, code := s.hub.offerFromFrame(c, f)
		if code == "" {
			code = s.hub.addOffer(c, o)
		}
		s.answer(c, f, code)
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
	if !s.allow("send-min", c.device, relayRate(lim.SendPerMinute), lim.SendPerMinute) || !s.allow("send-hour", c.device, perHour(lim.SendPerHour), lim.SendPerHour) {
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
	if len(s.devKeys) > 0 {
		m = append(m, relayproto.AuthKey)
	}
	if s.acct != nil {
		m = append(m, relayproto.AuthAccount)
	}
	return m
}

var errUnauthorized = errors.New("unauthorized")

// authenticate checks the device's proof and returns its identity.
func (s *Server) authenticate(ctx context.Context, f *relayproto.Frame, nonce string) (string, error) {
	if f.Auth == nil || f.ClientNonce == "" || len(f.ClientNonce) > 128 {
		return "", errUnauthorized
	}
	switch f.Auth.Method {
	case relayproto.AuthKey:
		pub, ok := s.devKeys[f.Auth.KeyID]
		if !ok || !relayproto.VerifyHello(pub, f.Auth.Signature, nonce, f.ClientNonce, f.Audience) {
			return "", errUnauthorized
		}
		return "key:" + f.Auth.KeyID, nil
	case relayproto.AuthAccount:
		if s.acct == nil || f.Auth.Token == "" {
			return "", errUnauthorized
		}
		id, err := s.acct.check(ctx, f.Auth.Token)
		if err != nil {
			return "", errUnauthorized
		}
		return "acct:" + id, nil
	}
	return "", errUnauthorized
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
