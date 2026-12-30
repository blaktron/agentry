package messengerrelay

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/blaktron/agentry/internal/ratelimit"
	"github.com/blaktron/agentry/pkg/relayproto"
	"golang.org/x/time/rate"
)

// maxLimiterKeys bounds the rate-limit buckets the relay holds; callers
// beyond it share one bucket per class.
const maxLimiterKeys = 100000

// Server is the relay.
type Server struct {
	cfg      *Config
	log      *slog.Logger
	now      func() time.Time
	identity ed25519.PrivateKey
	tokens   *tokenKeys
	devMu    sync.RWMutex
	devKeys  map[string]ed25519.PublicKey
	acct     *acctAuth
	vendor   *http.Client
	rl       *ratelimit.Buckets
	seen     *seenCache
	hub      *hub
	teams    *teamsApp
	chat     *chatApp
	sms      *smsApp

	// started is when this process began: a token last renewed before it is
	// older than any pairing made since.
	started time.Time
	// noticeDelays are the waits before each try to tell a person that a
	// device took their binding up again.
	noticeDelays []time.Duration

	// renewEvery is how often a connected device's tokens are renewed.
	renewEvery time.Duration
}

// bindingTTL is how long a binding token lives from its last renewal.
func (s *Server) bindingTTL() time.Duration { return s.cfg.Limits.BindingTTL }

// mintToken seals a binding as of now.
func (s *Server) mintToken(b *bindingData) string {
	d := *b
	d.Renewed = s.now().Unix()
	return s.tokens.mint(&d)
}

// ReloadDevices replaces the paired devices with those of devices, without
// a restart. A device that is gone, or whose key changed, has its
// connections closed and its bindings forgotten; a binding token it holds is
// no use, since the relay no longer signs that identity in.
func (s *Server) ReloadDevices(devices []Device) error {
	next := map[string]ed25519.PublicKey{}
	for _, d := range devices {
		pub, err := ParsePublicKey(d.PublicKey)
		if err != nil || d.ID == "" {
			return errors.New("a device in the new configuration is not valid; nothing was changed")
		}
		next[d.ID] = pub
	}
	s.devMu.Lock()
	old := s.devKeys
	s.devKeys = next
	s.devMu.Unlock()
	s.hub.dropDevice(func(device string) bool {
		id, ok := strings.CutPrefix(device, "key:")
		if !ok {
			return false
		}
		pub, still := next[id]
		return !still || !pub.Equal(old[id])
	})
	s.event("devices reloaded", "count", len(next))
	return nil
}

// deviceKeyIs reports whether id is still a paired device with exactly this key.
func (s *Server) deviceKeyIs(id string, pub ed25519.PublicKey) bool {
	cur, ok := s.deviceKey(id)
	return ok && cur.Equal(pub)
}

// deviceKey is the public key of a paired device.
func (s *Server) deviceKey(id string) (ed25519.PublicKey, bool) {
	s.devMu.RLock()
	defer s.devMu.RUnlock()
	k, ok := s.devKeys[id]
	return k, ok
}

// New builds a relay from its configuration, reading the secret files it
// names.
func New(cfg *Config, log *slog.Logger) (*Server, error) {
	s := &Server{cfg: cfg, log: log, now: time.Now, devKeys: map[string]ed25519.PublicKey{}}

	seed, err := readSecret(cfg.IdentityKeyFile)
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(string(seed))
	if err != nil || len(raw) != ed25519.SeedSize {
		return nil, errors.New("identityKeyFile does not hold a base64 32-byte Ed25519 seed")
	}
	s.identity = ed25519.NewKeyFromSeed(raw)

	s.tokens = &tokenKeys{keys: map[string][]byte{}}
	for _, k := range cfg.BindingKeys {
		b, err := readSecret(k.File)
		if err != nil {
			return nil, err
		}
		if len(b) < 32 {
			return nil, fmt.Errorf("binding key %q is shorter than 32 bytes", k.ID)
		}
		s.tokens.ids = append(s.tokens.ids, k.ID)
		s.tokens.keys[k.ID] = b
	}
	for _, d := range cfg.Devices {
		pub, _ := ParsePublicKey(d.PublicKey)
		s.devKeys[d.ID] = pub
	}
	s.renewEvery = cfg.Limits.BindingTTL / 4
	s.started = s.now()
	s.noticeDelays = []time.Duration{2 * time.Second, 10 * time.Second, time.Minute, 5 * time.Minute, 15 * time.Minute}

	tlsCfg, err := vendorTLS(cfg.VendorCAFile)
	if err != nil {
		return nil, err
	}
	s.vendor = &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			TLSClientConfig:       tlsCfg,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second,
			MaxIdleConns:          16,
			IdleConnTimeout:       60 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	s.rl = ratelimit.New(ratelimit.DefaultIdleTTL)
	s.rl.SetMaxKeys(maxLimiterKeys)
	s.seen = newSeenCache(time.Hour, 200000)
	if cfg.Accounts.URL != "" {
		s.acct = newAcctAuth(cfg.Accounts.URL, s.vendor)
	}
	s.hub = newHub(s)
	if cfg.Teams != nil {
		if s.teams, err = newTeams(s, cfg.Teams); err != nil {
			return nil, err
		}
	}
	if cfg.GoogleChat != nil {
		if s.chat, err = newChat(s, cfg.GoogleChat); err != nil {
			return nil, err
		}
	}
	s.sms = newSMS(s, cfg.SMS)
	if cfg.SMS != nil {
		if err := s.sms.load(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// IdentityPublicKey is the key a device checks the relay's proof against.
func (s *Server) IdentityPublicKey() ed25519.PublicKey {
	return s.identity.Public().(ed25519.PublicKey)
}

// Handler is the relay's HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("GET "+relayproto.Path, s.serveDevice)
	if s.teams != nil {
		mux.HandleFunc("POST /teams/messages", s.webhook(s.teams.handle))
	}
	if s.chat != nil {
		mux.HandleFunc("POST /googlechat/events", s.webhook(s.chat.handle))
	}
	if s.sms != nil && s.cfg.SMS != nil {
		mux.HandleFunc("POST "+smsPath, s.webhook(s.sms.handle))
	}
	return secureHeaders(mux)
}

func secureHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		h.ServeHTTP(w, r)
	})
}

// Serve runs the relay until ctx ends.
func (s *Server) Serve(ctx context.Context) error {
	srv := &http.Server{
		Addr:              s.cfg.Listen,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	if s.cfg.TLS.CertFile != "" {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.hub.sweepOffers()
			}
		}
	}()
	errc := make(chan error, 1)
	go func() {
		if s.cfg.TLS.CertFile != "" {
			errc <- srv.ListenAndServeTLS(s.cfg.TLS.CertFile, s.cfg.TLS.KeyFile)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	s.event("relay listening")
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
		_ = s.rl.Close()
		return nil
	}
}

// webhook wraps a vendor handler with the limits every call keeps: the
// method, a rate per caller address, a bounded body and a deadline.
func (s *Server) webhook(h func(w http.ResponseWriter, r *http.Request, body []byte)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := s.clientIP(r)
		if !s.allow(ratelimit.RelayWebhook, ip, relayRate(s.cfg.Limits.WebhookPerMinutePerIP), s.cfg.Limits.WebhookPerMinutePerIP) {
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		}
		if r.ContentLength > s.cfg.Limits.BodyBytes {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Limits.WebhookTimeout)
		defer cancel()
		r = r.WithContext(ctx)
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.cfg.Limits.BodyBytes))
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			} else {
				http.Error(w, "unreadable", http.StatusBadRequest)
			}
			return
		}
		h(w, r, body)
	}
}

// allow takes one token from the bucket (class, key).
func (s *Server) allow(class ratelimit.Class, key string, lim rate.Limit, burst int) bool {
	return s.rl.Allow(class, key, lim, burst).OK
}

// event writes one log line. Callers pass only fixed words, kinds, hashed
// identifiers and counts: never a message, a token or a vendor's text.
func (s *Server) event(msg string, kv ...any) {
	s.log.Info(msg, kv...)
}

func (s *Server) kindEnabled(kind string) bool {
	switch kind {
	case relayproto.KindTeams:
		return s.teams != nil
	case relayproto.KindGoogleChat:
		return s.chat != nil
	case relayproto.KindSMS:
		return s.sms != nil && (s.cfg.SMS != nil)
	}
	return false
}

var errTooLong = errors.New("the text is longer than the messenger takes")

// sendTo writes text to the person a binding names.
func (s *Server) sendTo(ctx context.Context, b *bindingData, text string) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	switch b.Kind {
	case relayproto.KindTeams:
		return s.teams.send(ctx, b, text)
	case relayproto.KindGoogleChat:
		return s.chat.send(ctx, b, text)
	case relayproto.KindSMS:
		return s.sms.send(ctx, b, text)
	}
	return failed("kind")
}

// clientIP is the caller's address: the connection's, or, behind the
// configured number of proxies, the entry of X-Forwarded-For that many
// places from the right.
func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	n := s.cfg.TrustedProxies
	if n <= 0 {
		return normalizeIP(host)
	}
	parts := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	if len(parts) >= n {
		if ip := strings.TrimSpace(parts[len(parts)-n]); ip != "" {
			return normalizeIP(ip)
		}
	}
	return normalizeIP(host)
}

// normalizeIP maps an address to the key a rate limit uses: an IPv6
// address by its /64.
func normalizeIP(s string) string {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return s
	}
	a = a.Unmap()
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}
