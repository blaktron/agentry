package messengerrelay

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/blaktron/agentry/pkg/relayproto"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// Google Chat, through an HTTP endpoint app. Every call carries a bearer
// token Google signs, which the relay verifies as the Chat documentation
// requires. With the app's authentication audience set to its endpoint
// URL, the token is a Google-signed ID token: issuer accounts.google.com,
// audience the endpoint URL, email claim chat@system.gserviceaccount.com
// with a verified email, keys from Google's OAuth certificate set. With
// the audience set to the project number, it is a JWT the Chat service
// account signs itself: issuer chat@system.gserviceaccount.com, audience
// the project number, keys from that account's published certificates.

const (
	chatServiceAccount = "chat@system.gserviceaccount.com"
	chatMaxRunes       = 4000
	chatAppID          = "chat"
)

var spaceName = regexp.MustCompile(`^spaces/[A-Za-z0-9_-]{1,128}$`)

type chatApp struct {
	s    *Server
	cfg  *GoogleChatConfig
	keys *keySet
	sa   *serviceAccount // nil when the app only ever answers calls

	mu     sync.Mutex
	token  string
	tokEnd time.Time
}

type serviceAccount struct {
	Email string
	KeyID string
	key   *rsa.PrivateKey
}

func newChat(s *Server, cfg *GoogleChatConfig) (*chatApp, error) {
	c := &chatApp{s: s, cfg: cfg}
	if cfg.AudienceType == "project" {
		c.keys = newKeySet(x509Keys(s.vendor, cfg.KeysURL))
	} else {
		c.keys = newKeySet(jwksKeys(s.vendor, cfg.KeysURL))
	}
	if cfg.ServiceAccountFile != "" {
		raw, err := readSecret(cfg.ServiceAccountFile)
		if err != nil {
			return nil, err
		}
		var k struct {
			Email string `json:"client_email"`
			KeyID string `json:"private_key_id"`
			Key   string `json:"private_key"`
		}
		if json.Unmarshal(raw, &k) != nil || k.Email == "" {
			return nil, errors.New("the service account file is not a service-account key")
		}
		blk, _ := pem.Decode([]byte(k.Key))
		if blk == nil {
			return nil, errors.New("the service account key has no private key")
		}
		pk, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		rk, ok := pk.(*rsa.PrivateKey)
		if err != nil || !ok {
			return nil, errors.New("the service account key is not an RSA key")
		}
		c.sa = &serviceAccount{Email: k.Email, KeyID: k.KeyID, key: rk}
	}
	return c, nil
}

// chatEvent is the part of an HTTP-app event the relay reads.
type chatEvent struct {
	Type      string `json:"type"`
	EventTime string `json:"eventTime"`
	Space     struct {
		Name            string `json:"name"`
		Type            string `json:"type"`
		SingleUserBotDm bool   `json:"singleUserBotDm"`
	} `json:"space"`
	Message struct {
		Name   string `json:"name"`
		Text   string `json:"text"`
		Sender struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"sender"`
	} `json:"message"`
	User struct {
		Name        string `json:"name"`
		DisplayName string `json:"displayName"`
		Type        string `json:"type"`
	} `json:"user"`
}

func (c *chatApp) verify(r *http.Request) error {
	tok, ok := bearer(r.Header.Get("Authorization"))
	if !ok {
		return errors.New("no token")
	}
	claims, _, err := parseJWT(r.Context(), tok, c.keys, c.s.now())
	if err != nil {
		return errors.New("token")
	}
	if !claims.hasAudience(c.cfg.Audience) {
		return errors.New("audience")
	}
	if c.cfg.AudienceType == "project" {
		if claims.Issuer != chatServiceAccount {
			return errors.New("issuer")
		}
		return nil
	}
	if claims.Issuer != "https://accounts.google.com" && claims.Issuer != "accounts.google.com" {
		return errors.New("issuer")
	}
	if stringClaim(claims.Raw, "email") != chatServiceAccount {
		return errors.New("email")
	}
	switch v := claims.Raw["email_verified"].(type) {
	case bool:
		if v {
			return nil
		}
	case string:
		if v == "true" {
			return nil
		}
	}
	return errors.New("email not verified")
}

func (c *chatApp) handle(w http.ResponseWriter, r *http.Request, body []byte) {
	s := c.s
	if !jsonContent(r) {
		s.event("googlechat call refused", "reason", "content type")
		http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
		return
	}
	if err := c.verify(r); err != nil {
		s.event("googlechat call refused", "reason", err.Error())
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	reply := func(text string) {
		w.Header().Set("Content-Type", "application/json")
		if text == "" {
			_, _ = io.WriteString(w, "{}")
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"text": text})
	}
	var ev chatEvent
	if json.Unmarshal(body, &ev) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	dm := ev.Space.Type == "DM" || ev.Space.SingleUserBotDm
	if ev.Type != "MESSAGE" || !dm || !spaceName.MatchString(ev.Space.Name) || ev.User.Name == "" || (ev.User.Type != "" && ev.User.Type != "HUMAN") || ev.Message.Name == "" {
		reply("")
		return
	}
	if ts, err := time.Parse(time.RFC3339, ev.EventTime); err != nil || s.now().Sub(ts) > 10*time.Minute || ts.Sub(s.now()) > 5*time.Minute {
		s.event("googlechat call dropped", "reason", "stale")
		reply("")
		return
	}
	if !s.seen.firstSeen("chat\x00" + ev.Message.Name) {
		s.event("googlechat call dropped", "reason", "replay")
		reply("")
		return
	}
	text := strings.TrimSpace(ev.Message.Text)
	if text == "" || utf8.RuneCountInString(text) > relayproto.MaxTextRunes {
		reply("")
		return
	}
	in := &inbound{Kind: relayproto.KindGoogleChat, App: chatAppID, External: ev.User.Name, Display: ev.User.DisplayName, Conv: ev.Space.Name, Text: text}
	reply(s.hub.dispatch(r.Context(), in))
}

func (c *chatApp) send(ctx context.Context, b *bindingData, text string) error {
	if utf8.RuneCountInString(text) > chatMaxRunes {
		return errTooLong
	}
	if c.sa == nil {
		return failed("no service account")
	}
	if !spaceName.MatchString(b.Conv) {
		return failed("space")
	}
	tok, err := c.accessToken(ctx)
	if err != nil {
		return err
	}
	payload, _ := json.Marshal(map[string]string{"text": text})
	u := strings.TrimRight(c.cfg.ChatAPIURL, "/") + "/" + b.Conv + "/messages"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(payload))
	if err != nil {
		return failed("request")
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.s.vendor.Do(req)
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

// accessToken exchanges the service account's signed assertion for an
// access token with the chat.bot scope, cached until a minute before expiry.
func (c *chatApp) accessToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.s.now()
	if c.token != "" && now.Before(c.tokEnd.Add(-time.Minute)) {
		return c.token, nil
	}
	opts := (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", c.sa.KeyID)
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: c.sa.key}, opts)
	if err != nil {
		return "", failed("signer")
	}
	assertion, err := jwt.Signed(sig).Claims(map[string]any{
		"iss": c.sa.Email, "sub": c.sa.Email, "scope": "https://www.googleapis.com/auth/chat.bot",
		"aud": c.cfg.TokenURL, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	}).Serialize()
	if err != nil {
		return "", failed("signer")
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {assertion}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", failed("request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.s.vendor.Do(req)
	if err != nil {
		return "", failed("unreachable")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", failed("token " + statusClass(resp.StatusCode))
	}
	var tr struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&tr) != nil || tr.AccessToken == "" {
		return "", failed("token answer")
	}
	if tr.ExpiresIn <= 0 || tr.ExpiresIn > 86400 {
		tr.ExpiresIn = 300
	}
	c.token, c.tokEnd = tr.AccessToken, now.Add(time.Duration(tr.ExpiresIn)*time.Second)
	return c.token, nil
}
