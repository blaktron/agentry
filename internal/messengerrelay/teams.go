package messengerrelay

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/blaktron/agentry/pkg/egressguard"
	"github.com/blaktron/agentry/pkg/relayproto"
)

// Microsoft Teams, through an Azure Bot. A call from the Bot Connector
// service carries a JWT that the relay verifies as the Bot Framework's
// authentication documentation requires: RS256, a key of the published key
// document (refreshed at least daily and on an unknown key id), the issuer
// https://api.botframework.com, the bot's app id as audience, a validity
// period with five minutes of skew, a serviceUrl claim equal to the
// activity's serviceUrl, and an endorsement of the key for the channel.

const (
	teamsIssuer  = "https://api.botframework.com"
	teamsChannel = "msteams"
	// teamsMaxRunes is what one Teams message holds, with room to spare.
	teamsMaxRunes = 20000
	// A message older than this, or further ahead, is not a live call.
	teamsFreshness = 10 * time.Minute
)

type teamsApp struct {
	s        *Server
	cfg      *TeamsConfig
	password string
	keys     *keySet
	guarded  *http.Client
	hosts    map[string]bool

	mu     sync.Mutex
	token  string
	tokEnd time.Time
}

func newTeams(s *Server, cfg *TeamsConfig) (*teamsApp, error) {
	pw, err := readSecret(cfg.AppPasswordFile)
	if err != nil {
		return nil, err
	}
	t := &teamsApp{s: s, cfg: cfg, password: string(pw), hosts: map[string]bool{}}
	t.keys = newKeySet(botFrameworkKeys(s.vendor, cfg.OpenIDMetadataURL))
	t.guarded = egressguard.Guard{HTTPSOnly: true, Timeout: 15 * time.Second}.Client()
	for _, h := range cfg.AllowedServiceHosts {
		t.hosts[strings.ToLower(h)] = true
	}
	return t, nil
}

// serviceAllowed reports whether a service URL's host is one replies may go to.
func (t *teamsApp) serviceAllowed(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Hostname() != "" && hostAllowed(t.cfg.ServiceHosts, u.Hostname())
}

// activity is the part of a Bot Framework activity the relay reads.
type activity struct {
	Type       string `json:"type"`
	ID         string `json:"id"`
	Timestamp  string `json:"timestamp"`
	ChannelID  string `json:"channelId"`
	ServiceURL string `json:"serviceUrl"`
	Text       string `json:"text"`
	From       struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		AADObjectID string `json:"aadObjectId"`
	} `json:"from"`
	Conversation struct {
		ID               string `json:"id"`
		ConversationType string `json:"conversationType"`
		TenantID         string `json:"tenantId"`
	} `json:"conversation"`
	ChannelData struct {
		Tenant struct {
			ID string `json:"id"`
		} `json:"tenant"`
	} `json:"channelData"`
}

func (t *teamsApp) handle(w http.ResponseWriter, r *http.Request, body []byte) {
	s := t.s
	refuse := func(code int, reason string) {
		s.event("teams call refused", "reason", reason)
		http.Error(w, http.StatusText(code), code)
	}
	if !jsonContent(r) {
		refuse(http.StatusUnsupportedMediaType, "content type")
		return
	}
	tok, ok := bearer(r.Header.Get("Authorization"))
	if !ok {
		refuse(http.StatusUnauthorized, "no token")
		return
	}
	claims, info, err := parseJWT(r.Context(), tok, t.keys, s.now())
	if err != nil {
		refuse(http.StatusUnauthorized, "token")
		return
	}
	if claims.Issuer != teamsIssuer {
		refuse(http.StatusUnauthorized, "issuer")
		return
	}
	if !claims.hasAudience(t.cfg.AppID) {
		refuse(http.StatusUnauthorized, "audience")
		return
	}
	var act activity
	if json.Unmarshal(body, &act) != nil || act.ServiceURL == "" {
		refuse(http.StatusBadRequest, "activity")
		return
	}
	if !t.serviceAllowed(act.ServiceURL) {
		refuse(http.StatusForbidden, "serviceUrl host")
		return
	}
	claimed := stringClaim(claims.Raw, "serviceurl")
	if claimed == "" || strings.TrimRight(claimed, "/") != strings.TrimRight(act.ServiceURL, "/") {
		refuse(http.StatusUnauthorized, "serviceUrl")
		return
	}
	if act.ChannelID != teamsChannel || !contains(info.endorsements, teamsChannel) {
		refuse(http.StatusForbidden, "endorsement")
		return
	}

	// From here the call is the connector's. What is not a direct message
	// from a person is acknowledged and ignored.
	ack := func() { w.WriteHeader(http.StatusOK) }
	if act.Type != "message" || act.Conversation.ConversationType != "personal" || act.ID == "" || act.From.ID == "" || act.Conversation.ID == "" {
		ack()
		return
	}
	if ts, err := time.Parse(time.RFC3339, act.Timestamp); err != nil || s.now().Sub(ts) > teamsFreshness || ts.Sub(s.now()) > 5*time.Minute {
		s.event("teams call dropped", "reason", "stale")
		ack()
		return
	}
	tenant := act.ChannelData.Tenant.ID
	if tenant == "" {
		tenant = act.Conversation.TenantID
	}
	if t.cfg.TenantID != "" && !strings.EqualFold(tenant, t.cfg.TenantID) {
		s.event("teams call dropped", "reason", "tenant")
		ack()
		return
	}
	if !s.seen.firstSeen("teams\x00" + act.ID) {
		s.event("teams call dropped", "reason", "replay")
		ack()
		return
	}
	user := act.From.AADObjectID
	if user == "" {
		user = act.From.ID
	}
	text := strings.TrimSpace(act.Text)
	if text == "" || utf8.RuneCountInString(text) > relayproto.MaxTextRunes {
		ack()
		return
	}
	in := &inbound{Kind: relayproto.KindTeams, App: t.cfg.AppID, External: tenant + "/" + user, Display: act.From.Name, Conv: act.Conversation.ID, Service: act.ServiceURL, Text: text}
	reply := s.hub.dispatch(r.Context(), in)
	ack()
	if reply != "" {
		if err := t.post(r.Context(), act.ServiceURL, act.Conversation.ID, reply); err != nil {
			s.event("teams reply failed", "reason", classify(err))
		}
	}
}

func (t *teamsApp) send(ctx context.Context, b *bindingData, text string) error {
	if utf8.RuneCountInString(text) > teamsMaxRunes {
		return errTooLong
	}
	return t.post(ctx, b.Service, b.Conv, text)
}

// post sends a message activity into a conversation through its service URL.
func (t *teamsApp) post(ctx context.Context, service, conv, text string) error {
	u, err := url.Parse(service)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return failed("service url")
	}
	if !hostAllowed(t.cfg.ServiceHosts, u.Hostname()) {
		return failed("service url host")
	}
	client := t.guarded
	if t.hosts[strings.ToLower(u.Host)] || t.hosts[strings.ToLower(u.Hostname())] {
		client = t.s.vendor
	}
	tok, err := t.accessToken(ctx)
	if err != nil {
		return err
	}
	base := strings.TrimRight(u.Path, "/")
	u.Path = base + "/v3/conversations/" + conv + "/activities"
	u.RawPath = base + "/v3/conversations/" + url.PathEscape(conv) + "/activities"
	payload, _ := json.Marshal(map[string]any{
		"type": "message", "text": text, "textFormat": "plain",
		"from": map[string]string{"id": t.cfg.AppID}, "conversation": map[string]string{"id": conv},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(payload))
	if err != nil {
		return failed("request")
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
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

// accessToken is the bot's token for the Bot Connector, cached until a
// minute before it expires.
func (t *teamsApp) accessToken(ctx context.Context) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.token != "" && t.s.now().Before(t.tokEnd.Add(-time.Minute)) {
		return t.token, nil
	}
	form := url.Values{
		"grant_type": {"client_credentials"}, "client_id": {t.cfg.AppID},
		"client_secret": {t.password}, "scope": {"https://api.botframework.com/.default"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", failed("request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := t.s.vendor.Do(req)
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
	t.token, t.tokEnd = tr.AccessToken, t.s.now().Add(time.Duration(tr.ExpiresIn)*time.Second)
	return t.token, nil
}

func statusClass(code int) string {
	switch {
	case code == http.StatusTooManyRequests:
		return "rate limited"
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return "refused"
	case code >= 500:
		return "server error"
	}
	return "rejected"
}

func jsonContent(r *http.Request) bool {
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	return strings.HasPrefix(ct, "application/json")
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// stringClaim reads a string claim by name, ignoring the name's case.
func stringClaim(raw map[string]any, name string) string {
	for k, v := range raw {
		if strings.EqualFold(k, name) {
			s, _ := v.(string)
			return s
		}
	}
	return ""
}
