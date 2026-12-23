// Package messengerrelay is the messenger relay: a program that receives the
// calls Microsoft Teams, Google Chat and Twilio make to a public HTTPS
// address and passes each message for a paired person to that person's
// device, over a connection the device opened (pkg/relayproto).
//
// It holds nothing. A message for a device that is not connected is answered
// "not running" and dropped, no message is written to disk, and no log line
// carries message text or a credential. A person can run it on an address of
// their own, with their own Teams app, Google Chat app and Twilio number; a
// hosted instance runs the same program with devices signed in by account.
package messengerrelay

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the relay's configuration file. Secrets are never values in it:
// each is named by a file (`...File`) the process reads at start.
type Config struct {
	// Listen is the address the HTTP server binds, ":8080" by default.
	Listen string `yaml:"listen"`
	// PublicURL is the exact address the relay is reached at from outside,
	// "https://relay.example.com". Twilio signs the URL it called, so it
	// must be what is configured in Twilio, scheme and host included.
	PublicURL string `yaml:"publicURL"`
	// TLS serves HTTPS itself. Left empty, the relay speaks plain HTTP
	// and a proxy in front terminates TLS.
	TLS struct {
		CertFile string `yaml:"certFile"`
		KeyFile  string `yaml:"keyFile"`
	} `yaml:"tls"`
	// TrustedProxies is the number of reverse-proxy hops in front of the
	// relay: the client address is read from X-Forwarded-For that many
	// entries from the right. 0 ignores the header.
	TrustedProxies int `yaml:"trustedProxies"`

	// IdentityKeyFile holds the relay's Ed25519 identity seed (base64, 32
	// bytes), which signs the proof a device checks (`relay-keygen`).
	IdentityKeyFile string `yaml:"identityKeyFile"`
	// BindingKeys sign and verify binding tokens: the first signs, every
	// one verifies, so a key is rotated by adding a new first entry and
	// removing the old one after the devices have re-paired.
	BindingKeys []SecretFile `yaml:"bindingKeys"`

	// Devices are the paired devices of a self-hosted relay.
	Devices []Device `yaml:"devices"`
	// Accounts turns on device sign-in by account, for a hosted relay.
	Accounts struct {
		// URL is the account service's base address, "https://host/api/v1".
		// A device's access token is checked with GET {URL}/user.
		URL string `yaml:"url"`
	} `yaml:"accounts"`

	Teams      *TeamsConfig      `yaml:"teams"`
	GoogleChat *GoogleChatConfig `yaml:"googleChat"`
	SMS        *SMSConfig        `yaml:"sms"`

	Limits Limits `yaml:"limits"`

	// VendorCAFile adds certificate authorities to those the relay trusts
	// for the vendors' and the account service's addresses.
	VendorCAFile string `yaml:"vendorCAFile"`
	// LogLevel is debug, info, warn or error.
	LogLevel string `yaml:"logLevel"`
}

// SecretFile names a secret kept in a file.
type SecretFile struct {
	ID   string `yaml:"id"`
	File string `yaml:"file"`
}

// Device is a paired device: its name and its Ed25519 public key.
type Device struct {
	ID        string `yaml:"id"`
	PublicKey string `yaml:"publicKey"`
}

// TeamsConfig is the Azure Bot a Teams app is made from.
type TeamsConfig struct {
	AppID string `yaml:"appID"`
	// AppPasswordFile holds the bot's client secret.
	AppPasswordFile string `yaml:"appPasswordFile"`
	// TenantID is set for a single-tenant bot: replies are authorised in
	// that tenant, and only that tenant's users are served.
	TenantID string `yaml:"tenantID"`
	// AllowedServiceHosts names service-URL hosts the relay may reply to
	// although they resolve to a private address. Every other service URL
	// must be an https address that resolves to public addresses.
	AllowedServiceHosts []string `yaml:"allowedServiceHosts"`
	// OpenIDMetadataURL, TokenURL override Microsoft's addresses, for a
	// sovereign cloud.
	OpenIDMetadataURL string `yaml:"openIDMetadataURL"`
	TokenURL          string `yaml:"tokenURL"`
}

// GoogleChatConfig is the Chat app of a Google Cloud project.
type GoogleChatConfig struct {
	// AudienceType is "url" when the app's authentication audience is its
	// HTTP endpoint URL, or "project" when it is the project number.
	AudienceType string `yaml:"audienceType"`
	// Audience is the endpoint URL or the project number.
	Audience string `yaml:"audience"`
	// ServiceAccountFile holds the app's service-account key (JSON), used
	// to post a message to a person when the app writes first.
	ServiceAccountFile string `yaml:"serviceAccountFile"`
	// KeysURL, TokenURL and ChatAPIURL override Google's addresses.
	KeysURL    string `yaml:"keysURL"`
	TokenURL   string `yaml:"tokenURL"`
	ChatAPIURL string `yaml:"chatAPIURL"`
}

// SMSConfig is the Twilio side.
type SMSConfig struct {
	// Accounts are Twilio accounts the relay's operator configures; a
	// device may also register its own (it sends the account's auth token
	// over its connection, and the relay keeps it in memory only).
	Accounts []TwilioAccount `yaml:"accounts"`
	// AllowDeviceAccounts lets a device register its own Twilio account.
	AllowDeviceAccounts bool `yaml:"allowDeviceAccounts"`
	// APIURL overrides Twilio's API address.
	APIURL string `yaml:"apiURL"`
}

// TwilioAccount is one Twilio account the operator configures.
type TwilioAccount struct {
	AccountSID    string `yaml:"accountSID"`
	AuthTokenFile string `yaml:"authTokenFile"`
	Number        string `yaml:"number"`
}

// Limits bound what a connection, a device and a caller may do.
type Limits struct {
	// MaxDevices is the most device connections at once.
	MaxDevices int `yaml:"maxDevices"`
	// MaxConnsPerIP is the most device connections from one address.
	MaxConnsPerIP int `yaml:"maxConnsPerIP"`
	// QueuePerDevice is the most frames waiting for one device's write.
	QueuePerDevice int `yaml:"queuePerDevice"`
	// SendPerMinute and SendPerHour bound a device's messages out.
	SendPerMinute int `yaml:"sendPerMinute"`
	SendPerHour   int `yaml:"sendPerHour"`
	// InboundPerMinute bounds the messages one binding receives.
	InboundPerMinute int `yaml:"inboundPerMinute"`
	// WebhookPerMinutePerIP bounds a caller's webhook calls.
	WebhookPerMinutePerIP int `yaml:"webhookPerMinutePerIP"`
	// BodyBytes is the largest webhook body taken.
	BodyBytes int64 `yaml:"bodyBytes"`
	// HelloTimeout is how long a new connection has to authenticate.
	HelloTimeout time.Duration `yaml:"helloTimeout"`
	// PingInterval is how often a quiet connection is probed.
	PingInterval time.Duration `yaml:"pingInterval"`
	// WebhookTimeout bounds the work for one webhook call.
	WebhookTimeout time.Duration `yaml:"webhookTimeout"`
}

// defaults fills what the file left unset.
func (c *Config) defaults() {
	if c.Listen == "" {
		c.Listen = ":8080"
	}
	l := &c.Limits
	set := func(p *int, v int) {
		if *p == 0 {
			*p = v
		}
	}
	set(&l.MaxDevices, 1000)
	set(&l.MaxConnsPerIP, 8)
	set(&l.QueuePerDevice, 32)
	set(&l.SendPerMinute, 20)
	set(&l.SendPerHour, 200)
	set(&l.InboundPerMinute, 30)
	set(&l.WebhookPerMinutePerIP, 600)
	if l.BodyBytes == 0 {
		l.BodyBytes = 256 << 10
	}
	if l.HelloTimeout == 0 {
		l.HelloTimeout = 10 * time.Second
	}
	if l.PingInterval == 0 {
		l.PingInterval = 30 * time.Second
	}
	if l.WebhookTimeout == 0 {
		l.WebhookTimeout = 15 * time.Second
	}
	if t := c.Teams; t != nil {
		if t.OpenIDMetadataURL == "" {
			t.OpenIDMetadataURL = "https://login.botframework.com/v1/.well-known/openidconfiguration"
		}
		if t.TokenURL == "" {
			if t.TenantID != "" {
				t.TokenURL = "https://login.microsoftonline.com/" + url.PathEscape(t.TenantID) + "/oauth2/v2.0/token"
			} else {
				t.TokenURL = "https://login.microsoftonline.com/botframework.com/oauth2/v2.0/token"
			}
		}
	}
	if g := c.GoogleChat; g != nil {
		if g.KeysURL == "" {
			if g.AudienceType == "project" {
				g.KeysURL = "https://www.googleapis.com/service_accounts/v1/metadata/x509/chat@system.gserviceaccount.com"
			} else {
				g.KeysURL = "https://www.googleapis.com/oauth2/v3/certs"
			}
		}
		if g.TokenURL == "" {
			g.TokenURL = "https://oauth2.googleapis.com/token"
		}
		if g.ChatAPIURL == "" {
			g.ChatAPIURL = "https://chat.googleapis.com/v1"
		}
	}
	if s := c.SMS; s != nil && s.APIURL == "" {
		s.APIURL = "https://api.twilio.com/2010-04-01"
	}
}

// LoadConfig reads and validates the configuration file at path.
func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // the operator names the file
	if err != nil {
		return nil, err
	}
	var c Config
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("the configuration is not valid: %w", err)
	}
	c.defaults()
	return &c, c.validate()
}

// validate refuses a configuration the relay could not run safely.
func (c *Config) validate() error {
	u, err := url.Parse(c.PublicURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.Path != "" && u.Path != "/" {
		return errors.New("publicURL must be the relay's address, such as https://relay.example.com")
	}
	if (c.TLS.CertFile == "") != (c.TLS.KeyFile == "") {
		return errors.New("tls needs both certFile and keyFile")
	}
	if c.IdentityKeyFile == "" {
		return errors.New("identityKeyFile is required")
	}
	if len(c.BindingKeys) == 0 {
		return errors.New("at least one bindingKeys entry is required")
	}
	seen := map[string]bool{}
	for _, k := range c.BindingKeys {
		if k.ID == "" || strings.ContainsAny(k.ID, ". \t") || k.File == "" || seen[k.ID] {
			return errors.New("each bindingKeys entry needs a unique id without dots and a file")
		}
		seen[k.ID] = true
	}
	ids := map[string]bool{}
	for _, d := range c.Devices {
		if d.ID == "" || len(d.ID) > 64 || ids[d.ID] {
			return errors.New("each device needs a unique id of at most 64 characters")
		}
		ids[d.ID] = true
		if _, err := ParsePublicKey(d.PublicKey); err != nil {
			return fmt.Errorf("device %q: %w", d.ID, err)
		}
	}
	if len(c.Devices) == 0 && c.Accounts.URL == "" {
		return errors.New("no device can sign in: configure devices, accounts.url, or both")
	}
	if c.Accounts.URL != "" {
		au, err := url.Parse(c.Accounts.URL)
		if err != nil || au.Scheme != "https" || au.Host == "" {
			return errors.New("accounts.url must be an https address")
		}
	}
	if c.Teams == nil && c.GoogleChat == nil && c.SMS == nil {
		return errors.New("configure at least one of teams, googleChat and sms")
	}
	if t := c.Teams; t != nil {
		if t.AppID == "" || t.AppPasswordFile == "" {
			return errors.New("teams needs appID and appPasswordFile")
		}
	}
	if g := c.GoogleChat; g != nil {
		if g.AudienceType != "url" && g.AudienceType != "project" {
			return errors.New("googleChat.audienceType is url or project")
		}
		if g.Audience == "" {
			return errors.New("googleChat.audience is required")
		}
	}
	if s := c.SMS; s != nil && len(s.Accounts) == 0 && !s.AllowDeviceAccounts {
		return errors.New("sms needs an account or allowDeviceAccounts")
	}
	if c.Limits.BodyBytes < 1024 || c.Limits.BodyBytes > 4<<20 {
		return errors.New("limits.bodyBytes is between 1 KiB and 4 MiB")
	}
	return nil
}

// ParsePublicKey reads a base64 Ed25519 public key.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("not a base64 Ed25519 public key")
	}
	return ed25519.PublicKey(b), nil
}

// readSecret reads a secret file, trimmed.
func readSecret(path string) ([]byte, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the operator names the file
	if err != nil {
		return nil, fmt.Errorf("reading a secret file: %w", err)
	}
	b = []byte(strings.TrimSpace(string(b)))
	if len(b) == 0 {
		return nil, errors.New("a secret file is empty")
	}
	return b, nil
}

// vendorTLS is the TLS configuration for the vendors' addresses.
func vendorTLS(caFile string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile == "" {
		return cfg, nil
	}
	pem, err := os.ReadFile(caFile) //nolint:gosec // the operator names the file
	if err != nil {
		return nil, err
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("vendorCAFile holds no certificate")
	}
	cfg.RootCAs = pool
	return cfg, nil
}

// LoadConfigUnchecked reads the configuration without validating it, for
// the commands that only need a field of it.
func LoadConfigUnchecked(path string) (*Config, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // the operator names the file
	if err != nil {
		return nil, err
	}
	var c Config
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("the configuration is not valid: %w", err)
	}
	c.defaults()
	return &c, nil
}

// IdentityPublicKeyOf reads an identity key file and returns its public key.
func IdentityPublicKeyOf(path string) (ed25519.PublicKey, error) {
	seed, err := readSecret(path)
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(string(seed))
	if err != nil || len(raw) != ed25519.SeedSize {
		return nil, errors.New("the identity key file does not hold a base64 32-byte Ed25519 seed")
	}
	return ed25519.NewKeyFromSeed(raw).Public().(ed25519.PublicKey), nil
}
