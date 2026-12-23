package messengerrelay

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const goodConfig = `
publicURL: https://relay.example.com
identityKeyFile: /x/id
bindingKeys:
  - id: k1
    file: /x/k1
devices:
  - id: laptop
    publicKey: ` + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" + `
sms:
  allowDeviceAccounts: true
`

func load(t *testing.T, y string) (*Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "relay.yaml")
	if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	return LoadConfig(p)
}

func TestConfigLoadsAndDefaults(t *testing.T) {
	c, err := load(t, goodConfig)
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":8080" || c.Limits.MaxConnsPerIP != 8 || c.SMS.APIURL != "https://api.twilio.com/2010-04-01" {
		t.Fatalf("defaults: %+v", c)
	}
}

func TestConfigRefusesWhatCouldNotRunSafely(t *testing.T) {
	cases := map[string]string{
		"unknown field":          goodConfig + "surprise: 1\n",
		"no public url":          strings.Replace(goodConfig, "publicURL: https://relay.example.com", "publicURL: ''", 1),
		"public url with a path": strings.Replace(goodConfig, "relay.example.com", "relay.example.com/x", 1),
		"no identity":            strings.Replace(goodConfig, "identityKeyFile: /x/id\n", "", 1),
		"no binding key":         strings.Replace(goodConfig, "bindingKeys:\n  - id: k1\n    file: /x/k1\n", "", 1),
		"dotted key id":          strings.Replace(goodConfig, "id: k1", "id: k.1", 1),
		"bad device key":         strings.Replace(goodConfig, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "nope", 1),
		"no way to sign in":      strings.Replace(goodConfig, "devices:\n  - id: laptop\n    publicKey: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n", "", 1),
		"no messenger":           strings.Replace(goodConfig, "sms:\n  allowDeviceAccounts: true\n", "", 1),
		"account url not https":  goodConfig + "accounts:\n  url: http://registry.example\n",
		"tls with half":          goodConfig + "tls:\n  certFile: /x/c\n",
		"teams without secret":   goodConfig + "teams:\n  appID: a\n",
		"chat bad audience type": goodConfig + "googleChat:\n  audienceType: other\n  audience: x\n",
		"sms with nothing":       strings.Replace(goodConfig, "allowDeviceAccounts: true", "allowDeviceAccounts: false", 1),
		"huge body":              goodConfig + "limits:\n  bodyBytes: 999999999\n",
	}
	for name, y := range cases {
		if _, err := load(t, y); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestServerRefusesShortOrMissingSecrets(t *testing.T) {
	r := newTestRelay(t, relayOpts{})
	dir := t.TempDir()
	short := writeFile(t, dir, "short", "tiny")
	cfg := *r.cfg
	cfg.BindingKeys = []SecretFile{{ID: "k1", File: short}}
	if _, err := New(&cfg, r.s.log); err == nil {
		t.Fatal("a 4-byte binding key was accepted")
	}
	cfg = *r.cfg
	cfg.IdentityKeyFile = writeFile(t, dir, "badid", "not base64 !!")
	if _, err := New(&cfg, r.s.log); err == nil {
		t.Fatal("a malformed identity key was accepted")
	}
	cfg = *r.cfg
	cfg.IdentityKeyFile = filepath.Join(dir, "absent")
	if _, err := New(&cfg, r.s.log); err == nil {
		t.Fatal("a missing identity key was accepted")
	}
}
