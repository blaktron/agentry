package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blaktron/agentry/pkg/relayproto"
)

func TestKeysAndDevicePairing(t *testing.T) {
	dir := t.TempDir()
	id := filepath.Join(dir, "identity")
	var out, errb bytes.Buffer
	if err := run([]string{"identity", "new", id}, &out, &errb); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(id); st.Mode().Perm() != 0o600 {
		t.Fatalf("identity key mode %v", st.Mode())
	}
	if err := run([]string{"identity", "new", id}, &out, &errb); err == nil {
		t.Fatal("an existing key was overwritten")
	}
	cfg := filepath.Join(dir, "relay.yaml")
	if err := os.WriteFile(cfg, []byte("publicURL: https://relay.example\nidentityKeyFile: "+id+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	if err := run([]string{"device", "new", "--config", cfg, "--id", "laptop"}, &out, &errb); err != nil {
		t.Fatal(err)
	}
	_, priv, relayKey, err := relayproto.ParsePairing(out.Bytes())
	if err != nil {
		t.Fatalf("the pairing document does not parse: %v", err)
	}
	// The configuration entry names the public half of the pairing's key.
	pub := base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	if !strings.Contains(errb.String(), "id: laptop") || !strings.Contains(errb.String(), pub) {
		t.Fatalf("configuration entry: %s", errb.String())
	}
	// The relay key in the pairing is the identity's public key.
	seedB, _ := os.ReadFile(id)
	seed, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(string(seedB)))
	if !ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey).Equal(relayKey) {
		t.Fatal("the pairing's relay key is not the identity's")
	}
	// The private key is on stdout alone, never in the part meant for the config.
	if strings.Contains(errb.String(), base64.StdEncoding.EncodeToString(priv.Seed())) {
		t.Fatal("the device's private key was written beside the configuration entry")
	}
}

func TestUsage(t *testing.T) {
	var out, errb bytes.Buffer
	for _, args := range [][]string{{}, {"nope"}, {"serve"}, {"identity"}, {"device", "x"}} {
		if err := run(args, &out, &errb); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}
