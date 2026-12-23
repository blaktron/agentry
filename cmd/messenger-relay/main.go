// Command messenger-relay runs the messenger relay: it receives the calls
// Microsoft Teams, Google Chat and Twilio make to a public address and
// passes each message to the paired person's device over the connection the
// device opened. See docs/messenger-relay.md.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/blaktron/agentry/internal/logx"
	"github.com/blaktron/agentry/internal/messengerrelay"
	"github.com/blaktron/agentry/internal/version"
	"github.com/blaktron/agentry/pkg/relayproto"
)

const usage = `usage:
  messenger-relay serve --config relay.yaml
  messenger-relay identity new FILE          make the relay's identity key
  messenger-relay secret new FILE            make a binding key
  (SIGHUP re-reads the list of devices in the configuration file)
  messenger-relay device new --config relay.yaml --id NAME
                                             make a device key; prints the
                                             pairing document on stdout and
                                             the configuration entry on stderr
  messenger-relay healthcheck [--url http://127.0.0.1:8080/healthz]
  messenger-relay version
`

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "messenger-relay:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, usage)
		return errors.New("a command is required")
	}
	switch args[0] {
	case "version":
		_, _ = fmt.Fprintln(stdout, version.Version)
		return nil
	case "healthcheck":
		return healthcheck(args[1:])
	case "serve":
		return serve(args[1:])
	case "identity", "secret":
		if len(args) != 3 || args[1] != "new" {
			_, _ = fmt.Fprint(stderr, usage)
			return errors.New("expected: " + args[0] + " new FILE")
		}
		return newSecret(args[0], args[2], stdout)
	case "device":
		if len(args) < 2 || args[1] != "new" {
			_, _ = fmt.Fprint(stderr, usage)
			return errors.New("expected: device new")
		}
		return newDevice(args[2:], stdout, stderr)
	}
	_, _ = fmt.Fprint(stderr, usage)
	return errors.New("unknown command " + args[0])
}

// healthcheck asks a running relay whether it is up; it exits non-zero when
// it is not, so a container runtime can use it.
func healthcheck(args []string) error {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	u := fs.String("url", "http://127.0.0.1:8080/healthz", "the relay's health address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, *u, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return errors.New("the relay did not answer")
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the relay answered HTTP %d", resp.StatusCode)
	}
	return nil
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	path := fs.String("config", "", "the configuration file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" {
		return errors.New("--config is required")
	}
	cfg, err := messengerrelay.LoadConfig(*path)
	if err != nil {
		return err
	}
	log := logx.New(logx.Options{Level: cfg.LogLevel, Service: "messenger-relay", Version: version.Version, W: os.Stderr})
	s, err := messengerrelay.New(cfg, log)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// SIGHUP re-reads the list of paired devices, so a device is revoked, or
	// a new one paired, without a restart: a removed device is disconnected.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
				next, err := messengerrelay.LoadConfig(*path)
				if err == nil {
					err = s.ReloadDevices(next.Devices)
				}
				if err != nil {
					log.Error("devices not reloaded", "reason", err.Error())
				}
			}
		}
	}()
	return s.Serve(ctx)
}

// newSecret writes 32 random bytes, base64, to a new file readable by its
// owner alone. For an identity it prints the public key.
func newSecret(kind, file string, stdout io.Writer) error {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return err
	}
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // the operator names the file
	if err != nil {
		return err
	}
	if _, err := f.WriteString(base64.StdEncoding.EncodeToString(seed) + "\n"); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if kind == "identity" {
		pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		_, _ = fmt.Fprintln(stdout, "relay public key:", base64.StdEncoding.EncodeToString(pub))
	}
	return nil
}

func newDevice(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("device new", flag.ContinueOnError)
	path := fs.String("config", "", "the relay's configuration file")
	id := fs.String("id", "", "the device's name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" || *id == "" || strings.ContainsAny(*id, " \t\n") {
		return errors.New("--config and --id (without spaces) are required")
	}
	cfg, err := messengerrelay.LoadConfigUnchecked(*path)
	if err != nil {
		return err
	}
	pub, err := messengerrelay.IdentityPublicKeyOf(cfg.IdentityKeyFile)
	if err != nil {
		return err
	}
	dpub, dpriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	doc, _ := json.MarshalIndent(relayproto.Pairing{
		Version: 1, RelayURL: cfg.PublicURL, RelayKey: base64.StdEncoding.EncodeToString(pub),
		KeyID: *id, PrivateKey: base64.StdEncoding.EncodeToString(dpriv.Seed()),
	}, "", "  ")
	_, _ = fmt.Fprintln(stdout, string(doc))
	_, _ = fmt.Fprintf(stderr, "add to the relay's configuration under devices:\n  - id: %s\n    publicKey: %s\n", *id, base64.StdEncoding.EncodeToString(dpub))
	return nil
}
