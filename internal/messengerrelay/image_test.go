package messengerrelay

import (
	"crypto/ed25519"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blaktron/agentry/pkg/relayproto"
	"gopkg.in/yaml.v3"
)

// TestBuiltImage runs the relay's container image against the fake vendors
// and a test device. It needs a built image and Docker, so it runs only
// when AGENTRY_RELAY_IMAGE names one:
//
//	docker build -f deploy/messenger-relay/Dockerfile -t messenger-relay .
//	AGENTRY_RELAY_IMAGE=messenger-relay go test ./internal/messengerrelay -run TestBuiltImage
func TestBuiltImage(t *testing.T) {
	image := os.Getenv("AGENTRY_RELAY_IMAGE")
	if image == "" {
		t.Skip("AGENTRY_RELAY_IMAGE is not set")
	}
	v := newVendors(t)
	dir := t.TempDir()
	cfg, idKey, devs := testConfig(t, v, dir, relayOpts{})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	cfg.Listen = addr
	raw, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := writeFile(t, dir, "relay.yaml", string(raw))
	// The container runs as another user than the test does.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		_ = os.Chmod(filepath.Join(dir, e.Name()), 0o644)
	}
	_ = os.Chmod(dir, 0o755)

	name := "relay-proof-" + randomID(5)
	name = strings.NewReplacer("_", "x", "-", "x").Replace(name)
	out, err := exec.Command("docker", "run", "-d", "--rm", "--name", name, "--network", "host", "--read-only",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--user", "65532:65532",
		"-v", dir+":"+dir+":ro", image, "serve", "--config", cfgPath).CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })

	deadline := time.Now().Add(20 * time.Second)
	for {
		resp, err := http.Get("http://" + addr + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(deadline) {
			logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
			t.Fatalf("the image did not come up: %s", logs)
		}
		time.Sleep(100 * time.Millisecond)
	}

	r := &testRelay{t: t, ts: &httptest.Server{URL: "http://" + addr}, v: v, cfg: cfg, logs: &syncBuf{}, relayK: idKey.Public().(ed25519.PublicKey), devs: devs}
	runImageProof(t, r, func(d *testDevice) {
		// Revoke the laptop: rewrite the configuration without it and send SIGHUP.
		next := *cfg
		next.Devices = nil
		for _, dv := range cfg.Devices {
			if dv.ID != "laptop" {
				next.Devices = append(next.Devices, dv)
			}
		}
		raw, _ := yaml.Marshal(&next)
		if err := os.WriteFile(cfgPath, raw, 0o644); err != nil { //nolint:gosec // read by the container user
			t.Fatal(err)
		}
		if out, err := exec.Command("docker", "kill", "--signal=HUP", name).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		if !waitClosed(t, d, 5*time.Second) {
			t.Fatal("a device removed from the configuration kept its connection after SIGHUP")
		}
	})

	logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
	for _, f := range append([]string{"image proof message text", "image proof reply text", testPassword, testAuthToken, "acct-token-A"}, r.codes...) {
		if strings.Contains(string(logs), f) {
			t.Errorf("the image's log carries %q", f)
		}
	}
	if !strings.Contains(string(logs), "inbound passed") {
		t.Errorf("the image's log shows no traffic:\n%s", logs)
	}
}

// runImageProof is what a person and a device do with a relay: sign in with
// the relay proved first, pair on each messenger, pass messages both ways,
// end a binding and find it ended.
func runImageProof(t *testing.T, r *testRelay, revoke func(*testDevice)) {
	d := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]))
	acct := r.connect("acct", accountA())
	if !strings.HasPrefix(acct.welcome.DeviceID, "acct:") {
		t.Fatalf("account device: %+v", acct.welcome)
	}

	teams := r.pairTeams(d, "user-1")
	chat := r.pairChat(d)
	sms := r.pairSMS(acct)
	for name, b := range map[string]*relayproto.Frame{"teams": teams, "googlechat": chat, "sms": sms} {
		if b.Token == "" || b.Binding.Kind != name {
			t.Fatalf("%s binding: %+v", name, b)
		}
	}

	const inText, outText = "image proof message text", "image proof reply text"
	r.teams(teamsMsg{id: "img-1", text: inText, user: "user-1"})
	r.chat(chatMsg{name: "spaces/AAAA1/messages/img-2", text: inText, user: "users/42"})
	r.smsCall(smsParams("SMimg3", inText), testAuthToken, "")
	if in := d.next(relayproto.TypeInbound); in.Text != inText {
		t.Fatalf("%+v", in)
	}
	if in := d.next(relayproto.TypeInbound); in.Text != inText {
		t.Fatalf("%+v", in)
	}
	if in := acct.next(relayproto.TypeInbound); in.Text != inText {
		t.Fatalf("%+v", in)
	}
	for _, x := range []struct {
		d *testDevice
		b *relayproto.Frame
	}{{d, teams}, {d, chat}, {acct, sms}} {
		x.d.send(&relayproto.Frame{Type: relayproto.TypeSend, ID: "s-" + x.b.Binding.ID, Binding: &relayproto.Binding{ID: x.b.Binding.ID}, Text: outText})
		if a := x.d.next(relayproto.TypeAck); a.Ref != "s-"+x.b.Binding.ID {
			t.Fatalf("%+v", a)
		}
	}
	for prefix, want := range map[string]string{"/teams/v3/conversations/": outText, "/g/v1/spaces/": outText, "/tw/Accounts/": outText} {
		found := false
		for _, c := range r.v.callsTo(prefix) {
			if strings.Contains(c.Body, outText) || c.Form.Get("Body") == outText {
				found = true
			}
		}
		if !found {
			t.Errorf("no reply reached the fake service at %s (%s)", prefix, want)
		}
	}

	// An ended binding is refused afterwards, and a binding that is kept is renewed.
	d.send(&relayproto.Frame{Type: relayproto.TypeUnbind, ID: "u", Binding: &relayproto.Binding{ID: teams.Binding.ID}})
	d.next(relayproto.TypeAck)
	d.gone()
	d2 := r.connect("laptop", keyAuth("laptop", r.devs["laptop"]), teams.Token, chat.Token)
	if len(d2.welcome.Accepted) != 1 || len(d2.welcome.Rejected) != 1 || d2.welcome.Rejected[0].Reason != "revoked" {
		t.Fatalf("after unbind: %+v", d2.welcome)
	}
	if renewed := d2.next(relayproto.TypeRenew); renewed.Token == "" || renewed.Binding.ID != chat.Binding.ID {
		t.Fatalf("renew: %+v", renewed)
	}

	revoke(d2)

	// A device that does not hold the relay's key cannot take the proof.
	if _, err := (&testRelay{t: t, ts: r.ts, v: r.v, cfg: r.cfg, logs: r.logs, relayK: make([]byte, 32), devs: r.devs}).tryConnect("laptop", keyAuth("laptop", r.devs["laptop"])); err == nil {
		t.Fatal("a device that held another relay's key took this relay's proof")
	}
}
