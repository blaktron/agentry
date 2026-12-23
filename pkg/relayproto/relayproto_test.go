package relayproto

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	in := &Frame{Type: TypeSend, ID: "1", Binding: &Binding{ID: "b"}, Text: "héllo"}
	b, err := Encode(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Decode(b)
	if err != nil || out.V != Version || out.Text != "héllo" || out.Binding.ID != "b" {
		t.Fatalf("%+v %v", out, err)
	}
}

func TestDecodeRefuses(t *testing.T) {
	big := `{"v":1,"type":"send","text":"` + strings.Repeat("x", MaxFrameBytes) + `"}`
	manyRunes := `{"v":1,"type":"send","text":"` + strings.Repeat("é", MaxTextRunes+1) + `"}`
	toks := make([]string, MaxBindings+1)
	manyBind, _ := json.Marshal(map[string]any{"v": 1, "type": "auth", "bindings": toks})
	cases := map[string]string{
		"not json":       `x`,
		"empty":          ``,
		"array":          `[]`,
		"no version":     `{"type":"send"}`,
		"other version":  `{"v":2,"type":"send"}`,
		"no type":        `{"v":1}`,
		"unknown field":  `{"v":1,"type":"send","extra":true}`,
		"trailing":       `{"v":1,"type":"ack"} {"v":1,"type":"ack"}`,
		"too big":        big,
		"too many runes": manyRunes,
		"long id":        `{"v":1,"type":"send","id":"` + strings.Repeat("i", MaxIDBytes+1) + `"}`,
		"long token":     `{"v":1,"type":"auth","auth":{"method":"account","token":"` + strings.Repeat("t", MaxTokenBytes+1) + `"}}`,
		"many bindings":  string(manyBind),
		"bad kind":       `{"v":1,"type":"pair_offer","kind":"fax"}`,
	}
	for name, c := range cases {
		if _, err := Decode([]byte(c)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSignedProofs(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	sig := SignHello(priv, "n", "c", "https://relay.example")
	if !VerifyHello(pub, sig, "n", "c", "https://relay.example") {
		t.Fatal("a good signature failed")
	}
	for name, ok := range map[string]bool{
		"other key":      VerifyHello(otherPub, sig, "n", "c", "https://relay.example"),
		"other nonce":    VerifyHello(pub, sig, "n2", "c", "https://relay.example"),
		"other client":   VerifyHello(pub, sig, "n", "c2", "https://relay.example"),
		"other audience": VerifyHello(pub, sig, "n", "c", "https://elsewhere.example"),
		"not base64":     VerifyHello(pub, "!!", "n", "c", "https://relay.example"),
		"short":          VerifyHello(pub, "AAAA", "n", "c", "https://relay.example"),
		"as a proof":     VerifyProof(pub, sig, "n", "c", "https://relay.example"),
	} {
		if ok {
			t.Errorf("%s verified", name)
		}
	}
	pr := SignProof(priv, "n", "c", "https://relay.example")
	if !VerifyProof(pub, pr, "n", "c", "https://relay.example") {
		t.Fatal("a good proof failed")
	}
	for name, ok := range map[string]bool{
		"other key":      VerifyProof(otherPub, pr, "n", "c", "https://relay.example"),
		"other nonce":    VerifyProof(pub, pr, "n2", "c", "https://relay.example"),
		"other client":   VerifyProof(pub, pr, "n", "c2", "https://relay.example"),
		"other audience": VerifyProof(pub, pr, "n", "c", "https://elsewhere.example"),
		"as a hello":     VerifyHello(pub, pr, "n", "c", "https://relay.example"),
	} {
		if ok {
			t.Errorf("%s verified", name)
		}
	}
}

func TestPairingCodes(t *testing.T) {
	if NormalizeCode(" ab-cd 12\n") != "ABCD12" {
		t.Fatal("normalise")
	}
	if len(CodeAlphabet) != 31 || strings.ContainsAny(CodeAlphabet, "01ILO") {
		t.Fatal("the alphabet has characters read alike")
	}
	if bits := float64(CodeLen) * 4.95; bits < 50 {
		t.Fatalf("a code has only %.1f bits", bits)
	}
	if got := FormatCode("ABCDEFGHJKM"); got != "ABCD-EFGH-JKM" || NormalizeCode(got) != "ABCDEFGHJKM" {
		t.Fatalf("format: %s", got)
	}
}

func TestParsePairing(t *testing.T) {
	seed := base64.StdEncoding.EncodeToString(make([]byte, 32))
	pub := base64.StdEncoding.EncodeToString(make([]byte, 32))
	good := `{"version":1,"relay_url":"https://r.example","relay_key":"` + pub + `","key_id":"laptop","private_key":"` + seed + `"}`
	p, priv, rk, err := ParsePairing([]byte(good))
	if err != nil || p.KeyID != "laptop" || len(priv) != ed25519.PrivateKeySize || len(rk) != ed25519.PublicKeySize {
		t.Fatalf("%v", err)
	}
	for _, bad := range []string{`{}`, strings.Replace(good, `"version":1`, `"version":2`, 1), strings.Replace(good, seed, "x", 1), strings.Replace(good, `"relay_key":"`+pub+`"`, `"relay_key":"x"`, 1)} {
		if _, _, _, err := ParsePairing([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
