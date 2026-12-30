package webhook

import (
	"bytes"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
)

const (
	specPath        = "../../schemas/openapi.yaml"
	conventionsPage = "../../docs/api-conventions.md"
)

// The API description names the events an endpoint can subscribe to; the list
// is the server's own.
func TestTheDescribedEventsAreTheCatalogue(t *testing.T) {
	doc, err := openapi3.NewLoader().LoadFromFile(specPath)
	if err != nil {
		t.Fatal(err)
	}
	var described []string
	for _, v := range doc.Components.Schemas["WebhookEventType"].Value.Enum {
		described = append(described, v.(string))
	}
	if !slices.Equal(described, AllEvents()) {
		t.Errorf("the API description lists %v, and the catalogue is %v", described, AllEvents())
	}
}

// The API description's words for the signature match what Sign writes.
func TestTheDescribedSignatureIsWhatIsSigned(t *testing.T) {
	doc, err := openapi3.NewLoader().LoadFromFile(specPath)
	if err != nil {
		t.Fatal(err)
	}
	about := doc.Tags.Get("webhooks").Description
	for _, want := range []string{SignatureHeader + ": t=<unix seconds>,v1=<hex HMAC-SHA256>", "five minutes", "`whsec_` included", "a dot and the body's bytes"} {
		if !strings.Contains(strings.Join(strings.Fields(about), " "), want) {
			t.Errorf("the webhooks description does not say %q", want)
		}
	}
	if got := Sign([]byte("whsec_x"), []byte("{}"), time.Unix(1700000000, 0)); !regexp.MustCompile(`^t=1700000000,v1=[0-9a-f]{64}$`).MatchString(got) {
		t.Errorf("Sign writes %q, which is not the described form", got)
	}
	if MaxSignatureAge != 5*time.Minute {
		t.Errorf("the described window is five minutes and the code's is %s", MaxSignatureAge)
	}
}

// The receiver the documentation gives accepts what Sign writes, and refuses
// another body, another secret and an old signature.
func TestTheDocumentedReceiverTakesOurSignature(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed")
	}
	page, err := os.ReadFile(conventionsPage)
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile("(?s)```python\n(import hashlib, hmac, time\n.*?)```").FindSubmatch(page)
	if m == nil {
		t.Fatal("the conventions page has no receiver")
	}
	now := time.Now()
	body := []byte(`{"event":"version.published"}`)
	for _, tc := range []struct {
		name, header string
		body         []byte
		want         string
	}{
		{"ours", Sign([]byte("whsec_test"), body, now), body, "True"},
		{"another body", Sign([]byte("whsec_test"), body, now), []byte("{}"), "False"},
		{"another secret", Sign([]byte("whsec_other"), body, now), body, "False"},
		{"an old one", Sign([]byte("whsec_test"), body, now.Add(-time.Hour)), body, "False"},
		{"not a signature", "sha256=00", body, "False"},
	} {
		script := append(bytes.Clone(m[1]), "\nimport sys\nprint(verify(b'whsec_test', sys.argv[1], sys.argv[2].encode()))\n"...)
		out, err := exec.Command(python, "-I", "-c", string(script), tc.header, string(tc.body)).CombinedOutput() //nolint:gosec // the page's own code
		if err != nil {
			t.Fatalf("%s: %v: %s", tc.name, err, out)
		}
		if got := strings.TrimSpace(string(out)); got != tc.want {
			t.Errorf("%s: the documented receiver says %s, want %s", tc.name, got, tc.want)
		}
	}
}
