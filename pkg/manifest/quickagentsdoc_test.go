package manifest_test

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/blaktron/agentry/pkg/gatecases"
	"github.com/blaktron/agentry/pkg/manifest"
	"github.com/blaktron/agentry/pkg/rules"
	"github.com/blaktron/agentry/pkg/ruleset"
)

const quickAgentsDoc = "../../docs/quickagents.md"

// exampleBlock is a file of the page's opening example: a marker with the
// file's name, then the fenced block that holds it.
var exampleBlock = regexp.MustCompile("(?s)<!-- example: ([^ ]+) -->\n\n```[a-z]*\n(.*?)\n```\n")

func readQuickAgentsDoc(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(quickAgentsDoc)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// TestDocsOpeningExampleValidates takes the example the package-format page
// opens with and holds it to what `agentry validate` checks: the manifest
// rules in the context of a public release, warnings included, and the
// offline text scanners. A reader copies those files as they stand.
func TestDocsOpeningExampleValidates(t *testing.T) {
	doc := readQuickAgentsDoc(t)
	files := map[string][]byte{"LICENSE": []byte("MIT License\n")}
	for _, m := range exampleBlock.FindAllStringSubmatch(doc, -1) {
		if _, dup := files[m[1]]; dup {
			t.Fatalf("%s shows %s twice", quickAgentsDoc, m[1])
		}
		files[m[1]] = []byte(m[2] + "\n")
	}
	for _, name := range []string{"agent.yaml", "AGENT.md", "README.md"} {
		if _, ok := files[name]; !ok {
			t.Fatalf("%s has no example block for %s", quickAgentsDoc, name)
		}
	}
	if first := strings.Index(doc, "```yaml"); first > strings.Index(doc, "### ") || !strings.Contains(doc[:first], "<!-- example: agent.yaml -->") {
		t.Errorf("the first manifest on %s is not the whole example", quickAgentsDoc)
	}

	m, err := manifest.Parse(files["agent.yaml"])
	if err != nil {
		t.Fatalf("the example's agent.yaml: %v", err)
	}
	infos := make([]manifest.FileInfo, 0, len(files))
	scan := make([]rules.File, 0, len(files))
	for name, content := range files {
		infos = append(infos, manifest.FileInfo{Path: name, Size: int64(len(content)), IsText: true})
		scan = append(scan, rules.File{Path: name, Content: content})
	}
	for _, issue := range manifest.ValidateInContext(m, manifest.Context{
		Namespace: m.Namespace, Name: m.Name, Public: true, Files: infos,
		ReadFile: func(p string) ([]byte, error) {
			content, ok := files[p]
			if !ok {
				return nil, os.ErrNotExist
			}
			return content, nil
		},
	}) {
		t.Errorf("the example does not validate: %v", issue)
	}

	bundle, err := ruleset.Load()
	if err != nil {
		t.Fatal(err)
	}
	mj, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range rules.RateByDeclaration(rules.Scan(bundle, scan), gatecases.Declaration(mj)) {
		t.Errorf("the scanners report the example: %s %s in %s line %d", f.RuleID, f.Title, f.FilePath, f.LineStart)
	}
}

// TestDocsStateTheQuotas holds the sizes the package-format page states to
// the quotas V8 checks.
func TestDocsStateTheQuotas(t *testing.T) {
	doc := strings.Join(strings.Fields(readQuickAgentsDoc(t)), " ")
	q := manifest.DefaultQuotas()
	mib := func(n int64) string {
		if n%(1<<20) != 0 {
			t.Fatalf("a quota of %d bytes is not a whole number of MiB; say it another way here and on %s", n, quickAgentsDoc)
		}
		return fmt.Sprintf("%d MiB", n>>20)
	}
	files := fmt.Sprintf("%d,%03d", q.MaxFiles/1000, q.MaxFiles%1000)
	for _, want := range []string{
		fmt.Sprintf("at most %s files and %s in the archive, %s per file (%s per image), and %s of text files in total",
			files, mib(q.MaxArchiveBytes), mib(q.MaxFileBytes), mib(q.MaxImageFileBytes), mib(q.MaxTextBytes)),
		fmt.Sprintf("**The size cap** is %s of text for the whole release", mib(q.MaxTextBytes)),
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("%s does not say %q, which is what V8 checks", quickAgentsDoc, want)
		}
	}
}
