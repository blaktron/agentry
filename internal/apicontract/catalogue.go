package apicontract

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/blaktron/agentry/internal/api"
)

const catalogueHead = `<!-- Written by go run ./scripts/docs/problems from the server's table of
     problem types. Edit internal/api/problem_types.go, not this page. -->

# Problem types

Every error the API answers with is a JSON document of the type
` + "`application/problem+json`" + ` ([RFC 9457](https://www.rfc-editor.org/rfc/rfc9457)):

` + "```json" + `
{
  "type": "%[1]sname-taken",
  "title": "That name is taken",
  "status": 409,
  "detail": "acme already has a QuickAgent of that name. Choose another name for the fork.",
  "instance": "/api/v1/agents/lab/weekly/fork"
}
` + "```" + `

` + "`type`" + ` is the part to act on: it is stable, and its address leads to the
type's entry below. Take the type from the last segment of the path. ` + "`title`" + `
and ` + "`detail`" + ` are for a person to read and may change. ` + "`errors`" + ` lists the fields
that were refused, each with a ` + "`field`" + ` and a ` + "`message`" + `. A type may add members
of its own beside these, which its entry names.

The API reference lists the types each operation can answer with. An extension
of the server, such as hosted runs and credits on the public registry, has
types of its own, which its own operations describe.

| Type | Status | What it means |
|---|---|---|
`

// Catalogue renders the documentation's page of problem types.
func Catalogue() []byte {
	var b strings.Builder
	fmt.Fprintf(&b, catalogueHead, api.ProblemTypeBase)
	for _, p := range api.ProblemTypes() {
		statuses := make([]string, 0, len(p.Statuses))
		for _, s := range p.Statuses {
			statuses = append(statuses, fmt.Sprintf("%d %s", s, http.StatusText(s)))
		}
		fmt.Fprintf(&b, "| <a id=\"%[1]s\"></a>`%[1]s` | %[2]s | %[3]s |\n", p.Slug, strings.Join(statuses, ", "), p.Meaning)
	}
	return []byte(b.String())
}
