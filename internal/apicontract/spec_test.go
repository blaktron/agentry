package apicontract

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/blaktron/agentry/internal/api"
)

const (
	specPath      = "../../schemas/openapi.yaml"
	cataloguePath = "../../docs/problems.md"
	handlersDir   = "../api"
)

type operation struct {
	id, method, path string
	op               *openapi3.Operation
	// params are the operation's own and its path's.
	params openapi3.Parameters
}

func loadSpec(t *testing.T) (*openapi3.T, []operation) {
	t.Helper()
	doc, err := openapi3.NewLoader().LoadFromFile(specPath)
	if err != nil {
		t.Fatalf("load the API description: %v", err)
	}
	var ops []operation
	for path, item := range doc.Paths.Map() {
		for method, op := range item.Operations() {
			ops = append(ops, operation{op.OperationID, method, path, op, append(slices.Clone(item.Parameters), op.Parameters...)})
		}
	}
	sort.Slice(ops, func(i, j int) bool { return ops[i].id < ops[j].id })
	return doc, ops
}

func extension(t *testing.T, op operation, name string, into any) bool {
	t.Helper()
	v, ok := op.op.Extensions[name]
	if !ok {
		t.Errorf("%s declares no %s", op.id, name)
		return false
	}
	raw, err := json.Marshal(v)
	if err == nil {
		err = json.Unmarshal(raw, into)
	}
	if err != nil {
		t.Errorf("%s: %s: %v", op.id, name, err)
		return false
	}
	return true
}

func TestEveryOperationDeclaresWhoMayCallIt(t *testing.T) {
	_, ops := loadSpec(t)
	for _, op := range ops {
		decl, ok := api.RouteAuthzDecl(op.id)
		if !ok {
			t.Errorf("%s has no authorization declaration", op.id)
			continue
		}
		if decl.SelfAuthorized && decl.Caller == "" {
			t.Errorf("%s authorizes itself, and its declaration does not say who it admits (RouteDecl.Caller)", op.id)
			continue
		}
		var got struct {
			Caller string   `json:"caller"`
			Scopes []string `json:"scopes"`
		}
		if !extension(t, op, "x-access", &got) {
			continue
		}
		caller, scopes := decl.Access()
		want := make([]string, 0, len(scopes))
		for _, s := range scopes {
			want = append(want, string(s))
		}
		if got.Caller != string(caller) || !slices.Equal(got.Scopes, want) && len(got.Scopes)+len(want) > 0 {
			t.Errorf("%s: x-access is {caller: %s, scopes: %v}, and the server's is {caller: %s, scopes: %v}", op.id, got.Caller, got.Scopes, caller, want)
		}
	}
}

func TestEveryOperationDeclaresItsProblems(t *testing.T) {
	_, ops := loadSpec(t)
	writers, err := problemWriters(handlersDir)
	if err != nil {
		t.Fatal(err)
	}
	statuses := map[string][]int{}
	for _, p := range api.ProblemTypes() {
		statuses[p.Slug] = p.Statuses
	}
	for _, op := range ops {
		var declared []string
		if !extension(t, op, "x-problem-types", &declared) {
			continue
		}
		if !slices.IsSorted(declared) {
			t.Errorf("%s: x-problem-types is not in alphabetical order", op.id)
		}
		lower, upper := operationProblems(writers, op.id, op.facts())
		for ref := range lower {
			if !slices.Contains(declared, ref.slug) {
				t.Errorf("%s can answer %d %s, which x-problem-types leaves out", op.id, ref.status, ref.slug)
			}
		}
		for _, slug := range declared {
			reached := false
			for ref := range upper {
				reached = reached || ref.slug == slug
			}
			if !reached {
				t.Errorf("%s declares %s, which its handler never writes", op.id, slug)
			}
			for _, s := range statuses[slug] {
				if op.op.Responses.Status(s) == nil {
					t.Errorf("%s declares %s and no %d response", op.id, slug, s)
				}
			}
		}
	}
}

func (op operation) facts() operationFacts {
	decl, _ := api.RouteAuthzDecl(op.id)
	parses := false
	for _, p := range op.params {
		if p.Value.Schema == nil {
			continue
		}
		s := p.Value.Schema.Value
		parses = parses || !s.Type.Is("string") && !s.Type.Is("array") || s.Format == "uuid" || s.Format == "date" || s.Format == "date-time"
	}
	return operationFacts{method: op.method, path: op.path, parses: parses, decl: decl}
}

func TestTheProblemTableIsWhatTheHandlersWrite(t *testing.T) {
	writers, err := problemWriters(handlersDir)
	if err != nil {
		t.Fatal(err)
	}
	written := map[string]map[int]bool{}
	for _, pw := range writers {
		for ref := range pw.refs {
			if written[ref.slug] == nil {
				written[ref.slug] = map[int]bool{}
			}
			written[ref.slug][ref.status] = true
		}
	}
	last := ""
	for _, p := range api.ProblemTypes() {
		if p.Slug <= last {
			t.Errorf("%s is out of alphabetical order", p.Slug)
		}
		last = p.Slug
		for _, s := range p.Statuses {
			if !written[p.Slug][s] {
				t.Errorf("the table has %d %s, which no handler writes", s, p.Slug)
			}
			delete(written[p.Slug], s)
		}
		for s := range written[p.Slug] {
			t.Errorf("a handler writes %s with %d, which the table leaves out", p.Slug, s)
		}
		delete(written, p.Slug)
	}
	for slug := range written {
		t.Errorf("a handler writes %s, which the table leaves out", slug)
	}
}

func TestTheProblemCatalogueIsCurrent(t *testing.T) {
	page, err := os.ReadFile(cataloguePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(page, Catalogue()) {
		t.Error("docs/problems.md is not what the server's table says: go run ./scripts/docs/problems")
	}
}

type tagGroup struct {
	Name string   `json:"name"`
	Tags []string `json:"tags"`
}

func TestEveryTagIsInOneGroup(t *testing.T) {
	doc, ops := loadSpec(t)
	raw, err := json.Marshal(doc.Extensions["x-tagGroups"])
	if err != nil {
		t.Fatal(err)
	}
	var groups []tagGroup
	if err := json.Unmarshal(raw, &groups); err != nil || len(groups) == 0 {
		t.Fatalf("x-tagGroups: %v, %d groups", err, len(groups))
	}
	in := map[string]string{}
	for _, g := range groups {
		for _, tag := range g.Tags {
			if in[tag] != "" {
				t.Errorf("the tag %s is in %s and in %s", tag, in[tag], g.Name)
			}
			in[tag] = g.Name
			if doc.Tags.Get(tag) == nil {
				t.Errorf("%s holds the tag %s, which is not declared", g.Name, tag)
			}
		}
	}
	for _, tag := range doc.Tags {
		if in[tag.Name] == "" {
			t.Errorf("the tag %s is in no group", tag.Name)
		}
	}
	operator := map[string]bool{"Review and platform staff": true, "Jobs and hosts": true}
	for _, op := range ops {
		if len(op.op.Tags) != 1 || in[op.op.Tags[0]] == "" {
			t.Errorf("%s has the tags %v; it takes one, declared", op.id, op.op.Tags)
			continue
		}
		decl, _ := api.RouteAuthzDecl(op.id)
		caller, _ := decl.Access()
		forOperator := caller == api.CallerStaff || caller == api.CallerReviewer || caller == api.CallerJob
		if operator[in[op.op.Tags[0]]] != forOperator {
			t.Errorf("%s is for a %s caller and sits under %s", op.id, caller, in[op.op.Tags[0]])
		}
	}
}

func TestEveryResourceHasAnExample(t *testing.T) {
	doc, ops := loadSpec(t)
	type has struct{ takesBody, answersBody, request, response bool }
	tags := map[string]*has{}
	for _, tag := range doc.Tags {
		tags[tag.Name] = &has{}
	}
	hasExample := func(c openapi3.Content) (is, with bool) {
		m := c.Get("application/json")
		return m != nil, m != nil && (m.Example != nil || len(m.Examples) > 0)
	}
	for _, op := range ops {
		h := tags[op.op.Tags[0]]
		if h == nil {
			continue
		}
		if op.op.RequestBody != nil {
			is, with := hasExample(op.op.RequestBody.Value.Content)
			h.takesBody, h.request = h.takesBody || is, h.request || with
		}
		for status, r := range op.op.Responses.Map() {
			if n, _ := strconv.Atoi(status); n >= 200 && n < 300 {
				is, with := hasExample(r.Value.Content)
				h.answersBody, h.response = h.answersBody || is, h.response || with
			}
		}
	}
	for name, h := range tags {
		if h.takesBody && !h.request {
			t.Errorf("no operation of %s has an example request", name)
		}
		if h.answersBody && !h.response {
			t.Errorf("no operation of %s has an example response", name)
		}
	}
}

func TestTheExamplesFitTheirSchemas(t *testing.T) {
	doc, _ := loadSpec(t)
	if err := doc.Validate(context.Background(), openapi3.EnableExamplesValidation()); err != nil {
		t.Error(err)
	}
}

func TestTheDescriptionSaysWhereToStart(t *testing.T) {
	doc, _ := loadSpec(t)
	for _, want := range []string{"## Start here", "### Sign in or use a token", "### Scopes", "### Your first call", "x-access", "x-problem-types"} {
		if !strings.Contains(doc.Info.Description, want) {
			t.Errorf("the API description's introduction has no %q", want)
		}
	}
}
