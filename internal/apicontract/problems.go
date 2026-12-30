// Package apicontract derives, from the server's own source and tables, what
// the API description must say of each operation: who may call it, the scopes
// a token needs, and the problem types it can answer with. Its tests hold
// schemas/openapi.yaml to it, and the documentation's catalogue of problem
// types is written from it.
package apicontract

// Which problem types an operation can answer with, read from the handlers'
// source: every call that passes the ResponseWriter on is followed within the
// package to the writeProblem calls it reaches. The answer is two bounds. The
// upper one follows every such call. The lower one stops at the functions of
// sharedProblemMappers, which turn any error of a whole family into a
// problem, so an operation that reaches one can answer with some of its types
// and not all. The API description's declaration lies between the two.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/blaktron/agentry/internal/api"
	"github.com/blaktron/agentry/internal/auth"
	"github.com/blaktron/agentry/internal/registry"
)

// sharedProblemMappers answer for the errors of a whole family of routes.
var sharedProblemMappers = map[string]bool{
	"knowledgeProblem": true,
	"voiceProblem":     true,
	"orgGateProblem":   true,
}

// refusalProblems are the writers whose type is an extension's or a caller's
// choice, with the type the core itself gives them.
var refusalProblems = map[string][]problemRef{
	"problemAdmissionRefused": {{http.StatusForbidden, "admission-refused"}},
	"admitModelInput":         nil, // an extension's own refusal of a job
	"problemKnowledgeShipping": {
		{http.StatusUnprocessableEntity, registry.SlugKnowledgeShippingInvalid},
		{http.StatusUnprocessableEntity, registry.SlugKnowledgeShippingUnacknowledged},
	},
}

// statusByName are the http constants the handlers name.
var statusByName = func() map[string]int {
	m := map[string]int{}
	for code := 100; code < 600; code++ {
		if text := http.StatusText(code); text != "" {
			m["Status"+strings.NewReplacer(" ", "", "-", "", "'", "").Replace(text)] = code
		}
	}
	return m
}()

type problemRef struct {
	status int
	slug   string
}

type problemWriter struct {
	refs  map[problemRef]bool
	calls map[string]bool
}

// problemWriters parses the package and returns, by function name, what each
// function that takes a ResponseWriter writes and calls.
func problemWriters(dir string) (map[string]*problemWriter, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || name == "openapi_gen.go" {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
		if err != nil {
			return nil, err
		}
		files = append(files, f)
	}
	var unnamed []string
	out := map[string]*problemWriter{}
	for _, file := range files {
		for _, decl := range file.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			w := responseWriterParam(fd)
			if w == "" || fd.Name.Name == "writeProblem" || fd.Name.Name == "writeProblemWith" {
				continue
			}
			pw := out[fd.Name.Name]
			if pw == nil {
				pw = &problemWriter{refs: map[problemRef]bool{}, calls: map[string]bool{}}
				out[fd.Name.Name] = pw
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || !passes(call, w) {
					return true
				}
				name := calledName(call)
				if name != "writeProblem" && name != "writeProblemWith" {
					// authorize with no organization answers only what every
					// operation can.
					if name == "authorize" && len(call.Args) == 4 && isUUIDNil(call.Args[3]) {
						return true
					}
					pw.calls[name] = true
					return true
				}
				status, slug := problemLiteral(call)
				if slug == "" || status == 0 {
					if _, named := refusalProblems[fd.Name.Name]; !named {
						unnamed = append(unnamed, fset.Position(call.Pos()).String())
					}
					return true
				}
				pw.refs[problemRef{status, slug}] = true
				return true
			})
			for _, ref := range refusalProblems[fd.Name.Name] {
				pw.refs[ref] = true
			}
		}
	}
	if len(unnamed) > 0 {
		return nil, fmt.Errorf("a problem whose status or type is not a literal; name its writer in refusalProblems: %s", strings.Join(unnamed, ", "))
	}
	return out, nil
}

func responseWriterParam(fd *ast.FuncDecl) string {
	for _, p := range fd.Type.Params.List {
		if sel, ok := p.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == "ResponseWriter" && len(p.Names) > 0 {
			return p.Names[0].Name
		}
	}
	return ""
}

func passes(call *ast.CallExpr, name string) bool {
	for _, a := range call.Args {
		if id, ok := a.(*ast.Ident); ok && id.Name == name {
			return true
		}
	}
	return false
}

func calledName(call *ast.CallExpr) string {
	switch f := call.Fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}

func isUUIDNil(e ast.Expr) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "uuid" && sel.Sel.Name == "Nil"
}

func problemLiteral(call *ast.CallExpr) (status int, slug string) {
	if len(call.Args) < 5 {
		return 0, ""
	}
	if sel, ok := call.Args[2].(*ast.SelectorExpr); ok {
		status = statusByName[sel.Sel.Name]
	}
	if lit, ok := call.Args[3].(*ast.BasicLit); ok && lit.Kind == token.STRING {
		slug, _ = strconv.Unquote(lit.Value)
	}
	return status, slug
}

// everyOperationProblems are the middleware's, in front of every operation: a
// credential that does not resolve, one that opens a credits session and
// nothing else or a session's write without its CSRF token, a rate limit, and
// a fault.
var everyOperationProblems = []problemRef{
	{http.StatusUnauthorized, "unauthorized"},
	{http.StatusForbidden, "forbidden"},
	{http.StatusTooManyRequests, "rate-limited"},
	{http.StatusInternalServerError, "internal"},
}

// operationFacts is what the bounds take from the operation itself.
type operationFacts struct {
	method, path string
	// parses: it has a parameter whose value can fail to parse.
	parses bool
	decl   api.RouteDecl
}

// operationProblems is the operation's lower and upper bound.
func operationProblems(writers map[string]*problemWriter, operationID string, facts operationFacts) (lower, upper map[problemRef]bool) {
	handler := strings.ToUpper(operationID[:1]) + operationID[1:]
	walk := func(stop map[string]bool) map[problemRef]bool {
		found, seen := map[problemRef]bool{}, map[string]bool{}
		var visit func(string)
		visit = func(name string) {
			pw := writers[name]
			if pw == nil || seen[name] || stop[name] {
				return
			}
			seen[name] = true
			for ref := range pw.refs {
				found[ref] = true
			}
			for c := range pw.calls {
				visit(c)
			}
		}
		visit(handler)
		for _, ref := range everyOperationProblems {
			found[ref] = true
		}
		if facts.parses {
			found[problemRef{http.StatusBadRequest, "bad-request"}] = true
		}
		if api.RefusesUnactivated(facts.method, facts.path) {
			found[problemRef{http.StatusForbidden, "account-unactivated"}] = true
		}
		return found
	}
	lower, upper = walk(sharedProblemMappers), walk(nil)
	// An organization in its decommission hold refuses the actions that
	// change something, wherever the operation meets its gate.
	hold := problemRef{http.StatusConflict, "org-decommissioning"}
	if act := facts.decl.Action; act != "" && upper[hold] {
		if auth.HoldPermits(act) {
			delete(upper, hold)
		} else {
			lower[hold] = true
		}
	}
	return lower, upper
}
