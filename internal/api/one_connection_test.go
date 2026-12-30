package api_test

// A request that checks a plan's cap does so with one database connection,
// also when the plan is itself read from the database: a server with a single
// connection answers every one of them.

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/blaktron/agentry/internal/api"
	"github.com/blaktron/agentry/internal/config"
	"github.com/blaktron/agentry/internal/entitlements"
	"github.com/blaktron/agentry/internal/store"
)

// databaseResolver answers from the server's own connections, as a resolver
// that keeps its plans in the database does.
type databaseResolver struct {
	entitlements.Resolver
	st *store.Store
}

func (r databaseResolver) Features(ctx context.Context, s entitlements.Subject) (entitlements.Features, error) {
	if err := r.st.Ping(ctx); err != nil {
		return entitlements.Features{}, err
	}
	f, err := r.Resolver.Features(ctx, s)
	f.PrivateAgents = entitlements.Cap{Enabled: true, Max: 50}
	f.Seats = entitlements.Cap{Enabled: true, Max: 50}
	return f, err
}

func (r databaseResolver) Limits(ctx context.Context, s entitlements.Subject) (entitlements.Limits, error) {
	if err := r.st.Ping(ctx); err != nil {
		return entitlements.Limits{}, err
	}
	return r.Resolver.Limits(ctx, s)
}

func TestACapIsCheckedOnOneConnection(t *testing.T) {
	shared := newTestEnv(t)
	url := os.Getenv("AGENTRY_TEST_DATABASE_URL")
	sep := "?"
	if strings.Contains(url, "?") {
		sep = "&"
	}
	st, err := store.Connect(t.Context(), url+sep+"pool_max_conns=1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	cfg := testConfig()
	cfg.Signing.RotateWithoutHandover = true
	srvObj := api.New(cfg, st, nil)
	srvObj.SetEntitlements(databaseResolver{Resolver: entitlements.NewConfigResolver(config.Default().Limits), st: st})
	srv := httptest.NewServer(api.NewHandler(srvObj))
	t.Cleanup(srv.Close)
	srv.Client().Timeout = 20 * time.Second
	env := &testEnv{t: t, srv: srv, srvObj: srvObj, st: st, sfx: shared.sfx}

	owner := env.register("onec")
	sess := env.login(owner)
	agents := "/api/v1/agents"
	create := func(ns, name string) {
		t.Helper()
		env.doJSON(sess, http.MethodPost, agents,
			map[string]any{"namespace": ns, "name": name, "modes": []string{"autonomous"}, "visibility": "private"}, nil, http.StatusCreated)
	}

	create(owner, "first")
	env.doJSON(sess, http.MethodPost, agents+"/"+owner+"/first/retire", nil, nil, http.StatusOK)
	env.doJSON(sess, http.MethodPost, agents+"/"+owner+"/first/restore", nil, nil, http.StatusOK)

	env.doJSON(sess, http.MethodPost, agents,
		map[string]any{"namespace": owner, "name": "second", "modes": []string{"autonomous"}, "visibility": "public"}, nil, http.StatusCreated)
	env.doJSON(sess, http.MethodPatch, agents+"/"+owner+"/second", map[string]any{"visibility": "private"}, nil, http.StatusOK)

	org := "onecorg" + env.sfx
	env.createOrg(sess, org)
	create(org, "third")
	env.joinOrg(sess, org, env.register("onecmember"))

	// An upload that waits for another on the same allocation waits without
	// the connection: the server goes on answering, and takes the upload when
	// the other is done.
	packs := newKnowledgeOwner(env, "onecpack")
	id, key := newPack(t, env, packs, "notes")
	sealed, _, _ := sealedPack(t, knowledgeFiles(), key)
	other, err := shared.st.Pool().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Rollback(context.WithoutCancel(t.Context())) }()
	if _, err := other.Exec(t.Context(), `SELECT pg_advisory_xact_lock(hashtext($1))`, "knowledge:"+ownerOf(t, env, packs).String()); err != nil {
		t.Fatal(err)
	}
	uploaded := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPut, srv.URL+"/api/v1/knowledge/packs/"+id+"/tree", bytes.NewReader(sealed))
		req.Header.Set("Authorization", "Bearer "+packs.pat.pat)
		res, err := srv.Client().Do(req)
		if err != nil {
			uploaded <- 0
			return
		}
		_ = res.Body.Close()
		uploaded <- res.StatusCode
	}()
	for range 10 {
		env.doJSON(sess, http.MethodGet, "/api/v1/user", nil, nil, http.StatusOK)
		time.Sleep(20 * time.Millisecond)
	}
	select {
	case status := <-uploaded:
		t.Fatalf("the upload answered %d while another held its allocation", status)
	default:
	}
	if err := other.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if status := <-uploaded; status != http.StatusAccepted {
		t.Fatalf("the upload answered %d once the allocation was free, want 202", status)
	}
}
