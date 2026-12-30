package gitsrv

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/blaktron/agentry/internal/auth"
	"github.com/blaktron/agentry/internal/registry"
)

// TestAnAddressHoldsHalfARepositorysSlots: an address at its share of one
// repository's slots waits behind itself, while another address is served on
// the same repository and the first is served on another.
func TestAnAddressHoldsHalfARepositorysSlots(t *testing.T) {
	h := &Handler{sem: make(chan struct{}, 8), perRepo: newRepoSemaphores(4), perClient: newClientSemaphores(8), perShare: newShareSemaphores(4)}
	const one, other = "203.0.113.7", "198.51.100.9"
	repo := uuid.New()
	acquire := func(repo uuid.UUID, client string) (func(), error) {
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		return h.acquireGit(ctx, repo, client)
	}
	var held []func()
	hold := func(repo uuid.UUID, client string) {
		t.Helper()
		release, err := acquire(repo, client)
		if err != nil {
			t.Fatalf("%s: %v", client, err)
		}
		held = append(held, release)
	}
	hold(repo, one)
	hold(repo, one)
	if _, err := acquire(repo, one); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a third operation of one address on one repository: %v, want it to wait", err)
	}
	hold(repo, other)
	hold(repo, other)
	hold(uuid.New(), one)
	for _, release := range held {
		release()
	}
	if len(h.sem) != 0 || h.perRepo.tracked() != 0 || h.perClient.tracked() != 0 || h.perShare.tracked() != 0 {
		t.Fatalf("slots left held: global %d, repositories %d, addresses %d, shares %d", len(h.sem), h.perRepo.tracked(), h.perClient.tracked(), h.perShare.tracked())
	}
	if one := newShareSemaphores(1); one.capacity != 1 {
		t.Fatalf("a repository with one slot gives an address %d of it, want 1", one.capacity)
	}
}

// slotServer serves upload-pack and receive-pack of one empty repository
// through the handler's rpc, on a real connection.
func slotServer(t *testing.T, stall time.Duration) (*Handler, *httptest.Server) {
	t.Helper()
	repos := limitsStore(t)
	agent := registry.Agent{ID: uuid.New(), RepoID: uuid.New()}
	if err := repos.InitBare(t.Context(), agent.RepoID, "main"); err != nil {
		t.Fatal(err)
	}
	h := &Handler{
		repos: repos, log: slog.New(slog.DiscardHandler),
		sem: make(chan struct{}, 8), perRepo: newRepoSemaphores(1), perClient: newClientSemaphores(8), perShare: newShareSemaphores(1),
		opTimeout: time.Minute, postReceiveTimeout: time.Minute, stallTimeout: stall,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.rpc(w, r, agent, &auth.Principal{Anonymous: true}, auth.AgentRoleNone, refView{}, "upload-pack", nil)
	}))
	t.Cleanup(srv.Close)
	return h, srv
}

// TestAFetchTakesItsSlotOnceItHasAsked: a client that has not sent its
// request yet holds no slot of the repository, so another client's fetch is
// served meanwhile, and one that sends nothing for long is answered and let
// go.
func TestAFetchTakesItsSlotOnceItHasAsked(t *testing.T) {
	h, srv := slotServer(t, 1500*time.Millisecond)
	slow, more := io.Pipe()
	defer func() { _ = more.Close() }()
	type answer struct {
		status int
		err    error
	}
	answered := make(chan answer, 1)
	go func() {
		res, err := srv.Client().Post(srv.URL, "application/x-git-upload-pack-request", slow)
		if err != nil {
			answered <- answer{err: err}
			return
		}
		_ = res.Body.Close()
		answered <- answer{status: res.StatusCode}
	}()
	if _, err := more.Write([]byte("0")); err != nil {
		t.Fatal(err)
	}
	for h.perClient.tracked() == 0 {
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL, strings.NewReader("0000"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("a fetch beside a client that has not asked yet: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("a fetch beside a client that has not asked yet: %d", res.StatusCode)
	}
	select {
	case a := <-answered:
		if a.err == nil && a.status != http.StatusRequestTimeout {
			t.Fatalf("a client that sent nothing more: %d, want 408", a.status)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("a client that sent nothing more was never let go")
	}
	for deadline := time.Now().Add(10 * time.Second); h.perClient.tracked() != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the budget is still held")
		}
	}
}

// TestAPacedConnectionIsKept: a request within the limits leaves none of them
// on its connection, which serves the next request after a longer pause than
// any single read or write may take.
func TestAPacedConnectionIsKept(t *testing.T) {
	_, srv := slotServer(t, 200*time.Millisecond)
	for i := range 2 {
		res, err := srv.Client().Post(srv.URL, "application/x-git-upload-pack-request", strings.NewReader("0000"))
		if err != nil {
			t.Fatalf("request %d: %v", i+1, err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("request %d: %d", i+1, res.StatusCode)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// TestAnAnswerNobodyTakesEnds: writing to a client that reads nothing fails
// once the limit is over.
func TestAnAnswerNobodyTakesEnds(t *testing.T) {
	ended := make(chan error, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn := &paced{ctx: r.Context(), rc: http.NewResponseController(w), stall: 200 * time.Millisecond}
		defer conn.done()
		_, err := io.Copy(conn.writer(w), endless{})
		ended <- err
	}))
	defer srv.Close()
	c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: git.test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-ended:
		if err == nil {
			t.Fatal("an endless answer ended without an error")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("an answer nobody takes never ended")
	}
}

type endless struct{}

func (endless) Read(b []byte) (int, error) { return len(b), nil }

// TestAQuietSSHFetchEnds: an SSH fetch whose client neither sends nor takes
// anything gives its slots back, though the client keeps the channel open.
func TestAQuietSSHFetchEnds(t *testing.T) {
	h, _ := slotServer(t, 300*time.Millisecond)
	agent := registry.Agent{ID: uuid.New(), RepoID: uuid.New()}
	if err := h.repos.InitBare(t.Context(), agent.RepoID, "main"); err != nil {
		t.Fatal(err)
	}
	silent, keep := io.Pipe()
	defer func() { _ = keep.Close() }()
	done := make(chan int, 1)
	go func() {
		s := &SSHServer{h: h}
		done <- s.execGit(t.Context(), &fakeChannel{in: silent}, "203.0.113.7", "upload-pack", "", agent, &auth.Principal{Anonymous: true}, auth.AgentRoleNone, refView{})
	}()
	select {
	case code := <-done:
		if code == 0 {
			t.Fatal("a fetch that was cut off reported success")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("a quiet fetch never ended")
	}
	if h.perClient.tracked() != 0 || h.perRepo.tracked() != 0 || h.perShare.tracked() != 0 || len(h.sem) != 0 {
		t.Fatal("slots left held after a quiet fetch")
	}
}

// TestWaitingForASlotIsNotQuiet: an SSH fetch that waits for its slot longer
// than a client may be quiet is served when its turn comes.
func TestWaitingForASlotIsNotQuiet(t *testing.T) {
	const stall = 300 * time.Millisecond
	h, _ := slotServer(t, stall)
	agent := registry.Agent{ID: uuid.New(), RepoID: uuid.New()}
	if err := h.repos.InitBare(t.Context(), agent.RepoID, "main"); err != nil {
		t.Fatal(err)
	}
	release, err := h.acquireGit(t.Context(), agent.RepoID, "198.51.100.9")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() {
		s := &SSHServer{h: h}
		done <- s.execGit(t.Context(), &fakeChannel{in: strings.NewReader("0000")}, "203.0.113.7", "upload-pack", "", agent, &auth.Principal{Anonymous: true}, auth.AgentRoleNone, refView{})
	}()
	time.Sleep(3 * stall)
	release()
	if code := <-done; code != 0 {
		t.Fatalf("a fetch that waited for its slot ended with %d", code)
	}
}
