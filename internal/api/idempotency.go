package api

// Idempotency-Key support for mutating POSTs.
//
// The problem it solves is narrow and real: a client that retries a POST it
// never saw the response to must not create a second org, webhook, or ruleset
// release. The mechanism is a claim-then-record row keyed by
// (user, endpoint, key):
//
//   - first request under a key inserts the claim and runs the handler, then
//     records the status+body;
//   - a retry with the SAME request body replays the recorded response, or —
//     if the first attempt is still in flight — answers 409 rather than
//     racing it;
//   - a retry with a DIFFERENT body is a 409: the key is a promise about one
//     request, and silently returning some other request's answer would be
//     worse than an error;
//   - past idempotencyTTL the row means nothing: a request under the key
//     claims it afresh, and the hourly sweep deletes it.
//
// Keys are per user because the table is keyed on the caller: one tenant's
// key can never collide with, or read, another's.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/blaktron/agentry/internal/auth"
	"github.com/blaktron/agentry/internal/queue"
	storegen "github.com/blaktron/agentry/internal/store/gen"
)

const (
	idempotencyHeader = "Idempotency-Key"
	idempotencyMaxLen = 255
	// idempotencyTTL bounds how long a response is replayable. Long enough to
	// cover any realistic client retry schedule, short enough that the table
	// stays small.
	idempotencyTTL = 24 * time.Hour
	// idempotencyFinishTimeout bounds saving an answer or releasing a claim,
	// neither of which ends with the request.
	idempotencyFinishTimeout = 5 * time.Second
)

// JobIdempotencySweep deletes idempotency records past their expiry, and seals
// every answer a record holds unsealed. The worker role enqueues it hourly and
// once at start (pkg/extension/agentryd.go).
const JobIdempotencySweep = "idempotency.sweep"

// registerIdempotencySweep wires the sweep onto a queue worker.
func (s *Server) registerIdempotencySweep(q queue.Client) {
	if q == nil {
		return
	}
	q.Register(JobIdempotencySweep, func(ctx context.Context, _ queue.Job) error {
		if s.st == nil {
			return nil
		}
		n, err := s.q().PurgeExpiredIdempotencyKeys(ctx)
		if err != nil {
			return err
		}
		if n > 0 {
			s.log.InfoContext(ctx, "idempotency: expired records deleted", "count", n)
		}
		sealed, err := s.SealSavedAnswers(ctx)
		if sealed > 0 {
			s.log.InfoContext(ctx, "idempotency: answers sealed", "count", sealed)
		}
		return err
	})
}

// idempotency carries the state one guarded request needs to finish.
type idempotency struct {
	active   bool
	key      string
	endpoint string
	userID   uuid.UUID
	srv      *Server
	// body is the request body, buffered so the handler can still read it.
	done bool
}

// beginIdempotent inspects the Idempotency-Key header. It returns:
//
//	handled = true  → the response has already been written (replay or 409);
//	                  the caller must return immediately.
//	ik            → the guard to finish with ik.complete / ik.abandon.
//
// Requests without the header are unguarded and pass straight through, so the
// header stays opt-in.
func (s *Server) beginIdempotent(w http.ResponseWriter, r *http.Request, endpoint string) (ik *idempotency, handled bool) {
	key := r.Header.Get(idempotencyHeader)
	if key == "" || s.st == nil {
		return &idempotency{}, false
	}
	if len(key) > idempotencyMaxLen {
		problemValidation(w, r, "The Idempotency-Key must be at most 255 characters.")
		return nil, true
	}
	p := principalFrom(r.Context())
	if p.Anonymous {
		// Nothing to key on; the route's own authz will refuse anyway.
		return &idempotency{}, false
	}

	hash, err := hashRequestBody(w, r)
	if err != nil {
		problemBadRequest(w, r, "Could not read the request body.")
		return nil, true
	}

	row, err := s.q().ClaimIdempotencyKey(r.Context(), storegen.ClaimIdempotencyKeyParams{
		Key: key, UserID: p.UserID, Endpoint: endpoint, RequestHash: hash,
		ExpiresAt: time.Now().Add(idempotencyTTL),
	})
	if err != nil {
		s.log.ErrorContext(r.Context(), "idempotency claim", "err", err, "endpoint", endpoint)
		problemInternal(w, r)
		return nil, true
	}
	if !row.Claimed && row.Expired {
		// A row past its expiry is no request's any more, whether that one
		// was answered or never finished.
		n, err := s.q().TakeOverExpiredIdempotencyKey(r.Context(), storegen.TakeOverExpiredIdempotencyKeyParams{
			UserID: p.UserID, Endpoint: endpoint, Key: key, RequestHash: hash,
			ExpiresAt: time.Now().Add(idempotencyTTL),
		})
		if err != nil {
			s.log.ErrorContext(r.Context(), "idempotency claim", "err", err, "endpoint", endpoint)
			problemInternal(w, r)
			return nil, true
		}
		if n == 0 {
			// Another request took it over first and is running.
			problemConflict(w, r, "A request with this Idempotency-Key is still in flight. Retry when it finishes.")
			return nil, true
		}
		row.Claimed = true
	}
	if row.Claimed {
		return &idempotency{active: true, key: key, endpoint: endpoint, userID: p.UserID, srv: s}, false
	}

	// The key existed already.
	if row.RequestHash != hash {
		problemConflict(w, r, "This Idempotency-Key already carried a different request body.")
		return nil, true
	}
	if row.ResponseStatus == nil {
		problemConflict(w, r, "A request with this Idempotency-Key is still in flight. Retry when it finishes.")
		return nil, true
	}
	answer := row.ResponseBody
	if len(row.ResponseSealed) > 0 {
		if answer, err = s.openAnswer(row.UserID, row.Endpoint, row.Key, row.ResponseSealed); err != nil {
			s.log.ErrorContext(r.Context(), "idempotency replay", "err", err, "endpoint", endpoint)
			problemConflict(w, r, "The first request with this Idempotency-Key finished, but its answer can no longer be read. Look up what it made, or send a new key.")
			return nil, true
		}
	}
	w.Header().Set("Idempotency-Replayed", "true")
	if len(answer) == 0 {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(int(*row.ResponseStatus))
		return nil, true
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(int(*row.ResponseStatus))
	_, _ = w.Write(answer)
	return nil, true
}

// answerSealer seals the saved answer of one row. Its key is the row's own,
// so an answer opens only for the caller, the route and the Idempotency-Key it
// was given to.
func (s *Server) answerSealer(userID uuid.UUID, endpoint, key string) (*auth.Sealer, error) {
	return s.sealer.For("saved answer " + userID.String() + "\x00" + endpoint + "\x00" + key)
}

func (s *Server) sealAnswer(userID uuid.UUID, endpoint, key string, answer []byte) ([]byte, error) {
	sl, err := s.answerSealer(userID, endpoint, key)
	if err != nil {
		return nil, err
	}
	return sl.Seal(answer)
}

func (s *Server) openAnswer(userID uuid.UUID, endpoint, key string, sealed []byte) ([]byte, error) {
	sl, err := s.answerSealer(userID, endpoint, key)
	if err != nil {
		return nil, err
	}
	return sl.Open(sealed)
}

// SealSavedAnswers moves every answer in response_body, sealed, into
// response_sealed, and reports how many.
func (s *Server) SealSavedAnswers(ctx context.Context) (int, error) {
	n := 0
	for {
		rows, err := s.q().ListUnsealedAnswers(ctx, 100)
		if err != nil || len(rows) == 0 {
			return n, err
		}
		for _, row := range rows {
			sealed, err := s.sealAnswer(row.UserID, row.Endpoint, row.Key, row.ResponseBody)
			if err != nil {
				return n, err
			}
			done, err := s.q().SealSavedAnswer(ctx, storegen.SealSavedAnswerParams{
				UserID: row.UserID, Endpoint: row.Endpoint, Key: row.Key, ResponseSealed: sealed,
			})
			if err != nil {
				return n, err
			}
			n += int(done)
		}
	}
}

// complete records the response, sealed, so a retry replays it verbatim. body
// may be nil for status-only responses. The change is made by now, so the claim is
// never released after this, and the record is written even when the client has
// gone: its retry is what the record is for.
func (ik *idempotency) complete(r *http.Request, status int, body any) {
	if ik == nil || !ik.active || ik.done {
		return
	}
	ik.done = true
	var sealed []byte
	if body != nil {
		raw, err := json.Marshal(body)
		if err == nil {
			sealed, err = ik.srv.sealAnswer(ik.userID, ik.endpoint, ik.key, raw)
		}
		if err != nil {
			ik.srv.log.ErrorContext(r.Context(), "idempotency record: answer not saved", "err", err, "endpoint", ik.endpoint)
		}
	}
	st := int32(status)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), idempotencyFinishTimeout)
	defer cancel()
	if err := ik.srv.q().CompleteIdempotencyKey(ctx, storegen.CompleteIdempotencyKeyParams{
		UserID: ik.userID, Endpoint: ik.endpoint, Key: ik.key,
		ResponseStatus: &st, ResponseSealed: sealed,
	}); err != nil {
		// A lost record only costs a client its replay; it never affects the
		// mutation, which already committed.
		ik.srv.log.WarnContext(ctx, "idempotency record", "err", err, "endpoint", ik.endpoint)
	}
}

// abandon drops an unfinished claim so a failed attempt does not lock the key
// out for a day. Deferred by guarded handlers; complete() disarms it.
func (ik *idempotency) abandon(r *http.Request) {
	if ik == nil || !ik.active || ik.done {
		return
	}
	ik.done = true
	// The request's own context may already be cancelled by the time a
	// handler unwinds, so this cleanup detaches from it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), idempotencyFinishTimeout)
	defer cancel()
	if err := ik.srv.q().ReleaseIdempotencyKey(ctx, storegen.ReleaseIdempotencyKeyParams{
		UserID: ik.userID, Endpoint: ik.endpoint, Key: ik.key,
	}); err != nil {
		ik.srv.log.WarnContext(ctx, "idempotency release", "err", err, "endpoint", ik.endpoint)
	}
}

// idempotencyMaxBody bounds what a guarded request may carry. The largest
// guarded body is a cli-upload archive (10 MB post-filter), and the upload
// handler's own cap, maxUploadBytes, is also 16 MiB. The two must stay
// equal or this one larger: a smaller cap here would turn a real upload
// with an Idempotency-Key into a 400 that the handler itself would accept.
const idempotencyMaxBody = 16 << 20

// hashRequestBody buffers and hashes the body, leaving r.Body re-readable.
//
// A multipart body is hashed by its PARTS — each part's field name, file
// name and bytes, in order — not by its raw bytes: every multipart encoder
// picks a fresh random boundary, so a byte-for-byte hash would make a
// client's honest retry of the same upload a 409 "different request body".
// JSON and other bodies hash as sent.
func hashRequestBody(w http.ResponseWriter, r *http.Request) (string, error) {
	if r.Body == nil {
		return hex.EncodeToString(sha256.New().Sum(nil)), nil
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, idempotencyMaxBody))
	if err != nil {
		return "", err
	}
	_ = r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(raw))

	if mt, params, perr := mime.ParseMediaType(r.Header.Get("Content-Type")); perr == nil && strings.HasPrefix(mt, "multipart/") && params["boundary"] != "" {
		h := sha256.New()
		mr := multipart.NewReader(bytes.NewReader(raw), params["boundary"])
		for {
			part, err := mr.NextPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				// Not parseable as multipart after all: fall back to the
				// raw bytes, which is never wrong, only stricter.
				sum := sha256.Sum256(raw)
				return hex.EncodeToString(sum[:]), nil
			}
			_, _ = fmt.Fprintf(h, "%s\x00%s\x00", part.FormName(), part.FileName())
			if _, err := io.Copy(h, part); err != nil {
				return "", err
			}
			_, _ = h.Write([]byte{0})
		}
		return hex.EncodeToString(h.Sum(nil)), nil
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
