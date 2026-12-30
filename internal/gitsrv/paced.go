package gitsrv

import (
	"context"
	"io"
	"net/http"
	"time"
)

// paced ends a request whose client sends nothing, or takes nothing of the
// answer, for longer than stall: each read and each write gets that long. A
// stall of zero sets no limit, and neither does a connection that takes no
// deadlines.
type paced struct {
	ctx   context.Context
	rc    *http.ResponseController
	stall time.Duration
}

func (p *paced) reader(r io.Reader) io.Reader { return pacedReader{p, r} }
func (p *paced) writer(w io.Writer) io.Writer { return pacedWriter{p, w} }

// done lifts the limits, which would otherwise outlive the request on a
// connection that is kept.
func (p *paced) done() {
	if p.stall > 0 {
		_ = p.rc.SetReadDeadline(time.Time{})
		_ = p.rc.SetWriteDeadline(time.Time{})
	}
}

type pacedReader struct {
	*paced
	r io.Reader
}

func (p pacedReader) Read(b []byte) (int, error) {
	if err := p.ctx.Err(); err != nil {
		return 0, err
	}
	if p.stall > 0 {
		_ = p.rc.SetReadDeadline(time.Now().Add(p.stall))
	}
	n, err := p.r.Read(b)
	if err != nil && p.stall > 0 {
		// The body has ended. The server goes on reading the connection to
		// notice a client that leaves, and that must not run into the limit.
		_ = p.rc.SetReadDeadline(time.Time{})
	}
	return n, err
}

type pacedWriter struct {
	*paced
	w io.Writer
}

func (p pacedWriter) Write(b []byte) (int, error) {
	if p.stall > 0 {
		_ = p.rc.SetWriteDeadline(time.Now().Add(p.stall))
	}
	return p.w.Write(b)
}

// quietLimit ends an operation that has moved nothing in either direction
// for a while, for a connection whose two directions depend on each other. A
// limit of zero never ends one.
type quietLimit struct {
	limit time.Duration
	timer *time.Timer
}

func newQuietLimit(limit time.Duration, end func()) *quietLimit {
	q := &quietLimit{limit: limit}
	if limit > 0 {
		q.timer = time.AfterFunc(limit, end)
	}
	return q
}

func (q *quietLimit) moved() {
	if q.timer != nil {
		q.timer.Reset(q.limit)
	}
}

func (q *quietLimit) stop() {
	if q.timer != nil {
		q.timer.Stop()
	}
}

func (q *quietLimit) reader(r io.Reader) io.Reader { return quietReader{q, r} }
func (q *quietLimit) writer(w io.Writer) io.Writer { return quietWriter{q, w} }

type quietReader struct {
	*quietLimit
	r io.Reader
}

func (q quietReader) Read(b []byte) (int, error) {
	n, err := q.r.Read(b)
	if n > 0 {
		q.moved()
	}
	return n, err
}

type quietWriter struct {
	*quietLimit
	w io.Writer
}

func (q quietWriter) Write(b []byte) (int, error) {
	n, err := q.w.Write(b)
	if n > 0 {
		q.moved()
	}
	return n, err
}
