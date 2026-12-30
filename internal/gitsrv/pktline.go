package gitsrv

import (
	"bytes"
	"encoding/hex"
	"iter"
	"strings"
	"sync"
)

// commandCapture tees the leading pkt-line command section of a
// receive-pack request (everything before the PACK payload) into a bounded
// buffer for post-receive processing. Never blocks or fails the stream.
type commandCapture struct {
	mu   sync.Mutex
	buf  *bytes.Buffer
	done bool
}

const commandCaptureMax = 64 << 10 // commands are tiny; hard cap regardless

// zeroOID is git's all-zero object id: "no such object" on the old side of a
// create, on the new side of a delete.
const zeroOID = "0000000000000000000000000000000000000000"

func newCommandCapture(buf *bytes.Buffer) *commandCapture {
	return &commandCapture{buf: buf}
}

// seal ends the capture: the buffer is the caller's from here on, though the
// stream may still be written to.
func (c *commandCapture) seal() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.done = true
}

func (c *commandCapture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.done && c.buf.Len() < commandCaptureMax {
		room := commandCaptureMax - c.buf.Len()
		if len(p) < room {
			room = len(p)
		}
		c.buf.Write(p[:room])
		if bytes.Contains(c.buf.Bytes(), []byte("PACK")) {
			c.done = true
		}
	}
	return len(p), nil
}

// pktLines yields the pkt-lines at the front of data, up to the flush-pkt
// that ends the section or the first thing that is not a whole line.
func pktLines(data []byte) iter.Seq[string] {
	return func(yield func(string) bool) {
		rest := data
		for len(rest) >= 4 {
			size, err := hex.DecodeString(string(rest[:4]))
			if err != nil || len(size) != 2 {
				return
			}
			n := int(size[0])<<8 | int(size[1])
			// Zero is the flush-pkt.
			if n < 4 || n > len(rest) || !yield(string(rest[4:n])) {
				return
			}
			rest = rest[n:]
		}
	}
}

// parseReceiveCommands extracts "old new ref" commands from a captured
// receive-pack request prefix. Tolerant: returns what it can parse.
func parseReceiveCommands(data []byte) []RefUpdate {
	var out []RefUpdate
	for line := range pktLines(data) {
		// First command line carries \x00 capability list; strip it.
		if i := strings.IndexByte(line, 0); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSuffix(line, "\n")
		parts := strings.SplitN(line, " ", 3)
		if len(parts) == 3 && len(parts[0]) == 40 && len(parts[1]) == 40 {
			out = append(out, RefUpdate{Old: parts[0], New: parts[1], Ref: parts[2]})
		}
	}
	return out
}
