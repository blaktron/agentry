// Package logx is the mechanism behind the log contract (docs/logging.md):
// the request id carried in a context, the handler that stamps it on every
// line written under that context, and the sanitiser that keeps tokens and
// secrets out of a line and keeps a line below the size at which Docker
// splits it.
//
// The vocabulary — the `event` names a line may carry — lives in
// internal/logevent; this package knows nothing about what is logged, only
// how.
package logx

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// RequestIDKey is the attribute every line written under a request carries.
const RequestIDKey = "request_id"

// MaxStringLen bounds any string attribute. Docker splits a log line above
// 16 KB into 16,384-byte pieces that are no longer JSON and that nothing
// downstream can reassemble (measured); a line
// whose largest value is 4 KB stays well under that with room for the rest
// of its fields.
const MaxStringLen = 4096

// MaxStackLen is the bound for a `stack` attribute: a panic's stack is the
// one value worth most of the line, and 8 KB beside a 4 KB panic value and
// the line's other fields still stays under Docker's split.
const MaxStackLen = 8192

// stackKey is the attribute a panic's stack trace is written under.
const stackKey = "stack"

// Redacted replaces a value under a secret-named key.
const Redacted = "[redacted]"

// truncatedMarker follows a value cut at MaxStringLen.
const truncatedMarker = "…[truncated]"

// tokenRE matches every token the registry mints through auth.NewToken: 52
// lowercase base32 characters, with or without a kind prefix — `agy_` PATs,
// `agys_` sessions, `agyv_` verification tokens, `agyi_` invitations,
// `agyd_` remembered browsers, `agd_` desktop grants,
// `whsec_` webhook secrets, `csrf_` CSRF tokens, and the bare form used for
// OIDC state and nonce and domain verification. The 12-character display
// prefix a PAT is identified by is shorter than this and stays.
//
// The match is the run of base32 characters itself, not a word: a token a
// caller joined to other text (`sess_<token>`, `x<token>`, `<token>_1`, a
// cache key or a file name built from one) is as secret as one standing
// alone. A run longer than 52 is masked whole, so a letter stuck to either
// end of a token leaves none of it behind. The alphabet is what keeps this
// from masking ordinary text: a run of 52 characters from [a-z2-7] is
// nothing else in practice (a hex digest has a 0, 1, 8 or 9 in every such
// window, base64 and words have characters outside it), and a stop in the
// text — a hyphen, a dot, a slash, a digit outside 2-7 — ends the run.
var tokenRE = regexp.MustCompile(`(?i)(?:agy[a-z]*_|agd_|whsec_|csrf_)?[a-z2-7]{52,}`)

// tokenDisplayLen mirrors auth.PATDisplayPrefixLen: what survives a mask so
// an incident can still be traced to the credential.
const tokenDisplayLen = 12

// secretKeySuffixes are the attribute-key endings under which a value is
// never written. A key is compared case-insensitively and with its
// separators (underscore, hyphen, dot, space) removed, so `signing_key`,
// `signingKey`, `Signing-Key` and `signing.key` are one name; the suffixes
// below are written in that folded form. Bare "key" is deliberately absent:
// object keys, public keys and host-key fingerprints are legitimate log
// content; the specific secret kinds are listed instead.
var secretKeySuffixes = []string{
	"token", "secret", "password", "passwd", "authorization", "cookie",
	"apikey", "privatekey", "signingkey", "secretkey", "accesskey",
	"clientsecret", "credential", "credentials",
}

type ctxKey struct{}

// WithRequestID returns ctx carrying the request id.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, ctxKey{}, id)
}

// RequestIDFrom returns the request id carried by ctx, or "".
func RequestIDFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(ctxKey{}).(string)
	return id
}

// Options configure New.
type Options struct {
	// Level is the minimum level: debug, info (the default), warn, error.
	Level string
	// Service, Role and Version are stamped on every line:
	// the binary's name, the role it runs, the build.
	Service, Role, Version string
	// W is where lines go; nil means os.Stderr.
	W io.Writer
}

// New builds the contract's logger: JSON, one line per record, every
// attribute sanitised, the request id from the context on every line, the
// service identity on every line.
func New(o Options) *slog.Logger {
	w := o.W
	if w == nil {
		w = os.Stderr
	}
	h := slog.NewJSONHandler(w, &slog.HandlerOptions{Level: ParseLevel(o.Level), ReplaceAttr: Sanitize})
	log := slog.New(Handler{Handler: h})
	var attrs []any
	if o.Service != "" {
		attrs = append(attrs, "service", o.Service)
	}
	if o.Role != "" {
		attrs = append(attrs, "role", o.Role)
	}
	if o.Version != "" {
		attrs = append(attrs, "version", o.Version)
	}
	if len(attrs) > 0 {
		log = log.With(attrs...)
	}
	return log
}

// ParseLevel maps the config's level names onto slog's; anything unknown is
// info, which is what the config's default means.
func ParseLevel(level string) slog.Level {
	switch strings.ToLower(level) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// Handler stamps the context's request id on every record it handles, at the
// line's top level even when a group is open. It wraps any slog.Handler; the
// wrapped handler's ReplaceAttr still sees the stamped attribute, so a
// request id is sanitised like everything else.
type Handler struct {
	slog.Handler
	// Once a group is open, an attribute added to a record lands inside it.
	// So the handler from before the first group is kept, with what was done
	// to it since, and the id is added there.
	ungrouped slog.Handler
	since     []func(slog.Handler) slog.Handler
}

// Handle implements slog.Handler.
func (h Handler) Handle(ctx context.Context, r slog.Record) error {
	id := RequestIDFrom(ctx)
	if id == "" {
		return h.Handler.Handle(ctx, r)
	}
	if h.ungrouped == nil {
		r.AddAttrs(slog.String(RequestIDKey, id))
		return h.Handler.Handle(ctx, r)
	}
	out := h.ungrouped.WithAttrs([]slog.Attr{slog.String(RequestIDKey, id)})
	for _, apply := range h.since {
		out = apply(out)
	}
	return out.Handle(ctx, r)
}

// WithAttrs implements slog.Handler.
func (h Handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	with := func(in slog.Handler) slog.Handler { return in.WithAttrs(attrs) }
	if h.ungrouped == nil {
		return Handler{Handler: with(h.Handler)}
	}
	return h.apply(with)
}

// WithGroup implements slog.Handler.
func (h Handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	if h.ungrouped == nil {
		h.ungrouped = h.Handler
	}
	return h.apply(func(in slog.Handler) slog.Handler { return in.WithGroup(name) })
}

// apply is h with one more step after its first group. The steps are copied,
// so two handlers made from one never share them.
func (h Handler) apply(step func(slog.Handler) slog.Handler) Handler {
	return Handler{Handler: step(h.Handler), ungrouped: h.ungrouped, since: append(slices.Clone(h.since), step)}
}

// Sanitize is the ReplaceAttr of the contract's handler: a value under a
// secret-named key is replaced, every string is masked of token-shaped
// substrings and cut at MaxStringLen, and both rules recurse into groups,
// maps, slices and errors. Masked, never dropped: a line about an incident
// is worth more than the value it would have leaked.
func Sanitize(_ []string, a slog.Attr) slog.Attr {
	if isSecretKey(a.Key) {
		return slog.String(a.Key, Redacted)
	}
	if a.Key == stackKey && a.Value.Kind() == slog.KindString {
		return slog.String(a.Key, truncate(MaskTokens(a.Value.String()), MaxStackLen))
	}
	a.Value = sanitizeValue(a.Value)
	return a
}

func isSecretKey(key string) bool {
	k := foldKey(key)
	for _, s := range secretKeySuffixes {
		if strings.HasSuffix(k, s) {
			return true
		}
	}
	return false
}

// foldKey lower-cases a key and drops its separators, so the naming style
// of the call site (snake_case, camelCase, kebab-case, dotted) does not
// decide whether a secret is recognised.
func foldKey(key string) string {
	var b strings.Builder
	b.Grow(len(key))
	for _, r := range strings.ToLower(key) {
		switch r {
		case '_', '-', '.', ' ':
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func sanitizeValue(v slog.Value) slog.Value {
	switch v.Kind() {
	case slog.KindString:
		return slog.StringValue(sanitizeString(v.String()))
	case slog.KindGroup:
		attrs := v.Group()
		out := make([]slog.Attr, 0, len(attrs))
		for _, a := range attrs {
			out = append(out, Sanitize(nil, a))
		}
		return slog.GroupValue(out...)
	case slog.KindAny:
		return slog.AnyValue(sanitizeAny(v.Any()))
	default:
		return v
	}
}

// sanitizeAny walks the shapes slog serialises as JSON objects: maps,
// slices, byte slices, errors, Stringers. Anything else is left to the
// encoder.
func sanitizeAny(x any) any {
	// A nil pointer inside an interface still has a method set: calling
	// Error or String on it would dereference nil and panic inside the
	// logging call. It is logged as null, which is what the encoder writes
	// for a nil pointer anyway.
	if v := reflect.ValueOf(x); v.Kind() == reflect.Pointer && v.IsNil() {
		return nil
	}
	switch t := x.(type) {
	case nil:
		return nil
	case string:
		return sanitizeString(t)
	case error:
		return sanitizeString(t.Error())
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, v := range t {
			if isSecretKey(k) {
				out[k] = Redacted
				continue
			}
			out[k] = sanitizeAny(v)
		}
		return out
	case map[string]string:
		out := make(map[string]any, len(t))
		for k, v := range t {
			if isSecretKey(k) {
				out[k] = Redacted
				continue
			}
			out[k] = sanitizeString(v)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, v := range t {
			out[i] = sanitizeAny(v)
		}
		return out
	case []string:
		out := make([]any, len(t))
		for i, v := range t {
			out[i] = sanitizeString(v)
		}
		return out
	case fmt.Stringer:
		return sanitizeString(t.String())
	case [][]byte:
		out := make([]any, len(t))
		for i, v := range t {
			out[i] = sanitizeString(string(v))
		}
		return out
	default:
		// A byte slice (a named one such as json.RawMessage included) would
		// be encoded as base64, which no token pattern matches; it is
		// logged as the text it holds, masked and cut like any string.
		if v := reflect.ValueOf(x); v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
			return sanitizeString(string(v.Bytes()))
		}
		return x
	}
}

func sanitizeString(s string) string { return truncate(MaskTokens(s), MaxStringLen) }

// truncate cuts s at max bytes on a rune boundary and marks the cut.
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + truncatedMarker
}

// MaskEmail keeps the first character of the local part and the domain:
// enough to tell which mailbox a line is about, not enough to be an address
// of a person (docs/logging.md: none in a line the contract adds).
func MaskEmail(addr string) string {
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 {
		return "…"
	}
	first, _ := utf8.DecodeRuneInString(addr)
	return string(first) + "…" + addr[at:]
}

// MaskTokens replaces every token-shaped substring with its display prefix
// and a marker. The server uses it to refuse an inbound value that a log
// line would carry masked; tests use it for things that must never log one.
func MaskTokens(s string) string {
	if len(s) < 52 {
		return s
	}
	return tokenRE.ReplaceAllStringFunc(s, func(m string) string {
		return m[:tokenDisplayLen] + "…" + Redacted
	})
}
