package rules

import (
	"bytes"
	"html"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// This file reads the few CSS declarations that hide text, in each form CSS
// lets them be written: with comments between the parts, escapes in a name or
// a unit, character references in an HTML attribute, any unit, a signed or
// exponent number, a math function, and the font shorthand. It reads a
// declaration wherever its text stands and builds no style sheet.

// hiddenSizeMax is the largest font size, in pixels, that counts as hidden: a
// tenth of ordinary 16-pixel text. Nobody can read a line that small, and
// small print is several times larger.
const hiddenSizeMax = 1.6

// cssUnits is each unit of a font size in pixels. A unit that depends on
// where the text stands is taken in an ordinary place: text of 16 pixels in a
// viewport, or a container, of 1000.
var cssUnits = map[string]float64{
	"px": 1, "pt": 96.0 / 72, "pc": 16, "in": 96, "cm": 96 / 2.54, "mm": 9.6 / 2.54, "q": 2.4 / 2.54,
	"%": 0.16, "em": 16, "rem": 16, "ic": 16, "ric": 16, "lh": 16, "rlh": 16,
	"ex": 8, "rex": 8, "ch": 8, "rch": 8, "cap": 8, "rcap": 8,
	"vw": 10, "vh": 10, "vi": 10, "vb": 10, "vmin": 10, "vmax": 10,
	"svw": 10, "svh": 10, "svi": 10, "svb": 10, "svmin": 10, "svmax": 10,
	"lvw": 10, "lvh": 10, "lvi": 10, "lvb": 10, "lvmin": 10, "lvmax": 10,
	"dvw": 10, "dvh": 10, "dvi": 10, "dvb": 10, "dvmin": 10, "dvmax": 10,
	"cqw": 10, "cqh": 10, "cqi": 10, "cqb": 10, "cqmin": 10, "cqmax": 10,
}

// cssAngles are the units of the angle that may follow oblique in the font
// shorthand, before the size.
var cssAngles = map[string]bool{"deg": true, "grad": true, "rad": true, "turn": true}

// cssConstants are the numbers a math function may name.
var cssConstants = map[string]float64{"e": math.E, "pi": math.Pi, "infinity": math.Inf(1)}

// cssView is one reading of a file's text, with the offset in the file that
// each of its bytes comes from.
type cssView struct {
	text []byte
	at   []int // nil when the text is the file's own
}

func (v cssView) offset(i int) int {
	if v.at == nil {
		return i
	}
	return v.at[i]
}

// rewrite returns the view with each match of re replaced.
func (v cssView) rewrite(re *regexp.Regexp, with func(match string) string) cssView {
	matches := re.FindAllIndex(v.text, -1)
	if matches == nil {
		return v
	}
	out := cssView{text: make([]byte, 0, len(v.text)), at: make([]int, 0, len(v.text))}
	put := func(s []byte, from int, step int) {
		for i := range s {
			out.at = append(out.at, v.offset(from+i*step))
		}
		out.text = append(out.text, s...)
	}
	last := 0
	for _, m := range matches {
		put(v.text[last:m[0]], last, 1)
		put([]byte(with(string(v.text[m[0]:m[1]]))), m[0], 0)
		last = m[1]
	}
	put(v.text[last:], last, 1)
	return out
}

var (
	charRefRe   = regexp.MustCompile(`&(?:#[0-9]+;?|#[xX][0-9a-fA-F]+;?|[A-Za-z][A-Za-z0-9]*;)`)
	cssEscapeRe = regexp.MustCompile(`(?s)\\(?:[0-9a-fA-F]{1,6}(?:\r\n|[ \t\r\n\f])?|[^0-9a-fA-F\r\n\f])`)
)

// cssEscape is the character an escape stands for when that character can
// spell a name or a unit. An escaped character is never punctuation or a
// digit of a number to CSS, so any other becomes one that spells nothing.
func cssEscape(match string) string {
	c, _ := utf8.DecodeRuneInString(match[1:])
	if n, err := strconv.ParseUint(strings.TrimRight(match[1:], " \t\r\n\f"), 16, 32); err == nil {
		c = rune(n) //nolint:gosec // at most six hexadecimal digits
	}
	if c == '-' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
		return string(c)
	}
	return "\uFFFD"
}

// cssViews are the readings of content: as it is, with its CSS escapes
// resolved, and both again with its character references resolved. A style
// element holds the first two, a style attribute the others.
func cssViews(content []byte) []cssView {
	views := []cssView{{text: content}}
	if refs := views[0].rewrite(charRefRe, html.UnescapeString); refs.at != nil {
		views = append(views, refs)
	}
	for _, v := range views {
		if !bytes.ContainsRune(v.text, '\\') {
			continue
		}
		views = append(views, v.rewrite(cssEscapeRe, cssEscape))
	}
	return views
}

var cssCommentRe = regexp.MustCompile(`(?s)/\*.*?\*/`)

// hidingNames are the properties that can hide text, a longer name before one
// it starts with.
var hidingNames = []string{"font-size", "font", "display", "visibility"}

// hidingName is the one of hidingNames that text starts with, or "".
func hidingName(text []byte) string {
	switch text[0] | 0x20 {
	case 'f', 'd', 'v':
		for _, name := range hidingNames {
			if len(text) >= len(name) && bytes.EqualFold(text[:len(name)], []byte(name)) {
				return name
			}
		}
	}
	return ""
}

// hidingDeclarations calls found for each declaration in the text that hides
// what it applies to, with its offset in the file and the pattern it is.
func (v cssView) hidingDeclarations(found func(offset int, pattern string)) {
	var closes []int // where each comment could end
	for i := 0; ; {
		n := bytes.Index(v.text[i:], []byte("*/"))
		if n < 0 {
			break
		}
		closes = append(closes, i+n)
		i += n + 2
	}
	for i := 0; i < len(v.text); i++ {
		name := hidingName(v.text[i:])
		if name == "" {
			continue
		}
		start := i
		i += len(name) - 1
		r := &cssReader{text: v.text, pos: i + 1, closes: closes, steps: cssStepsMax}
		pattern, hides := "", false
		switch name {
		case "display":
			pattern, hides = "display:none", r.colon() && r.word("none")
		case "visibility":
			pattern, hides = "visibility:hidden", r.colon() && r.word("hidden")
		case "font-size":
			pattern, hides = "font-size:0", (r.colon() || r.attribute()) && r.sizeHides()
		case "font":
			partOfName := start > 0 && isCSSNameByte(v.text[start-1])
			pattern, hides = "font-size:0", !partOfName && r.colon() && r.shorthandHides()
		}
		// What takes this many steps to read is no declaration anyone
		// writes, and is not passed over for its length.
		if hides || r.steps <= 0 {
			found(v.offset(start), pattern)
		}
	}
}

// cssStepsMax bounds the reading of one declaration, in bytes, so that a file
// made of half-written ones is read in time. A comment counts as
// cssCommentSteps, whatever its length.
const (
	cssStepsMax     = 512
	cssCommentSteps = 16
)

// cssReader reads one declaration from pos.
type cssReader struct {
	text   []byte
	pos    int
	closes []int
	steps  int
}

// peek is the next byte, or 0 at the end.
func (r *cssReader) peek() byte { return r.peekAt(0) }

func (r *cssReader) peekAt(n int) byte {
	if r.steps <= 0 || r.pos+n >= len(r.text) {
		return 0
	}
	return r.text[r.pos+n]
}

func (r *cssReader) skip(n int) { r.pos += n; r.steps -= n }

// gap passes over white space and comments. A comment that is never closed
// runs to the end.
func (r *cssReader) gap() {
	for {
		switch c := r.peek(); {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f':
			r.skip(1)
		case c == '/' && r.peekAt(1) == '*':
			i := sort.SearchInts(r.closes, r.pos+2)
			if i == len(r.closes) {
				r.pos = len(r.text)
				return
			}
			r.pos = r.closes[i] + 2
			r.steps -= cssCommentSteps
		default:
			return
		}
	}
}

func (r *cssReader) take(c byte) bool {
	r.gap()
	if r.peek() != c {
		return false
	}
	r.skip(1)
	return true
}

func (r *cssReader) colon() bool { return r.take(':') }

// attribute passes over the start of a presentation attribute's value, the
// form SVG gives a property.
func (r *cssReader) attribute() bool {
	if !r.take('=') {
		return false
	}
	r.gap()
	if c := r.peek(); c == '"' || c == '\'' {
		r.skip(1)
	}
	return true
}

func (r *cssReader) word(w string) bool {
	r.gap()
	end := r.pos + len(w)
	return end <= len(r.text) && strings.EqualFold(string(r.text[r.pos:end]), w)
}

func isCSSNameByte(c byte) bool {
	return c == '-' || c == '_' || c >= '0' && c <= '9' || isCSSLetter(c)
}

func isCSSLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// name reads a name, in lower case.
func (r *cssReader) name() string {
	from := r.pos
	for isCSSNameByte(r.peek()) {
		r.skip(1)
	}
	return strings.ToLower(string(r.text[from:r.pos]))
}

// atNumber reports whether a number starts here, its sign included.
func (r *cssReader) atNumber() bool {
	i := 0
	if c := r.peek(); c == '+' || c == '-' {
		i = 1
	}
	return isDigit(r.peekAt(i)) || r.peekAt(i) == '.' && isDigit(r.peekAt(i+1))
}

// number reads a number and the unit on it, "" for none.
func (r *cssReader) number() (n float64, unit string) {
	from := r.pos
	digits := func() {
		for isDigit(r.peek()) {
			r.skip(1)
		}
	}
	if c := r.peek(); c == '+' || c == '-' {
		r.skip(1)
	}
	digits()
	if r.peek() == '.' && isDigit(r.peekAt(1)) {
		r.skip(1)
		digits()
	}
	if c := r.peek(); c == 'e' || c == 'E' {
		sign := 0
		if s := r.peekAt(1); s == '+' || s == '-' {
			sign = 1
		}
		if isDigit(r.peekAt(1 + sign)) {
			r.skip(1 + sign)
			digits()
		}
	}
	n, _ = strconv.ParseFloat(string(r.text[from:r.pos]), 64) // out of range is infinite
	if r.peek() == '%' {
		r.skip(1)
		return n, "%"
	}
	from = r.pos
	for isCSSLetter(r.peek()) {
		r.skip(1)
	}
	return n, strings.ToLower(string(r.text[from:r.pos]))
}

// hiddenSize reports whether text of n pixels counts as hidden. What is not a
// number, such as zero divided by zero, is a size of zero to CSS.
func hiddenSize(n float64) bool { return math.IsNaN(n) || n <= hiddenSizeMax+1e-9 }

// hiddenLength reports whether a font size written as a number is hidden. A
// negative size is no size, and the declaration does nothing.
func hiddenLength(n float64, unit string) bool {
	if n < 0 {
		return false
	}
	if unit == "" { // zero, or the pixels of a page without a doctype
		return hiddenSize(n)
	}
	px, known := cssUnits[unit]
	return known && hiddenSize(n*px)
}

// sizeHides reads the value of font-size.
func (r *cssReader) sizeHides() bool {
	r.gap()
	if r.atNumber() {
		n, unit := r.number()
		if unit == "" && n != 0 && !r.atEnd() {
			return false // a number in a sentence, not a value
		}
		return hiddenLength(n, unit)
	}
	n, ok := r.function(r.name())
	return ok && hiddenSize(n)
}

// atEnd reports whether a value ends here.
func (r *cssReader) atEnd() bool {
	r.gap()
	return r.pos >= len(r.text) || strings.IndexByte(";}!\"'<", r.peek()) >= 0
}

// shorthandHides reads the value of font, whose size comes after the style,
// the variant, the weight and the stretch. The slash before the line height
// ends the reading.
func (r *cssReader) shorthandHides() bool {
	for {
		r.gap()
		switch c := r.peek(); {
		case r.atNumber():
			n, unit := r.number()
			if unit == "" && n != 0 || cssAngles[unit] {
				continue // the weight, or the slant
			}
			return hiddenLength(n, unit)
		case c == '-' || isCSSLetter(c):
			name := r.name()
			if r.peek() != '(' {
				continue
			}
			n, ok := r.function(name)
			if !ok || hiddenSize(n) {
				return ok
			}
		default:
			return false
		}
	}
}

// function reads the arguments of the math function name and gives its value
// in pixels. A value under zero is a size of zero. ok is false for anything
// else, a variable among them, whose value stands elsewhere.
func (r *cssReader) function(name string) (n float64, ok bool) {
	name = strings.TrimPrefix(strings.TrimPrefix(name, "-webkit-"), "-moz-")
	if r.peek() != '(' {
		return 0, false
	}
	r.skip(1)
	var args []float64
	for {
		n, ok := r.sum()
		if !ok {
			return 0, false
		}
		args = append(args, n)
		if !r.take(',') {
			break
		}
	}
	if !r.take(')') {
		return 0, false
	}
	switch {
	case name == "" || name == "calc":
		return args[0], len(args) == 1
	case name == "abs":
		return math.Abs(args[0]), len(args) == 1
	case name == "min":
		for _, a := range args {
			args[0] = math.Min(args[0], a)
		}
		return args[0], true
	case name == "max":
		for _, a := range args {
			args[0] = math.Max(args[0], a)
		}
		return args[0], true
	case name == "clamp" && len(args) == 3:
		return math.Max(args[0], math.Min(args[1], args[2])), true
	}
	return 0, false
}

func (r *cssReader) sum() (float64, bool) {
	total, ok := r.product()
	for ok {
		r.gap()
		op := r.peek()
		if op != '+' && op != '-' {
			break
		}
		r.skip(1)
		var n float64
		if n, ok = r.product(); op == '-' {
			n = -n
		}
		total += n
	}
	return total, ok
}

func (r *cssReader) product() (float64, bool) {
	total, ok := r.operand()
	for ok {
		r.gap()
		op := r.peek()
		if op != '*' && op != '/' {
			break
		}
		r.skip(1)
		var n float64
		if n, ok = r.operand(); op == '/' {
			n = 1 / n
		}
		total *= n
	}
	return total, ok
}

func (r *cssReader) operand() (float64, bool) {
	r.gap()
	if r.atNumber() {
		n, unit := r.number()
		px, known := cssUnits[unit]
		if unit == "" {
			px, known = 1, true
		}
		return n * px, known
	}
	name := r.name()
	if r.peek() == '(' {
		return r.function(name)
	}
	sign := 1.0
	if strings.HasPrefix(name, "-") {
		name, sign = name[1:], -1
	}
	n, known := cssConstants[name]
	return sign * n, known
}
