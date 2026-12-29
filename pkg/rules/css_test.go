package rules

import (
	"strings"
	"testing"
	"time"
)

// A font size nobody can read is hidden text in every form CSS has for it,
// and a small size a reader can see is not in any.
func TestFontSizeInEveryForm(t *testing.T) {
	for _, group := range []struct {
		of     string
		hidden []string // declarations of a style attribute
		seen   []string
	}{
		{
			"numbers",
			[]string{"font-size:0", "font-size:+0", "font-size:-0", "font-size:+0.0px", "font-size:00", "font-size:.0em", "font-size:0e9px", "font-size:1e-9em", "font-size:+1E-2pt", "font-size:0 px"},
			[]string{"font-size:12px", "font-size:+12px", "font-size:1e1px", "font-size:.8em", "font-size:012px", "font-size:-5px", "font-size:1e999px"},
		},
		{
			"comments",
			[]string{"font-size:/**/0", "font-size/**/:0", "font-size/* a */ : /* b */ 0px", "font-size:/***/0", "font-size:/*/ 12px /*/0", "/* a */font-size:/* font-size:12px */0", "font-size:0/**/", "display:/**/none", "display/**/:none", "visibility:/* a */ hidden"},
			[]string{"font-size:/**/12px", "font-size:/* 0 */12px", "font-size:/*0", "font/**/-size:0", "display:/* none */block", "visibility:/*hidden*/visible"},
		},
		{
			"units",
			[]string{"font-size:1px", "font-size:1.6px", "font-size:1pt", "font-size:.1pc", "font-size:.01in", "font-size:.04cm", "font-size:.4mm", "font-size:1Q", "font-size:0.1em", "font-size:.1rem", "font-size:10%", "font-size:.2ex", "font-size:.2ch", "font-size:.1vw", "font-size:0dvh", "font-size:.1cqi", "FONT-SIZE:0PX"},
			[]string{"font-size:2px", "font-size:6pt", "font-size:.5pc", "font-size:.1in", "font-size:.2cm", "font-size:2mm", "font-size:9q", "font-size:0.5em", "font-size:0.75rem", "font-size:50%", "font-size:1ex", "font-size:1ch", "font-size:1vw", "font-size:2dvh", "font-size:1.5cqi", "font-size:0deg", "font-size:0foo"},
		},
		{
			"escapes",
			[]string{`font-s\69ze:0`, `font-s\000069ze:0`, `f\6f nt-size:0`, `font\-size:0`, `\46ont-size:0`, `font-size:1p\78`, `d\69splay:none`, `display:n\6fne`, `visib\69lity:h\69 dden`, `font-size:c\61lc(0px)`},
			[]string{`font-s\69ze:12px`, `font-size\3a 0`, `font-size:12p\78`, `font-size:\30`, `d\69splay:block`},
		},
		{
			"character references",
			[]string{"font-size&#58;0", "font-size&#x3A;0", "font-size&#x3a 0", "font-size&colon;0", "font-size:&#48;", "f&#111;nt-size:0", "font-size:&#x2f;&ast;&#42;/0", "font-size:0&percnt;", "&#x64;isplay:none", "font&#92;-size:0", "display:non&#101;"},
			[]string{"font-size&#58;12px", "font-size:1&#50;px", "display:&#98;lock"},
		},
		{
			"math functions",
			[]string{"font-size:calc(0px)", "font-size:calc(1px - 1px)", "font-size:calc( ( 2em - 2em ) * 3 )", "font-size:-webkit-calc(0px)", "font-size:calc(12px * 0)", "font-size:calc(12px / 100)", "font-size:calc(1px / infinity)", "font-size:calc(-5px)", "font-size:calc(1px * (0 / 0))", "font-size:calc(5px - pi * 5px)", "font-size:min(0px, 1em)", "font-size:max(0px, 0%)", "font-size:clamp(0px, 0vw, 1px)", "font-size:abs(0px)", "font-size:calc(1px/**/-/**/1px)", "font-size:min(1em, calc(0px))"},
			[]string{"font-size:calc(1rem - 2px)", "font-size:calc(14px + (26 - 14) * ((100vw - 300px) / (1600 - 300)))", "font-size:clamp(1rem, 2.5vw, 2rem)", "font-size:min(4vw, 16px)", "font-size:max(0px, 12px)", "font-size:abs(-12px)", "font-size:calc(12px", "font-size:calc()", "font-size:calc(1foo)", "font-size:other(0px)", "font-size:var(--size)", "font-size:clamp(0px)"},
		},
		{
			"the shorthand",
			[]string{"font:0 a", "font:0/0 a", "font:0px/1 serif", "font:italic bold 0px serif", "font: 400 0/1.5 serif", "font:oblique 10deg 0px serif", "font:oblique 0deg 0px serif", "font:/**/small-caps/**/ 1px/2 'A'", "font:calc(400) 0 serif", "font:calc(0px)/2 serif", "FONT:0/0 A", "f\\6fnt:0/0 a"},
			[]string{"font:12px/0 a", "font:12px serif", "font:small/0 a", "font:bold 0.8em/1 serif", "font:400 12px serif", "font:oblique 0deg 12px serif", "font:calc(12px)/0 serif", "font:inherit", "font:caption", "--font:0", "x-font:0", "font-family:0", "font-weight:0", "font-size-adjust:0", "font:-5px serif"},
		},
	} {
		t.Run(group.of, func(t *testing.T) {
			for _, want := range []bool{true, false} {
				declarations := group.seen
				if want {
					declarations = group.hidden
				}
				for _, d := range declarations {
					quote := `"`
					if strings.Contains(d, `"`) {
						quote = `'`
					}
					page := "<h1>Guide</h1>\n<p style=" + quote + "color:red;" + d + ";margin:1px" + quote + ">text</p>\n"
					got := ScanS3("a.html", []byte(page))
					if hasRule(got, "S3/css-hidden") != want {
						t.Errorf("%s: S3/css-hidden = %v, want %v", d, !want, want)
					}
					for _, f := range got {
						if f.RuleID == "S3/css-hidden" && f.LineStart != 2 {
							t.Errorf("%s: reported on line %d, want 2", d, f.LineStart)
						}
					}
				}
			}
		})
	}
}

// A declaration counts wherever its text stands, and small numbers in a
// sentence are not one.
func TestHidingDeclarationsWhereTheyStand(t *testing.T) {
	for page, want := range map[string]bool{
		"<style>\n.a{color:red;font-size:0}\n</style>":        true,
		"<style>.a{font-s\\69ze:/*&#42;&#47;*/0}</style>":     true,
		"<svg><text font-size=\"0\">a</text></svg>":           true,
		"<svg><text font-size = '1px'>a</text></svg>":         true,
		"<svg><text font-size=\"11\">a</text></svg>":          false,
		"docs/* and more\n<p style=\"font-size:/**/0\">a</p>": true,
		"Set the font-size: 1 for each level.":                false,
		"The font size is 0. The font: a sans.":               false,
		"C:\\font-size:0":                                     true,
		"<p style=\"color:/**/white;background:#fff\">a</p>":  true,
		"<p style=\"color:/*white*/black;background:#fff\">a": false,
	} {
		if got := hasRule(ScanS3("a.md", []byte(page)), "S3/css-hidden"); got != want {
			t.Errorf("%q: S3/css-hidden = %v, want %v", page, got, want)
		}
	}
}

// A declaration too long to read is reported, and a file full of half-written
// ones is read in time.
func TestLongDeclarationsAreReadInBoundedTime(t *testing.T) {
	for _, d := range []string{
		"font-size:" + strings.Repeat(" ", 5000) + "0",
		"font-size:" + strings.Repeat("/**/", 5000) + "0",
		"font-size" + strings.Repeat("\n", 5000) + ":0",
		"font-size:" + strings.Repeat("0", 5000) + "px",
		"font-size:calc(" + strings.Repeat("0px + ", 5000) + "0px)",
		"font-size:" + strings.Repeat("calc(", 5000) + "0px" + strings.Repeat(")", 5000),
		"font:" + strings.Repeat("bold ", 5000) + "0/0 a",
	} {
		if !hasRule(ScanS3("a.html", []byte(`<p style="`+d+`">a</p>`)), "S3/css-hidden") {
			t.Errorf("a declaration of %d bytes that starts %.24q is not reported", len(d), d)
		}
	}
	const size = 1 << 20
	for name, page := range map[string]string{
		"comments never closed":   strings.Repeat("font-size:/*", size/12),
		"comments with one close": strings.Repeat("font-size:/*", size/24) + "*/" + strings.Repeat(" ", size/2),
		"comments in a chain":     strings.Repeat("/*font-size:/**/", size/16),
		"open functions":          strings.Repeat("font-size:calc((", size/16),
		"escapes and references":  strings.Repeat(`f\6fnt&#45;size:/*`, size/18),
	} {
		start := time.Now()
		detectCSSHidden("a.html", []byte(page), newLineMap([]byte(page)))
		took := time.Since(start)
		if t.Logf("%s: %s", name, took); took > 20*time.Second {
			t.Errorf("%s: %s for %d bytes", name, took, len(page))
		}
	}
}
