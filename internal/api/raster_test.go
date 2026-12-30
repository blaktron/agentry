package api

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/color"
	"image/gif"
	"image/png"
	"testing"
	"time"
)

// gifParts is a two-colour w×h GIF cut into the bytes before its first frame
// and the bytes of one frame, so that a test can put as many frames and other
// blocks together as it needs.
func gifParts(t testing.TB, w, h int) (head, frame []byte) {
	t.Helper()
	pal := color.Palette{color.Black, color.White}
	var b bytes.Buffer
	if err := gif.EncodeAll(&b, &gif.GIF{
		Image: []*image.Paletted{image.NewPaletted(image.Rect(0, 0, w, h), pal)}, Delay: []int{0},
		Config: image.Config{Width: w, Height: h, ColorModel: pal},
	}); err != nil {
		t.Fatal(err)
	}
	all := b.Bytes()
	const headLen = 13 + 2*3 // the screen descriptor and a table of two colours
	if all[headLen] != gifImageDescriptor {
		t.Fatalf("the frame does not start at %d: % x", headLen, all[:headLen+4])
	}
	return all[:headLen], all[headLen : len(all)-1]
}

const gifTrailer = "\x3b"

func join(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func decodedFrames(t *testing.T, body []byte) *gif.GIF {
	t.Helper()
	g, err := gif.DecodeAll(bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// TestAnimationPastTheBoundsIsItsFirstFrame: an animation is decoded whole up
// to the bounds on its frames and on the pixels of all of them, and is its
// first frame, on the same canvas, past either.
func TestAnimationPastTheBoundsIsItsFirstFrame(t *testing.T) {
	for _, c := range []struct {
		name          string
		w, h          int
		frames, serve int
	}{
		{"one frame", 8, 6, 1, 1},
		{"a short animation", 8, 6, 24, 24},
		{"at the frame bound", 2, 2, imgMaxFrames, imgMaxFrames},
		{"past the frame bound", 2, 2, imgMaxFrames + 1, 1},
		{"past the pixel bound", 4096, 4096, 5, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			head, frame := gifParts(t, c.w, c.h)
			body := join(head, bytes.Repeat(frame, c.frames), []byte(gifTrailer))
			out, ctype, err := reencodeRaster(t.Context(), body, rasterGIF)
			if err != nil || ctype != "image/gif" {
				t.Fatalf("%q, %v", ctype, err)
			}
			g := decodedFrames(t, out)
			if len(g.Image) != c.serve {
				t.Errorf("%d frames served of %d, want %d", len(g.Image), c.frames, c.serve)
			}
			if g.Config.Width != c.w || g.Config.Height != c.h {
				t.Errorf("canvas %dx%d, want %dx%d", g.Config.Width, g.Config.Height, c.w, c.h)
			}
		})
	}
}

// TestGIFFramesCountsWhatTheDecoderReads: the count made without decoding
// agrees with the decoder's on every kind of block, also on one whose stated
// length is not the length the decoder reads.
func TestGIFFramesCountsWhatTheDecoderReads(t *testing.T) {
	head, frame := gifParts(t, 5, 4)
	comment := []byte("\x21\xfe\x03abc\x00")
	control := []byte("\x21\xf9\x04\x01\x05\x00\x00\x00")
	loop := []byte("\x21\xff\x0bNETSCAPE2.0\x03\x01\x00\x00\x00")
	noName := []byte("\x21\xff\x00\x03abc\x00")
	text := []byte("\x21\x01\x0c123456789012\x02hi\x00")
	oddText := []byte("\x21\x01\xff123456789012\x02hi\x00")
	for name, body := range map[string][]byte{
		"frames alone":                 join(head, frame, frame),
		"a control before each":        join(head, control, frame, control, frame),
		"a loop and a comment":         join(head, loop, comment, frame, comment, frame),
		"an application with no name":  join(head, frame, noName, frame),
		"plain text":                   join(head, frame, text, frame),
		"plain text of another length": join(head, frame, oddText, frame),
	} {
		t.Run(name, func(t *testing.T) {
			body = join(body, []byte(gifTrailer))
			want := len(decodedFrames(t, body).Image)
			if want != 2 {
				t.Fatalf("setup: the decoder reads %d frames", want)
			}
			if frames, pixels := gifFrames(body); frames != want || pixels != int64(want*5*4) {
				t.Errorf("counted %d frames, %d pixels, want %d and %d", frames, pixels, want, want*5*4)
			}
		})
	}
}

// FuzzGIFFrames: whatever the bytes, a file the decoder reads whole has
// exactly the frames and the pixels counted for it.
func FuzzGIFFrames(f *testing.F) {
	head, frame := gifParts(f, 5, 4)
	f.Add(join(head, frame, frame, []byte(gifTrailer)))
	f.Add(join(head, []byte("\x21\xff\x00\x03abc\x00"), frame, []byte("\x21\x01\xff123456789012\x02hi\x00"), frame, []byte(gifTrailer)))
	f.Add(join(head, []byte("\x21\xf9\x04\x01\x05\x00\x00\x00"), frame, []byte("\x21\xfe\x03abc\x00"), []byte(gifTrailer)))
	f.Fuzz(func(t *testing.T, body []byte) {
		frames, pixels := gifFrames(body)
		if pixels > 1<<20 {
			t.Skip("more to decode than a fuzz run needs")
		}
		g, err := gif.DecodeAll(bytes.NewReader(body))
		if err != nil {
			return
		}
		var want int64
		for _, m := range g.Image {
			want += int64(m.Rect.Dx()) * int64(m.Rect.Dy())
		}
		if frames != len(g.Image) || pixels != want {
			t.Fatalf("counted %d frames of %d pixels, the decoder read %d of %d", frames, pixels, len(g.Image), want)
		}
	})
}

// TestADecodeWaitsForItsShare: a picture is decoded only once its memory is
// free, and one that does not get it, or is not done, in time is told to try
// again rather than refused for what it is.
func TestADecodeWaitsForItsShare(t *testing.T) {
	var body bytes.Buffer
	if err := png.Encode(&body, image.NewGray(image.Rect(0, 0, 3, 2))); err != nil {
		t.Fatal(err)
	}
	if err := imgDecodes.Acquire(t.Context(), imgDecodeBudget); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	_, _, err := reencodeRaster(short, body.Bytes(), rasterPNG)
	imgDecodes.Release(imgDecodeBudget)
	if !errors.Is(err, errRasterBusy) {
		t.Fatalf("with no memory free: %v, want errRasterBusy", err)
	}
	if out, ctype, err := reencodeRaster(t.Context(), body.Bytes(), rasterPNG); err != nil || ctype != "image/png" || len(out) == 0 {
		t.Fatalf("with memory free: %q, %v", ctype, err)
	}

	over, cancel := context.WithCancel(t.Context())
	cancel()
	var out bytes.Buffer
	if err := transcode(contextReader{over, bytes.NewReader(body.Bytes())}, contextWriter{over, &out}, "png", image.Config{Width: 3, Height: 2}, false); err == nil || out.Len() != 0 {
		t.Fatalf("a decode went on after its time was up: %v, %d bytes", err, out.Len())
	}
}
