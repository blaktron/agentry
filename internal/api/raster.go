package api

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"time"

	"golang.org/x/sync/semaphore"
)

// Decoding a picture somebody else supplied, within bounds. Its size on the
// wire says little of the memory its pixels take, so what a decode will need
// is worked out from the headers first, and the decodes running at once share
// one allowance for the whole process.

const (
	// imgMaxPixels bounds a picture's canvas.
	imgMaxPixels = 4096 * 4096
	// imgMaxFrames and imgMaxAnimationPixels bound an animation: how many
	// frames it has, and the pixels of all of them together. The decoder
	// holds every frame in memory. One past either bound is served as its
	// first frame.
	imgMaxFrames          = 1000
	imgMaxAnimationPixels = 4 * imgMaxPixels
	// imgDecodeBudget is the memory all decodes running at once may take. A
	// picture that needs more than all of it is decoded alone.
	imgDecodeBudget = 384 << 20
	// imgDecodeTimeout bounds one picture's wait for its share of the budget
	// and its decode and encode together.
	imgDecodeTimeout = 10 * time.Second
)

// imgDecodes is process-wide, since the memory it stands for is.
var imgDecodes = semaphore.NewWeighted(imgDecodeBudget)

// rasterFormats names which of the standard library's decoders a caller
// admits. The proxy takes all three; a logo takes PNG and JPEG only, since
// an animated GIF is not a logo.
type rasterFormats uint8

const (
	rasterGIF rasterFormats = 1 << iota
	rasterJPEG
	rasterPNG
)

var (
	// errRasterUnsupported is a format no admitted decoder reads: SVG and
	// everything else. There is no sanitiser for SVG in this repository
	// and there will not be one by accident; a refused format is a 415.
	errRasterUnsupported = errors.New("unsupported image format")
	// errRasterTooLarge is more pixels than the decoder may allocate.
	errRasterTooLarge = errors.New("image too large")
	// errRasterBusy is a picture that did not get its share of the decode
	// budget, or was not done, within imgDecodeTimeout. Another try may work.
	errRasterBusy = errors.New("image not decoded in time")
)

// reencodeRaster decodes body with the standard library and encodes it
// again from the decoded pixels, so the bytes a browser receives were
// written by this process and never by whoever supplied the upload.
// The image proxy and the organization logo share it: one path, one set
// of refusals. The format is
// what the bytes are, not what a header or a file name claimed. The report
// design's logo has its own, pkg/reportdesign's
// NormalizeLogo, which the CLI and the desktop import too and which always
// writes PNG, scaled to fit.
func reencodeRaster(ctx context.Context, body []byte, admit rasterFormats) ([]byte, string, error) {
	cfg, format, err := image.DecodeConfig(bytes.NewReader(body))
	if err != nil {
		return nil, "", errRasterUnsupported
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width*cfg.Height > imgMaxPixels {
		return nil, "", errRasterTooLarge
	}
	pixels := int64(cfg.Width) * int64(cfg.Height)
	// What a pixel can cost while it is decoded and encoded, at worst: a
	// GIF's index and its encoded form; a PNG's four 16-bit channels and an
	// interlace pass beside them; a JPEG's four components, each with the
	// coefficients a progressive one keeps until its last scan.
	var cost int64
	still := false
	switch {
	case format == "gif" && admit&rasterGIF != 0:
		frames, all := gifFrames(body)
		if still = frames > imgMaxFrames || all > imgMaxAnimationPixels; still {
			all = pixels
		}
		cost = 3 * all
	case format == "png" && admit&rasterPNG != 0:
		cost = 12 * pixels
	case format == "jpeg" && admit&rasterJPEG != 0:
		cost = 24 * pixels
	default:
		return nil, "", errRasterUnsupported
	}
	cost = min(cost, imgDecodeBudget)

	ctx, cancel := context.WithTimeout(ctx, imgDecodeTimeout)
	defer cancel()
	if err := imgDecodes.Acquire(ctx, cost); err != nil {
		return nil, "", errRasterBusy
	}
	defer imgDecodes.Release(cost)

	var out bytes.Buffer
	if err := transcode(contextReader{ctx, bytes.NewReader(body)}, contextWriter{ctx, &out}, format, cfg, still); err != nil {
		if ctx.Err() != nil {
			return nil, "", errRasterBusy
		}
		return nil, "", err
	}
	return out.Bytes(), "image/" + format, nil
}

// transcode decodes one picture from r and encodes its pixels to w; still
// keeps an animation's first frame only.
func transcode(r io.Reader, w io.Writer, format string, cfg image.Config, still bool) error {
	switch format {
	case "gif":
		g, err := decodeGIF(r, cfg, still)
		if err != nil || len(g.Image) == 0 {
			return errRasterUnsupported
		}
		return gif.EncodeAll(w, g)
	case "jpeg":
		img, err := jpeg.Decode(r)
		if err != nil {
			return errRasterUnsupported
		}
		return jpeg.Encode(w, img, &jpeg.Options{Quality: 85})
	case "png":
		img, err := png.Decode(r)
		if err != nil {
			return errRasterUnsupported
		}
		return png.Encode(w, img)
	}
	return errRasterUnsupported
}

// decodeGIF reads every frame of a GIF, or its first alone on the same
// canvas. gif.Decode stops reading after the first, so the others are never
// allocated.
func decodeGIF(r io.Reader, cfg image.Config, still bool) (*gif.GIF, error) {
	if !still {
		return gif.DecodeAll(r)
	}
	img, err := gif.Decode(r)
	if err != nil {
		return nil, err
	}
	frame, ok := img.(*image.Paletted)
	if !ok {
		return nil, errRasterUnsupported
	}
	return &gif.GIF{
		Image: []*image.Paletted{frame}, Delay: []int{0},
		Config: image.Config{Width: cfg.Width, Height: cfg.Height},
	}, nil
}

// The blocks of a GIF, as image/gif reads them.
const (
	gifExtension       = 0x21
	gifImageDescriptor = 0x2C
	gifPlainText       = 0x01
	gifApplication     = 0xFF
	gifColorTable      = 0x80
)

// gifFrames counts a GIF's frames and the pixels of all of them together
// without decoding any, by stepping over the blocks exactly as image/gif's
// decoder does. It stops at the first byte that is not a block's, or where
// the file ends: the decoder gives up there too, so the frames it allocates
// are never more than the frames counted here.
func gifFrames(b []byte) (frames int, pixels int64) {
	// skip steps over n bytes; colorTable over the table a flags byte
	// announces; blocks over a chain of data sub-blocks and its terminator.
	skip := func(n int) bool {
		if n > len(b) {
			return false
		}
		b = b[n:]
		return true
	}
	colorTable := func(flags byte) bool {
		return flags&gifColorTable == 0 || skip(3<<(1+flags&7))
	}
	blocks := func() bool {
		for len(b) > 0 {
			n := int(b[0])
			if !skip(1 + n) {
				return false
			}
			if n == 0 {
				return true
			}
		}
		return false
	}
	if len(b) < 13 {
		return 0, 0
	}
	flags := b[10]
	if !skip(13) || !colorTable(flags) {
		return 0, 0
	}
	for len(b) > 1 {
		switch b[0] {
		case gifExtension:
			label := b[1]
			if !skip(2) {
				return frames, pixels
			}
			// What the decoder reads before the data sub-blocks: a
			// plain-text header at its fixed length, whatever length it
			// states, and an application's name, after which the
			// sub-blocks follow even when the name is empty.
			header := 0
			switch {
			case label == gifPlainText:
				header = 13
			case label == gifApplication && len(b) > 0:
				header = 1 + int(b[0])
			}
			if !skip(header) || !blocks() {
				return frames, pixels
			}
		case gifImageDescriptor:
			if len(b) < 10 {
				return frames, pixels
			}
			w, h := int64(b[5])|int64(b[6])<<8, int64(b[7])|int64(b[8])<<8
			frames++
			pixels += w * h
			flags := b[9]
			// The descriptor, the frame's own colour table, the code size
			// byte, then the frame's data.
			if !skip(10) || !colorTable(flags) || !skip(1) || !blocks() {
				return frames, pixels
			}
		default:
			return frames, pixels
		}
	}
	return frames, pixels
}

// contextReader and contextWriter stop a decode or an encode, which take no
// context of their own, at the next buffer they read or write.
type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (c contextReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

type contextWriter struct {
	ctx context.Context
	w   io.Writer
}

func (c contextWriter) Write(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.w.Write(p)
}
