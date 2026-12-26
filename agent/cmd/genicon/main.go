// genicon generates a multi-size .ico from a source image (includes 16/20/24/32/48/64/128/256).
//
// Usage: app/tray icon. The source image can be:
//   - a real high-resolution PNG
//   - a .svg that is "an SVG shell wrapping an embedded base64 PNG" (old-style icon)
//   - a real vector .svg (rasterized with the pure-Go oksvg library)
//
// Key point: for small sizes (<=64) it generates hard-edge bitmaps using "nearest neighbor + alpha
// threshold", to avoid semi-transparent edges producing gray transitions on the gray taskbar when Windows
// scales/composites them (the source of gray solid-color icons).
//
// Commands:
//   genicon <source(svg|png)> <output.ico>          # generate a multi-size ICO
//   genicon png <source(svg|png)> <output.png> [size] # rasterize/scale to a single PNG (default 256; for script copying)
//
// Pure standard library + oksvg; after generation the agent must be rebuilt for it to take effect.

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"image"
	"image/png"
	"os"
	"regexp"
	"strconv"

	ximage "golang.org/x/image/draw"

	"github.com/srwiley/oksvg"
	"github.com/srwiley/rasterx"
)

// sizes are the sizes to generate (pixels). Small sizes are for tray/system small icons, large sizes are
// for app icons/explorer.
var sizes = []int{16, 20, 24, 32, 48, 64, 128, 256}

// hardEdgeMax enables the "nearest neighbor + alpha threshold" hard-edge handling for sizes <= this value;
// sizes above it keep the original smoothing (more natural for larger app icons).
const hardEdgeMax = 64

// svgSupersample is the resolution a vector SVG is first rasterized to, then bilinearly downscaled to each
// small size. When rasterizing directly to the 16px tier with oksvg/rasterx, the fixed-point coordinates
// of a 1700-level viewBox get heavily truncated, breaking circle shapes. Oversampling to a high-resolution
// buffer first keeps geometry exact, then downscaling keeps circles round.
const svgSupersample = 512

func main() {
	args := os.Args[1:]
	if len(args) >= 3 && args[0] == "png" {
		runPng(args[1], args[2], optionalSize(args, 3))
	} else if len(args) == 2 {
		runIco(args[0], args[1])
	} else {
		fmt.Fprintln(os.Stderr, "Usage:\n  genicon <source.svg|png> <output.ico>\n  genicon png <source.svg|png> <output.png> [size]")
		os.Exit(2)
	}
}

// runIco generates a multi-size .ico (vector svg rasterized directly per tier; PNG/embedded-PNG scaled
// with nearest neighbor).
func runIco(src, dst string) {
	data, err := os.ReadFile(src)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to read the source image: %v\n", err)
		os.Exit(1)
	}

	var frames []int
	var pngs [][]byte

	if svg, ok := embeddedPNG(data); ok {
		// Embedded PNG: decode directly at the native resolution, then scale each tier with nearest
		// neighbor (old behavior, preserves fidelity)
		img, err := png.Decode(bytes.NewReader(svg))
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to decode the embedded PNG: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("source: %s (embedded PNG %dx%d)\n", src, img.Bounds().Dx(), img.Bounds().Dy())
		frames, pngs = buildFromImage(img)
	} else if img, err := png.Decode(bytes.NewReader(data)); err == nil {
		// Direct PNG
		fmt.Printf("source: %s (%dx%d)\n", src, img.Bounds().Dx(), img.Bounds().Dy())
		frames, pngs = buildFromImage(img)
	} else if isSVG(data) {
		// Real vector SVG: first rasterize to a high-resolution buffer, then bilinearly downscale to each tier.
		// Rasterizing directly at 16px truncates coordinates and breaks circle shapes; supersampling then
		// downscaling keeps the geometry; bilinear downscaling naturally produces edge antialiasing gradients
		// (rounded like tailscale), so harden is not applied here, to avoid binarizing rounded edges into blocks.
		fmt.Printf("source: %s (vector SVG, supersampled at %dpx then bilinear-downscaled per tier, gradients preserved)\n", src, svgSupersample)
		base, err := renderSVG(data, svgSupersample)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to rasterize the base image: %v\n", err)
			os.Exit(1)
		}
		for _, s := range sizes {
			img := resizeTo(base, s)
			var buf bytes.Buffer
			if err := png.Encode(&buf, img); err != nil {
				fmt.Fprintf(os.Stderr, "failed to encode the %dpx PNG: %v\n", s, err)
				os.Exit(1)
			}
			frames = append(frames, s)
			pngs = append(pngs, buf.Bytes())
		}
	} else {
		fmt.Fprintf(os.Stderr, "the source is neither a PNG nor an SVG: %s\n", src)
		os.Exit(1)
	}

	ico := encodeICO(frames, pngs)
	if err := os.WriteFile(dst, ico, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "failed to write %s: %v\n", dst, err)
		os.Exit(1)
	}
	fmt.Printf("generated: %s (%d bytes, %d sizes)\n", dst, len(ico), len(frames))
}

// runPng rasterizes/scales to a single PNG (genicon png <src> <out> [size]); used by scripts copying icon.png.
func runPng(src, dst string, size int) {
	data, err := os.ReadFile(src)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to read the source image: %v\n", err)
		os.Exit(1)
	}
	var img image.Image
	if svg, ok := embeddedPNG(data); ok {
		if img, err = png.Decode(bytes.NewReader(svg)); err != nil {
			fmt.Fprintf(os.Stderr, "failed to decode the embedded PNG: %v\n", err)
			os.Exit(1)
		}
		img = resizeTo(img, size)
	} else if decoded, derr := png.Decode(bytes.NewReader(data)); derr == nil {
		img = resizeTo(decoded, size)
	} else if isSVG(data) {
		// Supersample then downscale: high-resolution rasterization for geometry, bilinear downscale to the
		// target size, preserving edge gradients.
		if base, rerr := renderSVG(data, svgSupersample); rerr != nil {
			fmt.Fprintf(os.Stderr, "failed to rasterize: %v\n", rerr)
			os.Exit(1)
		} else {
			img = resizeTo(base, size)
		}
	} else {
		fmt.Fprintf(os.Stderr, "the source is neither a PNG nor an SVG: %s\n", src)
		os.Exit(1)
	}

	out, err := os.Create(dst)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create %s: %v\n", dst, err)
		os.Exit(1)
	}
	defer out.Close()
	if err := png.Encode(out, img); err != nil {
		fmt.Fprintf(os.Stderr, "failed to encode the PNG: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("generated PNG: %s (%dx%d)\n", dst, img.Bounds().Dx(), img.Bounds().Dy())
}

// buildFromImage nearest-neighbor-scales a native image (memory) per tier to produce each ICO frame.
func buildFromImage(img image.Image) ([]int, [][]byte) {
	var (
		frames []int
		pngs   [][]byte
	)
	for _, s := range sizes {
		frame := resizeTo(img, s)
		if s <= hardEdgeMax {
			harden(frame)
		}
		var buf bytes.Buffer
		if err := png.Encode(&buf, frame); err != nil {
			fmt.Fprintf(os.Stderr, "failed to encode the %dpx PNG: %v\n", s, err)
			os.Exit(1)
		}
		frames = append(frames, s)
		pngs = append(pngs, buf.Bytes())
	}
	return frames, pngs
}

// embeddedPNG extracts the embedded base64 PNG from SVG text; returns ok=false if absent.
func embeddedPNG(data []byte) ([]byte, bool) {
	re := regexp.MustCompile(`data:image/png;base64,([A-Za-z0-9+/=]+)`)
	m := re.FindSubmatch(data)
	if m == nil {
		return nil, false
	}
	raw, err := base64.StdEncoding.DecodeString(string(m[1]))
	if err != nil {
		return nil, false
	}
	return raw, true
}

// isSVG roughly checks whether this is an SVG (XML text with svg/viewBox).
func isSVG(data []byte) bool {
	head := data
	if len(head) > 4096 {
		head = head[:4096]
	}
	return bytes.Contains(head, []byte("<svg")) || bytes.Contains(head, []byte("viewBox"))
}

// renderSVG rasterizes the vector SVG to a size×size RGBA with oksvg.
func renderSVG(data []byte, size int) (*image.RGBA, error) {
	icon, err := oksvg.ReadIconStream(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	icon.SetTarget(0, 0, float64(size), float64(size))
	rgba := image.NewRGBA(image.Rect(0, 0, size, size))
	scanner := rasterx.NewScannerGV(size, size, rgba, rgba.Bounds())
	d := rasterx.NewDasher(size, size, scanner)
	icon.Draw(d, 1.0) // oksvg's Draw returns only void; errors are raised at parse time
	return rgba, nil
}

// resizeTo bilinearly interpolates to a size×size NRGBA.
// Uses BiLinear (rather than nearest neighbor) to keep small icons smooth - a shrinking circle stays a
// circle; x/image's bilinear correctly handles premultiplied/non-premultiplied conversion, avoiding edge
// color tint.
func resizeTo(src image.Image, size int) *image.NRGBA {
	out := image.NewNRGBA(image.Rect(0, 0, size, size))
	ximage.BiLinear.Scale(out, out.Bounds(), src, src.Bounds(), ximage.Over, nil)
	return out
}

// harden binarizes alpha: alpha>=128 becomes fully opaque (color kept), otherwise fully transparent.
//
// (P3-76) Only the *image.NRGBA branch is reachable: harden's sole call site is buildFromImage, which always
// passes a resizeTo() result (an *image.NRGBA). The former *image.RGBA case matched oksvg's output, but the
// vector-SVG path no longer binarizes its frames, so it was dead and is removed.
func harden(img image.Image) {
	if im, ok := img.(*image.NRGBA); ok {
		for i := 0; i < len(im.Pix); i += 4 {
			if im.Pix[i+3] < 0x80 {
				im.Pix[i+3] = 0
				continue
			}
			im.Pix[i+3] = 0xff
		}
	}
}

// encodeICO packs multiple PNGs into an ICO (Vista+ supports PNG as image data).
func encodeICO(frames []int, pngs [][]byte) []byte {
	var buf bytes.Buffer
	// ICONDIR
	buf.Write([]byte{0, 0, 1, 0, byte(len(frames)), 0})
	// Directory entries
	offset := 6 + 16*len(frames)
	for i := range pngs {
		w := frames[i]
		if w >= 256 {
			w = 0 // 0 means 256
		}
		buf.WriteByte(byte(w))
		buf.WriteByte(byte(w))
		buf.WriteByte(0) // colors
		buf.WriteByte(0) // reserved
		var u16 [2]byte
		binary.LittleEndian.PutUint16(u16[:], 1) // planes
		buf.Write(u16[:])
		binary.LittleEndian.PutUint16(u16[:], 32) // bitcount
		buf.Write(u16[:])
		var u32 [4]byte
		binary.LittleEndian.PutUint32(u32[:], uint32(len(pngs[i])))
		buf.Write(u32[:])
		binary.LittleEndian.PutUint32(u32[:], uint32(offset))
		buf.Write(u32[:])
		offset += len(pngs[i])
	}
	// Image data
	for _, p := range pngs {
		buf.Write(p)
	}
	return buf.Bytes()
}

// optionalSize reads the optional [size] argument, default 256.
func optionalSize(args []string, idx int) int {
	if idx < len(args) {
		if n, err := strconv.Atoi(args[idx]); err == nil && n > 0 {
			return n
		}
	}
	return 256
}
