package agent

import "encoding/binary"

// Multi-size ICO (.ico) layout (compatible with Windows ICO / PNG entries since Vista):
//   ICONDIR 6B: reserved(2) type(2,=1) count(2)
//   each ICONDIRENTRY 16B: width(1, 0=256) height(1) colors(1) reserved(1)
//                          planes(2) bitcount(2) bytesInRes(4) imageOffset(4)
//
// pickIconForSize selects the PNG bytes from the embedded ICO closest to the requested target size.
// Returns nil if not found / parse fails, letting the caller fall back to icon.png.

// icoEntries parses the ICO directory, returning (size, imageData)[], size=0 means 256.
func icoEntries(ico []byte) []struct {
	size int
	data []byte
} {
	if len(ico) < 6 {
		return nil
	}
	if ico[0] != 0 || ico[1] != 0 || ico[2] != 1 { // reserved=0, type=icon
		return nil
	}
	count := int(binary.LittleEndian.Uint16(ico[4:6]))
	if count == 0 || 6+count*16 > len(ico) {
		return nil
	}
	var out []struct {
		size int
		data []byte
	}
	for i := 0; i < count; i++ {
		e := ico[6+i*16:]
		w := int(e[0])
		if w == 0 {
			w = 256
		}
		bytesInRes := int(binary.LittleEndian.Uint32(e[8:12]))
		offset := int(binary.LittleEndian.Uint32(e[12:16]))
		if offset+bytesInRes > len(ico) {
			continue
		}
		out = append(out, struct {
			size int
			data []byte
		}{w, ico[offset : offset+bytesInRes]})
	}
	return out
}

// pickIconForSize selects the PNG closest to the target size; the smallest difference wins.
func pickIconForSize(ico []byte, target int) []byte {
	entries := icoEntries(ico)
	if len(entries) == 0 {
		return nil
	}
	best := -1
	bestDiff := int(^uint(0) >> 1)
	for i, e := range entries {
		diff := e.size - target
		if diff < 0 {
			diff = -diff
		}
		if diff < bestDiff {
			bestDiff = diff
			best = i
		}
	}
	if best < 0 {
		return nil
	}
	return entries[best].data
}
