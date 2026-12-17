// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"image/jpeg"
	"image/png"
	"io"
	"os"
)

const (
	maxBackgroundBytes = 2 << 20 // 2 MiB
	maxBackgroundSide  = 4096    // pixels, either way
)

// imageInfo decodes the HEADER of a JPEG, a PNG or a WebP (never the pixels:
// the file is served as it is) and returns its media type, its file extension
// and its size. Anything else, a truncated header or a size of zero is an error.
// It is the one parser the background adds, and it is fuzzed.
func imageInfo(b []byte) (typ, ext string, w, h int, err error) {
	switch {
	case bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")):
		c, e := png.DecodeConfig(bytes.NewReader(b))
		if e != nil {
			return "", "", 0, 0, fmt.Errorf("not a valid PNG: %w", e)
		}
		return "image/png", ".png", c.Width, c.Height, nil
	case bytes.HasPrefix(b, []byte{0xff, 0xd8, 0xff}):
		c, e := jpeg.DecodeConfig(bytes.NewReader(b))
		if e != nil {
			return "", "", 0, 0, fmt.Errorf("not a valid JPEG: %w", e)
		}
		return "image/jpeg", ".jpg", c.Width, c.Height, nil
	case len(b) >= 12 && string(b[:4]) == "RIFF" && string(b[8:12]) == "WEBP":
		w, h, e := webpSize(b)
		if e != nil {
			return "", "", 0, 0, fmt.Errorf("not a valid WebP: %w", e)
		}
		return "image/webp", ".webp", w, h, nil
	}
	return "", "", 0, 0, errors.New("not a JPEG, a PNG or a WebP")
}

// webpSize reads the canvas size from the first chunk of a RIFF/WebP file:
// "VP8 " (lossy), "VP8L" (lossless) or "VP8X" (extended). The container's
// declared length must fit in the file.
func webpSize(b []byte) (w, h int, err error) {
	if len(b) < 30 {
		return 0, 0, errors.New("truncated")
	}
	if n := binary.LittleEndian.Uint32(b[4:8]); uint64(n)+8 > uint64(len(b)) {
		return 0, 0, errors.New("shorter than its RIFF header says")
	}
	switch string(b[12:16]) {
	case "VP8 ":
		if b[23] != 0x9d || b[24] != 0x01 || b[25] != 0x2a {
			return 0, 0, errors.New("no VP8 start code")
		}
		return int(binary.LittleEndian.Uint16(b[26:]) & 0x3fff), int(binary.LittleEndian.Uint16(b[28:]) & 0x3fff), nil
	case "VP8L":
		if b[20] != 0x2f {
			return 0, 0, errors.New("no VP8L signature")
		}
		v := binary.LittleEndian.Uint32(b[21:])
		return int(v&0x3fff) + 1, int(v>>14&0x3fff) + 1, nil
	case "VP8X":
		return int(uint32(b[24])|uint32(b[25])<<8|uint32(b[26])<<16) + 1,
			int(uint32(b[27])|uint32(b[28])<<8|uint32(b[29])<<16) + 1, nil
	}
	return 0, 0, errors.New("no VP8, VP8L or VP8X chunk")
}

// readBackground reads and validates the background photo: a JPEG, a PNG or a
// WebP, at most maxBackgroundBytes, at most maxBackgroundSide pixels each way.
func readBackground(file string) (b []byte, typ, ext string, err error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, "", "", err
	}
	defer f.Close()
	b, err = io.ReadAll(io.LimitReader(f, maxBackgroundBytes+1))
	if err != nil {
		return nil, "", "", err
	}
	if len(b) > maxBackgroundBytes {
		return nil, "", "", fmt.Errorf("%s is larger than %d MiB", file, maxBackgroundBytes>>20)
	}
	typ, ext, w, h, err := imageInfo(b)
	if err != nil {
		return nil, "", "", err
	}
	if w < 1 || h < 1 || w > maxBackgroundSide || h > maxBackgroundSide {
		return nil, "", "", fmt.Errorf("a background is at most %dx%d pixels, this is %dx%d", maxBackgroundSide, maxBackgroundSide, w, h)
	}
	return b, typ, ext, nil
}
