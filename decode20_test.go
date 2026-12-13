package rardecode

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"io"
	"testing"
	"time"
)

type bitWriter struct {
	buf []byte
	v   uint64
	n   uint8
}

func (w *bitWriter) writeBits(v int, n uint8) {
	w.v = w.v<<n | uint64(v)&(1<<n-1)
	w.n += n
	for w.n >= 8 {
		w.n -= 8
		w.buf = append(w.buf, byte(w.v>>w.n))
	}
}

func (w *bitWriter) bytes() []byte {
	if w.n > 0 {
		w.writeBits(0, 8-w.n)
	}
	return w.buf
}

type huffCode struct {
	code int
	len  uint8
}

// canonicalCodes returns the canonical Huffman codes for the code lengths.
func canonicalCodes(lengths []byte) []huffCode {
	codes := make([]huffCode, len(lengths))
	code := 0
	for l := byte(1); l <= maxCodeLength; l++ {
		for sym, sl := range lengths {
			if sl == l {
				codes[sym] = huffCode{code, l}
				code++
			}
		}
		code <<= 1
	}
	return codes
}

// rar15Block returns a RAR 1.5 block with its header CRC.
func rar15Block(htype byte, flags uint16, data []byte) []byte {
	b := []byte{0, 0, htype}
	b = binary.LittleEndian.AppendUint16(b, flags)
	b = binary.LittleEndian.AppendUint16(b, uint16(7+len(data)))
	b = append(b, data...)
	binary.LittleEndian.PutUint16(b, uint16(crc32.ChecksumIEEE(b[2:])))
	return b
}

// A RAR 2.0 stream for a 1 byte file whose only symbol is a length 2 match,
// which runs past the end of the file.
func overrunStream20() []byte {
	var w bitWriter
	w.writeBits(0, 1) // LZ block
	w.writeBits(0, 1) // new tables

	// Code lengths of the table that encodes the main tables.
	var bitLengths [19]byte
	bitLengths[1] = 2  // code length 1
	bitLengths[17] = 2 // 3 + 3 bits zeros
	bitLengths[18] = 1 // 11 + 7 bits zeros
	for _, l := range bitLengths {
		w.writeBits(int(l), 4)
	}
	bl := canonicalCodes(bitLengths[:])
	sym := func(s int) { w.writeBits(bl[s].code, bl[s].len) }

	// Main table: only 261 (short offset match) and 269 (end of block).
	// The offset and length tables are empty.
	sym(18)
	w.writeBits(138-11, 7) // 0-137
	sym(18)
	w.writeBits(123-11, 7) // 138-260
	sym(1)                 // 261
	sym(17)
	w.writeBits(7-3, 3) // 262-268
	sym(1)              // 269
	sym(18)
	w.writeBits(104-11, 7) // 270-373

	var main [main20Size]byte
	main[261], main[269] = 1, 1
	mc := canonicalCodes(main[:])
	w.writeBits(mc[261].code, mc[261].len)  // short offset, length 2
	w.writeBits(0, shortOffsetExtraBits[0]) // offset 1
	return w.bytes()
}

// A match that runs past the end of a file in a corrupt RAR 2.0 archive made
// Next spin forever while skipping the rest of the solid stream.
func TestDecode20MatchPastEndOfFile(t *testing.T) {
	packed := overrunStream20()
	content := []byte{0} // the match copies from the empty window
	name := []byte("a")

	var fh []byte
	fh = binary.LittleEndian.AppendUint32(fh, uint32(len(packed)))
	fh = binary.LittleEndian.AppendUint32(fh, uint32(len(content)))
	fh = append(fh, 0) // host OS
	fh = binary.LittleEndian.AppendUint32(fh, crc32.ChecksumIEEE(content))
	fh = binary.LittleEndian.AppendUint32(fh, 0) // modification time
	fh = append(fh, 20, 0x33)                    // decoder version, method
	fh = binary.LittleEndian.AppendUint16(fh, uint16(len(name)))
	fh = binary.LittleEndian.AppendUint32(fh, 0) // attributes
	fh = append(fh, name...)

	archive := []byte("Rar!\x1a\x07\x00")
	archive = append(archive, rar15Block(blockArc, arcSolid|arcNewNaming, make([]byte, 6))...)
	archive = append(archive, rar15Block(blockFile, blockHasData, fh)...)
	archive = append(archive, packed...)
	archive = append(archive, rar15Block(blockEnd, 0, nil)...)

	done := make(chan struct{})
	go func() {
		defer close(done)
		r, err := NewReader(bytes.NewReader(archive))
		if err != nil {
			t.Errorf("NewReader: %v", err)
			return
		}
		if _, err := r.Next(); err != nil {
			t.Errorf("Next: %v", err)
			return
		}
		b, err := io.ReadAll(r)
		if err != nil {
			t.Errorf("ReadAll: %v", err)
		} else if !bytes.Equal(b, content) {
			t.Errorf("got %v, want %v", b, content)
		}
		if _, err := r.Next(); err != io.EOF {
			t.Errorf("Next: got %v, want io.EOF", err)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("decoding didn't finish")
	}
}
