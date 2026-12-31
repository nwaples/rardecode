package rardecode

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// storedVolumes15 packs payload as one stored file of a RAR 1.5 format
// archive split into volumes of at most perVolume bytes of it each, named
// the old way (x.rar, x.r00, ...). endFlags are the flags of every volume's
// end block but the last's, which never says another volume follows.
func storedVolumes15(payload []byte, perVolume int, endFlags uint16) [][]byte {
	block := func(typ byte, flags uint16, body []byte) []byte {
		b := make([]byte, 7, 7+len(body))
		b[2] = typ
		binary.LittleEndian.PutUint16(b[3:], flags)
		binary.LittleEndian.PutUint16(b[5:], uint16(7+len(body)))
		b = append(b, body...)
		binary.LittleEndian.PutUint16(b[0:], uint16(crc32.ChecksumIEEE(b[2:])))
		return b
	}
	const name = "file.bin"
	var parts [][]byte
	for rest := payload; ; {
		n := min(perVolume, len(rest))
		parts = append(parts, rest[:n])
		if rest = rest[n:]; len(rest) == 0 {
			break
		}
	}
	var vols [][]byte
	for i, part := range parts {
		last := i == len(parts)-1
		v := []byte(sigPrefix + "\x00")

		mainFlags := uint16(arcVolume)
		if i == 0 {
			mainFlags |= 0x0100 // first volume
		}
		v = append(v, block(blockArc, mainFlags, make([]byte, 6))...)

		// A part split over to the next volume carries the checksum of its
		// own bytes, the last part the whole file's.
		fileFlags, sum := uint16(0x8000), crc32.ChecksumIEEE(payload)
		if i > 0 {
			fileFlags |= fileSplitBefore
		}
		if !last {
			fileFlags |= fileSplitAfter
			sum = crc32.ChecksumIEEE(part)
		}
		body := make([]byte, 25, 25+len(name))
		binary.LittleEndian.PutUint32(body[0:], uint32(len(part)))
		binary.LittleEndian.PutUint32(body[4:], uint32(len(payload)))
		body[8] = 3 // host OS: Unix
		binary.LittleEndian.PutUint32(body[9:], sum)
		binary.LittleEndian.PutUint32(body[13:], 0x5b7b0000)
		body[17], body[18] = 29, 0x30 // version to unpack, stored
		binary.LittleEndian.PutUint16(body[19:], uint16(len(name)))
		binary.LittleEndian.PutUint32(body[21:], 0o100644)
		body = append(body, name...)
		v = append(v, block(blockFile, fileFlags, body)...)
		v = append(v, part...)

		flags := endFlags
		if last {
			flags &^= endArcNotLast
		}
		v = append(v, block(blockEnd, flags, nil)...)
		vols = append(vols, v)
	}
	return vols
}

// A volume's end block may leave out the "not last volume" flag although
// the file in it is split over to the next volume: some archivers never set
// it, and unrar follows the file block. Such a set is read whole.
func TestVolumeEndBlockWithoutNotLastFlag(t *testing.T) {
	payload := make([]byte, 200<<10)
	for i := range payload {
		payload[i] = byte(i*31 + i>>8)
	}
	for _, tc := range []struct {
		name     string
		endFlags uint16
	}{
		{"flag set", 0x4000 | endArcNotLast},
		{"flag never set", 0x4000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			vols := storedVolumes15(payload, 64<<10, tc.endFlags)
			if len(vols) != 4 {
				t.Fatalf("volumes: got %d, want 4", len(vols))
			}
			for i, v := range vols {
				name := "set.rar"
				if i > 0 {
					name = fmt.Sprintf("set.r%02d", i-1)
				}
				if err := os.WriteFile(filepath.Join(dir, name), v, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			rc, err := OpenReader(filepath.Join(dir, "set.rar"))
			if err != nil {
				t.Fatal(err)
			}
			defer rc.Close()
			if _, err := rc.Next(); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(rc)
			if err != nil {
				t.Fatalf("read %d of %d bytes: %v", len(got), len(payload), err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatal("the file read is not the file packed")
			}
			if _, err := rc.Next(); err != io.EOF {
				t.Fatalf("after the last file: got %v, want io.EOF", err)
			}
			if n := len(rc.Volumes()); n != len(vols) {
				t.Fatalf("volumes read: got %d, want %d", n, len(vols))
			}
		})
	}
}

// The first volume alone, with the flag left out, still says the archive
// continues: the next volume is asked for, and its absence is reported.
func TestVolumeEndBlockWithoutNotLastFlagMissingVolume(t *testing.T) {
	payload := make([]byte, 100<<10)
	dir := t.TempDir()
	vols := storedVolumes15(payload, 64<<10, 0x4000)
	if err := os.WriteFile(filepath.Join(dir, "set.rar"), vols[0], 0o644); err != nil {
		t.Fatal(err)
	}
	rc, err := OpenReader(filepath.Join(dir, "set.rar"))
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	if _, err := rc.Next(); err != nil {
		t.Fatal(err)
	}
	_, err = io.ReadAll(rc)
	if !os.IsNotExist(err) {
		t.Fatalf("got %v, want the missing volume's open error", err)
	}
}
