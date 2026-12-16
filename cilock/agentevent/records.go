// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package agentevent

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
)

// ErrRecordsChanged is returned by ReadRecords when the transcript no longer
// holds a line that hashes to the leaf the log keeps for it: the harness
// rewrote or truncated the file.
var ErrRecordsChanged = errors.New("the transcript no longer holds the records the log hashed")

// ReadRecords returns lines [from, to) of the transcript at path, each without
// its newline, checked against leaves (an epoch's leaves, as a sync returned
// them): the bytes returned are the bytes the signed head commits to, or the
// read fails. The file is checked as ReadLeaves checks it.
func ReadRecords(path string, salt []byte, leaves []Hash, from, to uint64) ([][]byte, error) {
	if from > to || to > uint64(len(leaves)) {
		return nil, fmt.Errorf("records [%d, %d) of a log of %d", from, to, len(leaves))
	}
	f, err := openTranscript(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	out := make([][]byte, 0, to-from)
	r := bufio.NewReaderSize(f, 64<<10)
	var line bytes.Buffer
	for i := uint64(0); i < to; {
		chunk, err := r.ReadSlice('\n')
		if i >= from {
			line.Write(chunk)
		}
		switch {
		case err == nil:
			if i >= from {
				rec := bytes.Clone(line.Bytes()[:line.Len()-1])
				if leafOf(salt, rec) != leaves[i] {
					return nil, fmt.Errorf("record %d: %w", i, ErrRecordsChanged)
				}
				out = append(out, rec)
				line.Reset()
			}
			i++
		case errors.Is(err, bufio.ErrBufferFull):
		case errors.Is(err, io.EOF):
			return nil, fmt.Errorf("record %d: %w", i, ErrRecordsChanged)
		default:
			return nil, err
		}
	}
	return out, nil
}

func leafOf(salt, line []byte) Hash {
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte{0x00})
	h.Write(line)
	var out Hash
	h.Sum(out[:0])
	return out
}

// ReadRecordsAt is ReadRecords for a reader that knows where record from
// starts: offset is the transcript bytes before it, newlines included (what
// LogState.Offset is for a head of size from). It reads lines [from, to) and
// nothing before them, each checked against leaves, and returns the offset
// after record to-1. A wrong offset reads bytes that do not hash to the
// leaves, and fails with ErrRecordsChanged.
func ReadRecordsAt(path string, salt []byte, leaves []Hash, from, to uint64, offset int64) ([][]byte, int64, error) {
	if from > to || to > uint64(len(leaves)) || offset < 0 {
		return nil, 0, fmt.Errorf("records [%d, %d) at byte %d of a log of %d", from, to, offset, len(leaves))
	}
	f, err := openTranscript(path)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, 0, err
	}
	out := make([][]byte, 0, to-from)
	r := bufio.NewReaderSize(f, 64<<10)
	var line bytes.Buffer
	for i := from; i < to; {
		chunk, err := r.ReadSlice('\n')
		line.Write(chunk)
		offset += int64(len(chunk))
		switch {
		case err == nil:
			rec := bytes.Clone(line.Bytes()[:line.Len()-1])
			if leafOf(salt, rec) != leaves[i] {
				return nil, 0, fmt.Errorf("record %d: %w", i, ErrRecordsChanged)
			}
			out = append(out, rec)
			line.Reset()
			i++
		case errors.Is(err, bufio.ErrBufferFull):
		case errors.Is(err, io.EOF):
			return nil, 0, fmt.Errorf("record %d: %w", i, ErrRecordsChanged)
		default:
			return nil, 0, err
		}
	}
	return out, offset, nil
}

// openTranscript opens the regular file path names, not a file swapped in
// for it between the check and the open.
func openTranscript(path string) (*os.File, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path) // #nosec G304 -- CheckTranscript bound the path to the harness's transcript directory
	if err != nil {
		return nil, err
	}
	if got, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || !os.SameFile(fi, got) {
		_ = f.Close()
		return nil, fmt.Errorf("transcript %s is not the regular file it named", path)
	}
	return f, nil
}
