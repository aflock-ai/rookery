// Copyright 2026 The Rookery Contributors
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

// Package pathenc is the lossless path encoding of the trace attestor
// (rookery issue #164). It lives in the attestation module because every
// side of the trace contract reaches it: commandrun's eBPF decoder and ptrace
// tracer record paths in this form, and the product attestor reads the
// recorded names back to stat and hash the files they name. There is one
// implementation; commandrun's sanitizePath and unsanitizePath delegate here.
package pathenc

import (
	"bytes"
	"fmt"
	"runtime"
	"strings"
	"unicode/utf8"
)

// Linux paths are arbitrary byte sequences, NOT UTF-8 strings. Storing a
// raw path in a Go string and JSON-encoding it loses any non-UTF-8 byte
// (encoding/json replaces invalid bytes with U+FFFD). That makes the
// attestation lossy and lets an attacker craft a path whose recorded
// form differs from what the kernel actually saw.
//
// Fix: at the boundary where bytes leave the kernel, apply a *transparent*
// escaping. Valid-UTF-8 input is returned unchanged so the wire format does
// not change for the 99.99% case. Only the non-UTF-8 bytes are escaped (as
// \xHH), and to make the escaped form unambiguous, any literal backslash in
// such a path is doubled (\ → \\). Paths that were already valid UTF-8 are
// passed through as-is and never doubled.
//
// Round-trip:
//
//	raw kernel bytes  ─[SanitizePath]─>  attestation string
//	attestation string  ─[UnsanitizePath]─>  raw kernel bytes
//
// Round-trip is exact for any byte sequence. Use UnsanitizePath on the
// verifier side to recover the original bytes for comparison against
// the live filesystem.
//
// The escape is applied rune by rune, so sanitizing two parts and joining
// them with '/' gives the same string as sanitizing the joined bytes: a
// tracer may join a sanitized readlink of /proc/<pid>/cwd with a sanitized
// relative event path and record what the kernel would have named.
//
// We only call UnsanitizePath on strings previously produced by
// SanitizePath, and that contract is maintained by the tracers. External
// verifiers should follow the same rule.

// SanitizePath returns a UTF-8-safe representation of the given bytes
// such that JSON encode/decode round-trip is lossless AND
// UnsanitizePath(SanitizePath(b)) == b for every input b.
//
// Encoding rules:
//   - Common case (valid UTF-8 AND no backslash): return string(b), no
//     escaping. This preserves wire format for the 99.99% of real-world
//     Linux paths that meet both conditions.
//   - Either invalid UTF-8 OR a literal backslash anywhere: switch to
//     escaped mode. Every byte goes through:
//   - invalid UTF-8 byte → \xHH
//   - literal '\\' → \\\\
//   - everything else → passes as UTF-8 byte(s)
//
// The "any backslash flips us into escape mode" rule makes
// UnsanitizePath unambiguous: if a string contains a backslash, the
// whole string is in escape mode and every backslash MUST be \\. A
// literal-backslash path on Linux is exceedingly rare (Windows convention).
func SanitizePath(b []byte) string {
	// Common case: valid UTF-8 with no backslash. Pass through.
	if !bytes.ContainsRune(b, '\\') && utf8.Valid(b) {
		return string(b)
	}
	// Either invalid UTF-8 or a backslash forces escape mode.
	var sb strings.Builder
	sb.Grow(len(b) + 8)
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&sb, "\\x%02X", b[i])
			i++
			continue
		}
		if r == '\\' {
			sb.WriteString("\\\\")
		} else {
			sb.WriteRune(r)
		}
		i += size
	}
	return sb.String()
}

// UnsanitizePath inverts SanitizePath. It MUST only be called on output
// previously produced by SanitizePath (or on a valid-UTF-8 path that
// was never escaped, in which case it returns the input unchanged).
//
// Decoding rules:
//   - \\  -> single backslash
//   - \xHH -> single byte 0xHH
//   - anything else passes through as the encoded UTF-8 byte(s)
//
// Returns the original byte sequence.
func UnsanitizePath(s string) []byte {
	// Fast path: no backslashes means no escapes were performed.
	if !strings.ContainsRune(s, '\\') {
		return []byte(s)
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		c := s[i]
		if c != '\\' || i+1 >= len(s) {
			out = append(out, c)
			i++
			continue
		}
		next := s[i+1]
		switch next {
		case '\\':
			out = append(out, '\\')
			i += 2
		case 'x':
			if i+3 >= len(s) {
				// Malformed: pass through as literal.
				out = append(out, c)
				i++
				continue
			}
			h1, ok1 := hexDigit(s[i+2])
			h2, ok2 := hexDigit(s[i+3])
			if !ok1 || !ok2 {
				// Malformed: pass through as literal.
				out = append(out, c)
				i++
				continue
			}
			out = append(out, h1<<4|h2)
			i += 4
		default:
			out = append(out, c)
			i++
		}
	}
	return out
}

// OSPath is the name to hand the kernel for a recorded (sanitized) path:
// the raw bytes, in a Go string, which holds any byte. A path with no
// backslash was never escaped and is returned as is, with no copy.
func OSPath(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	return string(UnsanitizePath(s))
}

// Recorded is the form a trace attestor records for a raw name on this
// platform: SanitizePath's on Linux, where both tracers escape a path where
// it leaves the kernel, and the raw name elsewhere, where no tracer does (a
// Windows path's backslashes are separators, not bytes to escape). Use it for
// a name read from the OS (a readlink, a directory walk, the working
// directory) that is compared with or joined to recorded paths.
func Recorded(raw string) string {
	if runtime.GOOS != "linux" {
		return raw
	}
	return SanitizePath([]byte(raw))
}

// OS inverts Recorded: the name to hand the kernel for a recorded path.
func OS(recorded string) string {
	if runtime.GOOS != "linux" {
		return recorded
	}
	return OSPath(recorded)
}

// hexDigit is the value of one hex digit (0..15) and whether b is one.
func hexDigit(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	}
	return 0, false
}
