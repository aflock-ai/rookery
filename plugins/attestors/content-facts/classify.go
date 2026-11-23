// Copyright 2026 The Aflock Authors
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

// The class half of the shared rules, byte for byte the vulnhash engine's
// content.go at vulnhash-build d01a99cc (from "var quotedPlain" through
// configText); only the package clause and imports differ. Change it in both
// trees together. The linters below are silenced for this file only, so the
// block stays identical to the engine's.

//nolint:gocognit,gocyclo,gosec // vendored byte-identical from the engine
package contentfacts

import (
	"bytes"
	"encoding/binary"
	"regexp"
	"strings"
	"unicode/utf8"
)

var quotedPlain = regexp.MustCompile(`"[A-Za-z0-9 ,.:/=@_+-]*"`)
var iniKeyValue = regexp.MustCompile(`^[A-Za-z0-9_.@:$/-]+[ \t]*=.*$`)
var iniSection = regexp.MustCompile(`^\[[ \t]*[A-Za-z0-9_.@:$/ -]+[ \t]*\]$`)

// SniffClass classifies a file by its bytes alone. It is positive: only a recognised data format is ClassData or ClassText;
// anything it cannot name is ClassUnknown, and machine code, scripts and bytecode are ClassCode.
func SniffClass(b []byte) ContentClass {
	n := len(b)
	if n == 0 {
		return ClassUnknown
	}
	for _, m := range codeMagics {
		if bytes.HasPrefix(b, m) {
			return ClassCode
		}
	}
	if n >= 4 && b[2] == '\r' && b[3] == '\n' && pycMagic(binary.LittleEndian.Uint16(b)) { // a CPython .pyc: a version word and CRLF
		return ClassCode
	}
	switch {
	case n >= 44 && bytes.HasPrefix(b, []byte("TZif")) && (b[4] == 0 || b[4] == '2' || b[4] == '3' || b[4] == '4') && allZero(b[5:20]):
		return ClassData
	case n >= 28 && (bytes.HasPrefix(b, []byte{0xde, 0x12, 0x04, 0x95}) || bytes.HasPrefix(b, []byte{0x95, 0x04, 0x12, 0xde})):
		return ClassData // gettext .mo
	case bytes.HasPrefix(b, []byte("glibc-ld.so.cache1.1")) || bytes.HasPrefix(b, []byte("ld.so-1.7.0")):
		return ClassData
	case n >= 64 && bytes.HasPrefix(b, []byte{0x09, 0x01, 0x02, 0xde}): // locale-archive
		return ClassData
	case n >= 16 && bytes.HasPrefix(b, []byte{0x24, 0x03, 0x01, 0x20}): // gconv-modules.cache
		return ClassData
	case glibcLocaleCategory(b), localeAlias(b):
		return ClassData
	}
	if configText(b) || commentOnly(b) {
		return ClassText
	}
	return ClassUnknown
}

var codeMagics = [][]byte{
	[]byte("\x7fELF"), []byte("MZ"), []byte("#!"), []byte("\x00asm"), []byte("\x1bLua"),
	{0xca, 0xfe, 0xba, 0xbe}, {0xbe, 0xba, 0xfe, 0xca}, // JVM class / Mach-O fat
	{0xfe, 0xed, 0xfa, 0xce}, {0xfe, 0xed, 0xfa, 0xcf}, {0xce, 0xfa, 0xed, 0xfe}, {0xcf, 0xfa, 0xed, 0xfe}, // Mach-O
	[]byte("!<arch>\n"), []byte("PK\x03\x04"), []byte("PK\x05\x06"),
}

// pycMagic: the 16-bit version word of a CPython bytecode file: Python 3 numbers (3000-3999), 1.5 to 2.0 (20000-29999) and 2.x (50000 and up). Other
// words followed by CRLF (a Windows text file that starts with a short line) are not bytecode.
func pycMagic(w uint16) bool {
	return w >= 3000 && w < 4000 || w >= 20000 && w < 30000 || w >= 50000
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// glibcLocaleCategory: a locale category file (/usr/lib/locale/<name>/LC_*): a magic word, the string count, and that many
// offsets that all lie inside the file (glibc locale/localeinfo.h LIMAGIC).
func glibcLocaleCategory(b []byte) bool {
	if len(b) < 12 {
		return false
	}
	m := binary.LittleEndian.Uint32(b)
	ok := false
	for c := uint32(0); c < 16 && !ok; c++ {
		ok = m == 0x20090720^c || m == 0x20051017^c || m == 0x20031115^c
	}
	if !ok {
		return false
	}
	ns := binary.LittleEndian.Uint32(b[4:])
	if ns == 0 || ns > 1<<20 || uint64(8)+4*uint64(ns) > uint64(len(b)) {
		return false
	}
	for i := uint32(0); i < ns; i++ {
		if binary.LittleEndian.Uint32(b[8+4*i:]) > uint32(len(b)) {
			return false
		}
	}
	return true
}

// directiveWords: the first word after a "#" that makes the line something a program honours, not a comment: C preprocessor lines (a generated
// config.h is nothing but #define), sudoers' #include and #includedir, cloud-init's #cloud-config and #include <url>.
var directiveWords = map[string]bool{"include": true, "includedir": true, "define": true, "undef": true, "if": true, "ifdef": true, "ifndef": true,
	"elif": true, "elifdef": true, "elifndef": true, "else": true, "endif": true, "pragma": true, "error": true, "warning": true, "line": true,
	"import": true, "include_next": true, "version": true, "extension": true, "assert": true, "unassert": true, "ident": true, "sccs": true,
	"template": true, "ps1": true, "ps1_sysnative": true, "include-once": true, "part-handler": true, "upstart-job": true, "compdef": true, "autoload": true, "lang": true, "embed": true}

// directiveComment: l starts with "#" and its first word is a lowercase directive (directiveWords, or cloud-init's "cloud-..."). Blank after "#" is a
// comment, and so is capitalised prose ("# If set to yes, each getaddrinfo call ..." in gai.conf), which no preprocessor or parser honours.
func directiveComment(l string) bool {
	if l[0] != '#' {
		return false
	}
	w := strings.TrimLeft(l, "# \t")
	if strings.HasPrefix(w, "/") { // "#/**/define": a comment between the hash and the word hides it
		return true
	}
	end := strings.IndexFunc(w, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-')
	})
	if end >= 0 {
		w = w[:end]
	}
	return directiveWords[w] || strings.HasPrefix(w, "cloud-") // case-sensitive: cpp, sudoers and cloud-init directives are lowercase; prose ("# If set to yes") is not one
}

// commentOnly (at least two comment lines, none over 200 bytes): valid UTF-8 text of which every non-blank line is a "#" comment. Nothing in it can execute or configure anything
// (glibc's /etc/gai.conf ships in this form: the defaults, commented out). A "#!" first line is caught earlier as code, and a line whose first
// word is a directive a program honours (#include, #define, #pragma, #cloud-config ...) is not a comment.
func commentOnly(b []byte) bool {
	if !plainText(b) {
		return false
	}
	comments := 0
	for _, raw := range strings.Split(string(b), "\n") {
		if len(raw) > 200 { // a minified bundle is one long line; a config's comment lines are short
			return false
		}
		l := strings.TrimSpace(raw)
		switch {
		case l == "":
		case l[0] == '#': // not ";": a leading semicolon is an empty statement to JS, Perl, Ruby, Lua and Tcl, so a ";"-led line may be code
			if directiveComment(l) {
				return false
			}
			comments++
		default:
			return false
		}
	}
	return comments >= 2 // one comment line (";" then a minified script) is not a configuration file
}

// configValue: the value of a "key = value" line is prose or a plain list, not code. A trailing " #" comment is cut first (";" is not a comment: it separates statements).
// Then no shell or call syntax: none of ; | & < > ` { } " ' and "$(", and a parenthesis only as prose, preceded by white space and holding
// letters, digits, spaces and ,.:/- up to its closing one ("Country Name (2 letter code)"), never a call ("f(1)", "eval (\"x\")").
// OpenSSL's openssl.cnf is written this way.
func configValue(l string) bool {
	k := strings.IndexByte(l, '=')
	if k < 0 {
		return false
	}
	v := l[k+1:]
	for i := 1; i < len(v); i++ {
		if v[i] == '#' && (v[i-1] == ' ' || v[i-1] == '\t') { // only "#" ends a value: ";" separates statements to a shell or Python
			v = v[:i]
			break
		}
	}
	if strings.Contains(v, "$(") || strings.Contains(v, "\\") { // a backslash joins this line to the next for Python and the shell
		return false
	}
	// parentheses are judged on the text as written (a quote inside them is code-like), the other characters after a double-quoted string of
	// plain characters ("/C=FI/O=Insta Demo/CN=Insta Demo CA") is replaced by a plain word
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '(':
			if i > 0 && v[i-1] != ' ' && v[i-1] != '\t' {
				return false
			}
			j := strings.IndexByte(v[i:], ')')
			if j < 0 {
				return false
			}
			for _, r := range v[i+1 : i+j] {
				if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == ' ' || r == ',' || r == '.' || r == ':' || r == '/' || r == '-') {
					return false
				}
			}
		}
	}
	return !strings.ContainsAny(quotedPlain.ReplaceAllString(v, "x"), ";|&<>`{}\"'")
}

// plainText: valid UTF-8 with no NUL and no control character other than tab and newline; a carriage return only as half of CRLF. A bare CR is a
// line break to Python's reader, Lua and the C preprocessor but not to the line splitter here, so a file with one hides code from every
// line-based class check.
func plainText(b []byte) bool {
	if len(b) > 1<<20 || !utf8.Valid(b) {
		return false
	}
	if bytes.Contains(b, []byte("\u2028")) || bytes.Contains(b, []byte("\u2029")) || bytes.Contains(b, []byte("\u0085")) { // line breaks to some readers, not to the splitter
		return false
	}
	for i, c := range b {
		switch {
		case c == '\n' || c == '\t':
		case c == '\r':
			if i+1 >= len(b) || b[i+1] != '\n' {
				return false
			}
		case c < 0x20 || c == 0x7f:
			return false
		}
	}
	return true
}

// localeAlias: glibc's /etc/locale.alias, a table the C library reads at start-up: its header comment, then comments and lines of exactly two
// fields of locale-name characters. Recognised by that header, so no other two-column text becomes data.
func localeAlias(b []byte) bool {
	if !plainText(b) || !bytes.HasPrefix(b, []byte("# Locale name alias data base.")) {
		return false
	}
	rows := 0
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' {
			continue
		}
		f := strings.Fields(l)
		if len(f) != 2 {
			return false
		}
		for _, w := range f {
			if strings.IndexFunc(w, func(r rune) bool {
				return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '@' || r == '.' || r == '-' || r == ':')
			}) >= 0 {
				return false
			}
		}
		rows++
	}
	return rows > 0
}

// sectionHead: l with a trailing comment ("[insta] # CMP using Insta Demo CA") cut, for the section pattern.
func sectionHead(l string) string {
	if !strings.HasPrefix(l, "[") {
		return l
	}
	for i := 1; i < len(l); i++ {
		if l[i] == '#' && (l[i-1] == ' ' || l[i-1] == '\t') {
			return strings.TrimSpace(l[:i])
		}
	}
	return l
}

// configText: valid UTF-8 INI text with at least one [section], every other line blank, a comment, a section or key = value, and
// no call or block syntax. A Python constants module (A = 1) has no section; a file with a line of code fails the key pattern.
func configText(b []byte) bool {
	if !plainText(b) {
		return false
	}
	sections := 0
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		switch {
		case l != "" && directiveComment(l): // a "#include" or "#cloud-config" line is not a comment, whatever else the file holds
			return false
		case l != "" && l[0] == ';' && strings.ContainsAny(l[1:], "(){}\"'`$|&<>\\"): // a ";"-led line of code (JS, Perl, Lua, Tcl) is not an INI comment
			return false
		case l == "" || l[0] == '#' || l[0] == ';':
		case iniSection.MatchString(sectionHead(l)):
			sections++
		case iniKeyValue.MatchString(l) && configValue(l):
		default:
			return false
		}
	}
	return sections > 0
}
