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

// Package haskellbuild records which Haskell units a GHC-built product
// actually links, read from the product's own bytes.
//
// A cabal or stack build reads every library archive in its plan, so a
// file trace alone cannot tell a linked library from one the linker
// opened and discarded. GHC leaves two marks of a linked unit in the
// executable: constructor descriptions in .rodata,
// "<unit id>:<Module>:<Con>", which survive strip(1), and z-encoded symbol
// names in the symbol table, which strip removes. This version reads only
// the constructor descriptions; symbol-table evidence is planned.
//
// The attestor parses each product as ELF and reads constructor
// descriptions only from allocated, non-executable PROGBITS sections, and
// the GHC version only from the .ident string GHC writes into .comment
// ("GHC 9.6.7"), so a text file or a string in code is never evidence.
// It reads each product once and both digests and parses those same bytes,
// so the units are bound to the digest in the subject.
package haskellbuild

import (
	"bytes"
	"debug/elf"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/invopop/jsonschema"
)

const (
	Name    = "haskell-build"
	Type    = "https://aflock.ai/attestations/haskell-build/v0.1"
	RunType = attestation.PostProductRunType

	// MaxProductBytes bounds the read of one product. A larger product is
	// listed in SkippedTooLarge, never silently treated as non-Haskell.
	MaxProductBytes = 2 << 30
)

//go:embed detector.yaml
var detectorYAML []byte

func init() {
	attestation.RegisterAttestation(Name, Type, RunType, func() attestation.Attestor {
		return New()
	})
	detection.Register(Name, detectorYAML)
}

// Attestor is the haskell-build predicate.
type Attestor struct {
	// Binaries lists every product that carries at least one Haskell unit id.
	Binaries []BinaryInfo `json:"binaries"`
	// SkippedNonHaskell lists products that are not executables or shared
	// objects, or ELF files that carry no unit id.
	SkippedNonHaskell []string `json:"skipped_non_haskell,omitempty"`
	// SkippedUnsupportedFormat lists Mach-O and PE products, which this
	// version does not parse: they may hold Haskell code nobody looked at.
	SkippedUnsupportedFormat []string `json:"skipped_unsupported_format,omitempty"`
	// SkippedUnreadable lists products that could not be read, and ELF
	// products whose structure could not be parsed, so a verifier can tell
	// "no Haskell code" from "never looked".
	SkippedUnreadable []string `json:"skipped_unreadable,omitempty"`
	// SkippedTooLarge lists products over MaxProductBytes.
	SkippedTooLarge []string `json:"skipped_too_large,omitempty"`

	subjects map[string]cryptoutil.DigestSet
}

// BinaryInfo is one product and the units linked into it.
type BinaryInfo struct {
	Path string `json:"path"`
	// GHCVersion is the version in GHC's .ident string in .comment, empty
	// when the product carries none.
	GHCVersion string `json:"ghc_version,omitempty"`
	Units      []Unit `json:"units"`
}

// Unit is one Haskell unit id found in a product.
type Unit struct {
	// ID is the full unit id, e.g. "aeson-2.3.2.0-<sha256>" for a cabal
	// store unit or "containers-0.6.7" for a GHC boot package.
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version"`
	// Evidence names the marks the id was read from. This version reads
	// one, "con_desc", which survives strip.
	Evidence []string `json:"evidence"`
}

// New returns an empty attestor.
func New() *Attestor {
	return &Attestor{Binaries: []BinaryInfo{}, subjects: make(map[string]cryptoutil.DigestSet)}
}

func (a *Attestor) Name() string                 { return Name }
func (a *Attestor) Type() string                 { return Type }
func (a *Attestor) RunType() attestation.RunType { return RunType }
func (a *Attestor) Schema() *jsonschema.Schema   { return jsonschema.Reflect(a) }

// Subjects returns "binary:<path>" for every product that carries units,
// digested over the bytes that were scanned.
func (a *Attestor) Subjects() map[string]cryptoutil.DigestSet {
	return a.subjects
}

// Attest scans every product. Products without a unit id are listed, not
// reported.
func (a *Attestor) Attest(ctx *attestation.AttestationContext) error {
	products := ctx.Products()
	for _, path := range attestation.SortedProductPaths(products) {
		abs := path
		if !filepath.IsAbs(abs) {
			abs = filepath.Join(ctx.WorkingDir(), path)
		}
		b, err := readBounded(abs)
		switch {
		case err == errTooLarge:
			a.SkippedTooLarge = append(a.SkippedTooLarge, path)
			continue
		case err != nil:
			log.Debugf("(attestation/haskell-build) reading %s: %v", path, err)
			a.SkippedUnreadable = append(a.SkippedUnreadable, path)
			continue
		}
		img, err := parseImage(b)
		switch {
		case errors.Is(err, errUnsupportedFormat):
			a.SkippedUnsupportedFormat = append(a.SkippedUnsupportedFormat, path)
			continue
		case errors.Is(err, errNotLinked):
			a.SkippedNonHaskell = append(a.SkippedNonHaskell, path)
			continue
		case err != nil:
			log.Debugf("(attestation/haskell-build) parsing %s: %v", path, err)
			a.SkippedUnreadable = append(a.SkippedUnreadable, path)
			continue
		}
		units := unitsIn(img)
		if len(units) == 0 {
			a.SkippedNonHaskell = append(a.SkippedNonHaskell, path)
			continue
		}
		d, err := cryptoutil.CalculateDigestSetFromBytes(b, ctx.Hashes())
		if err != nil {
			return fmt.Errorf("digest %s: %w", path, err)
		}
		a.subjects["binary:"+path] = d
		a.Binaries = append(a.Binaries, BinaryInfo{Path: path, GHCVersion: ghcVersionIn(img), Units: units})
	}
	return nil
}

var (
	errTooLarge          = fmt.Errorf("product larger than %d bytes", MaxProductBytes)
	errUnsupportedFormat = errors.New("Mach-O or PE executable")
	// errNotLinked is a file that is not an ELF executable or shared object:
	// not ELF at all, or a relocatable object, core file or other ELF type.
	errNotLinked = errors.New("not an ELF executable or shared object")
)

// image is what a product's ELF structure says: the bytes of its data
// sections and of .comment.
type image struct {
	data    [][]byte
	comment []byte // .comment: the compilers' .ident strings
}

// parseImage reads b as an ELF executable or shared object. A Mach-O or PE
// file is errUnsupportedFormat; a file that is not ELF, or an ELF file of
// another type (a relocatable object), is errNotLinked. Any other error is an
// ELF product whose structure could not be read.
func parseImage(b []byte) (image, error) {
	if !bytes.HasPrefix(b, []byte(elf.ELFMAG)) {
		if unsupportedMagic(b) {
			return image{}, errUnsupportedFormat
		}
		return image{}, errNotLinked
	}
	// debug/elf decompresses a compressed section when it is read, the
	// section-name table inside NewFile included, so a small file could
	// expand without bound. No linked product needs SHF_COMPRESSED to be
	// inspected; one that has it is refused before NewFile reads anything.
	if err := refuseCompressedSections(b); err != nil {
		return image{}, err
	}
	f, err := elf.NewFile(bytes.NewReader(b))
	if err != nil {
		return image{}, err
	}
	defer func() { _ = f.Close() }()
	if f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN {
		return image{}, errNotLinked
	}
	// An executable stripped of its section headers still loads, and its
	// segments may hold Haskell code, but nothing here can be read from it.
	if len(f.Sections) <= 1 {
		return image{}, errors.New("no section headers")
	}
	var img image
	if err := img.readSections(f, uint64(len(b))); err != nil {
		return image{}, err
	}
	return img, nil
}

// refuseCompressedSections reads b's section header table directly (b starts
// with the ELF magic) and fails when the table does not fit in b, any section
// is SHF_COMPRESSED or a legacy GNU .zdebug* section (debug/elf decompresses
// both), or the section names add up to more than b: debug/elf copies each
// section's name, so many sections naming one long string would cost far
// more memory than the file.
func refuseCompressedSections(b []byte) error {
	t, err := rawSectionTable(b)
	if err != nil || t.num == 0 {
		return err // no section headers: parseImage refuses that after NewFile
	}
	names, err := t.sectionNames()
	if err != nil {
		return err
	}
	var nameBytes uint64
	for i := uint64(0); i < t.num; i++ {
		h := t.shoff + i*t.entsize
		if t.word(h+t.flagsOff)&uint64(elf.SHF_COMPRESSED) != 0 {
			return fmt.Errorf("section %d is compressed", i)
		}
		name := sectionName(names, uint64(t.bo.Uint32(b[h:])))
		if nameBytes += uint64(len(name)); nameBytes > uint64(len(b)) {
			return fmt.Errorf("section names exceed the product's %d bytes", len(b))
		}
		if bytes.HasPrefix(name, []byte(".zdebug")) {
			return fmt.Errorf("section %d is a legacy compressed .zdebug section", i)
		}
	}
	return nil
}

// sectionName is the NUL-terminated name at off in the section-name table,
// as debug/elf reads it; empty when off is outside the table.
func sectionName(names []byte, off uint64) []byte {
	if off >= uint64(len(names)) {
		return nil
	}
	name := names[off:]
	if n := bytes.IndexByte(name, 0); n >= 0 {
		name = name[:n]
	}
	return name
}

// rawTable is an ELF section header table read straight from the bytes,
// every offset in it checked to lie inside b.
type rawTable struct {
	b                                  []byte
	bo                                 binary.ByteOrder
	wide                               bool
	shoff, entsize, num, strndx        uint64
	flagsOff, offOff, sizeOff, linkOff uint64
}

// word reads one ELF word (8 bytes in ELF64, 4 in ELF32) at off.
func (t rawTable) word(off uint64) uint64 {
	if t.wide {
		return t.bo.Uint64(t.b[off:])
	}
	return uint64(t.bo.Uint32(t.b[off:]))
}

// rawSectionTable reads the ELF header's section header table location and
// checks that the whole table lies inside b. A file with no table has num 0.
func rawSectionTable(b []byte) (rawTable, error) {
	t := rawTable{b: b}
	if len(b) < 64 {
		return t, errors.New("ELF header truncated")
	}
	switch elf.Data(b[elf.EI_DATA]) {
	case elf.ELFDATA2LSB:
		t.bo = binary.LittleEndian
	case elf.ELFDATA2MSB:
		t.bo = binary.BigEndian
	default:
		return t, errors.New("unknown ELF byte order")
	}
	switch elf.Class(b[elf.EI_CLASS]) {
	case elf.ELFCLASS64:
		t.shoff, t.entsize, t.num, t.strndx = t.bo.Uint64(b[0x28:]), uint64(t.bo.Uint16(b[0x3a:])), uint64(t.bo.Uint16(b[0x3c:])), uint64(t.bo.Uint16(b[0x3e:]))
		t.flagsOff, t.offOff, t.sizeOff, t.linkOff, t.wide = 8, 24, 32, 40, true
	case elf.ELFCLASS32:
		t.shoff, t.entsize, t.num, t.strndx = uint64(t.bo.Uint32(b[0x20:])), uint64(t.bo.Uint16(b[0x2e:])), uint64(t.bo.Uint16(b[0x30:])), uint64(t.bo.Uint16(b[0x32:]))
		t.flagsOff, t.offOff, t.sizeOff, t.linkOff = 8, 16, 20, 24
	default:
		return t, errors.New("unknown ELF class")
	}
	if t.shoff == 0 {
		t.num = 0
		return t, nil
	}
	size := uint64(len(b))
	if t.entsize < t.linkOff+4 || t.shoff > size || t.entsize > size-t.shoff {
		return t, errors.New("section header table outside the file")
	}
	if t.num == 0 { // more than SHN_LORESERVE sections: the count is section 0's sh_size
		t.num = t.word(t.shoff + t.sizeOff)
	}
	if t.num > (size-t.shoff)/t.entsize {
		return t, errors.New("section header table outside the file")
	}
	if t.strndx == uint64(elf.SHN_XINDEX) { // the index is section 0's sh_link
		t.strndx = uint64(t.bo.Uint32(b[t.shoff+t.linkOff:]))
	}
	return t, nil
}

// sectionNames returns the section-name table's bytes, read raw so a legacy
// .zdebug* name is seen without decompressing anything; nil when the header
// names no table.
func (t rawTable) sectionNames() ([]byte, error) {
	if t.strndx >= t.num {
		return nil, nil
	}
	h := t.shoff + t.strndx*t.entsize
	off, n, size := t.word(h+t.offOff), t.word(h+t.sizeOff), uint64(len(t.b))
	if off > size || n > size-off {
		return nil, errors.New("section-name table outside the file")
	}
	return t.b[off : off+n], nil
}

// readSections keeps .comment and every allocated, non-executable PROGBITS
// section's bytes. Together they may not exceed budget, the product's own
// size: sections that alias the same bytes would otherwise make a small file
// cost unbounded memory.
func (img *image) readSections(f *elf.File, budget uint64) error {
	var total uint64
	for _, s := range f.Sections {
		comment := s.Name == ".comment" && s.Type == elf.SHT_PROGBITS
		data := s.Type == elf.SHT_PROGBITS && s.Flags&elf.SHF_ALLOC != 0 && s.Flags&elf.SHF_EXECINSTR == 0
		if !comment && !data {
			continue
		}
		if s.Size > budget-total {
			return fmt.Errorf("section %s: data sections exceed the product's %d bytes", s.Name, budget)
		}
		total += s.Size
		d, err := s.Data()
		if err != nil {
			return fmt.Errorf("section %s: %w", s.Name, err)
		}
		if comment {
			img.comment = d
		} else {
			img.data = append(img.data, d)
		}
	}
	return nil
}

func unsupportedMagic(b []byte) bool {
	if len(b) >= 2 && b[0] == 'M' && b[1] == 'Z' {
		return true
	}
	if len(b) < 4 {
		return false
	}
	switch m := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]); m {
	case 0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe, 0xcafebabf:
		return true
	}
	return false
}

func readBounded(abs string) ([]byte, error) {
	f, err := os.Open(abs) //nolint:gosec // G304: path comes from the product attestor
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, MaxProductBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxProductBytes {
		return nil, errTooLarge
	}
	return b, nil
}

var (
	// unitRe is a whole unit id: package name (hyphen-separated components,
	// each with a letter), a dotted version, and an optional suffix (cabal
	// hash, stack base62 hash, or a sublibrary "-l-<name>-<hash>").
	unitRe = regexp.MustCompile(`^((?:[A-Za-z0-9]*[A-Za-z][A-Za-z0-9]*-)+)([0-9]+(?:\.[0-9]+)*)(-[A-Za-z0-9-]+)?$`)

	// conDescRe finds "<unit>:<Module>:<Con>" where the unit id is not
	// itself the tail of a longer token (a path or URL). Con begins with an upper-case
	// letter or ':' (an operator constructor).
	conDescRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9._/:-])` + conDesc)
	// conDescAfterRe is conDescRe for a search resumed after a match: the
	// unit needs a boundary byte of its own, as it would in one search over
	// the whole section.
	conDescAfterRe = regexp.MustCompile(`[^A-Za-z0-9._/:-]` + conDesc)

	// ghcRe matches GHC's .ident string, "GHC <version>", as one whole C
	// string of .comment (ghcVersionIn splits it at NUL).
	ghcRe = regexp.MustCompile(`^GHC ([0-9]+\.[0-9]+(?:\.[0-9]+)*)$`)
)

const conDesc = `([A-Za-z0-9][A-Za-z0-9.-]*):[A-Z][A-Za-z0-9_']*(?:\.[A-Z][A-Za-z0-9_']*)*:[A-Z:]`

func unitsIn(img image) []Unit {
	seen := map[string]bool{}
	for _, d := range img.data {
		// One match at a time: collecting every match first would allocate
		// for each repetition of a short lookalike before any is checked.
		for q, re := 0, conDescRe; q < len(d); re = conDescAfterRe {
			m := re.FindSubmatchIndex(d[q:])
			if m == nil {
				break
			}
			if id := string(d[q+m[2] : q+m[3]]); unitRe.MatchString(id) {
				seen[id] = true
			}
			q += m[1]
		}
	}
	units := make([]Unit, 0, len(seen))
	for id := range seen {
		p := unitRe.FindStringSubmatch(id)
		units = append(units, Unit{ID: id, Name: strings.TrimSuffix(p[1], "-"), Version: p[2], Evidence: []string{"con_desc"}})
	}
	sort.Slice(units, func(i, j int) bool { return units[i].ID < units[j].ID })
	return units
}

// ghcVersionIn is the version in the first C string of .comment that is
// exactly "GHC <version>". A newline is not a boundary: "note\nGHC 1.2.3\n"
// is one string, and no .ident.
func ghcVersionIn(img image) string {
	for rest := img.comment; len(rest) > 0; {
		str := rest
		if i := bytes.IndexByte(rest, 0); i >= 0 {
			str, rest = rest[:i], rest[i+1:]
		} else {
			rest = nil
		}
		if m := ghcRe.FindSubmatch(str); m != nil {
			return string(m[1])
		}
	}
	return ""
}
