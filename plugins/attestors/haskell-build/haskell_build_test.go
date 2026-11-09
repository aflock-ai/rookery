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

package haskellbuild

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/plugins/attestors/product"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Byte shapes from a GHC 9.6.7 executable built by cabal 3.14 (vulnhash lane hask study, aeson 2.3.2.0):
// constructor descriptions in .rodata ("<unit id>:<Module>:<Con>", kept by strip) and z-encoded
// symbol names ("<z-encoded unit id>_<Module>_<name>", gone after strip, not read by this version).
// Wired-in boot units (base, ghc-prim) carry no version and are not reported.
const (
	aeson    = "aeson-2.3.2.0-a931bef6ae24ae8dc5ec77ab41c6d65c7e81c258a88e166b89fa8cf786593d87"
	aesonZ   = "aesonzm2zi3zi2zi0zma931bef6ae24ae8dc5ec77ab41c6d65c7e81c258a88e166b89fa8cf786593d87"
	happyLib = "happy-lib-2.2-l-grammar-07bb30e4428f5d897201a8adb07b655df6c934adf9e69a2a09f6bbf79b326bb4"
	quick    = "QuickCheckzm2zi19zi0zi0zm07beba108b859efe73b75fe86adec5731dd9798de7a3e464a727cfbde236504e"
	stack    = "aeson-2.1.2.1-7OPvzW6QotrC573yNTjjB7"
)

// elfFile writes a minimal ELF64 executable: rodata strings in an allocated
// PROGBITS section, text strings in an executable one, and, unless syms is
// nil, a symbol table naming syms.
func elfFile(t *testing.T, rodata, text, syms []string, comment ...string) []byte {
	t.Helper()
	cstrs := func(ss []string) []byte {
		b := []byte{0}
		for _, s := range ss {
			b = append(append(b, s...), 0)
		}
		return b
	}
	type sec struct {
		name                     string
		typ                      elf.SectionType
		flags                    elf.SectionFlag
		data                     []byte
		link, info, align, entsz uint64
	}
	secs := []sec{
		{name: ".rodata", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC, data: cstrs(rodata), align: 1},
		{name: ".text", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC | elf.SHF_EXECINSTR, data: cstrs(text), align: 1},
		{name: ".comment", typ: elf.SHT_PROGBITS, flags: elf.SHF_MERGE | elf.SHF_STRINGS, data: cstrs(comment), align: 1},
	}
	if syms != nil {
		strtab := []byte{0}
		symtab := make([]byte, 24, 24*(len(syms)+1)) // the null symbol first
		for _, s := range syms {
			ent := make([]byte, 24)
			binary.LittleEndian.PutUint32(ent, uint32(len(strtab)))
			ent[4] = byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_OBJECT)
			binary.LittleEndian.PutUint16(ent[6:], 1)
			symtab = append(symtab, ent...)
			strtab = append(append(strtab, s...), 0)
		}
		secs = append(secs,
			sec{name: ".strtab", typ: elf.SHT_STRTAB, data: strtab, align: 1},
			sec{name: ".symtab", typ: elf.SHT_SYMTAB, data: symtab, link: 4, info: 1, align: 8, entsz: 24})
	}
	shstr := []byte{0}
	nameOff := make([]uint32, len(secs)+1)
	for i, s := range secs {
		nameOff[i] = uint32(len(shstr))
		shstr = append(append(shstr, s.name...), 0)
	}
	nameOff[len(secs)] = uint32(len(shstr))
	shstr = append(append(shstr, ".shstrtab"...), 0)
	secs = append(secs, sec{name: ".shstrtab", typ: elf.SHT_STRTAB, data: shstr, align: 1})

	var body bytes.Buffer
	body.Write(make([]byte, 64))
	offs := make([]uint64, len(secs))
	for i, s := range secs {
		offs[i] = uint64(body.Len())
		body.Write(s.data)
	}
	for body.Len()%8 != 0 {
		body.WriteByte(0)
	}
	shoff := uint64(body.Len())
	body.Write(make([]byte, 64)) // null section header
	for i, s := range secs {
		h := make([]byte, 64)
		binary.LittleEndian.PutUint32(h[0:], nameOff[i])
		binary.LittleEndian.PutUint32(h[4:], uint32(s.typ))
		binary.LittleEndian.PutUint64(h[8:], uint64(s.flags))
		binary.LittleEndian.PutUint64(h[24:], offs[i])
		binary.LittleEndian.PutUint64(h[32:], uint64(len(s.data)))
		binary.LittleEndian.PutUint32(h[40:], uint32(s.link))
		binary.LittleEndian.PutUint32(h[44:], uint32(s.info))
		binary.LittleEndian.PutUint64(h[48:], s.align)
		binary.LittleEndian.PutUint64(h[56:], s.entsz)
		body.Write(h)
	}
	b := body.Bytes()
	copy(b, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	binary.LittleEndian.PutUint16(b[16:], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(b[18:], uint16(elf.EM_X86_64))
	binary.LittleEndian.PutUint32(b[20:], 1)
	binary.LittleEndian.PutUint64(b[40:], shoff)
	binary.LittleEndian.PutUint16(b[52:], 64)
	binary.LittleEndian.PutUint16(b[54:], 56)
	binary.LittleEndian.PutUint16(b[58:], 64)
	binary.LittleEndian.PutUint16(b[60:], uint16(len(secs)+1))
	binary.LittleEndian.PutUint16(b[62:], uint16(len(secs)))
	return b
}

func imageOf(t *testing.T, b []byte) image {
	t.Helper()
	img, err := parseImage(b)
	require.NoError(t, err)
	return img
}

func byID(us []Unit) map[string]Unit {
	m := map[string]Unit{}
	for _, u := range us {
		m[u.ID] = u
	}
	return m
}

func TestUnitsInELF(t *testing.T) {
	img := imageOf(t, elfFile(t,
		[]string{
			aeson + ":Data.Aeson.Types.Internal:Object",
			happyLib + ":Happy.Grammar:Grammar",
			"containers-0.6.7:Data.Map.Internal:Bin",
			stack + ":Data.Aeson.Types.Internal:Object",
			"base:GHC.Maybe:Just", // wired-in: no version
			"   This was previously allowed, but is disallowed in GHC 6.10.2 and later.",
			"GHC 1.2.3", // a data string is not the compiler's .ident
		},
		[]string{"evil-1.0.0-0123:Evil.Mod:Con", "GHC 1.2.3"}, // code bytes are never evidence
		[]string{
			aesonZ + "_DataziAesonziTypesziInternal_Object_con_info",
			quick + "_TestziQuickCheckziGen_MkGen_con_info",
			"containerszm0zi6zi7_DataziMapziInternal_Bin_con_info",
			"zzlibzm0zi7zi1zi0zm1f2e_CodecziCompressionziZZlib_Z1_con_info",
			"ghczmprim_GHCziTypes_True_closure",
			"ghczuwrapperZC0ZChashablezm1zi5zi1zi0zm061f_DataziHashable_x",
			"main", "_start",
		}, "GCC: (Debian 12.2.0-14) 12.2.0", "GHC 9.6.7"))
	us := unitsIn(img)
	m := byID(us)
	assert.Equal(t, Unit{ID: aeson, Name: "aeson", Version: "2.3.2.0", Evidence: []string{"con_desc"}}, m[aeson])
	assert.Equal(t, "happy-lib", m[happyLib].Name)
	assert.Equal(t, "2.2", m[happyLib].Version)
	assert.Equal(t, []string{"con_desc"}, m["containers-0.6.7"].Evidence)
	assert.Equal(t, "2.1.2.1", m[stack].Version)
	// Units named only by a symbol (QuickCheck, zlib) are not read by this version.
	assert.Len(t, us, 4, "%v", us)
	assert.NotContains(t, m, "base")
	assert.NotContains(t, m, "evil-1.0.0-0123")
	assert.Equal(t, "9.6.7", ghcVersionIn(img))
}

// GHC's .ident is a whole C string of .comment. A newline inside another
// string is no boundary: "note\nGHC 1.2.3\n" names no compiler.
func TestGHCVersionIsAWholeCommentString(t *testing.T) {
	img := imageOf(t, elfFile(t, []string{"hello"}, nil, nil, "note\nGHC 1.2.3\n", "GCC: (Debian 12.2.0-14) 12.2.0", "GHC 9.6.7"))
	assert.Equal(t, "9.6.7", ghcVersionIn(img))
	img = imageOf(t, elfFile(t, []string{"hello"}, nil, nil, "note\nGHC 1.2.3\n"))
	assert.Empty(t, ghcVersionIn(img))
}

// Units are found one match at a time; adjacent descriptions, and a
// description right after a lookalike, are all still read.
func TestUnitsInAdjacentConstructorDescriptions(t *testing.T) {
	img := imageOf(t, elfFile(t, []string{
		"x:X:X x:X:X " + aeson + ":Data.Aeson:Object " + happyLib + ":Happy.Grammar:Grammar",
		"/containers-0.6.7:Data.Map:Bin", // the tail of a path is no unit
	}, nil, nil))
	m := byID(unitsIn(img))
	assert.Contains(t, m, aeson)
	assert.Contains(t, m, happyLib)
	assert.NotContains(t, m, "containers-0.6.7")
	assert.Len(t, m, 2)
}

// strip removes the symbol table: only constructor descriptions remain.
func TestUnitsInStrippedELF(t *testing.T) {
	img := imageOf(t, elfFile(t, []string{aeson + ":Data.Aeson.Types.Internal:Object"}, nil, nil, "GHC 9.6.7"))
	assert.Equal(t, "9.6.7", ghcVersionIn(img))
	assert.Equal(t, []Unit{{ID: aeson, Name: "aeson", Version: "2.3.2.0", Evidence: []string{"con_desc"}}}, unitsIn(img))
}

func TestUnitsIgnoreLookalikes(t *testing.T) {
	img := imageOf(t, elfFile(t, []string{"version-1.2.3:not a module", "http://example.com/foo-1.2.3:Bar:Baz", "libfoo-1.2.so", "x-1:Y"},
		nil, []string{"foozm1zi2_x", "notzmazmunit_Foo", "lib_Foo"}))
	assert.Empty(t, unitsIn(img))
}

// The same strings outside an ELF file are no evidence: a source file, a log
// or a plain-text dump of the symbol names is not a linked binary.
func TestParseImageRefusesNonELF(t *testing.T) {
	text := []byte("\x00" + aeson + ":Data.Aeson.Types.Internal:Object\x00" + aesonZ + "_DataziAeson_x\x00GHC 9.6.7\x00")
	_, err := parseImage(text)
	require.Error(t, err)
	assert.ErrorIs(t, err, errNotLinked)
	for _, magic := range [][]byte{{0xcf, 0xfa, 0xed, 0xfe}, {0xca, 0xfe, 0xba, 0xbe}, {0xca, 0xfe, 0xba, 0xbf}, []byte("MZ\x90\x00")} {
		_, err := parseImage(append(magic, text...))
		assert.ErrorIs(t, err, errUnsupportedFormat, "%x", magic)
	}
}

// Sections that alias the same bytes cannot make a small product cost more
// memory than its own size: the data sections' total is bounded by the
// product, and a file over that bound was never inspected.
func TestParseImageRefusesAliasedSections(t *testing.T) {
	b := elfFile(t, []string{strings.Repeat("x", 1<<20)}, nil, nil)
	shoff := binary.LittleEndian.Uint64(b[40:])
	rodata := b[shoff+64*1:]
	for _, i := range []uint64{2, 3} { // .text and .comment now alias .rodata as allocated data
		h := b[shoff+64*i:]
		binary.LittleEndian.PutUint64(h[8:], uint64(elf.SHF_ALLOC))
		copy(h[24:40], rodata[24:40])
	}
	_, err := parseImage(b)
	require.Error(t, err)
	assert.NotErrorIs(t, err, errNotLinked)
	assert.NotErrorIs(t, err, errUnsupportedFormat)
}

// An executable whose section headers were removed still runs, but nothing
// can be read from it: it was never inspected, so it is not non-Haskell.
func TestParseImageRefusesAnELFWithoutSectionHeaders(t *testing.T) {
	b := elfFile(t, []string{aeson + ":Data.Aeson.Types.Internal:Object"}, nil, nil)
	binary.LittleEndian.PutUint64(b[40:], 0) // e_shoff
	binary.LittleEndian.PutUint16(b[60:], 0) // e_shnum
	binary.LittleEndian.PutUint16(b[62:], 0) // e_shstrndx
	_, err := parseImage(b)
	require.Error(t, err)
	assert.NotErrorIs(t, err, errNotLinked)
	assert.NotErrorIs(t, err, errUnsupportedFormat)
}

// A compressed section would be expanded by debug/elf when read, with no
// bound from the product's size: such a product is refused unread.
func TestParseImageRefusesCompressedSections(t *testing.T) {
	b := elfFile(t, []string{"hello"}, nil, []string{aesonZ + "_DataziAeson_x"})
	shoff := binary.LittleEndian.Uint64(b[40:])
	h := b[shoff+64*5:] // .symtab
	binary.LittleEndian.PutUint64(h[8:], binary.LittleEndian.Uint64(h[8:])|uint64(elf.SHF_COMPRESSED))
	_, err := parseImage(b)
	require.Error(t, err)
	assert.NotErrorIs(t, err, errNotLinked)
	assert.NotErrorIs(t, err, errUnsupportedFormat)
	// The same file uncompressed still parses.
	binary.LittleEndian.PutUint64(h[8:], binary.LittleEndian.Uint64(h[8:])&^uint64(elf.SHF_COMPRESSED))
	_, err = parseImage(b)
	require.NoError(t, err)
}

// A legacy GNU compressed section (.zdebug*, compressed by name, no
// SHF_COMPRESSED flag) would also be expanded by debug/elf: it is refused too.
func TestParseImageRefusesLegacyCompressedSections(t *testing.T) {
	b := elfFile(t, []string{"hello"}, nil, []string{aesonZ + "_DataziAeson_x"})
	i := bytes.Index(b, []byte(".strtab\x00"))
	require.Positive(t, i)
	copy(b[i:], ".zdebug") // ".strtab" and ".zdebug" are both 7 bytes
	_, err := parseImage(b)
	require.Error(t, err)
	assert.NotErrorIs(t, err, errNotLinked)
	assert.NotErrorIs(t, err, errUnsupportedFormat)
}

// A file with SHN_LORESERVE (0xff00) or more sections stores its section
// count in section 0's sh_size and its section-name table's index in section
// 0's sh_link (e_shstrndx is SHN_XINDEX). The .zdebug check must read the
// names from that table too, as debug/elf does.
func TestParseImageRefusesLegacyCompressedSectionsUnderXINDEX(t *testing.T) {
	xindex := func(name string) []byte {
		b := elfFile(t, []string{"hello"}, nil, []string{"main"})
		if name != "" {
			i := bytes.Index(b, []byte(".strtab\x00"))
			require.Positive(t, i)
			copy(b[i:], name)
		}
		// Sections 0-5 as built, SHT_NULL padding, and .shstrtab (section 6)
		// moved to index SHN_LORESERVE, so the table has SHN_LORESERVE+1
		// sections.
		shoff := binary.LittleEndian.Uint64(b[40:])
		old := b[shoff:]
		n := int(elf.SHN_LORESERVE) + 1
		table := make([]byte, 64*n)
		copy(table, old[:64*6])
		copy(table[64*(n-1):], old[64*6:64*7])
		binary.LittleEndian.PutUint64(table[32:], uint64(n))   // section 0's sh_size: the count
		binary.LittleEndian.PutUint32(table[40:], uint32(n-1)) // section 0's sh_link: the name table
		out := append(append([]byte{}, b...), table...)
		binary.LittleEndian.PutUint64(out[40:], uint64(len(b))) // e_shoff (len(b) is 8-aligned)
		binary.LittleEndian.PutUint16(out[60:], 0)              // e_shnum
		binary.LittleEndian.PutUint16(out[62:], uint16(elf.SHN_XINDEX))
		return out
	}
	_, err := parseImage(xindex(""))
	require.NoError(t, err, "the same file without .zdebug must parse, or the refusal below proves nothing")
	_, err = parseImage(xindex(".zdebug"))
	require.Error(t, err)
	assert.NotErrorIs(t, err, errNotLinked)
	assert.NotErrorIs(t, err, errUnsupportedFormat)
}

// debug/elf copies every section's name. Many sections naming one long
// string would cost far more memory than the file holds, so the names'
// total is bounded by the product before debug/elf reads them.
func TestParseImageRefusesSectionNamesLargerThanTheFile(t *testing.T) {
	shared := func(sections int) []byte {
		b := elfFile(t, []string{"hello"}, nil, nil)
		shoff := binary.LittleEndian.Uint64(b[40:])
		old := append([]byte{}, b[shoff:]...) // 5 headers: null, .rodata, .text, .comment, .shstrtab
		shstr := old[64*4:]
		strOff, strLen := binary.LittleEndian.Uint64(shstr[24:]), binary.LittleEndian.Uint64(shstr[32:])
		names := append(append(append([]byte{}, b[strOff:strOff+strLen]...), bytes.Repeat([]byte("n"), 64<<10)...), 0)
		long := strLen // the long name's offset in names
		out := append([]byte{}, b[:shoff]...)
		namesOff := uint64(len(out))
		out = append(out, names...)
		for len(out)%8 != 0 {
			out = append(out, 0)
		}
		tableOff := uint64(len(out))
		table := append([]byte{}, old[:64*4]...)
		for i := 0; i < sections; i++ { // SHT_NULL sections that only carry a name
			h := make([]byte, 64)
			binary.LittleEndian.PutUint32(h, uint32(long))
			table = append(table, h...)
		}
		binary.LittleEndian.PutUint64(shstr[24:], namesOff)
		binary.LittleEndian.PutUint64(shstr[32:], uint64(len(names)))
		table = append(table, shstr[:64]...)
		out = append(out, table...)
		binary.LittleEndian.PutUint64(out[40:], tableOff)
		binary.LittleEndian.PutUint16(out[60:], uint16(len(table)/64))
		binary.LittleEndian.PutUint16(out[62:], uint16(len(table)/64-1))
		return out
	}
	_, err := parseImage(shared(1))
	require.NoError(t, err, "one long section name fits in the file, or the refusal below proves nothing")
	b := shared(64) // 64 x 64 KiB of names from a file of about 70 KiB
	_, err = parseImage(b)
	require.Error(t, err)
	assert.NotErrorIs(t, err, errNotLinked)
	assert.NotErrorIs(t, err, errUnsupportedFormat)
}

func TestAttest_ReportsHaskellBinariesOnly(t *testing.T) {
	cwd := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(cwd, "out"), 0o750))
	write := func(name string, b []byte) {
		require.NoError(t, os.WriteFile(filepath.Join(cwd, "out", name), b, 0o600))
	}
	write("app", elfFile(t, []string{aeson + ":Data.Aeson.Types.Internal:Object"}, nil, nil, "GHC 9.6.7"))
	write("notes.txt", []byte("\x00"+aeson+":Data.Aeson.Types.Internal:Object\x00"+aesonZ+"_DataziAeson_x\x00"))
	write("tool", elfFile(t, []string{"hello"}, nil, []string{"main"}))
	write("app-macos", append([]byte{0xcf, 0xfa, 0xed, 0xfe}, aeson+":Data.Aeson.Types.Internal:Object"...))
	// A relocatable object is not a linked product, whatever it holds.
	obj := elfFile(t, []string{aeson + ":Data.Aeson.Types.Internal:Object"}, nil, []string{aesonZ + "_DataziAeson_x"})
	binary.LittleEndian.PutUint16(obj[16:], uint16(elf.ET_REL))
	write("app.o", obj)
	// An executable whose data sections cannot be read was never inspected:
	// it is not called non-Haskell.
	broken := elfFile(t, []string{aeson + ":Data.Aeson.Types.Internal:Object"}, nil, nil)
	shoff := binary.LittleEndian.Uint64(broken[40:])
	binary.LittleEndian.PutUint64(broken[shoff+64+24:], uint64(len(broken))) // .rodata's sh_offset: past the end
	write("broken", broken)

	a := New()
	ctx, err := attestation.NewContext("haskell-build-test", []attestation.Attestor{product.New(), a}, attestation.WithWorkingDir(cwd))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())

	require.Len(t, a.Binaries, 1)
	assert.Equal(t, filepath.Join("out", "app"), a.Binaries[0].Path)
	assert.Equal(t, "9.6.7", a.Binaries[0].GHCVersion)
	assert.Equal(t, []Unit{{ID: aeson, Name: "aeson", Version: "2.3.2.0", Evidence: []string{"con_desc"}}}, a.Binaries[0].Units)
	assert.Len(t, a.Subjects(), 1)
	assert.Contains(t, a.Subjects(), "binary:"+filepath.Join("out", "app"))
	assert.ElementsMatch(t, []string{filepath.Join("out", "app.o"), filepath.Join("out", "notes.txt"), filepath.Join("out", "tool")}, a.SkippedNonHaskell)
	assert.Equal(t, []string{filepath.Join("out", "broken")}, a.SkippedUnreadable)
	assert.Equal(t, []string{filepath.Join("out", "app-macos")}, a.SkippedUnsupportedFormat)
}

// A run with nothing to report still serializes binaries as an array, as the
// schema declares.
func TestAttest_EmptyProductSet(t *testing.T) {
	a := New()
	ctx, err := attestation.NewContext("empty", []attestation.Attestor{product.New(), a}, attestation.WithWorkingDir(t.TempDir()))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	assert.Empty(t, a.Binaries)
	assert.Empty(t, a.Subjects())
	raw, err := json.Marshal(a)
	require.NoError(t, err)
	assert.JSONEq(t, `{"binaries":[]}`, string(raw))
	var back Attestor
	require.NoError(t, json.Unmarshal(raw, &back))
	assert.NotNil(t, back.Binaries)
}
