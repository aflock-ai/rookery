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

package oci

import (
	"bytes"
	"sort"
)

// The executables of each image in an image tarball, by sha256 of their bytes
// (docs/design/planned/binary-to-image-trace.md, section 5): the final filesystem of imagefs.go, so a file an
// upper layer overwrites or whites out is the upper layer's, and every layer is verified against its manifest
// digest and the config's diff id first. Each file is streamed through the hash, so an 800 MB binary costs no
// more memory than a small one.

// Executable is one executable regular file of an image's final filesystem.
type Executable struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	// Kind is the header that identified it: elf, macho, pe, script, or fat-or-class (CA FE BA BE opens both a
	// universal Mach-O binary and a Java class file, and the header alone cannot tell them apart).
	Kind string `json:"kind"`
}

// ImageExecutables is the executables of one image, and what could not be read.
type ImageExecutables struct {
	// ManifestDigest is the OCI manifest digest (sha256 hex); ImageID the docker-archive config digest. One is set.
	ManifestDigest string
	ImageID        string
	Files          []Executable
	// Unread names every layer or file that could not be read. When it is not empty Files is nil: an unread
	// layer can overwrite or remove any path a readable layer lists, so no listing is the final filesystem.
	Unread []string
}

// ReadImageExecutables lists the executables of every image in the tarball at p, sorted by path.
func ReadImageExecutables(p string) ([]ImageExecutables, error) {
	images, err := readImageFSDigest(p, keepExecutable)
	if err != nil {
		return nil, err
	}
	out := make([]ImageExecutables, 0, len(images))
	for _, im := range images {
		ie := ImageExecutables{ManifestDigest: im.ManifestDigest, ImageID: im.ImageID, Unread: im.Unread}
		for name, f := range im.Files {
			if f.unread != "" {
				ie.Unread = append(ie.Unread, f.unread)
				continue
			}
			ie.Files = append(ie.Files, Executable{Path: name, SHA256: f.sha256, Size: f.size, Kind: executableKind(f.head)})
		}
		sort.Slice(ie.Files, func(i, j int) bool { return ie.Files[i].Path < ie.Files[j].Path })
		if len(ie.Unread) > 0 {
			// An unread layer can overwrite or remove any listed path, so no list is the final filesystem.
			ie.Files = nil
		}
		out = append(out, ie)
	}
	return out, nil
}

// Magic numbers of the executable formats a header identifies.
var (
	magicELF    = []byte{0x7f, 'E', 'L', 'F'}
	magicPE     = []byte{'M', 'Z'}
	magicScript = []byte{'#', '!'}
	magicMachO  = [][]byte{
		{0xfe, 0xed, 0xfa, 0xce}, {0xfe, 0xed, 0xfa, 0xcf}, {0xce, 0xfa, 0xed, 0xfe}, {0xcf, 0xfa, 0xed, 0xfe},
	}
	// Universal binaries, 32 and 64 bit, both byte orders. CA FE BA BE is shared with Java class files.
	magicFat = [][]byte{
		{0xca, 0xfe, 0xba, 0xbe}, {0xbe, 0xba, 0xfe, 0xca}, {0xca, 0xfe, 0xba, 0xbf}, {0xbf, 0xba, 0xfe, 0xca},
	}
)

// kindFatOrClass is the kind CA FE BA BE names: a universal Mach-O or a Java class file.
const kindFatOrClass = "fat-or-class"

// executableKind is the format a file's first bytes name, or "" for none. Selection is by header, not by mode
// bit or name: a path is not identity, and an ELF file with no execute bit is still loadable.
func executableKind(head []byte) string {
	switch {
	case bytes.HasPrefix(head, magicELF):
		return "elf"
	case bytes.HasPrefix(head, magicPE):
		return "pe"
	case bytes.HasPrefix(head, magicScript):
		return "script"
	}
	for _, m := range magicMachO {
		if bytes.HasPrefix(head, m) {
			return "macho"
		}
	}
	for _, m := range magicFat {
		if bytes.HasPrefix(head, m) {
			return kindFatOrClass
		}
	}
	return ""
}

func keepExecutable(_ string, head []byte) bool { return executableKind(head) != "" }
