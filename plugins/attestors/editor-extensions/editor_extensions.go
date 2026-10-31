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

// Package editorextensions inventories the extensions installed for VS Code
// and its forks (Insiders, Cursor, Windsurf, VSCodium, and their remote
// servers) with a sha256 per file, so a verifier can prove an install matches
// upstream or flag one that was tampered with. Pure Go, no tracing, no
// privileges; every cap or unreadable path is recorded as a gap.
package editorextensions

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/invopop/jsonschema"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/detection"
)

//go:embed detector.yaml
var detectorYAML []byte

const (
	Name    = "editor-extensions"
	Type    = "https://aflock.ai/attestations/editor-extensions/v0.1"
	RunType = attestation.PreMaterialRunType

	// HomeEnv overrides the home directory the extension dirs are found
	// under. A relative value is resolved against the working directory.
	HomeEnv = "CILOCK_EDITOR_EXTENSIONS_HOME"

	SubjectPrefix = "editor-extension:"
)

// editorRoots maps an editor to its per-user extensions dir, relative to the
// home directory (%USERPROFILE% on Windows). The -server entries are where
// the remote-SSH/WSL/container servers install on the Linux side.
var editorRoots = []struct{ Editor, Rel string }{
	{"vscode", ".vscode/extensions"},
	{"vscode-insiders", ".vscode-insiders/extensions"},
	{"cursor", ".cursor/extensions"},
	{"windsurf", ".windsurf/extensions"},
	{"vscodium", ".vscode-oss/extensions"},
	{"vscode-server", ".vscode-server/extensions"},
	{"vscode-server-insiders", ".vscode-server-insiders/extensions"},
	{"cursor-server", ".cursor-server/extensions"},
	{"windsurf-server", ".windsurf-server/extensions"},
	{"vscodium-server", ".vscodium-server/extensions"},
}

var (
	_ attestation.Attestor  = &Attestor{}
	_ attestation.Subjecter = &Attestor{}
)

func init() {
	attestation.RegisterAttestation(Name, Type, RunType, func() attestation.Attestor { return New() })
	detection.Register(Name, detectorYAML)
}

// Limits bound the walk. Hitting one records a gap and marks the affected
// extensions incomplete; nothing past a cap is dropped without a trace.
type Limits struct {
	MaxFiles   int   `json:"max_files"`   // files hashed, all roots together
	MaxBytes   int64 `json:"max_bytes"`   // bytes hashed, all roots together
	MaxEntries int   `json:"max_entries"` // directory entries visited, hashed or not
}

func DefaultLimits() Limits {
	return Limits{MaxFiles: 200_000, MaxBytes: 4 << 30, MaxEntries: 1_000_000}
}

type Attestor struct {
	Limits     Limits      `json:"limits"`
	Roots      []Root      `json:"roots"`
	Extensions []Extension `json:"extensions"`
	Gaps       []Gap       `json:"gaps"`

	files, entries int
	bytesRead      int64
	home           string
}

// Root is one editor's extensions dir. Path is home-relative ("~/...").
type Root struct {
	Editor  string            `json:"editor"`
	Path    string            `json:"path"`
	Present bool              `json:"present"`
	Files   map[string]string `json:"files,omitempty"` // top-level files (extensions.json, .obsolete) to sha256
}

type Extension struct {
	Editor         string `json:"editor"`
	Dir            string `json:"dir"`              // directory name under the root
	ID             string `json:"id"`               // lowercased publisher.name from package.json
	Version        string `json:"version"`          // from package.json
	TargetPlatform string `json:"target_platform"`  // extensions.json metadata, else the dir-name suffix
	Source         string `json:"source,omitempty"` // extensions.json metadata.source (gallery, vsix, ...)
	Listed         bool   `json:"listed"`           // has an entry in the root's extensions.json
	Files          []File `json:"files"`
	TreeSHA256     string `json:"tree_sha256"` // sha256 of the sorted "<digest>  <path>\n" manifest of Files
	Complete       bool   `json:"complete"`    // every file under Dir is in Files with a digest
}

// File is one entry under an extension dir. A symlink is recorded with its
// target and not followed.
type File struct {
	Path    string `json:"path"` // slash-separated, relative to the extension dir
	SHA256  string `json:"sha256,omitempty"`
	Size    int64  `json:"size"`
	Symlink string `json:"symlink,omitempty"`
}

type Gap struct {
	Path   string `json:"path"` // home-relative
	Reason string `json:"reason"`
}

func New() *Attestor {
	return &Attestor{Limits: DefaultLimits(), Roots: []Root{}, Extensions: []Extension{}, Gaps: []Gap{}}
}

func (a *Attestor) Name() string                 { return Name }
func (a *Attestor) Type() string                 { return Type }
func (a *Attestor) RunType() attestation.RunType { return RunType }
func (a *Attestor) Schema() *jsonschema.Schema   { return jsonschema.Reflect(&a) }

func (a *Attestor) Attest(ctx *attestation.AttestationContext) error {
	home := os.Getenv(HomeEnv)
	if home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("editor-extensions: no home directory: %w", err)
		}
		home = h
	} else if !filepath.IsAbs(home) {
		home = filepath.Join(ctx.WorkingDir(), home)
	}
	a.inventory(home)
	return nil
}

// gap records path as not inventoried. An error argument is reduced to its
// operation and cause: filesystem errors carry the absolute path, and printed
// whole they would sign the home directory, and so the username, into the
// predicate. Path already says where, home-relative. Any home prefix still
// left in the reason is rewritten to "~" as a backstop for opaque errors.
func (a *Attestor) gap(path, format string, args ...any) {
	for i, arg := range args {
		if err, ok := arg.(error); ok {
			args[i] = errReason(err)
		}
	}
	reason := fmt.Sprintf(format, args...)
	if len(a.home) > 1 {
		reason = strings.ReplaceAll(reason, a.home, "~")
	}
	a.Gaps = append(a.Gaps, Gap{Path: path, Reason: reason})
}

// errReason renders err without the paths that *fs.PathError,
// *os.LinkError and *os.SyscallError embed, and without the text of any
// wrapper around them, which may name a path too.
func errReason(err error) string {
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		parts := make([]string, 0, len(j.Unwrap()))
		for _, e := range j.Unwrap() {
			parts = append(parts, errReason(e))
		}
		return strings.Join(parts, "; ")
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Op + ": " + errReason(pe.Err)
	}
	var le *os.LinkError
	if errors.As(err, &le) {
		return le.Op + ": " + errReason(le.Err)
	}
	var se *os.SyscallError
	if errors.As(err, &se) {
		return se.Syscall + ": " + errReason(se.Err)
	}
	return err.Error()
}

func (a *Attestor) inventory(home string) {
	a.home = home
	for _, er := range editorRoots {
		a.scanRoot(home, er.Editor, er.Rel)
	}
}

// readDirBatch is how many entries one ReadDir call returns, so a huge
// directory is never listed whole before the entry cap applies.
const readDirBatch = 256

var (
	errEntryCap = errors.New("entry cap reached")
	errReplaced = errors.New("replaced during the walk")
)

// testHookBeforeOpen, when set, runs just before an enumerated entry is
// opened, so a test can swap the entry underneath the walk.
var testHookBeforeOpen func(shown string)

// listDir returns every entry of dir sorted by name, counting each against
// MaxEntries as it is read. A listing the cap cuts short is dropped whole and
// errEntryCap returned: the entries a partial listing holds are whatever the
// filesystem returned first, and the signed inventory must depend only on
// the tree. Callers then walk in name order, so the file, byte and entry
// budgets are spent in the same order on every machine.
func (a *Attestor) listDir(dir *os.Root) ([]os.DirEntry, error) {
	f, err := dir.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var out []os.DirEntry
	for {
		batch, err := f.ReadDir(readDirBatch)
		a.entries += len(batch)
		if a.entries > a.Limits.MaxEntries {
			return nil, errEntryCap
		}
		out = append(out, batch...)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, nil
}

// openDir opens the directory name under parent and checks it is the entry
// the listing saw. os.Root follows a symlink that stays inside the root, so
// without the identity check a directory swapped for a symlink after
// enumeration would be walked as if it were the original.
func openDir(parent *os.Root, name, shown string) (*os.Root, error) {
	before, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.IsDir() {
		return nil, errReplaced
	}
	if testHookBeforeOpen != nil {
		testHookBeforeOpen(shown)
	}
	r, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	if after, err := r.Stat("."); err != nil || !os.SameFile(before, after) {
		_ = r.Close()
		return nil, errReplaced
	}
	return r, nil
}

// walkDir visits every non-directory entry under dir, depth first in name
// order, with its slash-separated path relative to the extension dir. Every
// open is anchored to the parent directory's handle and a symlink is visited
// as an entry, never followed. A name that is not valid UTF-8 is a failure,
// not an entry: JSON would rewrite it to U+FFFD and two different trees
// could then share a digest. It reports false when the entry cap stopped it.
func (a *Attestor) walkDir(dir *os.Root, rel, shown string, visit func(dir *os.Root, name, rel string, d os.DirEntry), fail func(rel, reason string)) bool {
	entries, err := a.listDir(dir)
	if errors.Is(err, errEntryCap) {
		return false
	}
	if err != nil {
		fail(rel, "unreadable: "+errReason(err))
		return true
	}
	for _, d := range entries {
		childRel := d.Name()
		if rel != "" {
			childRel = rel + "/" + d.Name()
		}
		switch {
		case !utf8.ValidString(d.Name()):
			fail(childRel, "name is not valid UTF-8; not inventoried")
		case !d.IsDir():
			visit(dir, d.Name(), childRel, d)
		default:
			sub, err := openDir(dir, d.Name(), shown+"/"+childRel)
			if err != nil {
				fail(childRel, "unreadable: "+errReason(err))
				continue
			}
			ok := a.walkDir(sub, childRel, shown, visit, fail)
			_ = sub.Close()
			if !ok {
				return false
			}
		}
	}
	return true
}

func (a *Attestor) scanRoot(home, editor, rel string) {
	shown := "~/" + rel
	root := Root{Editor: editor, Path: shown}
	defer func() { a.Roots = append(a.Roots, root) }()
	dir := filepath.Join(home, filepath.FromSlash(rel))
	// Stat, not Lstat: a dotfiles setup may symlink the whole extensions dir,
	// and the editor follows it. Entries under it are never followed.
	fi, err := os.Stat(dir) //nolint:gosec // G703: a fixed dir under the home directory
	if os.IsNotExist(err) {
		return
	}
	root.Present = true
	switch {
	case err != nil:
		a.gap(shown, "extensions dir unreadable: %v", err)
		return
	case !fi.IsDir():
		a.gap(shown, "extensions dir is not a directory")
		return
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		a.gap(shown, "extensions dir unreadable: %v", err)
		return
	}
	defer func() { _ = r.Close() }()
	entries, err := a.listDir(r)
	switch {
	case errors.Is(err, errEntryCap):
		a.gap(shown, "entry cap %d reached; extensions dir not inventoried", a.Limits.MaxEntries)
	case err != nil:
		a.gap(shown, "extensions dir unreadable: %v", err)
	}
	files, dirs := a.classifyRootEntries(entries, shown)
	// Top-level files first, each read once: extensions.json is parsed from
	// the same bytes that were hashed.
	listed := map[string]listedMeta{}
	for _, name := range files {
		f, raw := a.hashFile(r, name, shown+"/"+name, name == "extensions.json")
		if root.Files == nil {
			root.Files = map[string]string{}
		}
		root.Files[name] = f.SHA256
		if raw != nil {
			listed = a.parseExtensionsJSON(raw, shown)
		}
	}
	for _, name := range dirs {
		a.scanExtension(editor, r, name, shown+"/"+name, listed)
	}
}

// classifyRootEntries splits an extensions dir's entries into top-level
// files and extension dirs, in name order. Everything else is a gap.
func (a *Attestor) classifyRootEntries(entries []os.DirEntry, shown string) (files, dirs []string) {
	for _, e := range entries {
		switch {
		case !utf8.ValidString(e.Name()):
			a.gap(shown+"/"+e.Name(), "name is not valid UTF-8; not inventoried")
		case e.Type().IsRegular():
			files = append(files, e.Name())
		case e.Type()&os.ModeSymlink != 0:
			a.gap(shown+"/"+e.Name(), "symlinked entry not followed")
		case e.IsDir():
			dirs = append(dirs, e.Name())
		default:
			a.gap(shown+"/"+e.Name(), "not a regular file or directory")
		}
	}
	return files, dirs
}

func (a *Attestor) scanExtension(editor string, parent *os.Root, name, shown string, listed map[string]listedMeta) {
	ext := Extension{Editor: editor, Dir: name, Files: []File{}, Complete: true}
	var pkg []byte
	if m, ok := listed[name]; ok {
		ext.Listed, ext.Source, ext.TargetPlatform = true, m.Source, normPlatform(m.TargetPlatform)
	}
	fail := func(rel, reason string) {
		a.gap(strings.TrimSuffix(shown+"/"+rel, "/"), "%s", reason)
		ext.Complete = false
	}
	visit := func(dir *os.Root, entry, rel string, d os.DirEntry) {
		if d.Type()&os.ModeSymlink != 0 {
			target, err := dir.Readlink(entry)
			switch {
			case err != nil:
				fail(rel, "unreadable symlink: "+errReason(err))
			case !utf8.ValidString(target):
				fail(rel, "symlink target is not valid UTF-8; not inventoried")
			default:
				ext.Files = append(ext.Files, File{Path: rel, Symlink: target})
			}
			return
		}
		if !d.Type().IsRegular() {
			fail(rel, "not a regular file")
			return
		}
		f, raw := a.hashFile(dir, entry, shown+"/"+rel, rel == "package.json")
		if raw != nil {
			pkg = raw
		}
		if f.SHA256 == "" {
			ext.Complete = false
			return
		}
		f.Path = rel
		ext.Files = append(ext.Files, f)
	}
	if dir, err := openDir(parent, name, shown); err != nil {
		fail("", "unreadable: "+errReason(err))
	} else {
		if !a.walkDir(dir, "", shown, visit, fail) {
			a.gap(shown, "entry cap %d reached; walk stopped", a.Limits.MaxEntries)
			ext.Complete = false
		}
		_ = dir.Close()
	}
	sort.Slice(ext.Files, func(i, j int) bool { return ext.Files[i].Path < ext.Files[j].Path })
	ext.TreeSHA256 = treeDigest(ext.Files)
	a.identify(&ext, pkg, shown)
	a.Extensions = append(a.Extensions, ext)
}

// hashFile returns a File with SHA256 set, or records a gap and returns one
// without. The file is opened through its parent directory's handle and must
// be the regular file Lstat saw: one swapped for a symlink or anything else
// after enumeration is a gap, never the target's bytes. Size and digest come
// from one read, so a file that changes mid-read is hashed as the bytes
// actually read. Every byte read counts against MaxBytes, including a file
// refused for crossing it. With keep, the same bytes are returned for
// parsing: non-nil (empty for an empty file) only when the whole file was
// hashed and is at most maxManifestBytes.
func (a *Attestor) hashFile(dir *os.Root, name, shown string, keep bool) (File, []byte) {
	if a.files >= a.Limits.MaxFiles {
		a.gap(shown, "file cap %d reached; not hashed", a.Limits.MaxFiles)
		return File{}, nil
	}
	remaining := a.Limits.MaxBytes - a.bytesRead
	before, err := dir.Lstat(name)
	switch {
	case err != nil:
		a.gap(shown, "unreadable: %v", err)
		return File{}, nil
	case !before.Mode().IsRegular():
		a.gap(shown, "unreadable: %v", errReplaced)
		return File{}, nil
	case before.Size() > remaining:
		a.gap(shown, "byte cap %d reached; not hashed (%d bytes)", a.Limits.MaxBytes, before.Size())
		return File{}, nil
	}
	if testHookBeforeOpen != nil {
		testHookBeforeOpen(shown)
	}
	f, err := dir.OpenFile(name, openFlags, 0)
	if err != nil {
		a.gap(shown, "unreadable: %v", err)
		return File{}, nil
	}
	defer func() { _ = f.Close() }()
	if after, err := f.Stat(); err != nil || !os.SameFile(before, after) {
		a.gap(shown, "unreadable: %v", errReplaced)
		return File{}, nil
	}
	var r io.Reader = f
	var buf *bytes.Buffer
	if keep {
		buf = &bytes.Buffer{}
		r = io.TeeReader(f, &capWriter{buf: buf, max: maxManifestBytes})
	}
	ds, n, err := digestReader(r, remaining)
	a.bytesRead += n
	if err != nil {
		a.gap(shown, "not hashed: %v", err)
		return File{}, nil
	}
	a.files++
	out := File{SHA256: ds, Size: n}
	if !keep {
		return out, nil
	}
	if int64(buf.Len()) != n {
		a.gap(shown, "larger than %d bytes; hashed but not parsed", maxManifestBytes)
		return out, nil
	}
	return out, append([]byte{}, buf.Bytes()...)
}

// treeDigest is the sha256 of one JSON array per file, ["f", sha256, path]
// or ["l", target, path], in path order, one per line. JSON escaping keeps
// every field unambiguous whatever a path or link target contains.
func treeDigest(files []File) string {
	h := sha256.New()
	enc := json.NewEncoder(h)
	enc.SetEscapeHTML(false)
	for _, f := range files {
		kind, value := "f", f.SHA256
		if f.Symlink != "" {
			kind, value = "l", f.Symlink
		}
		_ = enc.Encode([]string{kind, value, f.Path})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// identify fills ID and Version from package.json (what the editor loads),
// parsed from the bytes that were hashed, and falls back to the dir-name
// suffix for the target platform.
func (a *Attestor) identify(ext *Extension, raw []byte, shown string) {
	if raw == nil {
		a.gap(shown+"/package.json", "no identity: package.json missing or not hashed")
		return
	}
	pkg, err := parsePackageJSON(raw)
	if err != nil {
		a.gap(shown+"/package.json", "no identity: %v", err)
		return
	}
	ext.ID = strings.ToLower(pkg.Publisher + "." + pkg.Name)
	ext.Version = pkg.Version
	if ext.TargetPlatform == "" {
		ext.TargetPlatform = normPlatform(pkg.Metadata.TargetPlatform)
	}
	if ext.TargetPlatform == "" {
		prefix := ext.ID + "-" + strings.ToLower(ext.Version)
		if rest, ok := strings.CutPrefix(strings.ToLower(ext.Dir), prefix+"-"); ok {
			ext.TargetPlatform = rest
		}
	}
}

// Subjects binds each extension to its tree digest, keyed by editor and
// identity so the same extension in two editors is two subjects.
func (a *Attestor) Subjects() map[string]cryptoutil.DigestSet {
	out := map[string]cryptoutil.DigestSet{}
	for _, e := range a.Extensions {
		key := SubjectPrefix + e.Editor + ":" + e.ID + "@" + e.Version
		if e.ID == "" {
			key = SubjectPrefix + e.Editor + ":dir:" + e.Dir
		} else if e.TargetPlatform != "" {
			key += "+" + e.TargetPlatform
		}
		if _, dup := out[key]; dup {
			key += "#" + e.Dir
		}
		out[key] = cryptoutil.DigestSet{{Hash: crypto.SHA256}: e.TreeSHA256}
	}
	return out
}
