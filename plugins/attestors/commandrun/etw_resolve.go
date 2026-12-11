// The bare-name lookup in this file is a literal port of the Go toolchain's own:
//
//	go1.27.4, src/os/exec/lp_windows.go: lookPathExts, findExecutable, hasExt, pathExt
//	          (sha256 b43699d7c9c5fa2cfe82edb55be04b509619232ad514a34a11c481d43290a6fd)
//	go1.27.4, src/path/filepath/path_windows.go: splitList
//
// with one deliberate deviation (a drive-relative PATH entry, "D:" or "D:dir", which Windows takes
// as that drive's current directory, is skipped, never joined to a root), the same control flow, the same rules (the current directory first unless
// NoDefaultCurrentDirectoryInExePath is set, filepath.SplitList's quote handling,
// empty PATH entries skipped, PATHEXT lowercased with its defaults, ErrDot for a
// hit through the current directory or a relative PATH entry unless an absolute
// PATH entry names the same file) and only the file-system calls swapped: every
// os.Stat / os.Lstat is the no-follow probe, and os.SameFile is equality of the two
// cleaned, case-folded absolute paths (both are link-free after the walk, so equal
// path is same file, and a hard link fails closed to ErrDot). TestETWLookPathPort
// pins the hash above so a Go update forces a re-check of the port.
package commandrun

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os/exec"
	"strings"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/etw"
)

// etwResolver finds the file a command name runs without a single os.Stat,
// exec.LookPath, filepath.EvalSymlinks or any other call that follows a link: the
// only thing that touches the file system is Probe, which is the no-follow
// component walk (etw.CheckLaunchPath). A symlink or junction anywhere in a path
// makes the probe refuse, so a name that leads off the local volume is never
// resolved by opening what it leads to.
type etwResolver struct {
	PathEnv, PathExt string
	// Dir is the directory the command will run in (the value runCmd sets as
	// c.Dir). A relative name, and a relative PATH entry, are relative to it: that
	// is where the launch resolves them, not to cilock's own directory.
	Dir string
	// Cwd is cilock's own current directory, searched first for a bare name as
	// os/exec does ("" when unknown).
	Cwd string
	// NoDefaultCwd is set when NoDefaultCurrentDirectoryInExePath is in the
	// environment (any value): the current directory is then not searched.
	NoDefaultCwd bool
	Probe        func(path string) error
	// Identity names the file a path reaches (volume and file id, from the no-follow walk), so a PATH hit
	// and a current-directory hit that are one file under two spellings (an 8.3 name, a case difference)
	// are told from two files. Nil compares the spellings.
	Identity func(path string) (string, error)
}

// etwIsAbs reports whether p is a drive path (C:\x), a UNC path or an extended path.
func etwIsAbs(p string) bool {
	return strings.HasPrefix(p, `\\`) || (len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/'))
}

// etwJoin makes name absolute against dir and cleans it lexically ("." and ".."
// segments, "/" as "\"), portably: the result is the path the walk checks and the
// path the build is started with, so the two are the same string.
func etwJoin(dir, name string) (string, error) {
	p := strings.ReplaceAll(name, "/", `\`)
	switch {
	case etwIsAbs(p):
	case strings.HasPrefix(p, `\`): // rooted on the drive of dir
		if len(dir) < 2 || dir[1] != ':' {
			return "", fmt.Errorf("%q is relative to a drive, and the working directory %q has none", name, dir)
		}
		p = dir[:2] + p
	case len(p) >= 2 && p[1] == ':':
		return "", fmt.Errorf("%q is relative to a drive's current directory, which is not a path the tracer resolves", name)
	default:
		if !etwIsAbs(dir) {
			return "", fmt.Errorf("the working directory %q is not absolute", dir)
		}
		p = strings.TrimRight(strings.ReplaceAll(dir, "/", `\`), `\`) + `\` + p
	}
	root := ""
	rest := p
	if strings.HasPrefix(p, `\\?\`) || strings.HasPrefix(p, `\\.\`) {
		return p, nil // an extended or device path is taken as written
	}
	if strings.HasPrefix(p, `\\`) {
		parts := strings.SplitN(p[2:], `\`, 3)
		if len(parts) < 3 {
			return p, nil
		}
		root, rest = `\\`+parts[0]+`\`+parts[1], parts[2]
	} else {
		root, rest = p[:2], p[3:]
	}
	var stack []string
	for _, seg := range strings.Split(rest, `\`) {
		switch seg {
		case "", ".":
		case "..":
			// Windows clamps ".." at the root of the drive or share (C:\a\..\..\b is C:\b).
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		default:
			stack = append(stack, seg)
		}
	}
	return root + `\` + strings.Join(stack, `\`), nil
}

// lookState carries the refusal of a link found while looking, so a link is never
// mistaken for "not found".
type lookState struct {
	refusal error
	// skipped is the first PATH entry the tracer will not search (a share, or a
	// drive's current directory): a hit after it is ambiguous, since the file
	// the entry may hold would have run first.
	skipped string
	// unsupported is the first path the probe could not check at all.
	unsupported string
	// unchecked is the first path the probe could not check for a reason other than the file
	// not being there (access denied, say): not a miss, so a hit after it is ambiguous.
	unchecked    string
	uncheckedErr error
}

// chkStat is os/exec's chkStat over the no-follow probe: the file is there and is
// not a directory. A link is a refusal, recorded, and reads as not there.
func (r etwResolver) chkStat(st *lookState, base, file string) error {
	p := file
	if !etwIsAbs(p) {
		j, err := etwJoin(base, p)
		if err != nil {
			// A candidate that cannot be made absolute was not looked at: not a miss, so a hit in a later
			// PATH entry is not known to be the one that would have run (review round 12 of the core).
			st.skip(p)
			if st.unchecked == "" {
				st.unchecked, st.uncheckedErr = p, err
			}
			return err
		}
		p = j
	}
	err := r.Probe(p)
	// Only a candidate confirmed missing (or confirmed not a file: a directory, or a path
	// component that is a file) lets the lookup go on. Any other error, a sharing violation on a
	// toolchain directory, an access denied, an I/O error, means the candidate was not looked at:
	// it is not a miss, and a hit in a later PATH entry is ambiguous, since the one that could not
	// be checked may be what would have run (review round 36, C3).
	if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, etw.ErrNotAFile) &&
		!errors.Is(err, etw.ErrUnsupportedPath) && !errors.Is(err, etw.ErrNetworkPath) &&
		!errors.Is(err, etw.ErrReparsePoint) && !errors.Is(err, etw.ErrPathInterpretation) {
		st.skip(p)
		if st.unchecked == "" {
			st.unchecked, st.uncheckedErr = p, err
		}
	}
	if errors.Is(err, etw.ErrUnsupportedPath) {
		st.skip(p) // not a miss: nothing was looked at
		if st.unsupported == "" {
			st.unsupported = p
		}
	}
	if errors.Is(err, etw.ErrNetworkPath) {
		st.skip(p) // a mapped network drive or share: not searched, and a later hit is ambiguous
	}
	if (errors.Is(err, etw.ErrReparsePoint) || errors.Is(err, etw.ErrPathInterpretation)) && st.refusal == nil {
		st.refusal = fmt.Errorf("%s: %w", p, err)
	}
	return err
}

func etwHasExt(file string) bool {
	i := strings.LastIndex(file, ".")
	if i < 0 {
		return false
	}
	return strings.LastIndexAny(file, `:\/`) < i
}

// findExecutable is os/exec's, over chkStat.
func (r etwResolver) findExecutable(st *lookState, base, file string, exts []string) (string, error) {
	if len(exts) == 0 {
		return file, r.chkStat(st, base, file)
	}
	if etwHasExt(file) {
		if r.chkStat(st, base, file) == nil {
			return file, nil
		}
		// Keep checking exts below, so that programs with weird names
		// like "foo.bat.exe" will resolve instead of failing.
	}
	for _, e := range exts {
		if f := file + e; r.chkStat(st, base, f) == nil {
			return f, nil
		}
	}
	if etwHasExt(file) {
		return "", fs.ErrNotExist
	}
	return "", exec.ErrNotFound
}

// etwExtIn is os/exec's lookExtensions test: the final element's extension is one of exts, compared
// without case.
func etwExtIn(p string, exts []string) bool {
	i := strings.LastIndex(p, ".")
	if i < 0 || strings.LastIndexAny(p, `:\/`) > i {
		return false
	}
	for _, e := range exts {
		if strings.EqualFold(p[i:], e) {
			return true
		}
	}
	return false
}

// etwPathExt is os/exec's pathExt.
func etwPathExt(x string) []string {
	var exts []string
	if x != "" {
		for _, e := range strings.Split(strings.ToLower(x), `;`) {
			if e == "" {
				continue
			}
			if e[0] != '.' {
				e = "." + e
			}
			exts = append(exts, e)
		}
	} else {
		exts = []string{".com", ".exe", ".bat", ".cmd"}
	}
	return exts
}

// etwSplitList is path/filepath's splitList on Windows: it respects, then
// removes, quotes.
func etwSplitList(path string) []string {
	if path == "" {
		return []string{}
	}
	list := []string{}
	start := 0
	quo := false
	for i := 0; i < len(path); i++ {
		switch c := path[i]; {
		case c == '"':
			quo = !quo
		case c == ';' && !quo:
			list = append(list, path[start:i])
			start = i + 1
		}
	}
	list = append(list, path[start:])
	for i, s := range list {
		list[i] = strings.ReplaceAll(s, `"`, ``)
	}
	return list
}

// etwJoinRel is filepath.Join for a directory and a file, kept relative when dir is.
func etwJoinRel(dir, file string) string {
	d := strings.ReplaceAll(dir, "/", `\`)
	for strings.HasPrefix(d, `.\`) {
		d = d[2:]
	}
	if t := strings.TrimRight(d, `\`); t == "" && d != "" {
		return `\` + file // a PATH entry that is just the root separator names the current drive's root
	}
	d = strings.TrimRight(d, `\`)
	if d == "" || d == "." {
		return file
	}
	return d + `\` + file
}

// Resolve returns the absolute path of the file name runs, as os/exec's LookPath
// (lookPathExts) on Windows resolves it. A name with a separator is a path relative
// to Dir (where the command runs). A bare name is looked for in the current
// directory (Dir, and cilock's own) and down PATH; a hit in the current directory or
// through a relative PATH entry is an error wrapping exec.ErrDot unless an absolute
// PATH entry names the same file. A link anywhere is refused.
func (r etwResolver) Resolve(name string) (string, error) {
	st := &lookState{}
	exts := etwPathExt(r.PathExt)
	if strings.ContainsAny(name, `:\/`) {
		p, err := etwJoin(r.Dir, name)
		if err != nil {
			return "", err
		}
		// os/exec's lookExtensions: a path that already has an extension found in PATHEXT is
		// "assumed to have been resolved" and is returned as it is, without searching for another
		// extension. A step that names .\build.exe fails when build.exe is missing; it never runs
		// .\build.exe.exe from the checkout (review round 54).
		fexts := exts
		if etwExtIn(p, exts) {
			fexts = nil
		}
		f, err := r.findExecutable(st, r.Dir, p, fexts)
		if st.refusal != nil {
			return "", st.refusal
		}
		if err == nil {
			// An earlier candidate (build.com before build.exe) that could not be checked may be
			// what would have run: a hit behind it is not known to be the program (review round 37, C3).
			if st.unchecked != "" {
				return "", fmt.Errorf("%q could not be checked as the build's identity, and %q came after it, so it is not known which of them runs: %w", st.unchecked, f, etw.ErrUnsearchable)
			}
			if st.unsupported != "" {
				return "", fmt.Errorf("%q is not a path the tracer checks, and %q came after it, so it is not known which of them runs: %w", st.unsupported, f, etw.ErrUnsupportedPath)
			}
			return f, nil
		}
		if st.unsupported != "" {
			return "", fmt.Errorf("%q is not a path the tracer checks: %w", st.unsupported, etw.ErrUnsupportedPath)
		}
		if st.unchecked != "" {
			return "", fmt.Errorf("%q could not be checked as the build's identity, so it is not known to exist or not: %w", st.unchecked, st.uncheckedErr)
		}
		return "", &exec.Error{Name: name, Err: r.explicitErr(p, err)}
	}
	// Every hit in the current directory (the working directory, and cilock's own):
	// os/exec reports the first, and a PATH hit that is the same file clears only it.
	type dotHit struct{ f, base string }
	var dots []dotHit
	// Bare names are looked up the way os/exec looks them up in the untraced run: from the directory
	// cilock itself was started in (Cwd), before the working directory (--workingdir) is assigned.
	// The working directory is where the command runs, not where its name is searched, so a copy of
	// the tool in a checkout is not a "hit" the untraced run would see (review round 39, C3).
	look := r.lookDir()
	if !r.NoDefaultCwd && look != "" && etwIsAbs(look) {
		f, err := r.findExecutable(st, look, etwJoinRel(".", name), exts)
		if st.refusal != nil {
			return "", st.refusal
		}
		if err == nil {
			dots = append(dots, dotHit{f, look})
		}
	}
	dotErr := &exec.Error{Name: name, Err: exec.ErrDot}
	for _, dir := range etwSplitList(r.PathEnv) {
		if dir == "" {
			// Skip empty entries, consistent with what PowerShell does.
			continue
		}
		dir := strings.ReplaceAll(dir, "/", `\`)
		if len(dir) >= 2 && dir[1] == ':' && !etwIsAbs(dir) {
			st.skip(dir) // "D:" and "D:dir" mean a drive's current directory: not a path the tracer resolves
			continue
		}
		if etw.IsNetworkPath(dir) {
			st.skip(dir) // a PATH entry on a share is not searched
			continue
		}
		base := look
		if etwIsAbs(dir) {
			j, err := etwJoin(look, dir) // normalized: "." and ".." segments
			if err != nil {
				// An entry that cannot be normalized was not looked at: not a miss, so a hit in a
				// later entry is not known to be the one that would have run (review round 43).
				st.skip(dir)
				if st.unchecked == "" {
					st.unchecked, st.uncheckedErr = dir, err
				}
				continue
			}
			dir = j
		}
		joined := etwJoinRel(dir, name)
		f, err := r.findExecutable(st, base, joined, exts)
		if st.refusal != nil {
			return "", st.refusal
		}
		if err != nil {
			continue
		}
		if st.skipped != "" {
			return "", fmt.Errorf("the PATH entry %q, which the tracer will not search (a share, a mapped network drive, a drive's current directory "+
				"or a path it cannot check), comes before the file found at %q, so which file %q would run is not known: %w. Name the file by "+
				"its absolute local path, or remove the entry from PATH", st.skipped, f, name, etw.ErrUnsearchable)
		}
		// os/exec's go.dev/issue/53536: an implicit hit and the explicit PATH hit that
		// are the same file: prefer the explicit one, with no error; any implicit hit
		// that is another file is the ErrDot for that path.
		for _, h := range dots {
			if !r.sameFile(abs2(h.base, h.f), abs2(base, f)) {
				return abs2(h.base, h.f), dotErr
			}
		}
		if !etwIsAbs(f) {
			// found through a relative PATH entry
			if len(dots) == 0 {
				dots = append(dots, dotHit{f, base})
			}
			continue
		}
		return f, nil
	}
	if len(dots) > 0 {
		return abs2(dots[0].base, dots[0].f), dotErr
	}
	return "", &exec.Error{Name: name, Err: exec.ErrNotFound}
}

// abs2 is the absolute, cleaned form of a path found relative to base.
func abs2(base, f string) string {
	if j, err := etwJoin(base, f); err == nil {
		return j
	}
	return f
}

// explicitErr keeps what a refused explicit path was refused for visible (a share).
func (r etwResolver) explicitErr(p string, err error) error {
	if etw.IsNetworkPath(p) {
		return etw.ErrNetworkPath
	}
	return err
}

// skip records the first PATH entry the tracer will not search.
func (st *lookState) skip(dir string) {
	if st.skipped == "" {
		st.skipped = dir
	}
}

// etwCommand is the command a traced run starts: Path is the resolved absolute path (what the
// tracer launched and recorded), and Args[0] stays the name the caller supplied, as it is untraced:
// a tool that records its own invocation writes the same output either way (review round 38, C3).
// exec.CommandContext(resolved, ...) alone would put the resolved path in Args[0].
func etwCommand(ctx context.Context, resolved, name string, args []string) *exec.Cmd {
	c := exec.CommandContext(ctx, resolved, args...) //nolint:gosec // G204: command is user-specified by design
	c.Args[0] = name
	return c
}

// lookDir is the directory a bare name and a relative PATH entry are resolved from: cilock's own
// (where os/exec resolves them), else the working directory when cilock's is not known.
func (r etwResolver) lookDir() string {
	if r.Cwd != "" {
		return r.Cwd
	}
	return r.Dir
}

// sameFile says whether two paths reach one file. With file identities (volume and file id, taken
// through the no-follow walk) an 8.3 spelling and the long one are the same file and two names that
// differ only in case in a case-sensitive directory are not; without them, or when either cannot be
// read, the spellings are compared, which can only call one file two (the safe direction: ErrDot).
func (r etwResolver) sameFile(a, b string) bool {
	if r.Identity != nil {
		ia, ea := r.Identity(a)
		ib, eb := r.Identity(b)
		if ea == nil && eb == nil {
			return ia == ib
		}
		// A lookup that failed says nothing about the two files: in a case-sensitive directory two names
		// that differ only in case are two files, so only the very same spelling is known to be one.
		// The answer that keeps ErrDot is the one that refuses (review round 4 of the core).
		return a == b
	}
	// No identity callback at all: nothing says two spellings are one file, and in a case-sensitive directory
	// C:\work and C:\WORK are two. The spelling itself is the only evidence (issue 25634).
	return a == b
}
