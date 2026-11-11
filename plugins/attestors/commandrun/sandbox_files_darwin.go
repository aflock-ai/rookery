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

//go:build darwin

package commandrun

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"golang.org/x/sys/unix"
)

const (
	opFileRead             = "file-read-data"
	maxReadSnapshotBytes   = 64 << 10
	maxReadCaptureBytes    = 4 << 20
	maxReadCaptureAttempts = 256
)

// maxReadDigestAttempts bounds the digest-only path. It is far higher than the
// content cap because a digest retains nothing, so the only cost is the read
// itself, and a real build reads thousands of workspace inputs whose digests
// are the materials this backend exists to record. A variable so a test can
// shrink it.
var maxReadDigestAttempts = 1 << 16

type darwinReadConfig struct {
	workdir string
	// enabled turns on workspace file-read observation. Default when tracing:
	// reads are recorded as paths plus a stat-bracketed sha256 digest so the
	// build's inputs become materials without opting in.
	enabled bool
	// captureContent additionally retains the bytes as text (the
	// --trace-file-content opt-in). Off by default: the digest is the material
	// evidence, the text is only a convenience and it inflates the attestation.
	captureContent bool
}

type darwinReadCapture struct {
	root    *os.Root
	workdir string
	// deps are the dependency caches (and toolchain roots) outside the
	// workspace whose reads are reported too; digest-only, never content.
	deps           []readScopeRoot
	proven         bool
	captureContent bool
	remaining      int64
	attempts       int
}

func (s *sandboxSession) configureReadCapture(configs []darwinReadConfig) error {
	s.profile = sandboxProfile
	if len(configs) == 0 || !configs[0].enabled {
		return nil
	}
	dir := configs[0].workdir
	if dir == "" {
		var err error
		dir, err = os.Getwd()
		if err != nil {
			return err
		}
	}
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return fmt.Errorf("macOS read capture: workspace: %w", err)
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("macOS read capture: open workspace: %w", err)
	}
	s.readCapture = &darwinReadCapture{root: root, workdir: dir, captureContent: configs[0].captureContent, remaining: maxReadCaptureBytes}
	s.profile += fileReadReportRule(dir)
	for _, d := range dependencyReadRoots(os.Getenv, dir) {
		r, err := os.OpenRoot(d)
		if err != nil {
			continue
		}
		s.readCapture.deps = append(s.readCapture.deps, readScopeRoot{dir: d, root: r})
		s.profile += fileReadReportRule(d)
	}
	return nil
}

// readScopeRoot is one directory outside the workspace whose reads are reported.
type readScopeRoot struct {
	dir  string
	root *os.Root
}

// dependencyReadRoots lists the dependency caches and toolchain roots whose
// reads become materials: the files package identification matches live
// there, not in the workspace (measured: Linux 1,054 identifications, Mac 0,
// lane macfz 2026-11-08). Only directories that exist, resolved through
// symlinks, outside the workspace, and not under another listed root.
func dependencyReadRoots(getenv func(string) string, workdir string) []string {
	home := getenv("HOME")
	var cands []string
	add := func(p string) {
		if p != "" && filepath.IsAbs(p) {
			cands = append(cands, p)
		}
	}
	if home != "" {
		for _, rel := range []string{".m2", ".npm", ".cargo/registry", "Library/Caches/pip", ".gradle/caches", "go/pkg/mod"} {
			add(filepath.Join(home, rel))
		}
	}
	// The package managers' own cache overrides.
	add(getenv("npm_config_cache"))
	add(getenv("NPM_CONFIG_CACHE"))
	add(getenv("PIP_CACHE_DIR"))
	add(getenv("GRADLE_USER_HOME"))
	add(getenv("GOMODCACHE"))
	if gp := getenv("GOPATH"); gp != "" {
		add(filepath.Join(strings.Split(gp, string(os.PathListSeparator))[0], "pkg", "mod"))
	}
	add(getenv("CARGO_HOME"))
	add(getenv("JAVA_HOME"))
	add(getenv("GOROOT"))
	var out []string
	for _, c := range cands {
		r, err := filepath.EvalSymlinks(c)
		if err != nil {
			continue
		}
		if fi, err := os.Stat(r); err != nil || !fi.IsDir() || within(workdir, r) || within(r, workdir) {
			continue
		}
		dup := false
		for i, o := range out {
			if within(o, r) {
				dup = true
				break
			}
			if within(r, o) {
				out[i] = r
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, r)
		}
	}
	return out
}

// within reports whether path is dir or below it.
func within(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

// scopeFor returns the root a reported path is read through: the workspace,
// or a dependency root. ok is false outside every reported scope.
func (c *darwinReadCapture) scopeFor(path string) (root *os.Root, rel string, workspace, ok bool) {
	clean := filepath.Clean(path)
	if within(c.workdir, clean) {
		rel, _ = filepath.Rel(c.workdir, clean)
		return c.root, rel, true, true
	}
	for _, d := range c.deps {
		if within(d.dir, clean) {
			rel, _ = filepath.Rel(d.dir, clean)
			return d.root, rel, false, true
		}
	}
	return nil, "", false, false
}

// baseProfile is this run's profile before its network rule is tagged.
func (s *sandboxSession) baseProfile() string {
	if s.profile != "" {
		return s.profile
	}
	return sandboxProfile
}

// profileReportsNetwork reports whether the profile this run applies asks for
// network reports. It reads the base profile, because profileForRun rewrites
// networkReportRule into its tagged form.
func (s *sandboxSession) profileReportsNetwork() bool {
	return strings.Contains(s.baseProfile(), networkReportRule)
}

// profileForRun is the profile this run applies: the observation profile with
// its network rule carrying this run's report tag (see reportTagPrefix). A
// profile without the network rule stays without it.
func (s *sandboxSession) profileForRun() string {
	p := s.baseProfile()
	if s.reportTag != "" {
		p = strings.Replace(p, networkReportRule, taggedNetworkRule(s.reportTag), 1)
	}
	return p
}

func (s *sandboxSession) closeReadCapture() {
	if s.readCapture != nil {
		_ = s.readCapture.root.Close()
		for _, d := range s.readCapture.deps {
			_ = d.root.Close()
		}
	}
}

func (s *sandboxSession) readCanary() error {
	f, err := os.CreateTemp("", "cilock-read-canary-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, writeErr := f.WriteString("cilock read canary\n")
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	path, err := filepath.EvalSymlinks(f.Name())
	if err != nil {
		return err
	}
	quoted := "'" + strings.ReplaceAll(path, "'", "'\"'\"'") + "'"
	probe, ok := s.startHeldProbe("read _ 2>/dev/null; exec /bin/cat "+quoted,
		s.profileForRun()+`(allow file-read-data (literal `+strconv.Quote(path)+`) (with report))`)
	if !ok {
		return fmt.Errorf("macOS read capture: cannot start file-read probe")
	}
	probe.release()
	defer s.reapProbe(probe)
	// The whole canaryTimeout, not one probeWindow. The probe is held unreaped
	// until reapProbe, so its pid cannot be recycled and its report is still
	// attributable however late it arrives; only the wait could give up early.
	// On a starved host the read report took longer than 400ms to come back,
	// and the requested capture was refused while the channel worked (#13320).
	deadline := time.Now().Add(canaryTimeout)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		for _, ev := range s.events {
			if ev.pid == probe.pid && ev.canary && ev.op == opFileRead && ev.detail == path && !ev.denied {
				s.readCapture.proven = true
			}
		}
		proven := s.readCapture.proven
		s.mu.Unlock()
		if proven {
			return nil
		}
		time.Sleep(5 * time.Millisecond)
	}
	return fmt.Errorf("macOS read capture: file-read probe was not observed; refusing requested capture")
}

// Called with s.mu held. The unified log is machine-wide: do not open any
// reported file until live kernel facts establish that the process is ours.
func (s *sandboxSession) captureReadEvent(ev sandboxEvent) *FileSnapshot {
	if !s.ownsReadPID(ev.pid) {
		return &FileSnapshot{Status: "attribution-unproven-at-capture"}
	}
	return s.readCapture.snapshot(ev.detail)
}

// snapshot records a read as a stat-bracketed digest by default, and only
// retains the bytes as text when --trace-file-content asked for it. The digest
// is the material evidence; the text is the opt-in convenience.
func (c *darwinReadCapture) snapshot(path string) *FileSnapshot {
	if !c.captureContent {
		return c.snapshotDigest(path)
	}
	return c.snapshotContent(path)
}

// snapshotDigest hashes the bytes at the reported path WITHOUT retaining them.
// Identity is collector-open, not consumed-byte: os.Root confines all symlink
// traversal (unlike the exec-image path, which follows symlinks), and the
// read is bracketed by a before/after stat so a file changed under the read is
// refused a digest rather than hashed inconsistently. A regular file of any
// size up to maxImageBytes is digested. The 64 KiB and text limits are about
// retaining CONTENT, which this path does not do, so a binary material (an
// object file, an archive) gets a digest where the content path would skip it.
func (c *darwinReadCapture) snapshotDigest(path string) *FileSnapshot {
	result := &FileSnapshot{}
	if !filepath.IsAbs(path) {
		result.Status = "path-unresolved"
		return result
	}
	scope, rel, _, ok := c.scopeFor(path)
	if !ok {
		result.Status = "outside-workspace"
		return result
	}
	if c.attempts >= maxReadDigestAttempts {
		result.Status = "capture-budget-exceeded"
		return result
	}
	c.attempts++
	f, err := scope.OpenFile(rel, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		result.Status = readSnapshotOpenStatus(err)
		return result
	}
	defer func() { _ = f.Close() }()
	before, err := f.Stat()
	if err != nil {
		result.Status = "stat-failed"
		return result
	}
	if !before.Mode().IsRegular() {
		result.Status = "not-regular"
		return result
	}
	result.SizeBytes = before.Size()
	if before.Size() > maxImageBytes {
		result.Status = "oversize"
		return result
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxImageBytes+1))
	if err != nil {
		result.Status = "read-failed"
		return result
	}
	if n > maxImageBytes {
		result.Status = "oversize"
		return result
	}
	after, err := f.Stat()
	if err != nil || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) || n != before.Size() {
		result.Status = "changed-during-capture"
		return result
	}
	sum := h.Sum(nil)
	result.Digest = cryptoutil.DigestSet{{Hash: crypto.SHA256}: hex.EncodeToString(sum)}
	result.Status = "digest-at-collector-open"
	return result
}

func (c *darwinReadCapture) snapshotContent(path string) *FileSnapshot {
	result := &FileSnapshot{}
	if !filepath.IsAbs(path) {
		result.Status = "path-unresolved"
		return result
	}
	if _, _, workspace, ok := c.scopeFor(path); ok && !workspace {
		return c.snapshotDigest(path) // text is retained for the workspace only
	}
	rel, err := filepath.Rel(c.workdir, filepath.Clean(path))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		result.Status = "outside-workspace"
		return result
	}
	if c.attempts >= maxReadCaptureAttempts || c.remaining <= 0 {
		result.Status = "capture-budget-exceeded"
		return result
	}
	c.attempts++
	// Root confines all symlink traversal. O_NONBLOCK avoids hanging on a FIFO
	// before Stat can reject it. No fallback follows an escaping symlink.
	f, err := c.root.OpenFile(rel, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		result.Status = readSnapshotOpenStatus(err)
		return result
	}
	defer func() { _ = f.Close() }()
	before, err := f.Stat()
	if err != nil {
		result.Status = "stat-failed"
		return result
	}
	if !before.Mode().IsRegular() {
		result.Status = "not-regular"
		return result
	}
	result.SizeBytes = before.Size()
	if before.Size() > maxReadSnapshotBytes {
		result.Status = "oversize"
		return result
	}
	limit := int64(maxReadSnapshotBytes + 1)
	if c.remaining < limit {
		limit = c.remaining
	}
	data, err := io.ReadAll(io.LimitReader(f, limit))
	c.remaining -= int64(len(data))
	if err != nil {
		result.Status = "read-failed"
		return result
	}
	if int64(len(data)) == limit {
		result.Status = "size-or-budget-exceeded"
		return result
	}
	after, err := f.Stat()
	if err != nil || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) || int64(len(data)) != before.Size() {
		result.Status = "changed-during-capture"
		return result
	}
	if !utf8.Valid(data) || strings.IndexByte(string(data), 0) >= 0 {
		result.Status = "binary"
		return result
	}
	sum := sha256.Sum256(data)
	result.Digest = cryptoutil.DigestSet{{Hash: crypto.SHA256}: hex.EncodeToString(sum[:])}
	result.Content = string(data)
	result.Status = "captured-at-collector-open"
	return result
}

// Cached membership is insufficient before opening a file: a recycled PID
// could belong to another user of the machine. Re-prove the live ancestor
// chain against the recorded root incarnation, or withhold the snapshot.
func (s *sandboxSession) ownsReadPID(pid int) bool {
	if s.rootPid == 0 || !s.rootFacts.ok {
		return false
	}
	for hops := 0; hops < maxAncestryHops; hops++ {
		facts := pollProcFacts(pid)
		if !facts.ok {
			return false
		}
		if pid == s.rootPid {
			return samePidIncarnation(facts, s.rootFacts)
		}
		if facts.ppid <= 1 || facts.ppid == pid || !startedAfter(facts, s.rootFacts) {
			return false
		}
		pid = facts.ppid
	}
	return false
}

// Restrict generation in the kernel: filtering after delivery still pays the
// system/toolchain read volume and can exhaust the session's event budget.
func fileReadReportRule(workdir string) string {
	return `(allow file-read-data (subpath ` + strconv.Quote(workdir) + `) (with report))`
}

// Classify only what the open error establishes. Missing does not prove deletion,
// and lexical containment does not exclude a symlink escaping os.Root. Go exposes
// no public sentinel for that refusal, so other errors retain a scoped-open label.
func readSnapshotOpenStatus(err error) string {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "missing-at-capture"
	case errors.Is(err, os.ErrPermission):
		return "permission-denied"
	default:
		return "scoped-open-failed"
	}
}
