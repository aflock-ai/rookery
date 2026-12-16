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

package workspacenode

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/version"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"
)

// ModCache is the node's Go module cache for one compute launch
// (pushgate-compute/c6h.md C6H-D18): before the box launches, cilockd checks
// the grant's commit out into Tree, and Run fills an empty directory of that
// launch's own under Dir with every module the commit needs, from nothing.
// On a node Run starts pushgate-fill.service, which runs Download as its own
// unprivileged user in a sandbox that cannot see cilockd's state, the
// agents' workspaces, the launch directories or the node's checkout, and can
// write only Dir and Out; it has the network, the box does not. Nothing is
// shared between grants: no cache outlives the launch it was filled for
// (Clean), and every fill starts by removing whatever an earlier launch left.
type ModCache struct {
	Repo    string // the node's checkout, holding the grant's commit
	Tree    string // where cilockd checks the commit out for the fill to read
	Request string // cilockd's request file: the nonce the fill echoes
	Out     string // the fill's result directory (result.json)
	Dir     string // the parent of every launch's cache
	// Run runs Download against Tree, Request, Dir and Out (on a node, in
	// pushgate-fill.service) and returns once it has written its result.
	Run func(ctx context.Context) error
	// Private reads the node's private module prefixes (GOPRIVATE syntax)
	// before each fill: on a node, this instance's pushgate:go-private tag
	// (C6H-D19). Nil: none. An error fetches nothing for the launch.
	Private func(ctx context.Context) (string, error)
}

// ResultName is the fill's result file in Out.
const ResultName = "result.json"

// fillResult is both cilockd's request and the fill's result: the nonce, so
// cilockd never reads an earlier fill's result as this one's; the launch's
// cache directory name; and, in the result, the modules the fill could not
// fill and whether it verified the cache.
type fillResult struct {
	Nonce string `json:"nonce"`
	// ID names this launch's cache, Dir/ID; the request's ID, never one the
	// fill chooses.
	ID     string   `json:"id,omitempty"`
	Failed []string `json:"failed"`
	// Verified says Dir/ID holds a cache this fill built and verified against
	// this grant's sum files; on every other outcome it is gone and the box
	// gets no cache path.
	Verified bool `json:"verified"`
	// Skip, in the request, asks the fill to fetch nothing (a commit too
	// large to check out); Clean asks it only to remove every launch's cache.
	Skip  bool `json:"skip,omitempty"`
	Clean bool `json:"clean,omitempty"`
	// Private, in the request, is the node's private module prefixes, as
	// ModCache.Private read them: no request the fill sends names a module
	// they match (C6H-D19).
	Private string `json:"private,omitempty"`
}

// Fill checks sha out into Tree, runs the fill, and returns this launch's
// cache, or "" when the fill verified none, with the modules it could not
// fill. The fill is best-effort and never a gate: what it could not fill is
// named, and the step still runs, with this cache or with its own cold one.
// Only a tree, a run or a result the node cannot prepare or read is an
// error.
func (m *ModCache) Fill(ctx context.Context, sha string) (cache string, failed []string, err error) {
	if err := os.RemoveAll(m.Tree); err != nil {
		return "", nil, err
	}
	if err := os.MkdirAll(m.Tree, 0o750); err != nil {
		return "", nil, err
	}
	// The tree is the fill's input only: it goes once the fill has run,
	// whatever happened.
	defer func() { _ = os.RemoveAll(m.Tree) }()
	var notes []string
	var skip bool
	var private string
	var perr error
	if m.Private != nil {
		private, perr = m.Private(ctx)
	}
	size, err := m.treeSize(ctx, sha)
	switch {
	case err != nil:
		return "", nil, err
	case perr != nil:
		// Unknown is not "none": nothing is fetched, so no private path
		// can reach the proxy.
		notes = append(notes, "the node's private module prefixes could not be read ("+perr.Error()+"): nothing was fetched; the step builds without a cache")
		skip = true
	case size > maxTree:
		// Too large to check out on the node's volume: nothing is fetched.
		notes = append(notes, fmt.Sprintf("the commit's tree is %d bytes, over %d: nothing was fetched for it; the step builds without a cache", size, int64(maxTree)))
		skip = true
	default:
		if err := m.extract(ctx, sha, m.Tree); err != nil {
			return "", nil, err
		}
	}
	// The fill's user reads the tree through the group of the fill directory
	// (setgid, so every file the checkout made has it); no one else reads it.
	if err := groupReadable(m.Tree); err != nil {
		return "", nil, err
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return "", nil, err
	}
	res, err := m.ask(ctx, fillResult{ID: hex.EncodeToString(id), Skip: skip, Private: private})
	if err != nil {
		return "", nil, err
	}
	if res.Verified {
		cache = filepath.Join(m.Dir, hex.EncodeToString(id))
	}
	return cache, append(notes, res.Failed...), nil
}

// Clean removes every launch's cache: cilockd runs it once the box it
// filled a cache for has ended, however it ended.
func (m *ModCache) Clean(ctx context.Context) error {
	_, err := m.ask(ctx, fillResult{Clean: true})
	return err
}

// ask writes req with a fresh nonce, runs the fill, and reads its result.
func (m *ModCache) ask(ctx context.Context, req fillResult) (fillResult, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return fillResult{}, err
	}
	req.Nonce = hex.EncodeToString(nonce)
	raw, _ := json.Marshal(req)
	if err := os.WriteFile(m.Request, raw, 0o640); err != nil { // #nosec G306 -- read by the fill's group
		return fillResult{}, err
	}
	// Explicitly: cilockd's umask would leave the fill's group nothing.
	if err := os.Chmod(m.Request, 0o640); err != nil { // #nosec G302 -- read by the fill's group
		return fillResult{}, err
	}
	if err := m.Run(ctx); err != nil {
		return fillResult{}, fmt.Errorf("the fill: %w", err)
	}
	return m.result(req.Nonce)
}

// result is the fill's result, refused unless it echoes nonce: an earlier
// fill's is never read as this one's.
func (m *ModCache) result(nonce string) (fillResult, error) {
	var res fillResult
	raw, err := os.ReadFile(filepath.Join(m.Out, ResultName)) // #nosec G304 -- a fixed name in the fill's result directory
	if err != nil {
		return res, fmt.Errorf("the fill's result: %w", err)
	}
	if err := json.Unmarshal(raw, &res); err != nil || res.Nonce != nonce {
		return res, errors.New("the fill's result is not this request's")
	}
	return res, nil
}

// maxTree bounds the commit tree the node checks out for the fill: the judge
// repository's whole tree is well under it.
const maxTree = 4 << 30

// maxTreeEntries bounds the files a commit may hold for the node to check
// it out for the fill.
const maxTreeEntries = 1 << 20

// treeSize is the bytes of every blob in sha's tree, read from the object
// store before anything is written, streamed, and refused past
// maxTreeEntries entries: past either bound the commit is "too large".
func (m *ModCache) treeSize(ctx context.Context, sha string) (int64, error) {
	var total int64
	entries := 0
	err := m.lsTree(ctx, sha, true, func(meta, _ string) bool {
		if entries++; entries > maxTreeEntries {
			return false
		}
		if f := strings.Fields(meta); len(f) == 4 { // mode type object size
			if n, perr := strconv.ParseInt(f[3], 10, 64); perr == nil {
				total += n
			}
		}
		return true
	})
	if entries > maxTreeEntries {
		return maxTree + 1, nil
	}
	return total, err
}

// lsTree streams sha's tree from the node's checkout (with sizes when
// long), calling each with an entry's metadata and path until it returns
// false.
func (m *ModCache) lsTree(ctx context.Context, sha string, long bool, each func(meta, path string) bool) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	args := []string{"-C", m.Repo, "ls-tree", "-r", "-z", sha}
	if long {
		args = []string{"-C", m.Repo, "ls-tree", "-r", "-l", "-z", sha}
	}
	c := exec.CommandContext(ctx, "git", args...) // #nosec G204 -- fixed program; sha is the grant's checked object id
	out, err := c.StdoutPipe()
	if err != nil {
		return err
	}
	if err := c.Start(); err != nil {
		return err
	}
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	sc.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if i := bytes.IndexByte(data, 0); i >= 0 {
			return i + 1, data[:i], nil
		}
		if atEOF && len(data) > 0 {
			return len(data), data, nil
		}
		return 0, nil, nil
	})
	for sc.Scan() {
		meta, path, ok := strings.Cut(sc.Text(), "\t")
		if ok && !each(meta, path) {
			cancel()
			_ = c.Wait()
			return nil
		}
	}
	serr := sc.Err()
	if serr != nil {
		cancel() // the reader stopped: git must not block on a full pipe
	}
	if err := errors.Join(serr, c.Wait()); err != nil {
		return fmt.Errorf("git ls-tree %s: %w", sha, err)
	}
	return nil
}

// Download is the fill itself (pushgate-fill.service runs it through
// cilock node mod-fill). It fills Cache/<the request's ID>, a directory it
// makes empty and keeps 0700 (reachable by no one else) for the whole fill,
// from nothing: for every go.mod in Tree, the modules building and testing
// its packages needs, each checked by go against the commit's go.sum on
// download. It then verifies every extracted module against this grant's sum
// files (verify) and the size against Budget. Only a cache that passes is
// made readable to the directory's group, the box's agent (setgid parent);
// on every other outcome it is removed, and a killed fill's is removed by
// the next fill or Clean.
type Download struct {
	Tree, Request, Cache, Out string
	// Go is the image's go, never the step's toolchain (which the commit's
	// flake builds). GOTOOLCHAIN=auto switches to the official release a
	// go.mod names, checked against the checksum database. Empty: DefaultGo.
	Go string
	// Budget bounds one fill's bytes. Zero: DefaultBudget.
	Budget int64
	// Log takes the command and exit of each go run that failed, never go's
	// own output (which can quote what go read).
	Log io.Writer
	// Proxy and SumDB override GOPROXY and GOSUMDB; empty means DefaultProxy
	// and DefaultSumDB. Tests only.
	Proxy, SumDB string
	// private is the request's private module prefixes, parsed.
	private string
}

// DefaultBudget bounds one fill: the judge repository's whole module graph
// measured 5.8 GiB (2026-12-10).
const DefaultBudget = 16 << 30

// DefaultGo is the image's go (pushgate-compute/c6h.md: the bake installs it).
const DefaultGo = "/usr/bin/go"

// maxModules bounds the go.mod files one commit may ask the node to fill.
const maxModules = 512

// watchEvery is how often a fill checks its generation against the budget.
var watchEvery = 15 * time.Second

// launchID is a request's cache name: cilockd's 16 random bytes, in hex.
var launchID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Run removes every earlier launch's cache, then does what the request asks
// and writes the result.
func (d Download) Run(ctx context.Context) error {
	raw, err := os.ReadFile(d.Request) // #nosec G304 -- cilockd's fixed request file
	if err != nil {
		return err
	}
	var req fillResult
	if err := json.Unmarshal(raw, &req); err != nil {
		return err
	}
	if err := d.sweep(); err != nil {
		return err
	}
	var failed []string
	var verified bool
	if !req.Skip && !req.Clean {
		if !launchID.MatchString(req.ID) {
			return fmt.Errorf("the request names no launch cache (%q)", req.ID)
		}
		if d.private, err = privatePatterns(req.Private); err != nil {
			// Prefixes go would read as matching nothing: nothing is fetched.
			failed = []string{"the node's private module prefixes do not parse (" + err.Error() + "): nothing was fetched; the step builds without a cache"}
		} else if failed, verified, err = d.fill(ctx, filepath.Join(d.Cache, req.ID)); err != nil {
			return err
		}
	}
	out, _ := json.Marshal(fillResult{Nonce: req.Nonce, ID: req.ID, Failed: append([]string{}, failed...), Verified: verified})
	// 0640 in a directory setgid to cilockd's group: cilockd reads it, and
	// no box does (it names the launch's cache).
	tmp := filepath.Join(d.Out, ResultName+".tmp")
	if err := os.WriteFile(tmp, out, 0o640); err != nil { // #nosec G306 -- cilockd reads it through the directory's group
		return err
	}
	return os.Rename(tmp, filepath.Join(d.Out, ResultName))
}

// sweep removes everything under Cache: one launch runs at a time on a
// node, and no cache outlives its launch.
func (d Download) sweep() error {
	entries, err := os.ReadDir(d.Cache)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := removeTree(filepath.Join(d.Cache, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// fill fills dir from nothing and returns verified true only when it
// verified the whole cache and made it readable to the box; on every other
// outcome dir is gone.
func (d Download) fill(ctx context.Context, dir string) (failed []string, verified bool, err error) {
	budget, goBin := d.limits()
	// 0700 (the unit's umask can only narrow it) and never chmodded: a chmod
	// by the fill, which is not in the agent's group, would clear the setgid
	// bit dir inherits from the parent, and what go writes in it would then
	// carry the fill's group, not the agent's. No one else reaches anything
	// in it until it has been verified.
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, false, err
	}
	keep := false
	defer func() {
		if !keep {
			_ = removeTree(dir)
		}
	}()
	mods, err := goModDirs(d.Tree)
	if err != nil {
		return nil, false, err
	}
	if len(mods) == 0 {
		return []string{"no go.mod: nothing to fetch"}, false, nil
	}
	if len(mods) > maxModules {
		return []string{fmt.Sprintf("%d go.mod files, over %d: nothing was fetched for them; the step builds without a cache", len(mods), maxModules)}, false, nil
	}
	// On disk (the unit's private /var/tmp; /tmp is RAM on the image), for
	// the toolchains a go.mod may switch to.
	home, err := os.MkdirTemp(scratch, "pushgate-fill-")
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = removeTree(home) }()
	proxy, stop, err := d.proxy()
	if err != nil {
		return nil, false, err
	}
	defer stop()
	env, err := d.env(home, dir, proxy)
	if err != nil {
		return nil, false, err
	}
	failed, ok, err := d.attempt(ctx, goBin, dir, home, mods, env, budget)
	if err != nil {
		return nil, false, err
	}
	if !ok {
		return append(failed, "the fill verified no cache: the step builds without one"), false, nil
	}
	// The box's agent reads it through the directory's group (the parent is
	// setgid to that group); no one else reaches it. Every entry must carry
	// that group, or the agent could not read what was verified.
	gid, err := groupOf(d.Cache)
	if err != nil {
		return nil, false, err
	}
	if p, err := foreignGroup(dir, gid); err != nil || p != "" {
		return append(failed, fmt.Sprintf("the cache holds %q outside the box's group: the step builds without it", p)), false, err
	}
	if err := groupReadable(dir); err != nil {
		return nil, false, err
	}
	keep = true
	return failed, true, nil
}

// attempt fills every module once into dir and checks it: ok is a cache
// within budget (dir and the fill's home, its toolchains and build cache,
// together) whose every extracted module matches the sum files of the
// modules go fetched for, holding at least one.
func (d Download) attempt(ctx context.Context, goBin, dir, home string, mods, env []string, budget int64) (failed []string, ok bool, err error) {
	fctx, cancel := context.WithCancel(ctx)
	stopped := watchBudget(fctx, []string{dir, home}, budget, cancel)
	// Whatever path returns: the watcher is stopped and gone before attempt
	// is (it reads the fill's paths and watchEvery).
	defer func() {
		cancel()
		stopped()
	}()
	// What each module's go fetched, with the sum files governing it: a
	// module in the cache passes only on a hash those files record, never on
	// another module's (a vendored or dependency-free module's go.sum
	// governs no download, so it vouches for nothing).
	var claims []claim
	for _, m := range mods {
		note, c, ferr := d.fillModule(fctx, goBin, m, env)
		if errors.Is(ferr, errIncompleteJSON) {
			// What go fetched for this module is not fully known: the cache
			// as a whole cannot be verified.
			cancel()
			rel, _ := filepath.Rel(d.Tree, m)
			return append(failed, rel+": "+ferr.Error()), false, nil
		}
		// Every module go ran for, whether or not it fetched anything: its
		// sum files say which versions go would refuse for it.
		if c.ran {
			files, gerr := governingSums(d.Tree, m)
			if gerr != nil {
				// The sum files governing this fetch are unknown: nothing in
				// the cache can be shown to match them.
				cancel()
				return append(failed, "the sum files governing "+m+" could not be listed: "+gerr.Error()), false, nil
			}
			c.files = files
			claims = append(claims, c)
		}
		rel, _ := filepath.Rel(d.Tree, m)
		if ferr != nil {
			failed = append(failed, rel+": "+ferr.Error())
		} else if note != "" {
			failed = append(failed, rel+": "+note)
		}
	}
	cancel()
	if ctx.Err() != nil {
		return nil, false, ctx.Err()
	}
	// The watcher catches a fill running away; the final size decides, so
	// the outcome never hangs on when the last tick fell.
	size, serr := sizeOf(dir, home)
	if serr != nil {
		return append(failed, "the cache's size could not be measured: "+serr.Error()), false, nil
	}
	switch why := stopped(); {
	case why == unmeasured:
		return append(failed, fmt.Sprintf("the cache's size could not be measured for %d checks in a row during the fill", maxMissed)), false, nil
	case why == overBudget || size > budget:
		return append(failed, fmt.Sprintf("the cache passed its %d byte budget during the fill", budget)), false, nil
	}
	bad, n, verr := verify(dir, claims)
	if verr != nil {
		return nil, false, verr
	}
	failed = append(failed, bad...)
	if len(bad) > 0 {
		return failed, false, nil
	}
	if n == 0 {
		// Nothing a build reads (no go.mod, or every download failed): the
		// step gets its own writable cold cache, not an empty read-only one.
		return append(failed, "the fill fetched no module"), false, nil
	}
	return failed, true, nil
}

// sizeOf is the bytes under every path, together.
func sizeOf(paths ...string) (int64, error) {
	var total int64
	for _, p := range paths {
		n, err := dirSize(p)
		if err != nil {
			return 0, err
		}
		total += n
	}
	return total, nil
}

// measure is how the watcher sizes a fill (a test replaces it).
var measure = sizeOf

// measureTries is how many walks one tick makes while an entry vanishes
// under it: go renames its temporary downloads into place mid-walk.
const measureTries = 3

// maxMissed is how many ticks in a row may end without a complete
// measurement before the fill is stopped as unmeasured: an unchecked fill is
// never left running until its final size.
const maxMissed = 3

// What watchBudget reports when it stops a fill.
const (
	overBudget = "over budget"
	unmeasured = "unmeasured"
)

// watchBudget checks paths, together, against budget every watchEvery until
// ctx ends, and cancels once they are over or have gone maxMissed ticks
// without a complete measurement. reason waits for the watcher to stop and
// says why it cancelled ("" for not at all).
func watchBudget(ctx context.Context, paths []string, budget int64, cancel func()) (reason func() string) {
	var why string
	var mu sync.Mutex
	stop := func(r string) {
		mu.Lock()
		why = r
		mu.Unlock()
		cancel()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(watchEvery)
		defer t.Stop()
		missed := 0
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				size, err := measureOnce(ctx, paths)
				switch {
				case ctx.Err() != nil:
					return
				case err != nil:
					if missed++; missed >= maxMissed {
						stop(unmeasured)
						return
					}
				case size > budget:
					stop(overBudget)
					return
				default:
					missed = 0
				}
			}
		}
	}()
	return func() string {
		<-done
		mu.Lock()
		defer mu.Unlock()
		return why
	}
}

// measureOnce is one tick's measurement: a walk that met a vanished entry is
// retried, up to measureTries walks; any other error ends the tick.
func measureOnce(ctx context.Context, paths []string) (size int64, err error) {
	for range measureTries {
		if size, err = measure(paths...); err == nil || !errors.Is(err, fs.ErrNotExist) || ctx.Err() != nil {
			return size, err
		}
	}
	return size, err
}

// limits is the budget and the go binary, defaults applied.
func (d Download) limits() (int64, string) {
	budget, goBin := d.Budget, d.Go
	if budget <= 0 {
		budget = DefaultBudget
	}
	if goBin == "" {
		goBin = DefaultGo
	}
	return budget, goBin
}

// proxy is the GOPROXY go uses: the proxy itself, or with private prefixes
// the filter in front of it (C6H-D19), until stop.
func (d Download) proxy() (proxy string, stop func(), err error) {
	proxy = DefaultProxy
	if d.Proxy != "" {
		proxy = d.Proxy
	}
	if d.private == "" {
		return proxy, func() {}, nil
	}
	return startPrivateFilter(proxy, d.private)
}

func (d Download) env(home, gen, proxy string) ([]string, error) {
	sumdb := DefaultSumDB
	if d.SumDB != "" {
		sumdb = d.SumDB
	}
	// Go telemetry off: otherwise go starts a detached uploader that keeps
	// writing under HOME after go exits.
	telemetry := filepath.Join(home, ".config", "go", "telemetry")
	if err := os.MkdirAll(telemetry, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(telemetry, "mode"), []byte("off"), 0o600); err != nil {
		return nil, err
	}
	return fillEnv(home, gen, proxy, sumdb, d.private), nil
}

// DefaultProxy is the only place the fill fetches modules from: the public
// Go module proxy, with no direct fallback, so a module path a commit names
// can never make the node contact that path's host itself.
const DefaultProxy = "https://proxy.golang.org"

// ProxyRedirectHost is where DefaultProxy redirects module and toolchain zip
// downloads. The fill reaches it only through the proxy's redirects, never
// by name; an egress allowlist for a compute node admits it with the proxy
// and the checksum database (docs/appliance/cilock-egress-inventory.md).
const ProxyRedirectHost = "storage.googleapis.com"

// DefaultSumDB checks every module the commit's go.sum does not list.
const DefaultSumDB = "sum.golang.org"

// fillEnv is the download's whole environment, built from nothing: no
// GOPRIVATE, GONOSUMDB, GONOPROXY, GOINSECURE or GOFLAGS leaks in (go's
// default -mod is readonly, or vendor for a build that vendors, as in the
// box); git is off (GOVCS) and reads no configuration; cgo is off, so go
// never evaluates a commit's #cgo directives; HOME and GOPATH are the fill's
// own empty directory; GOWORK is unset, as in the box, so a module under the
// commit's go.work resolves through it. With private prefixes, GONOSUMDB
// names them and nothing else changes: never GONOPROXY or GOPRIVATE, which
// would send go to a private path's host directly (C6H-D19).
func fillEnv(home, cache, proxy, sumdb, private string) []string {
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "GOCACHE=" + filepath.Join(home, "gocache"),
		"GOPATH=" + filepath.Join(home, "gopath"), "CGO_ENABLED=0",
		"GOMODCACHE=" + cache, "GOTOOLCHAIN=local", "GOENV=off",
		"GOPROXY=" + proxy, "GOSUMDB=" + sumdb, "GOVCS=*:off", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull}
	if private != "" {
		env = append(env, "GONOSUMDB="+private)
	}
	return env
}

// fillModule downloads what dir's module needs: go mod download fetches every
// module the build list names, whatever build tags a step uses; in a
// workspace it can refuse (a sibling at an unpublished version), and go list
// then fetches what default builds and tests need, through the workspace, and
// note says so (a tagged build may then miss a module, offline). c is what
// go fetched for dir: the module directories its own JSON names (go mod
// download -json, and go list -json on the fallback); the cache is verified
// against it afterwards (verify).
func (d Download) fillModule(ctx context.Context, goBin, dir string, env []string) (note string, c claim, err error) {
	c.dirs = map[string]bool{}
	goBin, err = d.toolchainFor(ctx, goBin, dir, env)
	if err != nil {
		return "", c, err
	}
	vendored, err := d.vendored(ctx, goBin, dir, env)
	if err != nil || vendored {
		return "", c, err
	}
	c.ran = true
	derr := d.goJSON(ctx, goBin, dir, env, func(e goEntry) {
		if e.Error == "" {
			c.dirs[filepath.Clean(e.Dir)] = true
		}
	}, "mod", "download", "-json")
	if derr == nil {
		return "", c, nil
	}
	if errors.Is(derr, errIncompleteJSON) {
		return "", c, derr
	}
	if err := d.goJSON(ctx, goBin, dir, env, func(e goEntry) {
		if m := e.Module; m != nil && !m.Main {
			if m.Replace != nil {
				m = m.Replace
			}
			c.dirs[filepath.Clean(m.Dir)] = true
		}
	}, "list", "-deps", "-test", "-json", "./..."); err != nil {
		return "", c, err
	}
	return "go mod download failed (" + derr.Error() + "); filled only what default builds and tests need", c, nil
}

// claim is what one module's go fetched into the cache (dirs, its module
// directories; none when go refused everything) and the sum files
// governing that fetch.
type claim struct {
	dirs  map[string]bool
	files []string
	ran   bool // go ran for the module (it does not vendor)
}

// goEntry is the part of go's JSON (go mod download -json, go list -json)
// the fill reads: where a module was extracted.
type goEntry struct {
	Dir    string
	Error  string
	Module *goModule
}

type goModule struct {
	Dir     string
	Main    bool
	Replace *goModule
}

// errIncompleteJSON is go output that stopped decoding part-way: what go
// fetched is not fully known, so no cache is verified on it.
var errIncompleteJSON = errors.New("its output did not decode")

// goJSON runs go and streams each JSON object it prints to each, even when
// go fails (go mod download -json reports every module, the failed ones
// with Error). As in goOutput, go's stderr is discarded and its error carries
// none of go's output.
func (d Download) goJSON(ctx context.Context, goBin, dir string, env []string, each func(goEntry), args ...string) error {
	c := exec.CommandContext(ctx, goBin, args...) // #nosec G204 -- the image's go, fixed arguments
	c.Dir, c.Env = dir, env
	out, err := c.StdoutPipe()
	if err != nil {
		return err
	}
	if err := c.Start(); err != nil {
		return err
	}
	dec := json.NewDecoder(out)
	var derr error
	for {
		var e goEntry
		if derr = dec.Decode(&e); derr != nil {
			break
		}
		each(e)
	}
	_, _ = io.Copy(io.Discard, out)
	werr := c.Wait()
	if !errors.Is(derr, io.EOF) {
		// Only the end of go's output ends the list: anything else leaves the
		// fill with part of what go fetched, so nothing is verified on it.
		return fmt.Errorf("go %s: %w", strings.Join(args, " "), errIncompleteJSON)
	}
	if err := werr; err != nil {
		if d.Log != nil {
			_, _ = fmt.Fprintf(d.Log, "pushgate-fill: go %s in %s: %v\n", strings.Join(args, " "), dir, err)
		}
		return fmt.Errorf("go %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

// scratch is where the fill keeps its HOME, build cache and toolchains.
var scratch = "/var/tmp"

// toolchainFor is the go dir's module builds with: the image's go, or the
// release its go.mod (or go.work) names, which the image's go fetches with
// GOTOOLCHAIN=auto (checked against the checksum database) into a cache of
// the fill's own under HOME, never into the launch's cache: go's install of
// a toolchain chmods its directories, which under the launch cache's setgid
// parent the unit's RestrictSUIDSGID refuses, and the box never runs it (it
// runs the plan's toolchain with GOTOOLCHAIN=local). Every other go run of
// the fill is that go with GOTOOLCHAIN=local.
func (d Download) toolchainFor(ctx context.Context, goBin, dir string, env []string) (string, error) {
	home, tcEnv := "", make([]string, 0, len(env))
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		switch k {
		case "HOME":
			home = v
		case "GOMODCACHE", "GOTOOLCHAIN":
			continue
		}
		tcEnv = append(tcEnv, kv)
	}
	toolchains := filepath.Join(home, "toolchains")
	tcEnv = append(tcEnv, "GOMODCACHE="+toolchains, "GOTOOLCHAIN=auto")
	goroot, err := d.goOutput(ctx, goBin, dir, tcEnv, "env", "GOROOT")
	if err != nil {
		return "", err
	}
	if rel, rerr := filepath.Rel(toolchains, goroot); rerr == nil && filepath.IsLocal(rel) {
		return filepath.Join(goroot, "bin", "go"), nil
	}
	return goBin, nil // the image's own
}

// vendorHead is how much of a workspace's vendor/modules.txt is read for the
// "## workspace" marker, which go writes first.
const vendorHead = 64 << 10

// vendored reports whether dir's build uses a vendor tree, resolved as go
// resolves it: in workspace mode the vendor directory beside go.work, and a
// module's own vendor directory only outside a workspace. Such a build
// fetches nothing, and its module paths, private ones included, are never
// sent to the proxy.
func (d Download) vendored(ctx context.Context, goBin, dir string, env []string) (bool, error) {
	gowork, err := d.goOutput(ctx, goBin, dir, env, "env", "GOWORK")
	if err != nil {
		return false, err
	}
	if gowork != "" && gowork != "off" {
		if vendorUnresolved(d.Tree, filepath.Dir(gowork)) {
			return true, nil
		}
		// Workspace vendoring is go work vendor's tree beside go.work, whose
		// modules.txt marks the workspace's modules "## workspace"; a plain go
		// mod vendor tree there is not what a workspace build uses.
		f, err := os.Open(filepath.Join(filepath.Dir(gowork), "vendor", "modules.txt")) // #nosec G304 -- inside the commit's tree
		if err != nil {
			return false, nil //nolint:nilerr // absent or unreadable: not a vendored workspace
		}
		defer func() { _ = f.Close() }()
		// go writes the marker as the file's first line; a bounded read of
		// its head, so a commit's huge modules.txt costs the node nothing.
		sc := bufio.NewScanner(io.LimitReader(f, vendorHead))
		for sc.Scan() {
			if strings.TrimSpace(sc.Text()) == "## workspace" {
				return true, nil
			}
		}
		return false, nil
	}
	if vendorUnresolved(d.Tree, dir) {
		return autoVendor(filepath.Join(dir, goMod)), nil
	}
	// Outside a workspace go selects vendoring by the vendor directory
	// alone (os.Stat, through an in-tree link); a modules.txt that is
	// missing or unreadable makes it refuse the build, never fetch, so the
	// fill fetches nothing either.
	fi, err := os.Stat(filepath.Join(dir, "vendor"))
	if err != nil || !fi.IsDir() {
		return false, nil //nolint:nilerr // absent: not vendored (vendorUnresolved took every other error)
	}
	return autoVendor(filepath.Join(dir, goMod)), nil
}

// vendorUnresolved says the fill cannot know what go in the box makes of
// dir's vendor: a symbolic link that does not resolve (dangling, a loop, a
// chain past the kernel's bound) or resolves outside tree, where the box may
// see something the fill does not, or a vendor that cannot be read. That is
// read as vendoring, so the fill fetches nothing for it and a private path
// such a tree vendors never reaches the proxy. Anything else is read as go
// reads it (os.Stat follows links; only a directory vendors): absent, a
// regular file (a vendoring script), a directory, or a link that resolves
// inside tree, which the callers then read through (#25662).
func vendorUnresolved(tree, dir string) bool {
	p := filepath.Join(dir, "vendor")
	fi, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	if err != nil {
		return true
	}
	if fi.Mode()&fs.ModeSymlink == 0 {
		return false
	}
	root, err := filepath.EvalSymlinks(tree)
	if err != nil {
		return true
	}
	rp, err := filepath.EvalSymlinks(p)
	if err != nil {
		return true
	}
	rel, err := filepath.Rel(root, rp)
	return err != nil || !filepath.IsLocal(rel)
}

// autoVendor says whether go builds the module at gomod from its vendor
// tree by default: from go 1.14 on (a go.mod with no go line is read as
// go 1.16). An older module, or a go.mod that cannot be read, is fetched for.
func autoVendor(gomod string) bool {
	f, err := os.Open(gomod) // #nosec G304 -- inside the commit's tree
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxGoMod+1))
	if err != nil || len(b) > maxGoMod {
		return false
	}
	mf, err := modfile.ParseLax(gomod, b, nil)
	if err != nil {
		return false
	}
	v := "1.16"
	if mf.Go != nil {
		v = mf.Go.Version
	}
	return version.IsValid("go"+v) && version.Compare("go"+v, "go1.14") >= 0
}

// maxGoMod bounds the go.mod autoVendor reads.
const maxGoMod = 4 << 20

// governingSums is the sum files go reads for the module at dir: in a
// workspace (a go.work go finds above dir), the go.work.sum beside it and
// the go.sum of each module the go.work uses; otherwise dir's go.sum. A test
// fixture's go.sum (under testdata, which goModDirs skips) governs nothing.
// A go.work it cannot read or parse is an error: the members' sum files
// would be unknown, so nothing is verified against them.
func governingSums(tree, dir string) ([]string, error) {
	for d := dir; ; d = filepath.Dir(d) {
		w := filepath.Join(d, "go.work")
		if fi, err := os.Stat(w); err == nil && fi.Mode().IsRegular() {
			if _, err := inTree(tree, w); err != nil {
				return nil, err
			}
			uses, err := workUses(tree, w)
			if err != nil {
				return nil, err
			}
			files := make([]string, 0, len(uses)+1)
			files = append(files, filepath.Join(d, "go.work.sum"))
			for _, u := range uses {
				files = append(files, filepath.Join(u, "go.sum"))
			}
			return withinTree(tree, files)
		}
		if d == tree || filepath.Dir(d) == d {
			break
		}
	}
	return withinTree(tree, []string{filepath.Join(dir, "go.sum")})
}

// withinTree is files resolved through any links, each required to resolve
// inside tree: a sum file the commit links to outside its own tree (a
// checksum file of the node's Go installation, say) pins nothing the commit
// recorded, so it is an error, and the cache is withheld. An absent file
// stays as it is (it records nothing).
func withinTree(tree string, files []string) ([]string, error) {
	out := make([]string, 0, len(files))
	for _, f := range files {
		rp, err := inTree(tree, f)
		if err != nil {
			return nil, err
		}
		out = append(out, rp)
	}
	return out, nil
}

// inTree is p with its links resolved, required to be inside tree (also
// resolved); an absent p is returned as it is.
func inTree(tree, p string) (string, error) {
	root, err := filepath.EvalSymlinks(tree)
	if err != nil {
		return "", err
	}
	rp, err := filepath.EvalSymlinks(p)
	if errors.Is(err, fs.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return "", err
	}
	if rel, rerr := filepath.Rel(root, rp); rerr != nil || !filepath.IsLocal(rel) {
		rel, _ := filepath.Rel(tree, p)
		return "", fmt.Errorf("%s resolves outside the commit's tree", rel)
	}
	return rp, nil
}

// workUses is the module directories the go.work at w uses. Every use must
// be a relative path that stays inside tree (through any links): go takes
// an absolute or escaping one into the workspace too, so one the fill
// cannot account for is an error, and the cache is withheld.
func workUses(tree, w string) ([]string, error) {
	b, err := readBounded(w, maxGoMod)
	if err != nil {
		return nil, err
	}
	wf, err := modfile.ParseWork(w, b, nil)
	if err != nil {
		return nil, fmt.Errorf("%s does not parse", w)
	}
	dirs := make([]string, 0, len(wf.Use))
	for _, u := range wf.Use {
		if filepath.IsAbs(u.Path) || filepath.IsAbs(filepath.FromSlash(u.Path)) {
			return nil, fmt.Errorf("go.work uses %s, outside the commit's tree", u.Path)
		}
		p := filepath.Join(filepath.Dir(w), filepath.FromSlash(u.Path))
		rel, err := filepath.Rel(tree, p)
		if err != nil || !filepath.IsLocal(rel) {
			return nil, fmt.Errorf("go.work uses %s, outside the commit's tree", u.Path)
		}
		// A member that is a link must stay in the tree, or its go.sum is
		// not the commit's.
		if _, err := inTree(tree, p); err != nil {
			return nil, err
		}
		dirs = append(dirs, p)
	}
	return dirs, nil
}

// readBounded reads p, refusing more than max bytes.
func readBounded(p string, max int64) ([]byte, error) {
	f, err := os.Open(p) // #nosec G304 -- inside the commit's tree
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err == nil && int64(len(b)) > max {
		err = fmt.Errorf("%s is over %d bytes", p, max)
	}
	return b, err
}

// verify checks every module extracted in cache (every directory named
// <escaped path>@<version>) against the h1 hash the sum files governing the
// fetch that put it there record for it, as go mod verify does against
// go.sum, for the whole cache and in a workspace too (where go refuses go
// mod verify): a module no fetch claims, or whose claiming fetch's sum files
// do not record its hash, fails the cache, as does a toolchain (only the
// fill's own toolchain cache holds those) and a fetched go.mod whose recorded
// /go.mod hash differs. It returns what failed and how many modules passed.
func verify(cache string, claims []claim) (bad []string, ok int, err error) {
	table, all, err := claimSums(claims)
	if err != nil {
		return nil, 0, err
	}
	dl := filepath.Join(cache, "cache", "download")
	err = filepath.WalkDir(cache, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, rerr := filepath.Rel(cache, p)
		if rerr != nil {
			return rerr
		}
		if rel == "cache" {
			return fs.SkipDir // go's download cache: its go.mod files are checked below
		}
		if !d.IsDir() || !strings.Contains(d.Name(), "@") {
			return nil
		}
		// An extracted module (an escaped module path holds no "@"); its
		// tree is all that module's, so the walk goes no deeper.
		epath, ever, _ := strings.Cut(filepath.ToSlash(rel), "@")
		if epath == "golang.org/toolchain" {
			bad = append(bad, rel+": a toolchain in the launch's cache (the box runs the plan's toolchain)")
			return fs.SkipDir
		}
		if mv, good := checkModule(p, epath, ever, claims, table, all); good {
			ok++
		} else {
			bad = append(bad, mv+": not every fetch that put it here has a sum file recording its hash")
		}
		return fs.SkipDir
	})
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	modBad, err := verifyMods(dl, all)
	return append(bad, modBad...), ok, err
}

// loadSums is every h1 hash files record, by module@version (and
// module@version/go.mod).
func loadSums(files []string) (map[string][]string, error) {
	sums := map[string][]string{}
	for _, p := range files {
		if err := scanSum(p, func(line string) {
			if f := strings.Fields(line); len(f) == 3 && strings.HasPrefix(f[2], "h1:") {
				sums[f[0]+"@"+f[1]] = append(sums[f[0]+"@"+f[1]], f[2])
			}
		}); err != nil {
			return nil, err
		}
	}
	return sums, nil
}

// sumTable is the h1 hashes each distinct sum file records, by file and
// module@version (and module@version/go.mod): every file is parsed once,
// however many claims it governs (a workspace's members share theirs).
type sumTable map[string]map[string][]string

// claimSums is the table for every file the claims name, and every hash any
// of them records.
func claimSums(claims []claim) (table sumTable, all map[string][]string, err error) {
	table, all = sumTable{}, map[string][]string{}
	for _, c := range claims {
		for _, f := range c.files {
			if _, done := table[f]; done {
				continue
			}
			if table[f], err = loadSums([]string{f}); err != nil {
				return nil, nil, err
			}
			for k, v := range table[f] {
				all[k] = append(all[k], v...)
			}
		}
	}
	return table, all, nil
}

// recordedIn is every hash files record for mv.
func (t sumTable) recordedIn(files []string, mv string) []string {
	var want []string
	for _, f := range files {
		want = append(want, t[f][mv]...)
	}
	return want
}

// checkModule hashes the extracted module at dir (escaped epath@ever) and
// says whether it was fetched, every fetch that put it there has sum files
// recording exactly that hash, and no sum file of any module go ran for
// records another (all): a version one module's go would refuse is never
// handed over because another module fetched it.
func checkModule(dir, epath, ever string, claims []claim, table sumTable, all map[string][]string) (mv string, good bool) {
	mv, err := unescape(epath, ever)
	if err != nil {
		return epath + "@" + ever, false
	}
	var got string
	claimed := false
	for _, c := range claims {
		if !c.dirs[filepath.Clean(dir)] {
			continue
		}
		if !claimed {
			if got, err = dirhash.HashDir(dir, mv, dirhash.Hash1); err != nil {
				return mv, false
			}
			claimed = true
		}
		if !recorded(table.recordedIn(c.files, mv), got) {
			return mv, false
		}
	}
	return mv, claimed && recorded(all[mv], got)
}

// verifyMods checks every go.mod go fetched (<escaped path>/@v/<version>.mod
// under dl) against the /go.mod hash the sum files record for it.
func verifyMods(dl string, sums map[string][]string) (bad []string, err error) {
	err = filepath.WalkDir(dl, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".mod") {
			return nil
		}
		rel, rerr := filepath.Rel(dl, p)
		if rerr != nil {
			return rerr
		}
		epath, file, found := strings.Cut(filepath.ToSlash(rel), "/@v/")
		if !found || epath == "golang.org/toolchain" {
			return nil
		}
		mv, merr := unescape(epath, strings.TrimSuffix(file, ".mod"))
		if merr != nil {
			return nil //nolint:nilerr // not a name go writes: nothing a build reads
		}
		want := sums[mv+"/go.mod"]
		if len(want) == 0 {
			return nil // a go.mod the commit records no hash for: go checked it against the checksum database
		}
		got, herr := dirhash.Hash1([]string{goMod}, func(string) (io.ReadCloser, error) { return os.Open(p) }) // #nosec G304 G122 -- inside the fill's own cache
		if herr != nil || !recorded(want, got) {
			bad = append(bad, mv+"/go.mod: does not match the hash this commit's sum files record")
		}
		return nil
	})
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return bad, err
}

// unescape is a module cache name's module@version.
func unescape(epath, ever string) (string, error) {
	mpath, err := module.UnescapePath(epath)
	if err != nil {
		return "", err
	}
	mver, err := module.UnescapeVersion(ever)
	if err != nil {
		return "", err
	}
	return mpath + "@" + mver, nil
}

// recorded says got is the hash the sum files record: every h1 hash they
// record for it, so two that disagree fail (go refuses such a go.sum too).
func recorded(want []string, got string) bool {
	if len(want) == 0 {
		return false
	}
	for _, w := range want {
		if w != got {
			return false
		}
	}
	return true
}

// scanSum calls line for every line of the sum file p (through a link, as
// go reads it); an absent file has none.
func scanSum(p string, line func(string)) error {
	fi, err := os.Stat(p)
	if errors.Is(err, fs.ErrNotExist) || err == nil && !fi.Mode().IsRegular() {
		return nil
	}
	if err != nil {
		return err
	}
	f, err := os.Open(p) // #nosec G304 -- inside the commit's tree, which only cilockd's checkout wrote
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line(sc.Text())
	}
	return sc.Err()
}

// goOutput runs go. Neither its error nor Log carries
// go's own output, which can quote a file go read. The sandbox is the
// defence (it can read neither cilockd's state nor any workspace); this
// keeps whatever go does read from leaving the fill.
func (d Download) goOutput(ctx context.Context, goBin, dir string, env []string, args ...string) (string, error) {
	c := exec.CommandContext(ctx, goBin, args...) // #nosec G204 -- the image's go, fixed arguments
	c.Dir, c.Env = dir, env
	out, err := c.Output() // stderr discarded, as in goJSON
	if err != nil {
		if d.Log != nil {
			_, _ = fmt.Fprintf(d.Log, "pushgate-fill: go %s in %s: %v\n", strings.Join(args, " "), dir, err)
		}
		return "", fmt.Errorf("go %s: %w", strings.Join(args, " "), err)
	}
	return strings.TrimSpace(string(out)), nil
}

// extract checks sha's committed tree out of the node's checkout into dir
// through a private index: every file the commit holds, exactly what the box
// clones (git archive would drop what the commit's .gitattributes mark
// export-ignore, a go.mod included), symbolic links as links, as the box's
// clone has them: go in the fill resolves a linked go.mod, go.sum, go.work
// or workspace member directory as go in the box does. A link out of the
// tree reaches only what the fill unit's sandbox lets it see (no cilockd
// state, no workspace, no checkout), as a commit's replace does; cilockd
// itself follows none of them (the tree's walks skip links).
func (m *ModCache) extract(ctx context.Context, sha, dir string) error {
	// A private index in a directory of its own, removed with everything in
	// it: a checkout cancelled while git holds index.lock leaves nothing the
	// next grant's checkout trips on.
	idir, err := os.MkdirTemp(filepath.Dir(dir), "index-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(idir) }()
	index := filepath.Join(idir, "index")
	for _, args := range [][]string{
		{"read-tree", sha},
		{"checkout-index", "--all", "--force", "--prefix=" + dir + string(filepath.Separator)},
	} {
		argv := append([]string{"-C", m.Repo, "-c", "core.symlinks=true"}, args...)
		c := exec.CommandContext(ctx, "git", argv...) // #nosec G204 -- fixed program; sha is the grant's checked object id
		c.Env = append(os.Environ(), "GIT_INDEX_FILE="+index)
		if out, err := c.CombinedOutput(); err != nil {
			return fmt.Errorf("git %s %s: %w: %s", args[0], sha, err, tail(out))
		}
	}
	return nil
}

// goMod is a module's go.mod file name.
const goMod = "go.mod"

// goModDirs is every directory holding a go.mod, outside testdata and vendor.
func goModDirs(tree string) ([]string, error) {
	var dirs []string
	err := filepath.WalkDir(tree, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "testdata" || d.Name() == "vendor") {
			return filepath.SkipDir
		}
		if !d.IsDir() && d.Name() == goMod {
			dirs = append(dirs, filepath.Dir(p))
		}
		return nil
	})
	return dirs, err
}

func dirSize(dir string) (int64, error) {
	var size int64
	err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, ierr := d.Info()
		if ierr != nil {
			return ierr // a size that misses an entry is no measurement
		}
		if fi.Mode().IsRegular() {
			size += fi.Size()
		}
		return nil
	})
	return size, err
}

// chmod is how removeTree takes write back (a test replaces it).
var chmod = os.Chmod

// removeTree removes a launch's cache, or the fill's home. go leaves module
// trees read-only, so each directory gets write back as the walk enters it,
// and each entry is removed as soon as its own subtree is: a removal stopped
// part-way (cilockd's cleanWait) has removed every subtree it finished, and
// the next pass starts from what is left rather than walking the whole tree
// again before removing anything. A link is removed, never followed. An
// entry that cannot be removed does not stop the rest; the first error is
// returned.
func removeTree(dir string) error {
	fi, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var first error
	if fi.IsDir() {
		_ = chmod(dir, 0o700) // #nosec G302 -- the fill's own cache, about to be removed; Lstat said a directory, not a link
		entries, rerr := os.ReadDir(dir)
		if rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			first = rerr
		}
		for _, e := range entries {
			if err := removeTree(filepath.Join(dir, e.Name())); err != nil && first == nil {
				first = err
			}
		}
	}
	if err := os.Remove(dir); err != nil && !errors.Is(err, fs.ErrNotExist) && first == nil {
		first = err
	}
	return first
}

// groupReadable gives the group read (and search) on the tree and takes
// everything from others.
func groupReadable(dir string) error {
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.Type()&fs.ModeSymlink != 0 {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		mode := fi.Mode().Perm()&^0o027 | 0o040
		if d.IsDir() {
			mode |= 0o010
		}
		return os.Chmod(p, mode) // #nosec G302 G122 -- cilockd's own tree: the fill's group reads it
	})
}

func tail(b []byte) string {
	if len(b) > 2048 {
		b = b[len(b)-2048:]
	}
	return strings.TrimSpace(string(b))
}
