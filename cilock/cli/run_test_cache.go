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

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/readset"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/testcache"
)

const testCacheShadow = "shadow"

// defaultTestCacheEnv is the environment that enters the key by value;
// --test-cache-env adds to it. PATH and HOME are not keyed: what they cause
// to be read is in the read set (design 6.2).
var defaultTestCacheEnv = []string{"CI", "TZ", "LANG", "LC_ALL"}

// testCachePlan is a shadow run between its lookup and its record.
type testCachePlan struct {
	pending *testcache.Pending
	dir     string
}

// validateTestCache refuses a request the shadow cannot honour, before any
// signer or attestor is looked at. Reuse itself does not exist, so any mode but
// shadow is refused rather than read as shadow.
func validateTestCache(ro options.RunOptions, args []string) error {
	switch ro.TestCache {
	case "":
		return nil
	case testCacheShadow:
	default:
		return fmt.Errorf("--test-cache=%q: only %q exists; cilock never skips a command on a cache hit yet", ro.TestCache, testCacheShadow)
	}
	switch {
	case len(args) == 0:
		return errors.New("--test-cache needs a command")
	case ro.StepName == "":
		return errors.New("--test-cache needs --step: the step name is part of the key")
	case ro.Tracing:
		return errors.New("--test-cache cannot be combined with --trace: the read set comes from the seccomp-notify recorder, which is not a tracer")
	}
	return nil
}

// beginTestCache builds the key's declared half and does the lookup. It
// returns the recorder option to put on the command-run attestor.
func beginTestCache(ro options.RunOptions, args []string) (*testCachePlan, commandrun.Option, error) {
	spec, err := testCacheSpec(ro, args)
	if err != nil {
		return nil, nil, err
	}
	dir, err := testCacheDir(ro)
	if err != nil {
		return nil, nil, err
	}
	// A store the change under test can write is not a cache: its entries, links
	// and pipes are the contributor's. The store lives outside the checkout.
	if ad, aerr := filepath.Abs(dir); aerr == nil {
		dir = ad // a relative store compared with an absolute workdir proves nothing
	}
	// The store usually does not exist yet, so EvalSymlinks on it fails. Resolve its
	// nearest existing ancestor instead: the workdir below is resolved too, and on
	// macOS /var is a link to /private/var, so comparing an unresolved store with a
	// resolved workdir read a store inside the checkout as outside it.
	dir = resolveExistingPrefix(dir)
	if wd, werr := filepath.Abs(ro.WorkingDir); werr == nil {
		if rwd, rerr := filepath.EvalSymlinks(wd); rerr == nil {
			wd = rwd
		}
		if rel, rerr := filepath.Rel(wd, dir); rerr == nil && !strings.HasPrefix(rel, "..") {
			return nil, nil, fmt.Errorf("--test-cache-dir %s is inside the working directory %s: the code under test could write it", dir, wd)
		}
	}
	sh := &testcache.Shadow{Store: testcache.Store{Dir: dir}}
	return &testCachePlan{pending: sh.Begin(spec), dir: dir}, commandrun.WithReadSetRecorder(newTestCacheRecorder()), nil
}

// resolveExistingPrefix resolves symlinks in the longest existing prefix of the
// absolute path p and appends the components that do not exist yet. If no
// prefix resolves, p is returned unchanged.
func resolveExistingPrefix(p string) string {
	rest := ""
	for cur := p; ; {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(resolved, rest)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
}

func testCacheDir(ro options.RunOptions) (string, error) {
	if ro.TestCacheDir != "" {
		return ro.TestCacheDir, nil
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("--test-cache-dir is unset and there is no user cache dir: %w", err)
	}
	return filepath.Join(base, "cilock", "test-cache"), nil
}

// testCacheSpec is the declared half of the key: command, step, platform and
// the allowlisted environment by value. Tool identity is not declared: the
// interpreters and compilers the run executes are in the read set, by content.
func testCacheSpec(ro options.RunOptions, args []string) (testcache.Spec, error) {
	wd, err := filepath.Abs(ro.WorkingDir)
	if err != nil {
		return testcache.Spec{}, err
	}
	names := append(append([]string{}, defaultTestCacheEnv...), ro.TestCacheEnv...)
	env := map[string]string{}
	for _, n := range names {
		if v, ok := os.LookupEnv(n); ok {
			env[n] = v
		}
	}
	spec := testcache.Spec{Step: ro.StepName, Argv: args, Platform: runtime.GOOS + "/" + runtime.GOARCH, Env: env, Base: wd}
	if tmp := os.Getenv("TMPDIR"); tmp != "" {
		spec.Scratch = []string{tmp}
	}
	return spec, nil
}

// finish records the run and prints one line. It never changes runErr: the
// verdict is the command's.
func (p *testCachePlan) finish(cr *commandrun.CommandRun, runErr error, w io.Writer) {
	var rs *readset.ReadSet
	var wall time.Duration
	if cr != nil {
		rs, wall = cr.ReadSet(), cr.ReadSetWall()
		// The verdict is the command's own exit, not the workflow's: a passing
		// command whose attestor leg later failed is still a pass.
		runErr = commandVerdict(cr, runErr)
	}
	ev, err := p.pending.Finish(rs, runErr, wall)
	hit := "miss"
	if ev.Decision.WouldHit {
		hit = "would-hit"
	}
	_, _ = fmt.Fprintf(w, "test-cache(shadow): %s (%s) key=%.12s servable=%t refusals=%v reads=%d probes=%d listings=%d wall=%dms hash=%dms store=%s\n",
		hit, ev.Decision.Reason, ev.Key, ev.Servable, ev.Refusals, ev.Reads, ev.Probes, ev.Listings, ev.WallMS, ev.HashMS, p.dir)
	if err != nil {
		_, _ = fmt.Fprintf(w, "test-cache(shadow): record failed, verdict unchanged: %v\n", err)
	}
}

// findCommandRun is the command-run attestor of this run, if any.
func findCommandRun(attestors []attestation.Attestor) *commandrun.CommandRun {
	for _, a := range attestors {
		if cr, ok := a.(*commandrun.CommandRun); ok {
			return cr
		}
	}
	return nil
}

// commandVerdict is nil when the wrapped command exited 0, whatever the
// workflow around it reported.
func commandVerdict(cr *commandrun.CommandRun, runErr error) error {
	if cr.StartedAt().IsZero() {
		return runErr // the command never started: the workflow's error is the whole story
	}
	if cr.ExitCode != 0 {
		return fmt.Errorf("exit status %d", cr.ExitCode)
	}
	return nil
}

// attachTestCache adds the recorder option to cmdOpts when --test-cache asked
// for it. A cache that cannot start is reported and the command runs plainly:
// shadow never costs a step.
func attachTestCache(ro options.RunOptions, args []string, cmdOpts []commandrun.Option) (*testCachePlan, []commandrun.Option) {
	if ro.TestCache == "" {
		return nil, cmdOpts
	}
	if runtime.GOOS == goosWindows {
		// No O_NOFOLLOW there, and no recorder: a store a checkout could redirect buys nothing.
		log.Warnf("--test-cache=shadow: not available on windows, running the command plainly")
		return nil, cmdOpts
	}
	plan, opt, err := beginTestCache(ro, args)
	if err != nil {
		log.Warnf("--test-cache=shadow: recording unavailable, running the command plainly: %v", err)
		return nil, cmdOpts
	}
	return plan, append(cmdOpts, opt)
}
