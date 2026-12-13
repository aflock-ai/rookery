package commandrun

import (
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"sync"
	"time"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/etw"
)

// etwBuildSystemCallerToken is etw.TokenKindBuildSystemCaller (TestEtwTokenKindLiteral checks it on Windows): the
// TraceeToken of a SYSTEM caller's build, which untagged coverage code reads.
const etwBuildSystemCallerToken = "restricted-medium-localservice+user-deny-only"

// protectedFromBuild counts, per path, the runs in this process that named a file the build must not
// be able to read: the signer's private key and its passphrase file. A build whose token may read one
// is refused.
var (
	protectedMu        sync.Mutex
	protectedFromBuild = map[string]int{}
)

// ProtectFromBuild registers the files (the signer's private key and its passphrase file) the traced
// build of this run must not be able to read, and returns the function that unregisters them. The CLI
// calls it before the trace starts and releases it when the run ends. A path is protected while any
// run holds it: two overlapping runs cannot erase each other's keys, an untraced run's empty list
// erases nothing, and a key retired after its run ended no longer blocks a later run that names a
// replacement (review rounds 45 and 46).
func ProtectFromBuild(paths []string) (release func()) {
	protectedMu.Lock()
	defer protectedMu.Unlock()
	var held []string
	for _, p := range paths {
		if p != "" {
			protectedFromBuild[p]++
			held = append(held, p)
		}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			protectedMu.Lock()
			defer protectedMu.Unlock()
			for _, p := range held {
				if protectedFromBuild[p]--; protectedFromBuild[p] <= 0 {
					delete(protectedFromBuild, p)
				}
			}
		})
	}
}

func protectedPaths() []string {
	protectedMu.Lock()
	defer protectedMu.Unlock()
	out := make([]string, 0, len(protectedFromBuild))
	for p := range protectedFromBuild {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// etwDrainBound is how long the build's output pipes get to reach EOF after the
// root has exited and the job was ended; after it they are closed and the trace
// records the truncation. Nothing waits on a survivor without a bound.
const etwDrainBound = 5 * time.Second

// etwDrainTruncated says whether the output drain was cut short. Go reports
// ErrWaitDelay only when the root exited cleanly; for a root that exited with a
// status it returns the *exec.ExitError whether or not the delay fired, so a
// drain that took the whole bound counts as expired too.
func etwDrainTruncated(waitErr error, elapsed time.Duration) bool {
	return errors.Is(waitErr, exec.ErrWaitDelay) || elapsed >= etwDrainBound
}

// etwLaunchRefusal is the fast refusal before launch: a command whose path is on
// a share (UNC, \\?\UNC, the redirector devices, a mapped drive) would be
// opened and authenticated before the build's identity applies. remoteDrive says
// whether a drive letter ("Z:") is a mapped network drive.
func etwLaunchRefusal(path string, remoteDrive func(string) bool) string {
	if etw.IsNetworkPath(path) || (len(path) >= 2 && path[1] == ':' && remoteDrive(path[:2])) {
		return fmt.Sprintf("Windows process tracing: the command's path %q is on a network share; the tracer will not open "+
			"it, because opening it would authenticate to the share as the collector before the build's identity applies. "+
			"Run the command from a local path", path)
	}
	return ""
}
