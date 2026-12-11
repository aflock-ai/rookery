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

// sharedWorkdirEnv is the opt-in for a SYSTEM caller's build whose working directory is usable only
// through a grant to a group every LocalService build on the host is in (Users, Authenticated Users or
// Everyone): any other build on the host can then modify the directory. The operator asserts before
// launch that one trust domain runs on this host; the trace then declares
// etw-workdir-shared-with-other-builds. Closed by the private per-run workspace (#25530).
const sharedWorkdirEnv = "CILOCK_TRACE_SHARED_WORKDIR"

// etwSharedWorkdirRefusal is the refusal for a SYSTEM caller's build when sharedWorkdirEnv is not "1",
// or "" when the operator has asserted it.
func etwSharedWorkdirRefusal(dir, env string) string {
	if env == "1" {
		return ""
	}
	return fmt.Sprintf("Windows process tracing: the working directory %q is usable by the build only through a grant to a group "+
		"(Users, Authenticated Users or Everyone) that every LocalService build on this host is in, so another build on this host could modify "+
		"its inputs and outputs before they are signed. Set %s=1 to assert that this host runs one trust domain (the trace then declares "+
		"the gap %s), or wait for the private per-run workspace (#25530). Undo: unset the variable", dir, sharedWorkdirEnv, WindowsGapWorkdirSharedWithOtherBuilds)
}

// sharedIdentityEnv is the opt-in for a Windows trace whose build runs as the
// identity that signs it (the caller's own, or the tracer's own token).
const sharedIdentityEnv = "CILOCK_TRACE_SHARED_IDENTITY"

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

// etwBuildIdentity applies the rule that a traced Windows build runs under an
// identity different from the signer's. SLSA v1.2 requires signing secrets to be
// inaccessible to the build, and a build that can read the signing key forges
// attestations that never carry a gap, so a declared gap cannot stand in for the
// separation. A SYSTEM caller's build runs as LocalService (a different identity,
// proven unable to read SYSTEM-only files). Every other caller's build would run
// as that caller, and the tracer's own token (CILOCK_TRACE_PRIVILEGED_BUILD) is
// the signer's by definition: both are refused unless sharedIdentityEnv is set,
// and then the gap etw-build-shares-signer-identity is declared. It reports
// whether the build shares the signer's identity, and a refusal when it does
// without the opt-in.
func etwBuildIdentity(callerIsSystem, privileged, sharedOptIn bool) (shares bool, refusal string) {
	shares = privileged || !callerIsSystem
	if shares && !sharedOptIn {
		who := "this account"
		if callerIsSystem {
			who = "SYSTEM"
		}
		return true, fmt.Sprintf("Windows process tracing: the build would run as the identity that signs the attestation (%s), "+
			"so it could read the signing key and forge attestations that carry no gap. Run cilock under the cilockd service or "+
			"as SYSTEM (the build then runs as LocalService), or set %s=1 to accept a build that shares the signer's identity "+
			"(the trace then declares the gap etw-build-shares-signer-identity)", who, sharedIdentityEnv)
	}
	return shares, ""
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
