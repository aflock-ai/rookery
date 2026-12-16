package attestation

import "errors"

// ErrCommandNotStarted is wrapped by an attestor error when the command the step
// wraps was never started: tracing could not be set up, the run's identity or the
// command's path was refused, or the start itself failed. A step that never ran has
// nothing to attest, so a run that sees it signs and writes nothing (the workflow
// returns before signing); every other attestor failure is recorded as before.
var ErrCommandNotStarted = errors.New("the command was never started")
