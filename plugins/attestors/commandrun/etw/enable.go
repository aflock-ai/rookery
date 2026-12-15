package etw

import (
	"fmt"
	"syscall"
)

// enableTimeoutMS is how long each EnableTraceEx2 waits for its provider. With a zero timeout the call
// returns before the provider is enabled, so the build launched next could run its first steps unseen
// while the session listed the provider as on (#25634 item 12). Ten seconds bounds a provider that never
// answers: its enable returns ERROR_TIMEOUT, and a required provider that times out ends the start.
const enableTimeoutMS = 10_000

// providerEnable is one provider Start enables. enable makes the call with the timeout it is given, in
// milliseconds, and returns the Windows error (0 is success).
type providerEnable struct {
	label    string
	required bool
	enable   func(timeoutMS uint32) uint32
}

// enableProviders enables each provider in order. A provider is listed only after its enable returned
// success; a failure (a timeout included) records its code by label. A required provider that fails ends
// the run of enables with an error, and nothing after it is enabled.
func enableProviders(list []providerEnable) (providers []string, errs map[string]uint32, err error) {
	errs = map[string]uint32{}
	for _, p := range list {
		if e := p.enable(enableTimeoutMS); e != 0 {
			errs[p.label] = e
			if p.required {
				return providers, errs, fmt.Errorf("etw: EnableTraceEx2 %s: %w", p.label, syscall.Errno(e))
			}
			continue
		}
		providers = append(providers, p.label)
	}
	return providers, errs, nil
}
