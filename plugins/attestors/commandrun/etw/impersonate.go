package etw

import (
	"errors"
	"fmt"
	"runtime"
)

// onImpersonatingThread runs fn on a goroutine of its own, locked to its OS thread, after set made that thread
// impersonate, and runs revert after fn. A thread whose revert failed still carries the token it was given, so
// the goroutine then exits still locked and the runtime ends the thread: no other goroutine, and not the
// caller, runs on it under that token. A failed set changed no token, so the thread is unlocked as usual. A
// panic in fn is reverted the same way and re-raised in the caller.
func onImpersonatingThread(set, revert, fn func() error) error {
	type result struct {
		err      error
		panicked bool
		value    any
	}
	done := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		if err := set(); err != nil {
			runtime.UnlockOSThread()
			done <- result{err: err}
			return
		}
		// What the caller gets if fn ends the goroutine (runtime.Goexit) instead of returning: the
		// deferred revert below still runs and still answers, so the caller is never left waiting.
		res := result{err: errors.New("the impersonated function ended its goroutine without returning")}
		defer func() {
			if rerr := revert(); rerr != nil {
				// Still locked when this goroutine returns: the runtime terminates the thread.
				res.err = errors.Join(res.err, fmt.Errorf("revert the impersonation: %w", rerr))
				done <- res
				return
			}
			runtime.UnlockOSThread()
			done <- res
		}()
		func() {
			defer func() {
				if v := recover(); v != nil {
					res = result{panicked: true, value: v}
				}
			}()
			err := fn()
			res = result{err: err}
		}()
	}()
	res := <-done
	if res.panicked {
		panic(res.value)
	}
	return res.err
}
