// jade:ring local

package etw

import (
	"errors"
	"strings"
	"testing"
)

// The impersonation is reverted after fn, whatever fn returns; a failed revert is an error the caller sees,
// never a success; a failed set runs nothing. Where the impersonation runs is a goroutine of its own, so the
// caller never runs under the token (a failed revert leaves only that goroutine's thread, which the runtime
// ends because it exits locked).
func TestOnImpersonatingThreadRevertsAndReportsAFailedRevert(t *testing.T) {
	var log []string
	set := func() error { log = append(log, "set"); return nil }
	ok := func() error { log = append(log, "revert"); return nil }
	bad := func() error { log = append(log, "revert"); return errors.New("RevertToSelf failed") }
	fnErr := errors.New("start failed")

	log = nil
	if err := onImpersonatingThread(set, ok, func() error { log = append(log, "fn"); return nil }); err != nil {
		t.Fatalf("clean run: %v", err)
	}
	if strings.Join(log, ",") != "set,fn,revert" {
		t.Fatalf("clean run order %v", log)
	}

	log = nil
	err := onImpersonatingThread(set, bad, func() error { log = append(log, "fn"); return fnErr })
	if !errors.Is(err, fnErr) || err == nil || !strings.Contains(err.Error(), "RevertToSelf failed") {
		t.Fatalf("a failed revert after a failed fn must report both: %v", err)
	}
	log = nil
	if err := onImpersonatingThread(set, bad, func() error { return nil }); err == nil {
		t.Fatal("a failed revert was reported as success")
	}

	log = nil
	setErr := errors.New("SetThreadToken failed")
	ran := false
	err = onImpersonatingThread(func() error { return setErr }, ok, func() error { ran = true; return nil })
	if !errors.Is(err, setErr) || ran || len(log) != 0 {
		t.Fatalf("a failed set: err %v, fn ran %v, log %v", err, ran, log)
	}

	reverted := false
	func() {
		defer func() {
			if v := recover(); v != "boom" {
				t.Fatalf("the panic was not re-raised in the caller: %v", v)
			}
		}()
		_ = onImpersonatingThread(set, func() error { reverted = true; return nil }, func() error { panic("boom") })
	}()
	if !reverted {
		t.Fatal("a panicking fn left the impersonation in place")
	}
}
