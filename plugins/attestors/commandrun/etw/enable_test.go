// jade:ring local

package etw

import (
	"slices"
	"testing"
)

const (
	errAccessDenied = 5
	errTimeout      = 1460 // ERROR_TIMEOUT: the provider's enable had not completed when the timeout ran out
)

// Every enable waits for the provider: EnableTraceEx2 with a zero timeout returns before the provider is
// enabled, so a build started next could run its first steps unseen while the session already listed the
// provider as on (#25634 item 12). The wait is bounded, so a provider that never answers cannot hold the
// run.
func TestEnableProvidersWaitsABoundedTimeForEach(t *testing.T) {
	var timeouts []uint32
	ok := func(ms uint32) uint32 { timeouts = append(timeouts, ms); return 0 }
	_, _, err := enableProviders([]providerEnable{
		{label: "file", required: true, enable: ok},
		{label: "process", required: true, enable: ok},
		{label: "classic", enable: ok},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(timeouts) != 3 {
		t.Fatalf("enable called %d times, want 3", len(timeouts))
	}
	for i, ms := range timeouts {
		if ms == 0 || ms > 60_000 {
			t.Errorf("enable %d had a timeout of %d ms, want more than 0 and at most a minute", i, ms)
		}
	}
}

// A provider is listed only once its enable returned success; a timeout or any other error leaves it out and
// records the code. A required provider that fails stops the start, and nothing after it is enabled.
func TestEnableProvidersListsOnlyWhatReturnedSuccess(t *testing.T) {
	for _, tc := range []struct {
		name      string
		codes     []uint32 // file, process, classic
		wantErr   bool
		wantList  []string
		wantErrs  map[string]uint32
		wantCalls int
	}{
		{"all enabled", []uint32{0, 0, 0}, false, []string{"file", "process", "classic"}, map[string]uint32{}, 3},
		{"the optional one timed out", []uint32{0, 0, errTimeout}, false, []string{"file", "process"},
			map[string]uint32{"classic": errTimeout}, 3},
		{"the optional one denied", []uint32{0, 0, errAccessDenied}, false, []string{"file", "process"},
			map[string]uint32{"classic": errAccessDenied}, 3},
		{"a required one timed out", []uint32{0, errTimeout, 0}, true, []string{"file"},
			map[string]uint32{"process": errTimeout}, 2},
		{"the first required one denied", []uint32{errAccessDenied, 0, 0}, true, nil,
			map[string]uint32{"file": errAccessDenied}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			code := func(i int) func(uint32) uint32 {
				return func(uint32) uint32 { calls++; return tc.codes[i] }
			}
			list, errs, err := enableProviders([]providerEnable{
				{label: "file", required: true, enable: code(0)},
				{label: "process", required: true, enable: code(1)},
				{label: "classic", enable: code(2)},
			})
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want an error %v", err, tc.wantErr)
			}
			if !slices.Equal(list, tc.wantList) {
				t.Errorf("providers = %v, want %v", list, tc.wantList)
			}
			if len(errs) != len(tc.wantErrs) {
				t.Errorf("enable errors = %v, want %v", errs, tc.wantErrs)
			}
			for k, v := range tc.wantErrs {
				if errs[k] != v {
					t.Errorf("enable error of %s = %d, want %d", k, errs[k], v)
				}
			}
			if calls != tc.wantCalls {
				t.Errorf("enable called %d times, want %d", calls, tc.wantCalls)
			}
		})
	}
}
