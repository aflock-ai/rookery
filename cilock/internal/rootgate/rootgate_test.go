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

// jade:ring local

package rootgate

import (
	"strings"
	"testing"
)

// fakeT records what require did to the test. Skip and Fatalf stop the
// caller the way the real ones do.
type fakeT struct {
	testing.TB
	logs, fatals, skips []string
}

type stopped struct{}

func (f *fakeT) Helper()      {}
func (f *fakeT) Log(a ...any) { f.logs = append(f.logs, a[0].(string)) }
func (f *fakeT) Skip(a ...any) {
	f.skips = append(f.skips, a[0].(string))
	panic(stopped{})
}
func (f *fakeT) Fatalf(s string, _ ...any) {
	f.fatals = append(f.fatals, s)
	panic(stopped{})
}

func run(f *fakeT, euid int, must bool) {
	defer func() { _ = recover() }()
	require(f, euid, must, "to chown")
}

func TestRequireLogsTheRanMarkerAsRoot(t *testing.T) {
	for _, must := range []bool{false, true} {
		f := &fakeT{}
		run(f, 0, must)
		if len(f.logs) != 1 || !strings.HasPrefix(f.logs[0], RanMarker) || len(f.skips)+len(f.fatals) != 0 {
			t.Errorf("must=%v: logs=%v skips=%v fatals=%v", must, f.logs, f.skips, f.fatals)
		}
	}
}

func TestRequireSkipsWithTheMarkerAsAUser(t *testing.T) {
	f := &fakeT{}
	run(f, 1000, false)
	if len(f.skips) != 1 || !strings.HasPrefix(f.skips[0], SkipMarker) || len(f.fatals) != 0 {
		t.Errorf("skips=%v fatals=%v", f.skips, f.fatals)
	}
}

func TestRequireFailsInsteadOfSkippingWhenRequired(t *testing.T) {
	f := &fakeT{}
	run(f, 1000, true)
	if len(f.fatals) != 1 || len(f.skips) != 0 {
		t.Errorf("skips=%v fatals=%v", f.skips, f.fatals)
	}
}
