// jade:ring local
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

package seccompnotify

import "testing"

func TestKernelAtLeast(t *testing.T) {
	for _, c := range []struct {
		rel  string
		want bool
	}{
		{"5.4.0-1", false}, {"5.4.250", false}, {"5.5.0", true}, {"5.15.0-1-generic", true},
		{"6.1.0", true}, {"6.12.4+deb12", true}, {"4.19.0", false}, {"5.10", true},
		{"5.5-rc1", true}, {"5.4-rc9", false},
		{"", false}, {"garbage", false}, {"x.y.z", false}, {"5", false},
	} {
		if got := kernelAtLeast(c.rel, floorMajor, floorMinor); got != c.want {
			t.Errorf("kernelAtLeast(%q) = %v, want %v", c.rel, got, c.want)
		}
	}
}

func TestAvailableGivesAReasonWhenFalse(t *testing.T) {
	ok, why := Available()
	if !ok && why == "" {
		t.Fatal("unavailable with no reason")
	}
	if ok && why != "" {
		t.Fatalf("available with reason %q", why)
	}
}
