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

//go:build linux

package ebpf

import "testing"

// ctimeFlavourOf classifies the member names of a kernel's struct inode. It is
// pure so the classification runs on every worker, not only where BPF loads.
func TestCtimeFlavourOf(t *testing.T) {
	for _, tc := range []struct {
		name    string
		members []string
		want    string
	}{
		{"pre-6.6 i_ctime", []string{"i_mode", "i_ctime", "i_size"}, "i_ctime"},
		{"6.6 to 6.10 __i_ctime", []string{"i_mode", "__i_ctime", "i_size"}, "__i_ctime"},
		{"6.11+ split", []string{"i_ctime_sec", "i_ctime_nsec", "i_size"}, "i_ctime_sec+i_ctime_nsec"},
		{"split with only the seconds half", []string{"i_ctime_sec", "i_size"}, "none"},
		{"split with only the nsec half", []string{"i_ctime_nsec", "i_size"}, "none"},
		{"unknown layout", []string{"i_mode", "i_mtime", "i_size"}, "none"},
		{"no members", nil, "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ctimeFlavourOf(tc.members); got != tc.want {
				t.Fatalf("ctimeFlavourOf(%v) = %q, want %q", tc.members, got, tc.want)
			}
		})
	}
}
