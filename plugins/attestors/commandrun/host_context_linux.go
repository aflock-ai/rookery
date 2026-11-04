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

//go:build linux

package commandrun

import (
	"os"

	"golang.org/x/sys/unix"
)

// osHostSource reads this host. uname's nodename is never copied out.
func osHostSource() hostSource {
	return hostSource{
		linux:    true,
		readFile: os.ReadFile,
		stat:     func(name string) error { _, err := os.Stat(name); return err },
		uname: func() (string, string, string, string, error) {
			var u unix.Utsname
			if err := unix.Uname(&u); err != nil {
				return "", "", "", "", err
			}
			return unix.ByteSliceToString(u.Sysname[:]), unix.ByteSliceToString(u.Release[:]),
				unix.ByteSliceToString(u.Version[:]), unix.ByteSliceToString(u.Machine[:]), nil
		},
		affinity: func() (int, error) {
			var set unix.CPUSet
			if err := unix.SchedGetaffinity(0, &set); err != nil {
				return 0, err
			}
			return set.Count(), nil
		},
		getenv: os.LookupEnv,
	}
}
