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

//go:build !windows

package cilockd

import (
	"os"
	"syscall"
)

// openNoBlock opens a path read-only without blocking on a FIFO, and closes it
// on exec.
func openNoBlock(p string) (*os.File, error) {
	return os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0) // #nosec G304 -- a run's tool or a checkout file, opened only to read
}

// xOK is X_OK in every Unix's <unistd.h>.
const xOK = 1

// canExecute asks the kernel whether this account may execute p, as execvp
// does: an execute bit for another class is not enough (a 0744 file another
// account owns is passed over).
func canExecute(p string) bool { return syscall.Access(p, xOK) == nil }
