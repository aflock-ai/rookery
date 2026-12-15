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

//go:build windows

package cilockd

import "os"

// openNoBlock opens a path read-only. cilockd runs no CI on Windows.
func openNoBlock(p string) (*os.File, error) {
	return os.Open(p) // #nosec G304 -- a run's tool or a checkout file, opened only to read
}

// canExecute is true for any regular file: cilockd runs no CI on Windows.
func canExecute(string) bool { return true }
