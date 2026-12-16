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

package nodestatus

import (
	"os"
	"path/filepath"
)

// Reader reads the host. Root prefixes every path so tests can use a temp
// dir; the evidence always names the host path, the one a user can ls.
// RootUID is the owner an installed file must have (0 on a host). Dial and
// Lstat are nil on a host and replaced only by tests.
type Reader struct {
	Root    string
	RootUID int
	Dial    func(path string) error
	Lstat   func(path string) (os.FileInfo, error)
}

func (r Reader) path(p string) string { return filepath.Join(r.Root, p) }
