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

import "runtime"

// PublicStateDir is the world-readable directory this OS's unit creates for
// state.json (§2.2, §11.3); publicStateDirFor names it per OS.
func PublicStateDir() (string, error) { return publicStateDirFor(runtime.GOOS), nil }
