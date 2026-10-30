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

package commandrun

// execLoaderNames: Windows has no fanotify, so nothing reaches countOpens's
// loader lookup.
func execLoaderNames([]ProcessInfo) execNames { return nil }

// programNames: Windows has no fanotify, so no exec image is matched by name.
func programNames(string) []string { return nil }
