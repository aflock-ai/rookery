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

import (
	"fmt"
	"strings"
)

// maxInheritedFilesNamed bounds the names a files-inherited gap's detail
// carries; the count is always exact and diagnostics.inheritedFiles lists all.
const maxInheritedFilesNamed = 16

func inheritedFilesDetail(files []string) string {
	named := files
	more := ""
	if len(named) > maxInheritedFilesNamed {
		named = named[:maxInheritedFilesNamed]
		more = fmt.Sprintf(", and %d more (diagnostics.inheritedFiles)", len(files)-maxInheritedFilesNamed)
	}
	return "regular files the build inherited open from before the trace; a read or write through such a " +
		"descriptor makes no open, so no tracer and not fanotify records the file as a material or product: " +
		strings.Join(named, ", ") + more
}
