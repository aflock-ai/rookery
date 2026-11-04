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

package designsignoff

// openNoFollow refuses on Windows: this package has no descriptor-relative
// no-follow walk there, and a check by path can be raced into following a
// junction or symlink. A design sign-off is made on macOS or Linux.
func openNoFollow(_, path string) (fileHandle, error) {
	return nil, Refuse(CodeGit, "the working copy of %q can only be checked on macOS or Linux, where every component is opened without following a link", path)
}
