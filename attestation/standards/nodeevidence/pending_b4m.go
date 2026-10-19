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

package nodeevidence

// PendingB4m is internal to the verifier's tests, not an API. It names the
// credited vectors in testdata/vectors.json that Verify refuses only because
// it does not read the agent's mount table back yet. Every replay of the
// vectors reads this one list; B4m credits them and empties it.
func PendingB4m() []string {
	return []string{"valid", "b4m-mounts-ancestor-bind-masked", "b4m-mounts-nsfs-root"}
}
