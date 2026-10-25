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

import "sync"

// traceTeardown counts the tracers still releasing their kernel resources in
// the background. The eBPF tracer detaches its probes after the build exits,
// which takes about 100 ms of kernel synchronization; it does that beside the
// work that follows the trace (hashing products, signing).
var traceTeardown sync.WaitGroup

// AwaitTraceTeardown waits for every background tracer teardown to finish.
// The process calls it before it exits: exit would release the probes that
// are left one at a time (about 30 ms each) instead of all at once.
func AwaitTraceTeardown() { traceTeardown.Wait() }
