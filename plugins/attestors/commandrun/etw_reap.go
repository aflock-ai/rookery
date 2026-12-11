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

import "time"

// reapCount is the decision the Windows tracer makes when its root has exited: how many processes the
// build's job still holds, and ending them. It is apart from the Windows calls so a test can force
// what two host runs saw (r54, r56): the first reading of the job said 0 active processes while a
// descendant that was in the job was alive (it died only when the job's handle closed), and the old
// code, which returned on a zero reading without ending the job, left that descendant holding the
// build's output pipes until the five second drain bound truncated them.
//
// read returns how many processes the job holds. A zero reading is not believed on its own: it is
// read again after a short wait, and the count is the first non-zero reading of the two. The job is
// then always ended (terminate), so a survivor the counters missed cannot hold the output open, and
// nothing outlives the step. Survivors that are exiting get half a second to finish before they are
// ended. readable is false when the job could not be read at all.
func reapCount(read func() (uint32, error), sleep func(time.Duration), terminate func() error) (first uint32, readable, empty bool) {
	// A job that could not be ended, or read after it was ended, is reported unreadable whatever the
	// counts said (review round 51). empty says the job was ended AND then read as holding no
	// process: only then may the signer's key handles be released, because a survivor that can still
	// run could read or move the key the moment the hold goes (main, round 51). A survivor that is
	// still there after a successful end is a real count: readable, not empty. A count that could not be
	// read at first, but is read as empty after the job was ended, is empty: the first failure does not
	// keep the signer's key held (review round 52).
	end := func() (ok, gone bool) {
		if terminate() != nil {
			return false, false
		}
		for i := 0; i < 20; i++ {
			n, err := read()
			if err != nil {
				return false, false
			}
			if n == 0 {
				return true, true
			}
			sleep(50 * time.Millisecond)
		}
		return true, false
	}
	n, err := read()
	if err != nil {
		_, gone := end()
		return 0, false, gone
	}
	if n == 0 {
		sleep(25 * time.Millisecond)
		if n, err = read(); err != nil {
			_, gone := end()
			return 0, false, gone
		}
		if n == 0 {
			ok, gone := end()
			return 0, ok, gone
		}
	}
	first = n
	for i := 0; i < 10; i++ {
		sleep(50 * time.Millisecond)
		m, err := read()
		if err != nil {
			_, gone := end()
			return first, false, gone
		}
		if m == 0 {
			ok, gone := end()
			return first, ok, gone
		}
	}
	ok, gone := end()
	return first, ok, gone
}
