// jade:ring local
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

package policy

import (
	"sync"
	"testing"
)

// cilock's root command installs the hardening options on every run, so an
// in-process caller running two commands at once writes them concurrently while
// a third may be verifying (#25916: the daily race pass caught two cli attaches
// doing it). Under -race a plain variable fails this test; every read must also
// see one whole value that some writer stored, never a mix of two.
func TestSetHardeningIsSafeBesideConcurrentSetsAndReads(t *testing.T) {
	prev := Hardening()
	t.Cleanup(func() { SetHardening(prev) })
	enforced := EnforcedHardening()
	values := []HardeningOptions{{}, enforced}
	SetHardening(enforced)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := range 200 {
				SetHardening(values[(g+i)%2])
			}
		}()
		go func() {
			defer wg.Done()
			for range 200 {
				if h := Hardening(); h != values[0] && h != values[1] {
					t.Errorf("read %+v, which no writer stored", h)
					return
				}
			}
		}()
	}
	wg.Wait()
	SetHardening(enforced)
	if got := Hardening(); got != enforced {
		t.Fatalf("after the writers: %+v, want the last stored %+v", got, enforced)
	}
}

// Never set, the options are the zero value: the warn-first default.
func TestHardeningUnsetIsTheZeroValue(t *testing.T) {
	prev := hardening.Load()
	t.Cleanup(func() { hardening.Store(prev) })
	hardening.Store(nil)
	if got := Hardening(); got != (HardeningOptions{}) {
		t.Fatalf("unset hardening reads %+v, want the zero value", got)
	}
}
