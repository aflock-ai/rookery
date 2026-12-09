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

package cilockd

import "testing"

func TestOwnerRegistryRegistersOnlyTheOwner(t *testing.T) {
	o := OwnerRegistry{UID: 1002}
	if !o.Registered(Caller{UID: "1002"}) {
		t.Error("the owner is not registered")
	}
	for _, c := range []Caller{{UID: "1003"}, {UID: "0"}, {UID: ""}, {UID: "01002"}, {UID: "1002 "}, {UID: "+1002"}, {SID: "S-1-5-21-1", UID: "1002"}, {SID: "S-1-5-18"}, {}} {
		if o.Registered(c) {
			t.Errorf("%+v was registered", c)
		}
	}
}
