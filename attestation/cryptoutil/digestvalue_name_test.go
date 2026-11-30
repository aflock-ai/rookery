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

package cryptoutil

import "testing"

// Every name in the table resolves to its full DigestValue, flags included (#24607).
func TestDigestValueFromString_RoundTripsTable(t *testing.T) {
	for name, want := range hashesByName {
		got, err := DigestValueFromString(name)
		if err != nil {
			t.Fatalf("DigestValueFromString(%q): %v", name, err)
		}
		if got != want {
			t.Errorf("DigestValueFromString(%q) = %#v, want %#v", name, got, want)
		}
		if hashNames[got] != name {
			t.Errorf("hashNames[%#v] = %q, want %q", got, hashNames[got], name)
		}
	}
	for _, name := range []string{"", "md5", "SHA256", "gitoid:", "gitoid:md5", "dirhash"} {
		if _, err := DigestValueFromString(name); err == nil {
			t.Errorf("DigestValueFromString(%q) succeeded, want error", name)
		}
	}
}
