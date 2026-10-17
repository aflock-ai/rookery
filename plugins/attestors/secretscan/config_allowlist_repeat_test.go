// jade:ring local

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

package secretscan

import (
	"reflect"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
)

// The allowlist options are documented as repeatable. Every value given must
// reach the allowlist, in order and verbatim: a regex containing a comma is
// one pattern, not two.
func TestAllowlistOptionsKeepEveryValue(t *testing.T) {
	regexes := []string{`token-\d{1,3}`, `^fixture_`}
	stopwords := []string{"EXAMPLE_KEY", "not,a,list"}

	got, err := attestation.ApplyAttestorOptions(Name, New(), map[string]any{
		"allowlist-regex":    regexes,
		"allowlist-stopword": stopwords,
	})
	if err != nil {
		t.Fatalf("applying repeated allowlist values: %v", err)
	}
	a, ok := got.(*Attestor)
	if !ok {
		t.Fatalf("got %T, want *Attestor", got)
	}
	if a.allowList == nil {
		t.Fatal("allowlist not set")
	}
	if !reflect.DeepEqual(a.allowList.Regexes, regexes) {
		t.Errorf("regexes = %q, want %q", a.allowList.Regexes, regexes)
	}
	if !reflect.DeepEqual(a.allowList.StopWords, stopwords) {
		t.Errorf("stopwords = %q, want %q", a.allowList.StopWords, stopwords)
	}
}
