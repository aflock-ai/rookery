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

package githubwebhook

import (
	"crypto"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// Every push subject is named for the value it digests: the email subject
// carries the email in its name, so a policy keyed on author:email:<address>
// finds it, and the username never appears under the email key.
func TestPushSubjectsAreNamedByTheValueTheyDigest(t *testing.T) {
	const (
		sha      = "0123456789abcdef0123456789abcdef01234567"
		username = "octocat"
		email    = "octocat@example.com"
	)
	a := &Attestor{
		Event: EventPush,
		Payload: map[string]any{
			"commits": []any{
				map[string]any{
					"id":     sha,
					"author": map[string]any{"username": username, "email": email},
				},
			},
		},
	}

	subjects := a.Subjects()

	want := map[string]string{
		"commit:" + sha + ":author:username:" + username: username,
		"commit:" + sha + ":author:email:" + email:       email,
	}
	for name, value := range want {
		got, ok := subjects[name]
		if !ok {
			t.Errorf("subject %q missing; subjects: %v", name, subjectNames(subjects))
			continue
		}
		wantDigest, err := cryptoutil.CalculateDigestSetFromBytes([]byte(value), []cryptoutil.DigestValue{{Hash: crypto.SHA256}})
		if err != nil {
			t.Fatal(err)
		}
		if !got.Equal(wantDigest) {
			t.Errorf("subject %q digests something other than %q", name, value)
		}
	}

	if _, ok := subjects["commit:"+sha+":author:email:"+username]; ok {
		t.Errorf("email subject is keyed by the username")
	}
}

func subjectNames(subjects map[string]cryptoutil.DigestSet) []string {
	names := make([]string, 0, len(subjects))
	for name := range subjects {
		names = append(names, name)
	}
	return names
}
