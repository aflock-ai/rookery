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

// jade:ring local

package cilockd

import (
	"errors"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
)

const (
	testServiceSID = "S-1-5-80-2300142121-1881547914-2403217414-3293453106-3207923716"
	testOwnerSID   = "S-1-5-21-1004336348-1177238915-682003330-1001"
	testOtherSID   = "S-1-5-21-1004336348-1177238915-682003330-1002"
)

func TestValidateOwnerSID(t *testing.T) {
	ok := []string{
		testOwnerSID,
		"S-1-5-21-1-2-3-500",
		"S-1-12-1-1234-5678-9012-3456",
	}
	for _, s := range ok {
		if err := ValidateOwnerSID(s); err != nil {
			t.Errorf("%s refused: %v", s, err)
		}
	}
	bad := map[string]string{
		"S-1-1-0":                    "Everyone",
		"S-1-5-11":                   "Authenticated Users",
		"S-1-5-7":                    "Anonymous",
		"S-1-5-18":                   "SYSTEM",
		"S-1-5-32-545":               "BUILTIN\\Users",
		"S-1-5-32-544":               "BUILTIN\\Administrators",
		"S-1-5-4":                    "Interactive",
		testServiceSID:               "the service itself",
		"S-1-5-21-1-2-3-501":         "Guest",
		"S-1-5-21-1-2-3-513":         "Domain Users",
		"S-1-5-21-1-2-3-512":         "Domain Admins",
		"S-1-5-21-1-2-3-999":         "below 1000",
		"S-1-5-21-1-2-3":             "a domain, not an account",
		"":                           "empty",
		"S-1-5-21-1-2-3-1001)(A;;GA": "SDDL injection",
	}
	for s, why := range bad {
		if err := ValidateOwnerSID(s); err == nil {
			t.Errorf("%q (%s) was accepted as an owner", s, why)
		}
	}
}

func TestOwnerPipeSDDLNamesExactlyTwoPrincipals(t *testing.T) {
	got, err := OwnerPipeSDDL(testServiceSID, testOwnerSID)
	if err != nil {
		t.Fatal(err)
	}
	want := "D:P(A;;0x1f01ff;;;" + testServiceSID + ")(A;;0x100083;;;" + testOwnerSID + ")"
	if got != want {
		t.Fatalf("SDDL\n got %s\nwant %s", got, want)
	}
	for _, banned := range []string{"WD", "AN", "BU", "AU", "NU", "IU", "S-1-1-0", "S-1-5-7"} {
		if strings.Contains(strings.TrimPrefix(got, "D:P"), ";"+banned+")") {
			t.Errorf("SDDL names %s", banned)
		}
	}
	// The owner may not add a server instance: FILE_CREATE_PIPE_INSTANCE is 0x4.
	if pipeOwnerMask&0x4 != 0 {
		t.Error("the owner mask carries FILE_CREATE_PIPE_INSTANCE")
	}
}

func TestOwnerPipeSDDLRefusesWrongPrincipals(t *testing.T) {
	if _, err := OwnerPipeSDDL(testOwnerSID, testOwnerSID); err == nil {
		t.Error("a user SID was accepted as the service")
	}
	if _, err := OwnerPipeSDDL("S-1-5-18", testOwnerSID); err == nil {
		t.Error("SYSTEM was accepted as the service")
	}
	if _, err := OwnerPipeSDDL(testServiceSID, "S-1-1-0"); err == nil {
		t.Error("Everyone was accepted as the owner")
	}
}

func goodACEs() []pipeACE {
	return []pipeACE{
		{0, 0, pipeServiceMask, testServiceSID},
		{0, 0, pipeOwnerMask, testOwnerSID},
	}
}

func TestCheckOwnerPipeDACL(t *testing.T) {
	if err := CheckOwnerPipeDACL(true, goodACEs(), testServiceSID, testOwnerSID); err != nil {
		t.Fatalf("the right DACL was refused: %v", err)
	}
	mut := func(f func([]pipeACE) []pipeACE) []pipeACE { return f(goodACEs()) }
	cases := map[string]struct {
		protected bool
		aces      []pipeACE
	}{
		"not protected":      {false, goodACEs()},
		"extra Everyone ACE": {true, mut(func(a []pipeACE) []pipeACE { return append(a, pipeACE{0, 0, 0x12019f, "S-1-1-0"}) })},
		"owner missing":      {true, goodACEs()[:1]},
		"other user":         {true, mut(func(a []pipeACE) []pipeACE { a[1].SID = testOtherSID; return a })},
		"owner can create":   {true, mut(func(a []pipeACE) []pipeACE { a[1].Mask = 0x0012019f; return a })},
		"service narrowed":   {true, mut(func(a []pipeACE) []pipeACE { a[0].Mask = pipeOwnerMask; return a })},
		"a deny ACE":         {true, mut(func(a []pipeACE) []pipeACE { a[1].Type = 1; return a })},
		"inherit flags":      {true, mut(func(a []pipeACE) []pipeACE { a[1].Flags = 0x3; return a })},
		"service twice":      {true, mut(func(a []pipeACE) []pipeACE { a[1].SID = testServiceSID; return a })},
		"empty":              {true, nil},
	}
	for name, c := range cases {
		if err := CheckOwnerPipeDACL(c.protected, c.aces, testServiceSID, testOwnerSID); err == nil {
			t.Errorf("%s: a wrong DACL was accepted", name)
		}
	}
}

func TestAdmitPipeClient(t *testing.T) {
	c, why := admitPipeClient(true, testOwnerSID, nil, testOwnerSID, 7)
	if why != "" || c == nil {
		t.Fatalf("the owner was refused: %q", why)
	}
	if c.SID != testOwnerSID || c.OS != "windows" || c.VerifiedBy != mcptools.VerifiedByPipeToken || c.Cookie != "7" {
		t.Errorf("caller %+v", *c)
	}
	if _, ok := mcptools.CallerFrom(mcptools.WithCaller(t.Context(), *c)); !ok {
		t.Error("the admitted caller is not a valid mcptools.Caller")
	}
	if c, why := admitPipeClient(true, testOtherSID, nil, testOwnerSID, 7); c != nil || why != reasonNotOwnerSID {
		t.Errorf("another user's SID: caller %v reason %q", c, why)
	}
	if c, why := admitPipeClient(true, "", errors.New("no token"), testOwnerSID, 7); c != nil || why != reasonLookupError {
		t.Errorf("an unreadable token: caller %v reason %q", c, why)
	}
	if c, why := admitPipeClient(true, "", nil, testOwnerSID, 7); c != nil || why != reasonLookupError {
		t.Errorf("an empty SID: caller %v reason %q", c, why)
	}
	// A failed self-test reads no SID and admits no caller, and does not close.
	if c, why := admitPipeClient(false, testOtherSID, nil, testOwnerSID, 7); c != nil || why != "" {
		t.Errorf("failed self-test: caller %v reason %q", c, why)
	}
}
