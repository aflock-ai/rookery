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

package nodeevidence

import (
	"testing"
)

const (
	testVendorFormat  = "x-acme-sealed-key"
	testVendorCustody = "x-acme-sealed"
)

// vendorShaped is the credited TPM input with a vendor tuple. It keeps the EK
// so B2 can still recompute the node ID; only B3 is under test.
func vendorShaped(t *testing.T) (Inputs, Policy) {
	t.Helper()
	in, p := valid(t)
	reg := &in.Registration.Predicate
	reg.AttestationFormat, reg.ProofKeyBinding, reg.Custody = testVendorFormat, BindingAttested, testVendorCustody
	return in, p
}

// withVendorRow registers row for the length of the test only.
func withVendorRow(t *testing.T, row VendorRow) {
	t.Helper()
	RegisterVendorRow(row)
	t.Cleanup(func() { unregisterVendorRow(row.Format) })
}

func passingRow() VendorRow {
	return VendorRow{Format: testVendorFormat, Binding: BindingAttested, Custody: testVendorCustody,
		Check: func(NodeRegistration, Policy) []string { return nil }}
}

// (1) and (4): a vendor format with no compiled-in row is refused with a
// named reason, never credited and never a crash. This is what the
// open-source build says about every vendor registration.
func TestVerifyRefusesAVendorFormatWithNoRow(t *testing.T) {
	in, p := vendorShaped(t)
	requireFailure(t, Verify(in, p), CheckTPMAttested, "vendor-format-unverified: x-acme-sealed-key needs the acme verifier")

	in.Registration.Predicate.AttestationFormat = "x-testifysec-apple-mda"
	in.Registration.Predicate.Custody = "x-testifysec-se-mda"
	requireFailure(t, Verify(in, p), CheckTPMAttested, "needs the TestifySec enterprise verifier")
}

func TestVerifyCreditsARegisteredVendorRow(t *testing.T) {
	withVendorRow(t, passingRow())
	in, p := vendorShaped(t)
	if r := Verify(in, p); !r.Credited {
		t.Fatalf("a registered vendor row whose check passes must credit B3, got %+v", r.Failed)
	}
}

func TestVerifyRefusesWhatTheVendorCheckRefuses(t *testing.T) {
	row := passingRow()
	row.Check = func(NodeRegistration, Policy) []string { return []string{"the posture is unacceptable"} }
	withVendorRow(t, row)
	in, p := vendorShaped(t)
	requireFailure(t, Verify(in, p), CheckTPMAttested, "x-acme-sealed-key: the posture is unacceptable")
}

// (3) The ceiling: a row credits only the exact tuple it registered, and a
// vendor check that passes everything cannot lift a declared, paired or
// software key, another binding, or another custody.
func TestVendorRowCannotRaiseTheB3Ceiling(t *testing.T) {
	withVendorRow(t, passingRow())
	for name, tc := range map[string]struct {
		mut    func(*NodeRegistration)
		reason string
	}{
		"DECLARED binding":       {func(r *NodeRegistration) { r.ProofKeyBinding = BindingDeclared }, "node-key-custody-declared"},
		"HUMAN_PAIRED binding":   {func(r *NodeRegistration) { r.ProofKeyBinding = BindingHumanPaired }, "node-key-custody-declared"},
		"software custody":       {func(r *NodeRegistration) { r.Custody = CustodySoftware }, "node-key-custody-declared"},
		"another vendor custody": {func(r *NodeRegistration) { r.Custody = "x-acme-other" }, "node-registration-shape"},
		"a built-in custody":     {func(r *NodeRegistration) { r.Custody = CustodyTPMFixed }, "node-registration-shape"},
		"APP_ATTEST binding":     {func(r *NodeRegistration) { r.ProofKeyBinding = BindingAppAttest }, "node-registration-shape"},
	} {
		t.Run(name, func(t *testing.T) {
			in, p := vendorShaped(t)
			tc.mut(&in.Registration.Predicate)
			requireFailure(t, Verify(in, p), CheckTPMAttested, tc.reason)
		})
	}
}

// (5) Names are lowercase and matched exactly: a case variant of a
// registered format is not that format.
func TestVendorFormatsMatchExactly(t *testing.T) {
	withVendorRow(t, passingRow())
	for _, f := range []string{"X-acme-sealed-key", "x-ACME-sealed-key", "x-acme-sealed-key ", " x-acme-sealed-key", "x-acme-sealed-key2"} {
		t.Run(f, func(t *testing.T) {
			in, p := vendorShaped(t)
			in.Registration.Predicate.AttestationFormat = f
			r := Verify(in, p)
			if r.Credited {
				t.Fatalf("%q credited as %q", f, testVendorFormat)
			}
		})
	}
}

// (2) and (3) at registration: only a well-formed, attested, checked row
// that names its own vendor tuple can be compiled in; anything else panics
// at init, so a bad row never reaches B3.
func TestRegisterVendorRowRefusesBadRows(t *testing.T) {
	ok := passingRow()
	for name, mut := range map[string]func(*VendorRow){
		"a built-in format":          func(r *VendorRow) { r.Format = FormatTPM },
		"an uppercase format":        func(r *VendorRow) { r.Format = "x-Acme-sealed-key" },
		"a format with no name":      func(r *VendorRow) { r.Format = "x-acme" },
		"a format without x-":        func(r *VendorRow) { r.Format = "acme-sealed-key" },
		"a built-in custody":         func(r *VendorRow) { r.Custody = CustodyTPMFixed },
		"software custody":           func(r *VendorRow) { r.Custody = CustodySoftware },
		"another vendor's custody":   func(r *VendorRow) { r.Custody = "x-other-sealed" },
		"a declared binding":         func(r *VendorRow) { r.Binding = BindingDeclared },
		"a paired binding":           func(r *VendorRow) { r.Binding = BindingHumanPaired },
		"no check":                   func(r *VendorRow) { r.Check = nil },
		"the same format registered": func(*VendorRow) { RegisterVendorRow(passingRow()) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Cleanup(func() { unregisterVendorRow(testVendorFormat) })
			row := ok
			defer func() {
				if recover() == nil {
					t.Fatalf("RegisterVendorRow accepted %s", name)
				}
			}()
			mut(&row)
			RegisterVendorRow(row)
		})
	}
}
