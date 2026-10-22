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
	"fmt"
	"regexp"
	"strings"
	"sync"
)

// Vendor formats let a verifier built outside this package add a B3 row
// (docs/design/planned/apple-mda-node-shim.md section 6). A vendor tuple is
// named x-<vendor>-<name>, lowercase, and matched exactly. Rows are
// compiled in through RegisterVendorRow, never read from policy JSON, so
// this package's own build has none and refuses every vendor registration
// with the verifier it needs.
//
// The registration schema does not yet admit a vendor format: the first
// vendor row ships with the predicate version that does.

// VendorRow is one vendor tuple and the check that proves it. Binding is
// always ATTESTED: a row cannot credit a key whose custody nothing proved.
type VendorRow struct {
	Format  string
	Binding string
	Custody string
	// Check returns the reasons the registration does not prove the row's
	// custody; none means it does. It reads only platform-signed fields.
	Check func(NodeRegistration, Policy) []string
}

var vendorNameRe = regexp.MustCompile(`^x-([a-z0-9]+)-[a-z0-9]+(-[a-z0-9]+)*$`)

var vendorRows = struct {
	sync.RWMutex
	byFormat map[string]VendorRow
}{byFormat: map[string]VendorRow{}}

// RegisterVendorRow adds row to B3. Call it from an init function. It panics
// on a row that could raise the ceiling: a built-in or malformed name, a
// custody of another vendor or a built-in one, a binding other than
// ATTESTED, no check, or a format already registered.
func RegisterVendorRow(row VendorRow) {
	m := vendorNameRe.FindStringSubmatch(row.Format)
	if m == nil {
		panic(fmt.Sprintf("nodeevidence: vendor format %q is not x-<vendor>-<name>, lowercase", row.Format))
	}
	if c := vendorNameRe.FindStringSubmatch(row.Custody); c == nil || c[1] != m[1] {
		panic(fmt.Sprintf("nodeevidence: vendor custody %q is not x-%s-<name>", row.Custody, m[1]))
	}
	if row.Binding != BindingAttested {
		panic(fmt.Sprintf("nodeevidence: vendor row %s binds %q; only %s can credit", row.Format, row.Binding, BindingAttested))
	}
	if row.Check == nil {
		panic(fmt.Sprintf("nodeevidence: vendor row %s has no check", row.Format))
	}
	vendorRows.Lock()
	defer vendorRows.Unlock()
	if _, dup := vendorRows.byFormat[row.Format]; dup {
		panic(fmt.Sprintf("nodeevidence: vendor row %s registered twice", row.Format))
	}
	vendorRows.byFormat[row.Format] = row
}

// unregisterVendorRow is for tests.
func unregisterVendorRow(format string) {
	vendorRows.Lock()
	defer vendorRows.Unlock()
	delete(vendorRows.byFormat, format)
}

// checkVendor is B3 for a vendor format. It reports whether the format is a
// vendor one; when it is, every outcome is decided here.
func checkVendor(f *failures, reg NodeRegistration, p Policy) bool {
	if !strings.HasPrefix(reg.AttestationFormat, "x-") {
		return false
	}
	tuple := []any{reg.AttestationFormat, reg.ProofKeyBinding, reg.Custody}
	vendorRows.RLock()
	row, ok := vendorRows.byFormat[reg.AttestationFormat]
	vendorRows.RUnlock()
	switch {
	case !ok:
		f.add(CheckTPMAttested, "vendor-format-unverified: %s needs %s", reg.AttestationFormat, vendorVerifier(reg.AttestationFormat))
	case reg.ProofKeyBinding != row.Binding || reg.Custody != row.Custody:
		f.add(CheckTPMAttested, "node-registration-shape %s/%s/%s: no B3 row credits this tuple", tuple...)
	default:
		for _, reason := range row.Check(reg, p) {
			f.add(CheckTPMAttested, "%s: %s", reg.AttestationFormat, reason)
		}
	}
	return true
}

// vendorVerifier names the verifier a vendor format needs.
func vendorVerifier(format string) string {
	m := vendorNameRe.FindStringSubmatch(format)
	switch {
	case m == nil:
		return "a verifier for a vendor format, and this one is malformed"
	case m[1] == "testifysec":
		return "the TestifySec enterprise verifier"
	default:
		return "the " + m[1] + " verifier"
	}
}
