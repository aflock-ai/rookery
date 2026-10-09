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

package detection

import "testing"

// A Terraform module is tested with `terraform test` and checked with
// `terraform validate`, either in place or from the repository root through
// the global -chdir=<dir> option, which Terraform accepts only with `=` and
// only before the subcommand.
func TestTerraformCommandsAreDetected(t *testing.T) {
	cases := []struct {
		argv []string
		want string
	}{
		{[]string{"terraform", "test"}, "terraform-test"},
		{[]string{"terraform", "test", "-no-color", "-junit-xml=junit.xml"}, "terraform-test"},
		{[]string{"/usr/local/bin/terraform", "test"}, "terraform-test"},
		{[]string{"terraform", "-chdir=modules/net", "test", "-junit-xml=junit.xml"}, "terraform-test"},
		{[]string{"/opt/tf/terraform", "-chdir=infra", "test"}, "terraform-test"},
		{[]string{"terraform", "validate"}, "terraform-validate"},
		{[]string{"terraform", "validate", "-no-color"}, "terraform-validate"},
		{[]string{"terraform", "-chdir=modules/net", "validate", "-json"}, "terraform-validate"},
	}
	for _, c := range cases {
		if got := firedDetectors(t, c.argv); !contains(got, c.want) {
			t.Errorf("%q: want %s to fire, fired %v", c.argv, c.want, got)
		}
	}
}

// The subcommand must be the token Terraform runs: a -chdir directory named
// like a subcommand, a longer subcommand, another subcommand, or a terraform
// that is only an argument to something else is not a match.
func TestTerraformCommandsDoNotOverMatch(t *testing.T) {
	cases := []struct {
		argv   []string
		refuse string
	}{
		{[]string{"terraform", "plan"}, "terraform-test"},
		{[]string{"terraform", "plan"}, "terraform-validate"},
		{[]string{"terraform", "testx"}, "terraform-test"},
		{[]string{"terraform", "validatex"}, "terraform-validate"},
		{[]string{"terraform", "-chdir=test", "plan"}, "terraform-test"},
		{[]string{"terraform", "-chdir=validate", "apply"}, "terraform-validate"},
		{[]string{"terraform", "-chdir", "test", "plan"}, "terraform-test"},
		{[]string{"echo", "terraform", "test"}, "terraform-test"},
		{[]string{"echo", "terraform", "-chdir=x", "validate"}, "terraform-validate"},
		{[]string{"terraform-docs", "test"}, "terraform-test"},
		{[]string{"terraform", "validate"}, "terraform-test"},
		{[]string{"terraform", "test"}, "terraform-validate"},
	}
	for _, c := range cases {
		if got := firedDetectors(t, c.argv); contains(got, c.refuse) {
			t.Errorf("%q: %s must not fire, fired %v", c.argv, c.refuse, got)
		}
	}
}
