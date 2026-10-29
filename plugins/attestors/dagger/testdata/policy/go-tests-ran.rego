package dagger_go_tests

import rego.v1

# The Go test check must appear, pass, and select at least one test. A run
# that executed the tests must report at least one passing test and no
# failing one. A cache hit reports no tests (the runner did not run), so it
# is admitted on Dagger's cache claim; drop the `c.cached` branch to require
# that the tests ran in this very run.

go_test_check := "go/packages/tests/test"

checks := object.get(input, "checks", [])

go_checks := [c | some c in checks; c.check == go_test_check]

deny contains msg if {
	count(checks) == 0
	msg := "dagger ran zero checks"
}

# An incomplete capture can drop a failing check, so it proves nothing.
deny contains msg if {
	object.get(input, ["receiver", "truncated"], true) != false
	msg := "the dagger trace was truncated or the receiver record is missing"
}

deny contains msg if {
	count(object.get(input, ["receiver", "rejected"], [])) > 0
	msg := sprintf("the receiver refused part of the dagger trace: %v", [input.receiver.rejected])
}

deny contains msg if {
	count(go_checks) == 0
	msg := sprintf("no %s check in the dagger run (are the tests filtered out in dagger.toml?)", [go_test_check])
}

deny contains msg if {
	some c in go_checks
	not c.passed
	msg := sprintf("check failed: %s", [c.name])
}

deny contains msg if {
	some c in go_checks
	count(object.get(c, ["params", "go-test"], [])) == 0
	msg := sprintf("check selected no tests: %s", [c.name])
}

deny contains msg if {
	some c in go_checks
	not c.cached
	count([t | some t in c.tests; object.get(t, "result", "") == "pass"]) == 0
	msg := sprintf("check ran but reported no passing test: %s", [c.name])
}

deny contains msg if {
	some c in go_checks
	some t in c.tests
	result := object.get(t, "result", "")
	result != "pass"
	result != "skip"
	msg := sprintf("test %s %s: %s", [object.get(t, "suite", ""), object.get(t, "name", ""), result])
}
