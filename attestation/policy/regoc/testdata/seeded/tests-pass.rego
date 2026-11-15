package tests_pass

pred := object.get(input, "attestation", input)

field(x, k, d) = v { is_object(x); v := object.get(x, k, d) } else = d

summary := field(field(pred, "predicate", {}), "summary", null)

# A count is a nonnegative integer: a negative failed or errors count is not
# "> 0", so it would read as a pass.
count_value(x) { is_number(x); x >= 0; floor(x) == x }

readable {
	is_object(summary)
	count_value(field(summary, "total", null))
	count_value(field(summary, "passed", null))
	count_value(field(summary, "failed", null))
	count_value(field(summary, "errors", 0))
	count_value(field(summary, "skipped", 0))
}

deny[msg] {
	not readable
	msg := "unreadable evidence: test-results needs predicate.summary with total, passed and failed (and any errors or skipped) as nonnegative integers"
}

deny[msg] {
	readable
	summary.total < 1
	msg := "test-results: the report recorded 0 tests; zero tests passing is not tests passing"
}

# A report whose every test was skipped ran nothing: it is not tests passing
# either.
deny[msg] {
	readable
	summary.total >= 1
	summary.passed < 1
	msg := sprintf("test-results: none of %v tests passed (%v skipped)", [summary.total, field(summary, "skipped", 0)])
}

deny[msg] {
	readable
	summary.failed > 0
	msg := sprintf("test-results: %v of %v tests failed", [summary.failed, summary.total])
}

deny[msg] {
	readable
	field(summary, "errors", 0) > 0
	msg := sprintf("test-results: %v tests errored", [field(summary, "errors", 0)])
}
