package review_approved

pred := object.get(input, "attestation", input)

field(x, k, d) = v { is_object(x); v := object.get(x, k, d) } else = d

prs := object.get(pred, "prs", null)

commit := object.get(pred, "commit_sha", null)

readable {
	is_array(prs)
	is_string(commit)
	commit != ""
}

approved {
	pr := prs[_]
	rv := field(pr, "reviews", [])[_]
	field(rv, "state", "") == "APPROVED"
	id := field(rv, "commit_id", null)
	is_string(id)
	id == commit
}

deny[msg] {
	not readable
	msg := "unreadable evidence: github-review needs prs[] and commit_sha"
}

deny[msg] {
	readable
	not approved
	msg := sprintf("github-review: no APPROVED review on commit %v", [commit])
}
