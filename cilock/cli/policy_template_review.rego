package pushgate.review

# The review goal's rule (cilock policy template --goal review). A signed code
# review of the pushed commit, or of an earlier commit of the same change whose
# own diff Pushgate measured unchanged (diffIdentity): the Pushgate contract
# "Review across a merge of main (diff identity)". The engine hands this module
# the bare predicate as input.attestation, the verified signers as
# input.signers, the push's verified pushers as input.stepSigners
# ["push-metadata"], the merge base as input.mergeBase.commit and, for a
# carried review, input.diffIdentity. Nothing a predicate says about who signed
# it, or about a diff identity, is read.

pred := object.get(input, "attestation", {})

signers := object.get(input, "signers", [])

signer_ids := {id | s := signers[_]; id := object.get(s, "uris", [])[_]} | {id | s := signers[_]; id := object.get(s, "emails", [])[_]}

push_signer_ids := {id | s := input.stepSigners["push-metadata"][_]; id := object.get(s, "uris", [])[_]} | {id | s := input.stepSigners["push-metadata"][_]; id := object.get(s, "emails", [])[_]}

section_of(obj, name) := v {
	v := object.get(obj, name, {})
	is_object(v)
} else := {}

# ---- the review itself ----

deny[msg] {
	object.get(pred, "verdict", "") != "APPROVED"
	msg := sprintf("the review's verdict is %v, not APPROVED", [object.get(pred, "verdict", "missing")])
}

# The severities a reviewer reports when it approves; anything else, a
# critical finding or a severity missing or unread, is refused.
approvable_severities := {"clean", "nit", "suggestion"}

deny[msg] {
	not approvable_severities[object.get(pred, "severity", "")]
	msg := sprintf("the review's severity is %v, not clean, nit or suggestion", [object.get(pred, "severity", "missing")])
}

deny[msg] {
	object.get(pred, "scope", "") != "full"
	msg := sprintf("the review's scope is %v, not full: a partial or delta review does not cover the change", [object.get(pred, "scope", "missing")])
}

deny[msg] {
	object.get(pred, "approval", null) != null
	msg := "a person's approval is not this rule's review; add a person's branch to the policy to admit one"
}

merge_base := object.get(section_of(input, "mergeBase"), "commit", null)

deny[msg] {
	not is_string(merge_base)
	msg := "the engine gave no merge base for this commit; this rule needs mergeBase"
}

deny[msg] {
	is_string(merge_base)
	object.get(pred, "base", null) != merge_base
	msg := sprintf("the review's base %v is not the merge base %v: request the review over the merge base", [object.get(pred, "base", "missing"), merge_base])
}

# The reviewer pushed nothing it reviewed: not the pushed head.
deny[msg] {
	count(push_signer_ids) == 0
	msg := "no verified pusher of this commit (push-metadata), so reviewer independence cannot be read"
}

deny[msg] {
	some id
	signer_ids[id]
	push_signer_ids[id]
	msg := sprintf("the review was signed by %v, who pushed this commit", [id])
}

# ---- a review carried across a merge of main ----
#
# Pushgate leaves generated paths out of the diff identity. This policy holds no
# proof that a generated file is its generator's output, so a review is carried
# only when every generated path the pushed commit's identity left out is one
# the reviewed commit's identity left out too, holding the same blob: no
# generated file changed after the review. Anything else asks for a review of
# the pushed commit.

diff_identity := section_of(input, "diffIdentity")

identity_bound := section_of(diff_identity, "bound")

identity_head := section_of(diff_identity, "head")

carried {
	is_string(object.get(identity_bound, "commit", null))
}

pdi1(v) {
	is_string(v)
	regex.match("^pdi/1:[0-9a-f]{64}$", v)
}

same_diff {
	pdi1(object.get(identity_head, "identity", null))
	object.get(identity_bound, "identity", null) == object.get(identity_head, "identity", null)
}

deny[msg] {
	carried
	not same_diff
	msg := sprintf("the review is of %v, whose diff identity is not the pushed commit's: the change's own diff moved, so request a review of the pushed commit", [object.get(identity_bound, "commit", "missing")])
}

deny[msg] {
	carried
	object.get(pred, "head", null) != object.get(identity_bound, "commit", null)
	msg := "the review's head is not the commit it is bound to"
}

# A review that left files out (code-review `excluded`) is refused for any
# commit: this policy has no evidence that what the reviewer skipped is the
# output its generator writes. A repository that proves regeneration adds a rule
# that reads that proof.
deny[msg] {
	object.get(pred, "excluded", []) != []
	msg := "the review left files out (excluded), and this policy holds no proof that they were regenerated"
}

carried_repository := object.get(diff_identity, "repository", null)

repository_matches {
	is_string(carried_repository)
	count(split(carried_repository, "/")) == 3
	not startswith(carried_repository, "github.com/")
	pred.repository == carried_repository
}

repository_matches {
	is_string(carried_repository)
	count(split(carried_repository, "/")) == 3
	is_string(object.get(pred, "repository", null))
	count(split(pred.repository, "/")) == 2
	concat("/", ["github.com", pred.repository]) == carried_repository
}

# Whenever the platform names the pushed repository, the review must name it,
# exact or carried: a fork can hold the same commit.
deny[msg] {
	carried
	not repository_matches
	msg := sprintf("the review names repository %v, not the pushed repository %v", [object.get(pred, "repository", "missing"), carried_repository])
}

deny[msg] {
	not carried
	is_string(carried_repository)
	not repository_matches
	msg := sprintf("the review names repository %v, not the pushed repository %v", [object.get(pred, "repository", "missing"), carried_repository])
}

# The review's commit subject names only a commit, which a fork can hold too,
# so every review is held to the repository the platform names for the push.
# Without that name (a verifier that is not Pushgate) no review is admitted.
deny[msg] {
	not is_string(carried_repository)
	msg := "the platform did not name the pushed repository, so the review cannot be held to it"
}

bound_pushers := {p | p := object.get(identity_bound, "pushers", [])[_]; is_string(p); trim_space(p) != ""}

nonblank_string(p) {
	is_string(p)
	trim_space(p) != ""
}

deny[msg] {
	carried
	not is_array(object.get(identity_bound, "pushers", null))
	msg := "the reviewed commit's pushers are not a list"
}

deny[msg] {
	carried
	p := object.get(identity_bound, "pushers", [])[_]
	not nonblank_string(p)
	msg := "the reviewed commit's pushers are not all verified identities"
}

deny[msg] {
	carried
	count(bound_pushers) == 0
	msg := "the platform named no verified pusher of the reviewed commit"
}

deny[msg] {
	carried
	some id
	signer_ids[id]
	bound_pushers[id]
	msg := sprintf("the review was signed by %v, who pushed the reviewed commit", [id])
}

excluded_triples(fact) := {[p, m, b] | e := object.get(fact, "excluded", [])[_]; p := object.get(e, "path", null); m := object.get(e, "mode", null); b := object.get(e, "blob", null)}

# Both directions: a generated path the pushed commit left out that the
# reviewed commit did not (or held at another mode or blob), and one the
# reviewed commit left out that the pushed commit no longer does (the merge
# took the target branch's version, which can differ in mode or content from
# what was reviewed). The two sets must be equal for the review to carry.
generated_changed_since_review[path] {
	[path, mode, blob] := excluded_triples(identity_head)[_]
	not excluded_triples(identity_bound)[[path, mode, blob]]
}

generated_changed_since_review[path] {
	[path, mode, blob] := excluded_triples(identity_bound)[_]
	not excluded_triples(identity_head)[[path, mode, blob]]
}

deny[msg] {
	carried
	some path
	generated_changed_since_review[path]
	msg := sprintf("generated path %v changed after the reviewed commit, and this policy holds no proof it was regenerated: request a review of the pushed commit", [path])
}

deny[msg] {
	carried
	not is_array(object.get(identity_head, "excluded", null))
	msg := "the platform did not say which generated paths the pushed commit's identity left out"
}

deny[msg] {
	carried
	not is_array(object.get(identity_bound, "excluded", null))
	msg := "the platform did not say which generated paths the reviewed commit's identity left out"
}
