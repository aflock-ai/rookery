package aa03.reviewed_source

# The tree hash of the commit that passed review. run.sh fills it in before the policy is signed.
reviewed_tree := "16d8ec1953b279a91bd1003419924486c323eec8"

# The build must have run on exactly the reviewed commit's tree.
deny[msg] {
	input.treehash != reviewed_tree
	msg := sprintf("build tree %s is not the reviewed tree %s", [input.treehash, reviewed_tree])
}

# And on a clean checkout: nothing modified, added or left over on the build host.
deny[msg] {
	some file
	input.status[file]
	msg := sprintf("the build checkout differs from the reviewed commit: %s", [file])
}

# Fail closed: a source record with no tree hash proves nothing.
deny[msg] {
	not input.treehash
	msg := "the source record has no tree hash"
}
