package product_recorded

pred := object.get(input, "attestation", input)

field(x, k, d) = v { is_object(x); v := object.get(x, k, d) } else = d

readable {
	is_number(field(pred, "treeSize", null))
	is_string(field(pred, "merkleRoot", null))
}

deny[msg] {
	not readable
	msg := "unreadable evidence: product needs a numeric treeSize and a merkleRoot"
}

deny[msg] {
	readable
	pred.treeSize < 1
	msg := "product: the step recorded no products; write the outputs under the working directory so they are recorded by digest"
}
