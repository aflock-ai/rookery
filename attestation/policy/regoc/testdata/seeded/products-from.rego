package products_from_build

pred := object.get(input, "attestation", input)

field(x, k, d) = v { is_object(x); v := object.get(x, k, d) } else = d

upstream := "build"

product_type := "https://aflock.ai/attestations/product/v0.3"

mine := object.get(pred, "leaves", null)

upstream_products[c] {
	col := input.steps[upstream].collections[_]
	c := field(field(col, "attestations", {}), product_type, null)
}

unreadable_upstream { c := upstream_products[_]; not is_array(field(c, "leaves", null)) }

valid_digest(d) {
	is_string(d)
	regex.match("^[0-9a-f]{64}$", d)
}

upstream_digests[d] {
	c := upstream_products[_]
	l := c.leaves[_]
	d := field(l, "fileDigest", null)
	valid_digest(d)
}

readable {
	is_array(mine)
	count(upstream_products) > 0
	not unreadable_upstream
}

deny[msg] {
	not readable
	msg := sprintf("unreadable evidence: products-from needs this step's inline product leaves and step %v's, through attestationsFrom", [upstream])
}

deny[msg] {
	readable
	count(mine) < 1
	msg := "products-from: this step shipped no products"
}

deny[msg] {
	readable
	l := mine[_]
	not valid_digest(field(l, "fileDigest", null))
	msg := sprintf("products-from: %v has no sha256 fileDigest, so nothing ties it to step %v", [field(l, "path", "an unnamed product"), upstream])
}

deny[msg] {
	readable
	l := mine[_]
	d := field(l, "fileDigest", null)
	valid_digest(d)
	not upstream_digests[d]
	msg := sprintf("products-from: %v is not, by digest, a product of step %v", [field(l, "path", "an unnamed product"), upstream])
}
