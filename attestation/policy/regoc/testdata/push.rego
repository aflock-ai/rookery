package adobe.sekhmetws.push

# Input (cross-step): input.attestation = the push step's oci record (`docker push <image>:<tag>`);
# input.steps.build = the records of the build step.
# Rules: the image went to the approved repository, and it is the image that Maven built in the build step.
expected_repo := "registry.example.com/team/app"
image_id_check := true

registry := object.get(object.get(input, "attestation", {}), "registrydigests", [])

deny[msg] {
    count(registry) == 0
    msg := "the push step recorded no registry digest"
}

deny[msg] {
    rd := registry[_]
    ref := object.get(rd, "reference", "")
    not in_repo(ref)
    msg := sprintf("pushed to %v, expected repository %v", [ref, expected_repo])
}

in_repo(ref) { startswith(ref, concat("", [expected_repo, ":"])) }
in_repo(ref) { startswith(ref, concat("", [expected_repo, "@"])) }

# The docker-maven-plugin prints the image ID that the Docker daemon gave it: "Successfully built <12 hex>".
# With the containerd image store (Docker 29 default), the image ID is the digest that docker push sends to
# the registry. So the pushed digest must start with the ID that Maven printed. Another image under the same
# tag (a swap between the build and the push) has a different digest.
build_stdout := object.get(object.get(object.get(object.get(input, "steps", {}), "build", {}),
    "https://aflock.ai/attestations/command-run/v0.2", {}), "stdout", "")

maven_image_ids := {id |
    m := regex.find_all_string_submatch_n(`Successfully built ([0-9a-f]{12})`, build_stdout, -1)[_]
    id := m[1]
}

deny[msg] {
    image_id_check
    build_stdout == ""
    msg := "no passed build record to compare with (the build step failed its own checks; see its reasons)"
}

deny[msg] {
    image_id_check
    build_stdout != ""
    count(maven_image_ids) == 0
    msg := "the build record has no 'Successfully built <id>' line: Maven did not build an image"
}

deny[msg] {
    image_id_check
    count(maven_image_ids) > 0
    rd := registry[_]
    d := object.get(object.get(rd, "digest", {}), "sha256", "")
    not built_by_maven(d)
    msg := sprintf("TAMPER: the registry got sha256:%v for %v, but Maven built image %v: the image changed between the build and the push",
        [d, object.get(rd, "reference", "?"), maven_image_ids])
}

built_by_maven(d) {
    startswith(d, maven_image_ids[_])
}
