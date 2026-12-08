# How verification decides

Read this before you write a rule, and again when `Local verify` refuses
evidence you believe is good. It is the mental model, not a field list. The
exact fields, flags and rule text come from the binary: `cilock policy guide`
(topics `verify`, `rego`, `chain`), `cilock policy input`, `cilock attestors
schema <name>`. When this file and the CLI disagree, the CLI wins.

## A step passes when one collection passes

For each step, the verifier looks at collections that match all of these, and
the first mismatch hides the rest:

1. The collection name equals the step name, exactly. `--step build-linux`
   never matches a policy step `build`.
2. Every attestation type the step lists is in the collection, same name and
   same version.
3. A signed subject of the collection equals a digest the verifier was seeded
   with: the artifact, a `-s` digest, or, for a step another step names in
   `artifactsFrom`, a digest derived from that consumer's materials.
4. A functionary of the step signed it.
5. Then the time constraint, then every rule.

Every step and every external is judged, and one failure fails the policy.
But inside a step, any one passing collection satisfies it, and a rejected
sibling never counts. So a matrix recorded as three collections under one step
name stays green with one shard red. Give each cell its own step name and its
own functionaries. The same rule is why a step that failed and was then
re-recorded green passes: the red collection does not count against it.

## Reach: seeds, not relationships

Verification searches the digests it was given, plus producers proved through
`artifactsFrom` (a step whose materials match another step's products leads
the verifier to that producer). A commit hash, pipeline URL or parent commit
that an attestor records is a claim, and the verifier does not follow it. If
evidence is recorded under the commit, seed the commit. The same holds in
reverse: two steps that share no digest and no `artifactsFrom` edge never find
each other. When the diagnosis is "collections exist but none names your
subject", it is a seed problem, not a signature problem.

## Fail-closed list

Each of these rejects on purpose. None is a bug to route around.

- A step with no `attestations` rejects every collection. An empty
  `functionaries` list matches no signer.
- A policy past its `expires` fails even if every step passes. Put the renewal
  date somewhere a person will see it.
- An external attestation is required unless it says `"required": false`. An
  optional one that is found and rejected still fails the policy: optional
  means absence is tolerated.
- `commonname` set to the empty string rejects. Write `*` or the real name.
  An empty SAN list forbids that kind of SAN in the certificate.
- A functionary with both a key id and a `certConstraint` is refused, because
  the key match would silently skip the constraint.
- A policy with no steps and no externals is invalid. A policy of only
  externals is valid.
- `allowedUntracked` is enforced, but only on a step that has `artifactsFrom`.
  Elsewhere it is accepted and does nothing.
- A step marked `optional` is evidence an external may read; its absence never
  fails the policy. It is not a way to make a step skippable.

## Rules: what a rule can and cannot see

- A rule is a module with `deny` rules. A non-empty deny fails the step. A
  module with no `deny`, or a query that returns nothing, is an error.
- The input is the attestor's own predicate. Once a step lists
  `attestationsFrom` or `externalFrom`, every rule on it sees
  `{attestation, steps, external}` instead, and a module written for the plain
  shape stops matching. Read `pred := object.get(input, "attestation", input)`
  and one module works in both shapes. `cilock policy input` shows the real
  fields of a recorded envelope; do not decode envelopes by hand.
- An undefined read never denies. That is how a rule goes vacuous: it reads a
  path the evidence does not have, the deny never fires, and the step looks
  clean. The verifier now refuses an admit when a path a deny body read was
  missing, naming the path, but do not lean on that. Guard each read and deny
  when the guard fails (`not is_number(...)`), or default it with
  `object.get`.
- A comparison across types does not error. Rego orders null < booleans <
  numbers < strings < arrays < objects, so `critical > 0` is false when
  `critical` is null (the rule admits) and true when it is the string `"0"`.
  `exitcode == "1"` against a number never matches. Check `is_number` first.
- Exit status: read the command's top-level `exitcode`. A per-process entry
  omits `exitcode` when it is 0, so `!= 0` there cannot tell failure from
  absence. The seeded exit rule in the guide is the model to copy.
- Some attestors (test results, steampipe, scubagoggles, structured data) wrap
  their fields one level down, under `predicate`. Read them as
  `pred.predicate.<field>` after `pred := object.get(input, "attestation", input)`,
  so the read works in both input shapes. A flat read never matches.
- Timestamp-authority time is available to rules as `input.collection.tsaTime`
  and `input.steps.<step>.collections[].tsaTime` (Unix nanoseconds), and the
  signers that matched a functionary as `signers`. That time proves the
  signature existed by then; it does not say when the command ran. Anything
  else that looks like a time inside a predicate was written by the signer and
  proves nothing.
- `input.steps.<step>.collections[]` lists every passed collection of that
  step. The older `input.steps.<step>.<type>` form holds only the first, so a
  rule that must hold for every run cannot use it.
- Rule modules need distinct package names, and the file is RegoV0 unless it
  starts with `import rego.v1`. Network and clock builtins are removed.
- To find a wrong field path before recording anything, `cilock attestors
  schema <name>` prints a predicate's shape and `opa check -s` can type-check
  against it. `object.get(input, "attestation", input)` defeats that typing, so
  check the helper that reads the predicate on its own.

## Chaining, VSAs and external evidence

- `artifactsFrom: [A]` compares this step's materials with A's products, path
  by path. A differing digest is a mismatch, and no shared path at all is
  refused. `requiredArtifacts` names paths that must be among them. Record
  every chained step with a material manifest.
- `attestationsFrom: [A]` lets this step's rules read A's passed collections.
  It does not carry a signer check; pin who may sign A with A's functionaries.
- An attestor that exports (SBOM, structured data, SLSA, link) writes its own
  envelope, not part of the step's collection. Consume it as an external
  attestation, matched by predicate type and a subject digest.
- A verification summary (VSA) is data, not trust. The policy that consumes it
  checks the signer with its own roots and functionaries. A summary whose
  result is not `PASSED` is refused before any rule runs unless the external
  sets `admitFailedVerdicts`. To accept only one policy's summaries, name that
  policy's digest rather than writing an allow-list of URIs in a rule.
- `cilock verify` writes a VSA when it reaches a verdict, pass or fail. Without
  a signer the file is an unsigned statement, and a downstream external will
  not accept it. The result string is upper case.

## Time and freshness

`timestampConstraint` is checked against the earliest time the policy's
timestamp authorities verified for a signature that matched a functionary,
never against a clock written by the attestor. Evidence recorded offline has no
verified time and cannot satisfy it. `maxAge` bounds that timestamp, which
proves only that the signature existed by then. Someone holding an old
envelope can obtain a fresh token for it, and pinning the signer does not
change that. Read it as "signed no later than", never as "ran recently".
A rule cannot ask "was there a scan in the last 30 days" across runs; it sees
only the collections in this verify.

## Reading a refusal

| What the message says | What it means |
|---|---|
| no collections for the step | name or seed: nothing matched the step name and a seed |
| collections exist, none names your subject | seed: pass the digest the evidence is recorded under |
| signer rejected, constraint mismatch | trust: wrong identity or root, not wrong content |
| a rule's own message | content: the rule fired on this evidence |
| an error naming an input path | the rule read a field the evidence lacks |

Run `cilock verify -l debug` for each envelope's signature verdict. The exit
status is 0 or 1 only. Piping the output into `tail` or `grep` replaces it with
the pipe's status, so check cilock's own exit code.
