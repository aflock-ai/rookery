# aa01-event-stream: the new maintainer nobody checked

Episode 1 of Attack Anatomy. In September 2018 a new maintainer, handed publish rights to the
npm package **event-stream**, released a version that added one dependency, and that dependency
carried a payload aimed at one bitcoin wallet. This example re-enacts that release with inert
stand-ins and shows a cilock policy refusing the release that no second person looked at.

Read [`../README.md`](../README.md) first for the conventions shared by every example, in
particular **Keys in these examples**: the signing keys here are throwaway local key pairs, not
what a real pipeline would use.

## What happened

Dates follow the sources; where they disagree, the example says so. Source keys: [I] is the issue
thread, [N] npm's write-up, [C] the CNCF catalog entry, [M] the nodemon issue, [P] an academic
analysis built from the commit history.

1. **Before September 2018.** The original maintainer gives publish rights for event-stream to a
   stranger who emailed asking to maintain it. In his words: "he emailed me and said he wanted to
   maintain the module, so I gave it to him". He also said he no longer used the package.
   Source: https://github.com/dominictarr/event-stream/issues/116 (comment of 2018-11-22)
2. **2018-09-09.** The new maintainer publishes event-stream 3.3.6, which adds `flatmap-stream` as
   a direct dependency with the range `^0.1.0`. The CNCF entry dates this 2018-09-04; npm and the
   analysis say 09-09, which this example follows.
   Sources: https://blog.npmjs.org/post/180565383195/details-about-the-event-stream-incident ,
   https://es-incident.github.io/paper.html ,
   https://github.com/cncf/tag-security/blob/main/community/catalog/compromises/2018/event_stream.md
3. **`flatmap-stream` 0.1.1 carries the payload in its minified file only.** The readable source
   was clean, and npm did not require published code to match the repository. The academic
   analysis dates 0.1.1 to 2018-10-05; that date is single-source and unchecked against the
   registry, so treat it as approximate.
   Sources: https://github.com/dominictarr/event-stream/issues/116 ,
   https://github.com/cncf/tag-security/blob/main/community/catalog/compromises/2018/event_stream.md ,
   https://es-incident.github.io/paper.html
4. **The payload wakes in one target's build.** It decrypted only inside the build of one bitcoin
   wallet, using that app's package description as the key, and went after wallets holding at
   least 100 BTC or 1000 BCH.
   Sources: https://blog.npmjs.org/post/180565383195/details-about-the-event-stream-incident ,
   https://github.com/dominictarr/event-stream/issues/116
5. **2018-11-20.** A developer who traced a deprecation warning that nodemon printed on Node 11
   (reported 2018-10-29) finds `flatmap-stream/index.min.js` and writes "it's some kind of
   injection attack". Nothing automatic flagged it; the signals existed (new owner, new
   dependency, a tarball that did not match its source) but only help if a consumer enforces them.
   Sources: https://github.com/dominictarr/event-stream/issues/116 ,
   https://github.com/remy/nodemon/issues/1442
6. **2018-11-26 and 2018-11-27.** npm removes `flatmap-stream` and event-stream 3.3.6, then
   publishes its write-up.
   Source: https://blog.npmjs.org/post/180565383195/details-about-the-event-stream-incident

This example claims no loss figure (none is verified) and says nothing about who the new
maintainer was.

## What this example re-enacts

Only the release seam, step 2 and the dependency it added. It does not re-enact the handoff, the
encrypted payload, the targeting or the discovery.

| Real world | In this example |
| ---------- | --------------- |
| event-stream 3.3.5, the last release before the handoff | `event-stream-standin@3.3.5`, published by the maintainer under `cilock run` and reviewed by a second person, who signs a review record for that exact tarball |
| event-stream 3.3.6, published by the new maintainer, adding `flatmap-stream` | `event-stream-standin@3.3.6`, published by the new maintainer under `cilock run` with the same publish credential, adding `flatmap-stream-standin`; no one reviews it |
| `flatmap-stream` 0.1.1, payload in the minified file | `flatmap-stream-standin@0.1.1` whose `index.min.sh` writes one text file, `MARKER.txt` |
| a consumer deciding whether to build with the release | `cilock verify` of the tarball against a signed policy |

## Simulated versus real

**Real:** the cilock binary, the attestation envelopes and their ed25519 signatures, the signed
policy, the verification and its exit codes. All of it is in `expected/` from an actual run.

**Simulated, and inert:**

- The packages. `event-stream-standin` and `flatmap-stream-standin` are a `package.json` and a
  one-line `index.js` each (`src/`). They are not event-stream and not the malicious package.
- The payload. The "minified file" writes `MARKER.txt` and nothing else: no network, no process,
  no persistence. The real payload was targeted at one wallet; this stand-in runs for any build
  that lists the dependency.
- The npm registry. There is no registry, no `npm install` and no network. `install.sh` is a
  short stand-in for an app build: it unpacks the tarball and loads the dependency's minified file
  if the release lists it.
- The handoff. The new maintainer holds the same publish key the old one used. That models "has
  publish rights"; it says nothing about how rights were granted.
- The review. `review.sh` lists the dependencies a tarball declares and copies the tarball to
  `approved/`. The reviewer's decision is the signed `cilock run` around it.
- The keys. See [Keys in these examples](../README.md#keys-in-these-examples).

Nothing is fetched. Both tarballs are built from the files under `src/`.

## The rule and why it blocks

The episode's rule: **a new dependency or new publisher needs a second reviewer.**

**The rule as built is broader:** *every release needs a signed review of that exact tarball from
a second person, and that person is not the publisher.* cilock does not know what is "new". It
checks whether a review exists, signed by the right key, for these bytes. See "Difference from the
episode's rule" below.

The policy (`policy.template.json`, rendered to `expected/policy.json` with the two public keys
filled in) has two steps, one rule:

```json
{
  "expires": "2099-01-01T00:00:00Z",
  "publickeys": { "<maintainer keyid>": { "...": "..." }, "<reviewer keyid>": { "...": "..." } },
  "steps": {
    "publish": {
      "name": "publish",
      "functionaries": [{ "type": "publickey", "publickeyid": "<maintainer keyid>" }],
      "attestations": [
        { "type": "https://aflock.ai/attestations/command-run/v0.2" },
        { "type": "https://aflock.ai/attestations/product/v0.3" }
      ]
    },
    "review": {
      "name": "review",
      "functionaries": [{ "type": "publickey", "publickeyid": "<reviewer keyid>" }],
      "attestations": [{ "type": "https://aflock.ai/attestations/command-run/v0.2" }]
    }
  }
}
```

- `cilock verify` takes the tarball, computes its sha256, and requires **every step** in the policy
  to be satisfied by a collection bound to that digest and signed by that step's functionary. The
  verdict is an AND; the captured run prints one "bound to step" line per step that passed.
- The `review` step's only functionary is the reviewer key. The publisher cannot sign it.
- The reviewer's record names the tarball because `review.sh` copies it to `approved/`, so the
  digest is a product of the review run.

`3.3.5` has both records, so it passes. `3.3.6` has a publish record from the maintainer key, which
passes that step, and no review record, so the `review` step finds nothing that names its digest
and the release is refused. The hypothetical variant shows the second key matters: if the new
maintainer reviews their own release with the publish key, the `review` step has no valid
signature from its functionary.

### Difference from the episode's rule

- **Not conditional.** The episode's rule fires on a new dependency or a new publisher. This policy
  requires a review for every release. cilock can make a step conditional through `appliesTo`, which requires the step only when the
  change touches a named class from a class map (policy v0.3). Detecting "this release adds a
  dependency" would need a rule that compares this release's dependency list with the last
  reviewed one. This example does not build either.
- **Not a countersignature.** cilock has a `threshold` field for "N distinct functionaries must
  each sign the same envelope", which is the literal reading of "second reviewer". Signing one
  envelope twice uses `cilock run --countersign` with two signer providers (the countersign guide
  names a platform certificate or a key-management key beside a file key), and `-k` takes a single
  file key, so two local keys cannot countersign here. A two-step policy expresses the same
  thing with a separate review record, and that is what runs here.
- **"New publisher" is not detected.** The block in the captured run comes entirely from the missing
  review. The new maintainer passes the `publish` step, which is the point.

## Commands

From this directory, on any machine with Docker:

```bash
./docker.sh run       # build cilock from this tree, run run.sh in a clean Linux container
./docker.sh check     # rerun and diff verdicts and exit codes against expected/
```

Or directly, with `cilock`, `openssl` and GNU `tar` installed:

```bash
./run.sh              # evidence in ./out
./check.sh
```

The commands that matter, as `run.sh` runs them (keys are in a temp directory):

```bash
# 3.3.5: published under cilock with the maintainer key, then reviewed under cilock with the reviewer key
cilock run --step publish -k maintainer.key --workload manual --offline -a command-run \
  -o legit-publish.att.json -- sh pack.sh src/legit dist/event-stream-standin-3.3.5.tgz
cilock run --step review -k reviewer.key --workload manual --offline -a command-run \
  -o legit-review.att.json -- sh review.sh event-stream-standin-3.3.5.tgz

# 3.3.6: published under cilock with the same maintainer key; no review exists
cilock run --step publish -k maintainer.key --workload manual --offline -a command-run \
  -o attack-publish.att.json -- sh pack.sh src/attack dist/event-stream-standin-3.3.6.tgz

# the gate, once per release, with the same signed policy and the same evidence store
cilock verify event-stream-standin-3.3.5.tgz -p policy.signed.json -k policy-owner.pub \
  -a legit-review.att.json -a legit-publish.att.json -a attack-publish.att.json --offline
cilock verify event-stream-standin-3.3.6.tgz -p policy.signed.json -k policy-owner.pub \
  -a legit-review.att.json -a legit-publish.att.json -a attack-publish.att.json --offline
```

## Captured output

From `expected/run.log`, verbatim, with digests shortened (`…`) and long lines cut (` …`). Full
stderr of each verify is in `expected/<case>/verify.stderr`. Key ids are replaced by `<keyid>` in
`run.log` because they change on every run.

```
== 5. cilock verify against the policy (same evidence store for every release)
verify legit: exit code 0
    verified: sha256:81eb2e7e…4d7ec15f bound to step "publish" as a product/material leaf "dist/event-stream-standin-3.3.5.tgz" (Merkle inclusion, root-verified)
    verified: sha256:81eb2e7e…4d7ec15f bound to step "review" as a product/material leaf "approved/event-stream-standin-3.3.5.tgz" (Merkle inclusion, root-verified)
verify attack: exit code 1
    denied: 1 step
      step review:
        - supplied artifact digest(s) [sha256:5ca5bc1f…fe3e6b49, sha256:703cbdca…671e28f8] not present in any subject of step "review" collection. Subjects observed: [https://aflock.ai/attestations/material/v0.3/tree:materials (sha2 …
        - failed to verify artifacts for step review: no passed collections present
-- hypothetical variant 4b (store also holds the self-review)
verify attack-self-reviewed: exit code 1
    denied: 1 step
      step review:
        - no verifiers matched the allowed functionaries for step review: failed to validate functionary of KeyID <keyid> in step review: verifier with ID <keyid> is not a public key verifier or a x509 verifier
        - failed to verify artifacts for step review: no passed collections present
== 6. build gate: use only what verified
install: event-stream-standin-3.3.5.tgz adds no new dependency
marker file after legit: absent
install: event-stream-standin-3.3.6.tgz BLOCKED, not unpacked
marker file after attack: absent
-- control: the same attack release installed with no gate
install: event-stream-standin-3.3.6.tgz depends on flatmap-stream-standin; loading its minified file
marker file after ungated install: PRESENT (INERT MARKER (aa01-event-stream): a real payload would have run in the app build here. Nothing else ran.)
RESULT: reviewed release passed, unreviewed release blocked
```

Reading it:

- **3.3.5 passes, exit code 0.** The tarball's digest is bound to a `publish` record from the
  maintainer key and a `review` record from the reviewer key.
- **3.3.6 is refused, exit code 1.** The denial is in step `review`: the digest is "not present in
  any subject" of any collection for that step. The step `publish` is not listed because it
  passed: the new maintainer's publish record is valid. Everything an identity check could ask is
  satisfied; what is missing is a second person.
- **Variant (not what happened).** If the new maintainer reviews their own release with the
  publish key, the denial changes to "no verifiers matched the allowed functionaries for step
  review". cilock's wording there is odd ("is not a public key verifier or a x509 verifier"); it is
  what cilock prints when a signature's key is not the functionary's.
- **The control** shows what the gate protects: with no gate the dependency's minified file loads
  and the marker appears. With the gate, the release is never unpacked.

## What the rule does not catch

The episode's own verdict, in `facts.md`, is **partial**. The same limits hold here.

- **A trusted owner who turns hostile.** The new maintainer was a real, invited owner, so every
  identity check passes: the `publish` step passed in the captured run. A second reviewer helps
  only if that person looks at the right thing and says no. This example's reviewer is one more
  key; a reviewer who signs without reading passes the rule.
- **The review looks at the release, not at the dependency.** The reviewer sees that
  `flatmap-stream-standin` is a new line in the dependency list. In the real attack the payload
  sat in `flatmap-stream` 0.1.1's minified file, which arrived through a caret range, and a check
  on event-stream's own repository diff misses a change inside that package. Catching it needs
  the published package compared with its source repository, which is a different check and not
  part of this example.
- **Code that wakes in one build.** The real payload ran only inside one wallet's build and hid
  from broad scanning. The stand-in does not model that.
- **The rule is broader than the episode's.** It would also demand a review for a release that adds
  nothing. That cost is real, and the example does not narrow it.
- **A key is not a person.** Here the reviewer is a local key. Nothing proves the signer is a
  second human, or a different one from the publisher beyond holding a different key.
- **It only protects consumers who enforce it.** Evidence exists, and a consumer that does not
  verify still installs 3.3.6. Nothing in this example stops a publish; it makes the consumer
  refuse one.

## Files

```
README.md                  this file
run.sh                     the re-enactment (offline, deterministic)
check.sh                   rerun and diff against expected/; also replays the committed evidence
docker.sh                  build cilock from this tree; run in a clean Linux container
Dockerfile                 Debian slim plus openssl
policy.template.json       the policy; run.sh fills in the two throwaway public keys
pack.sh                    reproducible tarball packer (stand-in for npm pack)
review.sh                  what the second reviewer runs: list dependencies, copy the tarball to approved/
install.sh                 stand-in for an app build; loads the dependency's minified file if listed
src/legit  src/attack      the two stand-in event-stream releases
src/dropper                the inert dependency; its minified file writes MARKER.txt
expected/
  run.log                  the transcript run.sh prints
  policy.json              the policy as rendered
  policy.signed.json       the policy, signed by the policy-owner key
  maintainer.pub  reviewer.pub  policy-owner.pub   public halves, so expected/ can be verified offline
  legit/                   tarball, attestation.json (publish), review-attestation.json, verify.*
  attack/                  tarball, attestation.json (publish by the new maintainer), verify.*
  attack-self-reviewed/    the hypothetical variant: the self-review attestation and its verify output
```

Private keys are never written to `expected/` or anywhere in this directory.

## Captured how

`expected/` was captured by `./docker.sh refresh`: a Linux container (Debian 12 slim, GNU tar 1.34,
no network at run time) with `cilock` built from this repository's source (commit `a57a27ee277`, go1.27.3, linux/arm64). `check.sh`
passes on that capture: the regenerated `run.log` and exit codes equal `expected/`, and replaying
the committed attestations against the committed signed policy gives exit code 0 for the reviewed
release and non-zero for both attack cases.

The keys are throwaway local key pairs. See
[Keys in these examples](../README.md#keys-in-these-examples) for what a real pipeline would use.
