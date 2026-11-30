# aa05-shadowhammer: a valid signature on the wrong file

Episode 5 of Attack Anatomy. Between June and November 2018 a patched copy of **ASUS Live
Update**, the updater pre-installed on most ASUS computers, was served from ASUS's own update
servers with a valid ASUS signature. This example re-enacts a patched, validly signed update with
inert stand-ins, shows that a generic signature check passes it, and shows a cilock policy
refusing it for having no build provenance and the wrong signer.

Read [`../README.md`](../README.md) first for the conventions shared by every example, in
particular **Keys in these examples**: the signing keys here are throwaway local key pairs, not
what a real pipeline would use.

## What happened

Source keys: S1 and S2 are Kaspersky's two Securelist reports (read through archive copies), S3 is
a Motherboard (Vice) story of 2019-03-25.

1. **June to November 2018.** A trojanized ASUS Live Update setup file, signed with real ASUS
   certificates and hosted on ASUS's own servers, is pushed to ASUS PCs. Users on Reddit asked
   about a strange ASUS "critical update" in June and September 2018.
   Sources: https://securelist.com/operation-shadowhammer/89992/ ,
   https://securelist.com/operation-shadowhammer-a-high-profile-supply-chain-attack/90380/
2. **How the file was made.** The attackers took an old, legitimately signed ASUS updater binary
   dated March 2015 and patched malicious code into it, then re-signed it with a real ASUS
   code-signing certificate. Two certificates were used (the first expired in 2018 and a second
   took over), both from the same code-signing CA. How they got the signing capability is not
   established: Kaspersky says "We do not have definitive answers". A Kaspersky researcher
   inferred to Motherboard that they had access to the signing step but not the build server,
   because the same old binary was reused. That is an inference.
   Sources: https://securelist.com/operation-shadowhammer-a-high-profile-supply-chain-attack/90380/ ,
   https://www.vice.com/en/article/pan9wn/hackers-hijacked-asus-software-updates-to-install-backdoors-on-thousands-of-computers
3. **The signature was not the tell.** Kaspersky: "the digital signature was intact: valid and
   verifiable". It did note that legitimate ASUS binaries in that period used an EV code-signing
   certificate, while all the backdoored files used two non-EV certificates. The same two
   certificates had signed at least 3,000 legitimate ASUS files.
   Source: https://securelist.com/operation-shadowhammer-a-high-profile-supply-chain-attack/90380/
4. **What the code did.** It ran silently on every machine, hashed each network adapter's MAC
   address and compared it with a hard-coded table of more than 600 addresses. No match: it wrote
   a file and stayed quiet. A match: it downloaded a second-stage payload.
   Source: https://securelist.com/operation-shadowhammer-a-high-profile-supply-chain-attack/90380/
5. **2019-01-29 to 2019-03-25.** Kaspersky finds a signed updater on a customer machine on the
   29th, meets ASUS on the 31st, and goes public on 2019-03-25. Kaspersky says over 57,000 of its
   users downloaded the backdoored version and estimates the real scale was "possibly over a
   million"; Motherboard reports researchers estimating half a million Windows machines. The
   sources disagree on the total, so this example uses no single figure.
   Sources: https://securelist.com/operation-shadowhammer/89992/ ,
   https://www.vice.com/en/article/pan9wn/hackers-hijacked-asus-software-updates-to-install-backdoors-on-thousands-of-computers

The 600-plus figure is the size of the address list, not a count of compromised people. This
example does not attribute the attack, does not say the build server was breached, and does not
say how the keys were taken.

## What this example re-enacts

Only the update seam, steps 2 and 3: an old binary patched and signed by hand. It does not
re-enact the update server, the targeting or the second stage.

| Real world | In this example |
| ---------- | --------------- |
| a genuine Live Update build in 2018 | `liveupdate-standin.bin`, "built" under `cilock run` with the **build key**, then signed under `cilock run` with the **ev-signer key** |
| the stricter (EV) certificate | the `ev-signer` key: the one signer the policy pins |
| the other genuine certificate the attackers used | the `other-signer` key: a real vendor signer, but not the pinned one |
| the old 2015 binary, patched | `src/old-2015`, with `src/patch/patch.txt` appended by `patch.sh`: no build ran |
| the signature check the real update passed | `openssl pkeyutl -verify` of the detached signature against either vendor key |
| a consumer deciding whether to install | `cilock verify` of the update against a signed policy |

## Simulated versus real

**Real:** the cilock binary, the attestation envelopes and their ed25519 signatures, the signed
policy, the verification and its exit codes. All of it is in `expected/` from an actual run.

**Simulated, and inert:**

- The update. "The updater" is a one-line text file. "Building" it copies the text; "patching" it
  appends one marker line (`patch.sh`). Nothing is compiled or run, and nothing checks a MAC address.
- The signature. A real update carried an Authenticode signature from an X.509 certificate. Here a
  detached ed25519 signature is made by `sign.sh` and checked with `openssl`. cilock does not look
  at it: the policy reads the cilock **record of the signing step**, which is signed with the same
  key.
- **The certificates.** The policy pins a signer key, not a certificate, and it does not look at
  certificate type. See "Difference from the episode's rule" below for why.
- The keys. See [Keys in these examples](../README.md#keys-in-these-examples).

Nothing is fetched.

## The rule and why it blocks

The episode's rule: **update must carry the expected certificate AND build provenance.**

**The rule as built:** *an update must be bound to a build record signed by the build workflow's
key AND to a signing record signed by the one pinned signer key.*

The policy (`policy.template.json`, rendered to `expected/policy.json`) has two steps, one rule:

```json
{
  "expires": "2099-01-01T00:00:00Z",
  "publickeys": { "<build keyid>": { "...": "..." }, "<ev-signer keyid>": { "...": "..." } },
  "steps": {
    "build": {
      "name": "build",
      "functionaries": [{ "type": "publickey", "publickeyid": "<build keyid>" }],
      "attestations": [
        { "type": "https://aflock.ai/attestations/command-run/v0.2" },
        { "type": "https://aflock.ai/attestations/product/v0.3" }
      ]
    },
    "sign": {
      "name": "sign",
      "functionaries": [{ "type": "publickey", "publickeyid": "<ev-signer keyid>" }],
      "attestations": [
        { "type": "https://aflock.ai/attestations/command-run/v0.2" },
        { "type": "https://aflock.ai/attestations/product/v0.3" }
      ]
    }
  }
}
```

- `build` is **build provenance**: a collection signed by the build workflow key whose products
  include this file's digest.
- `sign` is the **pinned signer**: a collection signed by the `ev-signer` key and bound to the same
  digest. The vendor's other genuine key does not satisfy it, even though a generic "signed by the
  vendor" rule would accept both.
- Both steps must pass; the verdict is an AND. The legitimate update has both. The patched update
  has neither: it was never built, so no build record names it, and it was signed with the other
  genuine key, so the signing record has the wrong signer. The captured run prints both denials.
  The hypothetical variant, where the attacker writes a build record with their own key, fails the
  same way: the build step names one functionary.

### Difference from the episode's rule

- **A pinned key, not a certificate.** The episode says the update carries "the expected
  certificate" and that the files "carry the wrong certificate type". cilock can pin a certificate
  type: a `root` functionary takes a `certConstraint` with `requiredpolicyoids`, certificate
  policy OIDs that must all be present (`attestation/policy/constraints.go:118-125`), which is
  how an EV certificate would be told from a non-EV one. It cannot run offline here: a
  certificate-signed record must carry a trusted RFC 3161 timestamp, and without one cilock
  rejects the signature (`attestation/dsse/verify.go:122-134`). In a trial run of an earlier draft of this example, cilock printed "cert-based signature rejected: no trusted timestamp verifier configured and
  current-time fallback not enabled (proof-of-signing-time required)". So the built rule pins one
  signer key and the "wrong certificate type" is modelled as "a genuine vendor signer that is not
  the pinned one". **The captured run does not inspect certificate type.**
- **Not the update's own signature.** cilock verifies its records, not an Authenticode signature
  on the file. The signing step is a stand-in for "the vendor's signing system attests what it
  signed".

## Commands

From this directory, on any machine with Docker:

```bash
./docker.sh run       # build cilock from this tree, run run.sh in a clean Linux container
./docker.sh check     # rerun and diff verdicts and exit codes against expected/
```

Or directly, with `cilock` and `openssl` installed:

```bash
./run.sh              # evidence in ./out
./check.sh
```

The commands that matter, as `run.sh` runs them (keys are in a temp directory):

```bash
# legitimate update: built under cilock with the build key, signed under cilock with the pinned signer key
cilock run --step build -k build.key --workload manual --offline -a command-run \
  -o legit-build.att.json -- sh build.sh src/source-2018 dist/liveupdate-standin.bin
cilock run --step sign -k ev-signer.key --workload manual --offline -a command-run \
  -o legit-sign.att.json -- sh sign.sh ev-signer.key liveupdate-standin.bin signed legit.sig

# attack update: an old binary patched by hand (no build), signed under cilock with the other vendor key
sh patch.sh src/old-2015/liveupdate.txt src/patch/patch.txt patched/liveupdate-standin.bin
cilock run --step sign -k other-signer.key --workload manual --offline -a command-run \
  -o attack-sign.att.json -- sh sign.sh other-signer.key liveupdate-standin.bin signed attack.sig

# the gate, once per update, with the same signed policy and the same evidence store
cilock verify legit/liveupdate-standin.bin -p policy.signed.json -k policy-owner.pub \
  -a legit-build.att.json -a legit-sign.att.json -a attack-sign.att.json ... --offline
cilock verify attack/liveupdate-standin.bin -p policy.signed.json -k policy-owner.pub \
  -a legit-build.att.json -a legit-sign.att.json -a attack-sign.att.json ... --offline
```

## Captured output

From `expected/run.log`, verbatim, with digests shortened (`…`) and long lines cut (` …`). Full
stderr of each verify is in `expected/<case>/verify.stderr`. Key ids are replaced by `<keyid>` in
`run.log` because they change on every run.

```
== 5. signature check against the vendor's signing keys (the check the real update passed)
signature on legit/liveupdate-standin.bin: valid under a vendor key
signature on attack/liveupdate-standin.bin: valid under a vendor key
signature on limit/liveupdate-standin.bin: valid under a vendor key
== 6. cilock verify against the policy (same evidence store for every update)
verify legit: exit code 0
    verified: sha256:7b7536e3…d5be9fb2 bound to step "build" as a product/material leaf "dist/liveupdate-standin.bin" (Merkle inclusion, root-verified)
    verified: sha256:7b7536e3…d5be9fb2 bound to step "sign" as a product/material leaf "signed/liveupdate-standin.bin" (Merkle inclusion, root-verified)
verify attack: exit code 1
    denied: 2 steps
      step build:
        - supplied artifact digest(s) [sha256:ef3a6d63…b8e3bc8d, sha256:6514a149…abb290dc] not present in any subject of step "build" collection. Subjects observed: [https://aflock.ai/attestations/material/v0.3/tree:materials (sha25 …
        - failed to verify artifacts for step build: no passed collections present
      step sign:
        - no verifiers present to validate against collection verifiers
        - failed to verify artifacts for step sign: no passed collections present
-- hypothetical variant 4b (the same store, plus the attacker-signed build record)
verify attack-signed: exit code 1
    denied: 2 steps
      step build:
        - no verifiers present to validate against collection verifiers
        - failed to verify artifacts for step build: no passed collections present
      step sign:
        - no verifiers present to validate against collection verifiers
        - failed to verify artifacts for step sign: no passed collections present
-- not caught (step 4c)
verify limit: exit code 0
    verified: sha256:267d0578…1330d447 bound to step "build" as a product/material leaf "dist/liveupdate-standin.bin" (Merkle inclusion, root-verified)
    verified: sha256:267d0578…1330d447 bound to step "sign" as a product/material leaf "signed/liveupdate-standin.bin" (Merkle inclusion, root-verified)
== 7. update gate: install only what verified
update: legit/liveupdate-standin.bin installed
patch in what installed from legit: absent
update: attack/liveupdate-standin.bin BLOCKED, not installed
update: limit/liveupdate-standin.bin installed
patch in what installed from limit: PRESENT
-- control: the attack update installed with no gate
patch in ungated update: PRESENT (INERT MARKER (aa05-shadowhammer): the real patch hashed each network adapter MAC address, compared it with a hard-coded list and fetched a second stage on a match. This stand-in is text and does nothing.)
RESULT: genuine update passed, patched update blocked (the stolen-keys case of step 4c is not caught)
```

Reading it:

- **The signature check passes for all three updates**, the patched one included. That is the point
  of the episode: a valid signature shows who signed, not what was built, and a generic "signed by
  the vendor" rule accepts both vendor keys.
- **The genuine update passes, exit code 0.** Its digest is bound to a build record from the build
  key and a signing record from the pinned signer.
- **The patched update is refused, exit code 1, for two reasons.** Step `build`: no record from the
  build workflow names the file's digest (it was never built). Step `sign`: the signing record is
  there but its signer is not the pinned one ("no verifiers present to validate against collection
  verifiers" is cilock's wording for a signature from a key the step does not allow).
- **Variant (not what happened).** With a build record the attacker signs with their own key, both
  steps are still refused: the build step also names one functionary.
- **Step 4c is not blocked, exit code 0.** An attacker who holds both the build workflow key and the
  pinned signer key produces records that satisfy the policy for a patched file. This is on
  purpose; see the next section.
- **The control** shows what the gate protects: installed with no gate, the patched update carries
  the marker line.

## What the rule does not catch

The episode's own verdict, in `facts.md`, is **partial**, and its limit is the one step 4c shows.

- **Stolen keys, or an attacker inside the build.** If the attacker holds the signing key, or sits
  inside the build, the provenance is theirs too. Step 4c is a captured run: with the build key and
  the pinned signer key, a patched file verifies. This rule only helps if the attestation keys are
  kept apart from the host that signs code; here they are separate local files, which proves nothing
  about how a real deployment would hold them. The sources do not establish how the real attackers
  got signing capability, so nothing here claims the rule would have stopped them.
- **Anything signed with the right key from the real build.** An update that really was built and
  signed correctly passes, malicious or not. Kaspersky's other three vendor cases had the code compiled
  into recent builds, meaning the build itself was reached; provenance records that build faithfully.
- **The targeting.** The code did nothing on all but about 600 machines. A verifier that sees one
  file at a time sees nothing odd about the others.
- **Certificate type is not inspected.** This example pins a key. A real deployment that wants "the
  EV certificate, not any vendor certificate" would pin the certificate and its policy OIDs, with a
  trusted timestamp on the signing record. That path is not run here.
- **A pinned key must be retired.** Kaspersky saw ASUS still signing new software with a
  compromised certificate a month after notification. A policy that pins a signer needs to be
  re-signed to drop that signer, and consumers need to pick up the new policy.

## Files

```
README.md                  this file
run.sh                     the re-enactment (offline, deterministic)
check.sh                   rerun and diff against expected/; also replays the committed evidence
docker.sh                  build cilock from this tree; run in a clean Linux container
Dockerfile                 Debian slim plus openssl
policy.template.json       the policy; run.sh fills in the two throwaway public keys
build.sh                   the vendor's build workflow stand-in: copy the source text to the output
sign.sh                    the vendor's signing step stand-in: copy the file, detached-sign it
patch.sh                   what the attacker did: append a patch to an old binary
src/source-2018            the stand-in source for the genuine build
src/old-2015               the stand-in "old binary" the attackers patched
src/patch                  the inert patch (a marker line)
expected/
  run.log                  the transcript run.sh prints
  policy.json              the policy as rendered
  policy.signed.json       the policy, signed by the policy-owner key
  build.pub  ev-signer.pub  other-signer.pub  policy-owner.pub   public halves, so expected/ can be verified offline
  legit/                   the update, build-attestation.json, attestation.json (signing record), verify.*
  attack/                  the patched update, attestation.json (signing record, non-pinned key), verify.*
  attack-signed/           the hypothetical variant: the attacker-signed build record and its verify output
  limit/                   the stolen-keys case: update, both records, verify.*
```

Private keys are never written to `expected/` or anywhere in this directory.

## Captured how

`expected/` was captured by `./docker.sh refresh`: a Linux container (Debian 12 slim, GNU tar 1.34,
no network at run time) with `cilock` built from this repository's source (commit `a57a27ee277`, go1.27.3, linux/arm64). `check.sh`
passes on that capture: the regenerated `run.log` and exit codes equal `expected/`, and replaying
the committed records against the committed signed policy gives exit code 0 for the genuine update
and the stolen-keys case, and non-zero for both attack cases.

The keys are throwaway local key pairs. See
[Keys in these examples](../README.md#keys-in-these-examples) for what a real pipeline would use.
