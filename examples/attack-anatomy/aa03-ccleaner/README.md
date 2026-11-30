# aa03-ccleaner: signed by the vendor, built by someone else's code

Episode 3 of Attack Anatomy. In August 2017 the official download of **CCleaner** 5.33.6162, a
Windows cleaning utility made by Piriform (bought by Avast about a month earlier), carried a backdoor.
The installer had Piriform's real code-signing certificate on it. This example re-enacts a payload
added on the build host with inert stand-ins, shows that the signature check still passes, and
shows a cilock policy refusing the release because its build does not match reviewed source.

Read [`../README.md`](../README.md) first for the conventions shared by every example, in
particular **Keys in these examples**: the signing keys here are throwaway local key pairs, not
what a real pipeline would use.

## What happened

Source keys: AV1 is Avast's 2017-09-19 post, AV2 Avast's April 2018 follow-up, T1 and T2 Cisco
Talos's posts of 2017-09-18 and 2017-09-20, M Morphisec's write-up, BC a press report. Where
sources differ the example says so.

1. **2017-03-11.** Attackers log in to a Piriform developer workstation through TeamViewer with
   valid credentials, at 5 AM local time when the machine was unattended.
   Source: https://blog.avast.com/update-ccleaner-attackers-entered-via-teamviewer
2. **From 2017-03-12.** They move to a second machine over Remote Desktop and later drop a backdoor
   framework on four Piriform computers, "including a build server".
   Source: https://blog.avast.com/update-ccleaner-attackers-entered-via-teamviewer
3. **2017-08-02.** "The first CCleaner build with the malicious payload appeared."
   Source: https://blog.avast.com/update-ccleaner-attackers-entered-via-teamviewer
4. **2017-08-15.** CCleaner 5.33.6162 is released, signed with Piriform's real certificate. Avast
   says it was "illegally modified during the build process". Morphisec's reading, which is an
   inference and not Avast's statement, is that code was injected on the build machine so the
   executable was signed automatically. It was served from the official download server until
   2017-09-12.
   Sources: https://blog.avast.com/update-to-the-ccleaner-5.33.6162-security-incident ,
   https://blog.talosintelligence.com/2017/09/avast-distributes-malware.html ,
   https://www.morphisec.com/blog//morphisec-discovers-ccleaner-backdoor
5. **What the backdoor did.** It hijacked the C runtime's startup callback, ran only for
   administrator users, waited about ten minutes, then sent a profile of the machine to a command
   server over HTTPS and could fetch more code.
   Source: https://blog.talosintelligence.com/2017/09/avast-distributes-malware.html
6. **How it was found.** Runtime behaviour, not the signature. Morphisec's runtime defence blocked
   5.33 at customer sites from 2017-08-20 because of in-memory code injection, and Talos found it
   with an exploit-detection beta. Antivirus detection at publication was 1 of 64. Avast says it
   went "undetected by any security company for four weeks".
   Sources: https://www.morphisec.com/blog//morphisec-discovers-ccleaner-backdoor ,
   https://blog.talosintelligence.com/2017/09/avast-distributes-malware.html ,
   https://blog.avast.com/update-to-the-ccleaner-5.33.6162-security-incident
7. **2017-09-12 to 2017-09-18.** Morphisec reports it to Avast on the 12th and a clean 5.34 ships
   the same day. The command server is taken down on the 15th. Avast and Talos disclose on the
   18th. Avast says 2.27 million people ran the affected version; Talos counted at least 20
   machines that received a second payload.
   Sources: https://blog.avast.com/update-to-the-ccleaner-5.33.6162-security-incident ,
   https://blog.talosintelligence.com/ccleaner-c2-concern/

This example does not attribute the attack (Talos says a time zone it saw "cannot be relied on
for attribution"), does not say the signing key was stolen (no source read says so), and uses no
"2 billion" figure (Avast says that is total historical downloads).

## What this example re-enacts

Only the build seam, steps 3 and 4: a build host with an implant on it, producing a signed release.
It does not re-enact the break-in, the backdoor's behaviour, or the second stage.

| Real world | In this example |
| ---------- | --------------- |
| the reviewed CCleaner source | a local git repository with one commit, `src/reviewed/` (two tiny `.c` files); its tree hash is what review approved |
| the build server building the reviewed source | the same commit checked out and built under `cilock run` with the builder key, then signed with a stand-in code-signing key |
| the implant on the build server | `implant.sh`, which adds one file (`crt_hook.c`, a comment marked as a marker) to the checkout before the build |
| the vendor's real code-signing certificate | an ed25519 key; the "signature" is a detached ed25519 signature |
| a consumer deciding whether to ship or install | `cilock verify` of the release against a signed policy |

## Simulated versus real

**Real:** the cilock binary, the attestation envelopes (including the real git attestor over a real
local repository) and their ed25519 signatures, the signed policy, the rego rule, the
verification and its exit codes. All of it is in `expected/` from an actual run.

**Simulated, and inert:**

- The product. "CCleaner" is two tiny `.c` files, "compiled" by concatenating them (`cc-standin.sh`).
  The release is a text file named `ccleaner-standin-5.33.6162.bin`.
- The implant and the payload. The implant copies one comment into the checkout. No network, no
  process, no persistence. **How the real attackers got code into the build is not stated in the
  sources**: Avast says "illegally modified during the build process". Adding a file to the
  checkout is this example's assumption.
- The signature. Piriform's was a Windows code-signing certificate. Here a detached ed25519
  signature is made by the build host's script and checked with `openssl`; it stands in for the
  check the real installer passed.
- The review. "Reviewed" means the commit the example created; the policy pins its tree hash.
- The keys. See [Keys in these examples](../README.md#keys-in-these-examples).

Nothing is fetched. The source is built from the files under `src/`.

## The rule and why it blocks

The episode's rule: **release must match an attested build of reviewed source.**

**The rule as built:** *the release must be a product of a build step signed by the build host's
key, and that step's git record must show the pinned reviewed tree and a checkout with no changes.*

The policy (`policy.template.json`, rendered to `expected/policy.json`) has one step, `build`, with
a rego rule on its git record. The rule, `rule.rego`, with the reviewed tree hash filled in at
render time (`expected/rule.rego`):

```rego
package aa03.reviewed_source

reviewed_tree := "<tree hash of the reviewed commit>"

deny[msg] {
	input.treehash != reviewed_tree
	msg := sprintf("build tree %s is not the reviewed tree %s", [input.treehash, reviewed_tree])
}

deny[msg] {
	some file
	input.status[file]
	msg := sprintf("the build checkout differs from the reviewed commit: %s", [file])
}

deny[msg] {
	not input.treehash
	msg := "the source record has no tree hash"
}
```

- `functionaries` is the **expected builder**: only a collection signed by the builder key counts.
- `command-run` and `product` say the collection must record the command that ran and the files it
  produced. The release's digest is a product of the build, which is what ties "this release" to
  "this attested build".
- The `git` attestor, run before the build, records the checkout's `treehash` and a `status` entry
  for each file whose state differs from the commit (the captured run shows an untracked file). The rule denies unless the tree is the reviewed
  tree and `status` is empty.

The legitimate build is the reviewed tree, clean, so it passes. In the attack the implant has
added `crt_hook.c`, so the record's `status` lists it and the rule denies with that file's name.
The build was recorded honestly and signed by the right key; its content is what fails.

### Difference from the episode's rule

- **"Reviewed source" is a pinned tree hash, not a review record.** In a trial run, a separate review step whose record did not
  name the release was not accepted: cilock looks for each step's record by the digest under
  verification, and a review of source has no such digest. The policy owner pins the approved tree in the signed policy instead. That works,
  and it means each approved source change needs a new signed policy.
- **"Matches" is "was built from, in a clean checkout".** The rule does not rebuild the source and
  compare. It trusts the record of what the checkout held.
- **Only changes to the checkout are seen.** See the next section; the example runs a second attack
  that this rule does not stop.

## Commands

From this directory, on any machine with Docker:

```bash
./docker.sh run       # build cilock from this tree, run run.sh in a clean Linux container
./docker.sh check     # rerun and diff verdicts and exit codes against expected/
```

Or directly, with `cilock`, `openssl` and `git` installed:

```bash
./run.sh              # evidence in ./out
./check.sh
```

The commands that matter, as `run.sh` runs them (keys are in a temp directory):

```bash
# the reviewed commit, with a fixed author and date so the tree hash is reproducible
git init repo && cp src/reviewed/*.c repo/ && git -C repo add . && git -C repo commit -m "reviewed source"

# legitimate build: the reviewed commit, on the build host, under cilock
( cd checkout && cilock run --step build -k builder.key --workload manual --offline -a command-run,git \
    -o legit.att.json -- sh build.sh cc-standin.sh dist/ccleaner-standin-5.33.6162.bin codesign.key )

# attack: the implant adds a file to the checkout, then the same build command
sh implant.sh checkout
( cd checkout && cilock run --step build -k builder.key ... -- sh build.sh cc-standin.sh dist/... codesign.key )

# the gate, once per release, with the same signed policy and the same evidence store
cilock verify legit/ccleaner-standin-5.33.6162.bin -p policy.signed.json -k policy-owner.pub \
  -a legit.att.json -a attack.att.json -a limit.att.json --offline
cilock verify attack/ccleaner-standin-5.33.6162.bin -p policy.signed.json -k policy-owner.pub \
  -a legit.att.json -a attack.att.json -a limit.att.json --offline
```

## Captured output

From `expected/run.log`, verbatim, with digests shortened (`…`) and long lines cut (` …`). Full
stderr of each verify is in `expected/<case>/verify.stderr`.

```
== 5. signature check against the vendor's code-signing key (the check the real installer passed)
signature on legit/ccleaner-standin-5.33.6162.bin: valid
signature on attack/ccleaner-standin-5.33.6162.bin: valid
signature on limit/ccleaner-standin-5.33.6162.bin: valid
== 6. cilock verify against the policy (same evidence store for every release)
verify legit: exit code 0
    verified: sha256:c4115571…49de8d76 bound to step "build" as a product/material leaf "dist/ccleaner-standin-5.33.6162.bin" (Merkle inclusion, root-verified)
verify attack: exit code 1
    denied: 1 step
      step build:
        - collection validation failed:
          |  - rego policy evaluation failed for attestor type https://aflock.ai/attestations/git/v0.1: policy was denied due to: the build checkout differs from the reviewed commit: crt_hook.c
        - failed to verify artifacts for step build: no passed collections present
-- not caught (step 4b)
verify limit: exit code 0
    verified: sha256:03b727af…9fed399b bound to step "build" as a product/material leaf "dist/ccleaner-standin-5.33.6162.bin" (Merkle inclusion, root-verified)
== 7. ship gate: ship only what verified
ship: legit/ccleaner-standin-5.33.6162.bin shipped
implant in what shipped from legit: absent
ship: attack/ccleaner-standin-5.33.6162.bin BLOCKED, not shipped
ship: limit/ccleaner-standin-5.33.6162.bin shipped
implant in what shipped from limit: PRESENT
-- control: the attack release shipped with no gate
implant in ungated release: PRESENT (/* INERT MARKER (aa03-ccleaner): the real implant hooked the C runtime startup and phoned home. This stand-in is a comment and does nothing. */)
RESULT: legit build passed, attack build blocked (the compile-time injection of step 4b is not caught)
```

Reading it:

- **The signature check passes for every release, including the attack.** That is the point of the
  episode, and it is why the signature cannot be the gate: it shows who signed, not what was built.
- **Legit passes, exit code 0.** The release is bound to a build record from the builder key whose
  git record shows the reviewed tree and a clean checkout.
- **Attack is refused, exit code 1.** The record is validly signed by the builder key, so the
  denial comes from the rego rule on its git record: the checkout "differs from the reviewed
  commit: crt_hook.c".
- **Step 4b is not blocked, exit code 0.** A compromised compiler that appends the payload at
  compile time and never touches the checkout leaves a record that looks exactly like the legitimate
  one. The policy passes it, the release ships, and the marker is in what shipped. This is on
  purpose; see the next section.
- **The control** shows what the gate protects against: shipped with no gate, the attack release
  carries the implant's marker.

## What the rule does not catch

The episode's own verdict, in `facts.md`, is **partial**: the check is only as honest as the
builder.

- **A payload that never touches the checkout.** Step 4b is a captured run, not a thought
  experiment: the rule saw a clean reviewed tree and passed a release whose bytes carry the payload.
  The policy checks what the build started from, not what the compiler did. cilock can trace the
  files a build reads (`cilock run --trace`); this example does not use it and has not tested it
  against this case.
- **A compromised builder can write the record.** If the attackers control the same build server
  that produces the record, they can also sign what it says. Avast reports an implant on the build
  server, and Piriform produced no such record, so whether it could have been forged is unknown.
  Avast's own fix was to move the build to different infrastructure.
- **The builder key is a file here.** A key on the build host is stolen with the build host. A
  real pipeline would not leave the signing identity on the machine that builds.
- **The second stage is out of scope.** Millions got only the first stage and a few dozen got the
  second, on user machines, long after the build.
- **Pinned trees do not scale by themselves.** Each reviewed source change needs a new signed
  policy, or a way to produce the pin from a review system. That plumbing is not built here.
- **No claim of prevention.** Nothing here says this rule would have stopped the real attack; the
  sources do not say how the code got into the build.

## Files

```
README.md                  this file
run.sh                     the re-enactment (offline, deterministic)
check.sh                   rerun and diff against expected/; also replays the committed evidence
docker.sh                  build cilock from this tree; run in a clean Linux container
Dockerfile                 Debian slim plus openssl and git
policy.template.json       the policy; run.sh fills in the builder key and the rule
rule.rego                  the rule, with a placeholder for the reviewed tree hash
src/reviewed               the stand-in source at the reviewed commit
src/implant                the inert file the implant adds (a comment)
src/host                   the build host's own scripts: build.sh, the compiler stand-ins, implant.sh
expected/
  run.log                  the transcript run.sh prints
  policy.json              the policy as rendered
  policy.signed.json       the policy, signed by the policy-owner key
  rule.rego                the rule as rendered, with the reviewed tree hash
  builder.pub  codesign.pub  policy-owner.pub   public halves, so expected/ can be verified offline
  legit/                   the release, its signature (.sig.b64, base64), attestation.json (build record), verify.*
  attack/                  the release with the implant's file, its .sig.b64, attestation.json, verify.*
  limit/                   the compile-time case: release, .sig.b64, attestation.json, verify.*
```

Private keys are never written to `expected/` or anywhere in this directory.

## Captured how

`expected/` was captured by `./docker.sh refresh`: a Linux container (Debian 12 slim with git,
GNU tar 1.34, no network at run time) with `cilock` built from this
repository's source (commit `a57a27ee277`, go1.27.3, linux/arm64). `check.sh` passes on that capture: the regenerated `run.log` and exit codes equal
`expected/`, and replaying the committed attestations against the committed signed policy gives
exit code 0 for the legitimate build and the compile-time case, and non-zero for the attack.

The keys are throwaway local key pairs. See
[Keys in these examples](../README.md#keys-in-these-examples) for what a real pipeline would use.
