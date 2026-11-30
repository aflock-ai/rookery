# Attack Anatomy: runnable examples

Each episode of the Attack Anatomy video series walks through one real software supply chain
attack. Each directory here re-enacts that attack's chronology on your machine, safely, and shows
a cilock policy refusing the malicious release. Nothing here fetches, builds or runs real malware.
There are 22 examples, `aa01` to `aa22`, numbered by episode.

## The examples

Each row is one directory. "Rule as built" is what the policy enforces, which is sometimes
narrower or broader than the episode's rule; each example's README has a "Difference from the
episode's rule" note where that applies. "Denial line" is copied from the attack case in
`expected/run.log`; `…` marks a cut (digests shortened, the trailing "Subjects observed" list
removed).

| # | Attack | Year | Rule as built | Mechanism | Denial line (attack case) |
| - | ------ | ---- | ------------- | --------- | ------------------------- |
| 1 | [event-stream](aa01-event-stream/): new maintainer, hidden dependency | 2018 | every release needs a signed review of that exact tarball, from a key that is not the publisher's | functionary pin: two steps, `publish` (maintainer key) and `review` (reviewer key) | `supplied artifact digest(s) [sha256:5ca5bc1f…, sha256:703cbdca…] not present in any subject of step "review" collection.` |
| 2 | [XcodeGhost](aa02-xcodeghost/): trojaned Xcode copy | 2015 | a toolchain download is accepted only if its sha256 is a subject of a vendor-signed allowlist statement and an authorised workstation recorded the download | external attestation (`vendor-allowlist`, required, vendor key) plus a functionary pin on the `fetch-toolchain` step | `required external attestation "vendor-allowlist" (predicateType=urn:attack-anatomy:toolchain-allowlist:v1) not found: searched for subjects [sha256:fe7dce3e…, sha256:96015b87…]; 0 candidate(s) found` |
| 3 | [CCleaner](aa03-ccleaner/): implant in the vendor's build | 2017 | the release is a product of a build signed by the builder key, from the pinned reviewed tree with a clean checkout | rego on the `git` attestor, plus a functionary pin on `build` | `rego policy evaluation failed for attestor type https://aflock.ai/attestations/git/v0.1: policy was denied due to: the build checkout differs from the reviewed commit: crt_hook.c` |
| 4 | [crossenv](aa04-crossenv-typosquat/): typosquatted package name | 2017 | every package name in the lockfile must be on an approved list carried by the signed policy | rego on the `lockfiles` attestor, plus a functionary pin on `resolve` | `rego policy evaluation failed for attestor type https://aflock.ai/attestations/lockfiles/v0.1: policy was denied due to: package name "crossenv-standin" in package-lock.json has not been approved` |
| 5 | [ShadowHammer](aa05-shadowhammer/): genuine signature on a patched file | 2018 | an update is bound to a build record from the build key and to a signing record from one pinned signer key | functionary pin: two steps, `build` and `sign` | `supplied artifact digest(s) [sha256:ef3a6d63…, sha256:6514a149…] not present in any subject of step "build" collection.` (the `sign` step also fails: `no verifiers present to validate against collection verifiers`) |
| 6 | [dependency confusion](aa06-dependency-confusion/): public copy of an internal name | 2020 | names with the internal prefix come only from the internal registry URL, at the pinned sha256 | rego on the `sarif` attestor (a recorded dependency resolution), plus a functionary pin on `install` | `rego policy evaluation failed for attestor type https://aflock.ai/attestations/sarif/v0.1: policy was denied due to: acme-billing-lib 9000.0.0 came from http://127.0.0.1:8002/packages/acme-billing-lib-9000.0.0.tar.gz, not the internal registry, acme-billing-lib 9000.0.0 has sha256 1249ebfe…, which is not the pinned digest` |
| 7 | [PHP git server](aa07-php-git-server/): forged commits under maintainers' names | 2021 | a commit is accepted only if the pinned gate script ran for it and exited 0 (the gate runs `git verify-commit` against registered keys) | rego on the `command-run` attestor (pinned script, exit code), the `git` attestor for the commit subject, and a functionary pin on the gate key | `rego policy evaluation failed for attestor type https://aflock.ai/attestations/command-run/v0.2: policy was denied due to: gate exited 1: the commit has no valid signature from a key registered for its author` |
| 8 | [ultralytics](aa08-ultralytics/): poisoned build, valid receipt | 2024 | the release is built by the workflow key and is byte-identical to an independent rebuild signed by a different key | functionary pin: two steps, `build` and `rebuild`; no rego | `supplied artifact digest(s) [sha256:d5054753…, sha256:2d240628…] not present in any subject of step "rebuild" collection.` |
| 9 | [polyfill.io](aa09-polyfill-io/): script tag, domain sold | 2024 | every external script or stylesheet in the built page carries a `sha256-`, `sha384-` or `sha512-` integrity hash | rego on the `sarif` attestor (a recorded scan of the built pages), plus a functionary pin on `build` | `rego policy evaluation failed for attestor type https://aflock.ai/attestations/sarif/v0.1: policy was denied due to: external script https://cdn.polyfill-standin.example/v3/polyfill.min.js in index.html is neither self-hosted nor pinned by an integrity hash` |
| 10 | [Amazon Q](aa10-amazon-q/): prompt shipped in a release | 2025 | the release commit has a signed review, and the traced build runs no `git` fetch from a ref that is not a 40-character commit id | functionary pin on `review` plus rego on the `command-run` attestor (traced command lines) | `rego policy evaluation failed for attestor type https://aflock.ai/attestations/command-run/v0.2: policy was denied due to: build fetched from a movable ref, not a commit id: git show stability:scripts/extensionNode.bk` |
| 11 | [nx s1ngularity](aa11-nx-s1ngularity/): release with no receipt | 2025 | a release must have a `publish` record signed by the expected workflow key | functionary pin | `supplied artifact digest(s) [sha256:36cd7c9f…, sha256:25e25610…] not present in any subject of step "publish" collection.` |
| 12 | [chalk and debug](aa12-chalk-debug/): the 72-hour wait | 2025 | a release is installable only if it was at least 72 hours old when the registry served it | rego on the `command-run` attestor (registry record with publish and serve times), plus a functionary pin on the registry key | `rego policy evaluation failed for attestor type https://aflock.ai/attestations/command-run/v0.2: policy was denied due to: release is 120 minutes old when served, the cooldown is 4320 minutes` |
| 13 | [GlassWorm](aa13-glassworm/): invisible code in an extension | 2025 | every published file matches the tagged source, and none contains invisible code points | two rego modules on the `command-run` attestor of a vetting step, plus a functionary pin on the vetter key | `rego policy evaluation failed for attestor type https://aflock.ai/attestations/command-run/v0.2: policy was denied due to: extension.sh differs from the tagged source (published sha256:004421ca, tagged sha256:48d2afe8), invisible characters in published code: extension.sh line 3 has 16` |
| 14 | [Shai-Hulud](aa14-shai-hulud/): install script with no commit behind it | 2025 | an install script in the published `package.json` must also be in the tagged source's `package.json` | rego on the `command-run` attestor of a vetting step, plus a functionary pin on the vetter key | `rego policy evaluation failed for attestor type https://aflock.ai/attestations/command-run/v0.2: policy was denied due to: new install script with no matching change in the tagged source: postinstall = sh bundle.sh` |
| 15 | [axios](aa15-axios/): release published by hand | 2026 | a release must have a `publish` record signed by the expected workflow key | functionary pin | `supplied artifact digest(s) [sha256:fcac81ad…, sha256:a87c410c…] not present in any subject of step "publish" collection.` |
| 16 | [TanStack](aa16-tanstack/): valid provenance, wrong step | 2026 | a release is the product of the pinned `publish` step, fed by a `test` step that exited 0, fed by a cache that a `push` run wrote | rego on the `command-run` attestor of `cache-write`, `test` and `publish`, steps chained with `artifactsFrom`, plus a functionary pin on the workflow key | `rego policy evaluation failed for attestor type https://aflock.ai/attestations/command-run/v0.2: policy was denied due to: tests failed: the test step exited 1, nothing may be published from this run` (the cache rule on its own, variant 4b: `the restored cache was written by a pull_request_target run (bundle-size.yml); release jobs accept only a cache written by a push run`) |
| 17 | [LiteLLM](aa17-litellm/): the image built from the wrong repo | 2026 | the image's SLSA provenance names the pinned source repository, `https://github.com/BerriAI/litellm`, by exact string match | external attestation (`image-provenance`, builder key) with rego on its source repository, plus a functionary pin on `build` | `rego policy evaluation failed for attestor type https://slsa.dev/provenance/v1: policy was denied due to: source repository https://github.com/Berri-AI/litellm is not the pinned repository https://github.com/BerriAI/litellm` |
| 18 | [wfx-loot](aa18-wfx-loot/): the push nobody signed and nobody reviewed | 2026 | a commit is accepted only if the pinned gate script found a signature from the key registered for its author and a reviewer key signed a record naming that commit | rego on the `command-run` attestor of the gate (`signed-commit`), plus functionary pins on the gate key and the reviewer key (`reviewed-pr`) | `supplied artifact digest(s) [sha1:<commit>] not present in any subject of step "reviewed-pr" collection.` (the `signed-commit` step also fails: `policy was denied due to: gate exited 1: the commit has no valid signature from a key registered for its author`) |
| 19 | [Trivy](aa19-trivy/): the scanner was the attack | 2026 | every action a job resolved, at any depth, resolves to an allowlisted commit id; a scanner binary is the product of the release job, cut from a reviewed commit, running the pinned workflow file | two policies, each rego on the `sarif` attestor plus a functionary pin on the workflow key: `resolve` (the actions) and `release` (the binary) | `rego policy evaluation failed for attestor type https://aflock.ai/attestations/sarif/v0.1: policy was denied due to: setup-trivy-standin@v0.2.2 resolved to commit da644e8f…, which is not on the allowlist (depth 2, asked for by trivy-action-standin)` |
| 20 | [Nx Console](aa20-nx-console/): the release nobody approved | 2026 | a release carries approval records from two distinct pinned admin keys, both covering the tarball's digest | functionary pin: three steps, `release` (workflow key), `approve-1` and `approve-2` (one admin key each) | `supplied artifact digest(s) [sha256:dc6f0fd0…, sha256:9cc4935a…] not present in any subject of step "approve-1" collection.` (`approve-2` fails the same way) |
| 21 | [keyv](aa21-keyv-chaindrop/): the release nobody reviewed | 2026 | a release comes from a commit with a review record from the reviewer key; a dependency's traced install step connects to the registry and nothing else | two policies: functionary pins on `review` and `publish`; rego on the traced `command-run` attestor of `install`, plus a functionary pin on the installer key | `supplied artifact digest(s) [...] not present in any subject of step "review" collection.` (the install policy also refuses: `policy was denied due to: install step reached 192.0.2.10:443, which is not the registry, install step reached 192.0.2.20:443, which is not the registry`) |
| 22 | [Cline](aa22-cline/): the publish with no workflow behind it | 2026 | a release must have a `publish` record signed by the release-workflow key | functionary pin | `supplied artifact digest(s) [sha256:bc423dfd…, sha256:d9e60fd5…] not present in any subject of step "publish" collection.` |

Every policy pins who may sign each step, so that pin is in all 22. It is the whole rule in
examples 1, 5, 8, 11, 15, 20 and 22: a release with no record from the right key has nothing to
match. In 3, 4, 6, 7, 9, 10, 12, 13, 14, 16, 18 and 19 the record is signed by the right key and
the policy reads what it says (rego on an attestor), which is how a validly signed record for a bad
release is still refused. Example 21 does both: its release policy is pins only, its install
policy reads the trace. Examples 2 and 17 take a statement as an external attestation: a vendor's
allowlist in 2, the image's SLSA provenance in 17.

## What every example contains

```
aa<NN>-<name>/
  README.md          the chronology (each step sourced), what is simulated, the rule, commands, output
  run.sh             deterministic and offline: keys, legit release, attacker release, cilock verify
  check.sh           reruns run.sh and diffs verdicts and exit codes against expected/
  docker.sh          builds cilock from this tree and runs run.sh or check.sh in a clean Linux container
  policy.template.json   the policy, with the throwaway key filled in by run.sh
  src/               the inert stand-in packages (a few lines each)
  expected/          real captured output, exit codes and signed evidence from one run
```

## Shared conventions

- **Everything is inert.** Stand-in packages with a victim-shaped name (`axios-standin`), never the
  real malicious package, never a fetch of the real compromised versions. The payload is a marker
  file that says it is a marker file.
- **The victim is named, the pieces are labelled.** The README names the real project and links the
  sources for each step of the chronology. Anything that is a stand-in says so.
- **One rule, one policy.** The policy enforces the `rule` stated in the episode and nothing else.
  It is short enough to read on screen.
- **Two verdicts, with exit codes.** The legitimate release passes (exit code 0). The attacker's
  release is refused (non-zero exit code, and a denial message that names the reason). Gate on the
  exit code, never on grepped output.
- **Offline and deterministic.** No network at run time. Archives are packed reproducibly, so the
  digests in `expected/run.log` are the same on every run. Keys are generated fresh each run, so
  signatures and key ids differ; `check.sh` never compares them.
- **`expected/` is the source for the video.** Every command, verdict and number an episode shows
  on screen comes from `expected/`, captured from a real run. Refresh it with `./docker.sh refresh`
  and review the diff.
- **Say where the rule falls short.** If the rule misses part of the real attack, the README says
  which part and why. These are teaching examples, not sales material.

## Run

```bash
cd aa15-axios
./docker.sh run       # builds cilock from this tree, runs ./run.sh in a clean Linux container
./docker.sh check     # reruns and diffs against expected/
./docker.sh refresh   # rewrites expected/ from a fresh run; review the diff before committing
```

- **Docker is the supported path.** The image is Debian 12 slim with what each example needs
  (openssl, GNU tar, and for some examples git, Python 3 with pip, or GNU grep). `docker.sh`
  builds `cilock` from this repository for the container's architecture, or copies the Linux
  binary named by `CILOCK_BIN`. The image build needs the network once (apt). The container itself
  runs with `--network none`, so every example runs offline.
- **aa12 needs GNU date.** `run.sh` computes registry timestamps with `date -u -d "@<seconds>"`,
  which BSD and macOS `date` do not accept. The container has it. Running `aa12-chalk-debug/run.sh`
  directly on macOS needs GNU coreutils first.
- **Without Docker**, on a Linux box with `cilock`, `openssl` and GNU `tar` (plus the example's own
  tools): `./run.sh` then `./check.sh`.
- **What `check.sh` compares.** It reruns `run.sh` and diffs `run.log` and every `verify.rc` against
  `expected/`, then replays the committed attestations against the committed signed policy. Keys are
  fresh each run, so it never compares signatures or key ids.

## What these examples do not show

These are teaching examples. Read these limits before you copy anything.

**Real keyless signing.** Every signature is a throwaway local ed25519 key (see "Keys in these
examples" below). No example contacts a certificate authority or a timestamp authority, and no
example proves who ran a build. Certificate-based functionaries cannot run offline: cilock rejects
a certificate-signed record that carries no trusted timestamp, which
[aa05](aa05-shadowhammer/README.md#difference-from-the-episodes-rule) hit when it tried to pin a
certificate type. The policies here pin keys. The shape of a policy with keyless identities is
shown below and not run.

**Real registries.** There is no npm, PyPI, Open VSX or git hosting server. The packages are inert
stand-ins a few lines long, the "registry" is a directory or a throwaway local server, and the
install gate is a short shell stand-in for `npm install` or `pip`. Real provenance formats (npm's
SLSA attestations, PyPI attestations) are replaced by cilock collections; the idea carries over,
the format does not. [aa12](aa12-chalk-debug/README.md) assumes a registry that signs its publish
time, and does not claim any real registry does.

**The attack class each rule misses.** Each README ends its rule discussion with a "What the rule
does not catch" section. In one line each, with `(passes)` marking a limit that is a captured case
in `expected/` where the policy returns exit code 0:

| # | The rule misses | Details |
| - | --------------- | ------- |
| 1 | a trusted owner who turns hostile; a payload inside a dependency's own file; a reviewer who signs without reading | [aa01](aa01-event-stream/README.md#what-the-rule-does-not-catch) |
| 2 | a genuine vendor tool that is itself malicious; a file dropped in after install; machines that skip the check | [aa02](aa02-xcodeghost/README.md#what-the-rule-does-not-catch) |
| 3 | a payload that never touches the checkout (passes); a builder that can write its own record | [aa03](aa03-ccleaner/README.md#what-the-rule-does-not-catch) |
| 4 | a plausible name approved in a hurry (passes); what an approved package does | [aa04](aa04-crossenv-typosquat/README.md#what-the-rule-does-not-catch) |
| 5 | stolen signing keys or an attacker inside the build (passes); certificate type is not inspected | [aa05](aa05-shadowhammer/README.md#what-the-rule-does-not-catch) |
| 6 | the install script that already ran on the build machine before the evidence existed; names outside the prefix | [aa06](aa06-dependency-confusion/README.md#what-the-rule-does-not-catch) |
| 7 | a stolen registered key (passes); a push path that skips the gate; a bad change signed by a real maintainer | [aa07](aa07-php-git-server/README.md#what-the-rule-does-not-catch) |
| 8 | a rebuild that shares the poisoned cache (passes); a rebuilder that is not independent; non-reproducible builds | [aa08](aa08-ultralytics/README.md#what-the-rule-does-not-catch) |
| 9 | scripts loaded at run time by other scripts (passes); the sale of the domain itself | [aa09](aa09-polyfill-io/README.md#what-the-rule-does-not-catch) |
| 10 | a malicious commit that was reviewed (passes); a token inside the trusted build; fetches that do not use `git` | [aa10](aa10-amazon-q/README.md#what-the-rule-does-not-catch) |
| 11 | a hostile build the workflow itself runs (passes); the injection; installs that skip the gate | [aa11](aa11-nx-s1ngularity/README.md#what-the-rule-does-not-catch) |
| 12 | a bad release nobody notices for 72 hours (passes); builds that never ask; a phished account | [aa12](aa12-chalk-debug/README.md#what-the-rule-does-not-catch) |
| 13 | malicious code that is visible and also in the source; the editor's auto-update; a compromised vetter | [aa13](aa13-glassworm/README.md#what-the-rule-does-not-catch) |
| 14 | a script that is also in the source (passes); payloads outside install scripts; a stolen publish token | [aa14](aa14-shai-hulud/README.md#what-the-rule-does-not-catch) |
| 15 | a 0.x line that never had provenance; a hand publish by an account that still can; a diff rule on new dependencies | [aa15](aa15-axios/README.md#what-the-rule-does-not-catch) |
| 16 | code that runs inside the steps the policy trusts (passes); a cache record a build script can write; consumers who install without a gate | [aa16](aa16-tanstack/README.md#what-the-rule-does-not-catch) |
| 17 | a bad commit in the pinned repository (passes); a builder that can write its own provenance; consumers with no check | [aa17](aa17-litellm/README.md#what-the-rule-does-not-catch) |
| 18 | a payload that is signed and reviewed (passes); a stolen signing key; a laptop that runs `npm install` on a poisoned checkout | [aa18](aa18-wfx-loot/README.md#what-the-rule-does-not-catch) |
| 19 | a stealer that runs before any record exists; a malicious commit on the allowlist; a stolen credential used on the legitimate release path | [aa19](aa19-trivy/README.md#what-the-rules-do-not-catch) |
| 20 | two approvers who fall to the same compromise; approvers who do not read; a publishing token usable outside the gated job | [aa20](aa20-nx-console/README.md#what-the-rule-does-not-catch) |
| 21 | the install script already ran when the trace refuses it; editor hooks run by opening the clone; a careless review | [aa21](aa21-keyv-chaindrop/README.md#what-the-rules-do-not-catch) |
| 22 | the injection and the cache poisoning; code run inside the release workflow; tokens left enabled beside trusted publishing | [aa22](aa22-cline/README.md#what-the-rule-does-not-catch) |

## Evidence provenance

Examples 16 to 22 were captured later; each records its own capture in its README under
"Captured how". The 15 `expected/` directories of examples 1 to 15 were verified against one
`cilock` build:

- **cilock source:** repository commit `a57a27ee27766b9fbc4dd69a2d5a15eede580591`, clean tree
  (`subtrees/rookery/cilock`, `./cmd/cilock`)
- **Toolchain:** `go version go1.27.3`, built with `GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH=arm64
  go build -trimpath` (arm64 matches the Docker images on the capture machine)
- The binary does not embed the commit, so it is recorded here.

`./docker.sh check` passes for all 15 with that binary, on two consecutive runs. Examples 1 to 5
were captured earlier with a prebuilt binary that was not tied to a commit, so they were captured
again with this build (`./docker.sh refresh`). Only keys, signatures, key ids and timings changed;
`run.log`, every `verify.rc` and every `verify.stdout` are byte for byte what they were. Examples
6 to 15 were captured with a binary built from this tree before its commit was recorded; their
`check.sh` output is identical under this build, so their evidence was not rewritten.

## Keys in these examples

The examples sign with **local ed25519 key pairs** generated by `run.sh` and thrown away when it
exits. That keeps them runnable by anyone, offline, with no account.

A real pipeline would not do this. It would use one of:

- **Keyless signing** through the platform's certificate authority (Fulcio) and timestamp authority.
  The build job proves who it is with its CI workload identity (for GitHub Actions, the OIDC token
  for that workflow run), receives a short-lived certificate naming the repository and workflow,
  signs, and the key is discarded. There is no long-lived secret to steal.
- **A device-bound agent identity**, where the signer is an enrolled machine or agent principal
  rather than a CI job.

In both cases **the policy has the same shape**. Only the functionary, the entry that says who may
sign a step, and the trust root change. In these examples:

```json
"functionaries": [{ "type": "publickey", "publickeyid": "<keyid of the workflow key>" }]
```

With keyless signing the functionary names the identity inside the certificate instead of a key
(illustrative, not run here):

```json
"functionaries": [{
  "type": "root",
  "certConstraint": {
    "commonname": "*", "dnsnames": ["*"], "emails": ["*"], "organizations": ["*"], "uris": ["*"],
    "roots": ["<platform root id>"],
    "extensions": { "githubWorkflowRepository": "<owner>/<repo>" }
  }
}]
```

The steps, the attestations and the rule do not change. The throwaway keys prove the mechanism;
they do not prove who built anything. Do not copy a key-file setup into production.
