# aa02-xcodeghost: the compiler you downloaded was not the vendor's

Episode 2 of Attack Anatomy. In 2015 developers in China downloaded a copy of **Xcode**, Apple's
app-building tool, from forum links because Apple's download was slow there. The copy carried two
extra files, so every iOS app built with it shipped a hidden data-collecting loader. This example
re-enacts that swap with inert stand-ins and shows a cilock policy refusing a toolchain whose
digest is not on a vendor-signed allowlist.

Read [`../README.md`](../README.md) first for the conventions shared by every example, in
particular **Keys in these examples**: the signing keys here are throwaway local key pairs, not
what a real pipeline would use.

## What happened

Source keys: U1 is Unit 42's first report (2015-09-17), U2 its second (2015-09-18), CNBC a news
report, REG The Register, APL Apple's developer news.

1. **About March 2015.** Links to a modified Xcode (versions from 6.x to 7.0 betas) are posted on
   developer forums and lead to a cloud-storage download. Developers chose it because the roughly
   3 GB download from Apple was slow in China. Unit 42 says "about six months before" its report;
   the exact date is not established.
   Source: https://unit42.paloaltonetworks.com/novel-malware-xcodeghost-modifies-xcode-infects-apple-ios-apps-and-hits-app-store/
2. **A developer installs it instead of Apple's copy.** The modified Xcode held added files, an
   object file called CoreServices and an IDEBundleInjection framework, in the default framework
   search paths, so the linker added the code to every iOS app the developer built.
   Sources: the same Unit 42 report, https://www.cnbc.com/2015/09/20/apples-ios-app-store-suffers-first-major-attack.html
3. **Apps built this way pass App Store review.** Unit 42: they "successfully passed Apple's code
   review". WeChat 6.2.5 was among them. In users' hands the loader collected device and app
   details, encrypted them and sent them over HTTP to servers the attacker controlled.
   Sources: the Unit 42 report above and
   https://unit42.paloaltonetworks.com/malware-xcodeghost-infects-39-ios-apps-including-wechat-affecting-hundreds-of-millions-of-users/
4. **Mid-September 2015.** A Chinese developer flags odd behaviour and researchers name the
   malware (sources disagree on whether that was the 16th or the 17th). On 2015-09-17 Unit 42
   publishes its first report and the file host removes the files after notification.
   Source: https://unit42.paloaltonetworks.com/novel-malware-xcodeghost-modifies-xcode-infects-apple-ios-apps-and-hits-app-store/
5. **2015-09-18.** Unit 42 lists 39 infected apps. The count differed by who was scanning: a
   security vendor later said it had identified more than 4,000.
   Sources: the second Unit 42 report above,
   https://www.theregister.com/software/2015/09/23/xcodeghost-ios-infection-toll-rises-from-39-to-a-whopping-4000-apps/1238860
6. **2015-09-22.** Apple publishes how to validate Xcode. The check is one command,
   `spctl --assess --verbose /Applications/Xcode.app`; the expected source is the Mac App Store,
   Apple, or Apple System.
   Source: https://developer.apple.com/news/?id=09222015a

This example does not claim the malware stole passwords or did damage beyond information
collection, does not attribute the attack, and does not say Apple was negligent: review saw the
finished app, not the tool that built it.

## What this example re-enacts

Only the toolchain swap, step 2. It does not re-enact the forum post, the App Store, the apps or
the loader's traffic.

| Real world | In this example |
| ---------- | --------------- |
| Xcode as Apple ships it | `xcode-standin-7.0.tgz` from a "vendor site": a build driver and two SDK object files |
| the modified Xcode from a forum link | a `xcode-standin-7.0.tgz` from a "forum mirror": the same file name, the same files, plus two added files (`CoreServices-standin.o`, `IDEBundleInjection-standin.txt`) |
| the developer downloading it | `fetch.sh` run under `cilock run`, which records exactly which file was fetched |
| Apple publishing how to validate Xcode | a statement listing the vendor's toolchain digest, signed with the vendor key |
| a team enforcing the check before building | `cilock verify` of the downloaded archive against a signed policy, then a build that only runs if it passed |

## Simulated versus real

**Real:** the cilock binary, the attestation envelopes and their ed25519 signatures, the signed
vendor statement, the signed policy, the verification and its exit codes. All of it is in
`expected/` from an actual run.

**Simulated, and inert:**

- The toolchain. The two archives hold a few text files (`src/toolchain`, `src/injected`). A real
  Xcode is thousands of files; here "the toolchain digest" is the sha256 of one reproducible
  archive.
- The "loader". `CoreServices-standin.o` is a line of text that says it is a marker. `build.sh`
  "links" every `.o` under `sdk/lib` into the app by concatenating them, so a build with the
  forum toolchain ends up with the marker line inside the app. Nothing is compiled or run.
- The download. `fetch.sh` copies a local file. There is no network.
- The allowlist. The statement is invented for this example: a signed list of one digest,
  standing for "the vendor says these are mine". The check Apple published is `spctl`.
- The keys. See [Keys in these examples](../README.md#keys-in-these-examples).

## The rule and why it blocks

The episode's rule: **build toolchain digest must match the vendor-signed allowlist.**

**The rule as built:** *a toolchain download is accepted only if its sha256 is the subject of a
statement signed by the vendor key, and the download was recorded by an authorised workstation.* The
check runs on the downloaded archive, before the build.

The policy (`policy.template.json`, rendered to `expected/policy.json`) has one external
attestation, the allowlist, and one step, the recorded download:

```json
{
  "expires": "2099-01-01T00:00:00Z",
  "publickeys": { "<vendor keyid>": { "...": "..." }, "<workstation keyid>": { "...": "..." } },
  "externalAttestations": {
    "vendor-allowlist": {
      "name": "vendor-allowlist",
      "predicateType": "urn:attack-anatomy:toolchain-allowlist:v1",
      "required": true,
      "functionaries": [{ "type": "publickey", "publickeyid": "<vendor keyid>" }]
    }
  },
  "steps": {
    "fetch-toolchain": {
      "name": "fetch-toolchain",
      "functionaries": [{ "type": "publickey", "publickeyid": "<workstation keyid>" }],
      "attestations": [
        { "type": "https://aflock.ai/attestations/command-run/v0.2" },
        { "type": "https://aflock.ai/attestations/product/v0.3" }
      ]
    }
  }
}
```

- `externalAttestations.vendor-allowlist` is the **vendor-signed allowlist**. It is a bare in-toto
  statement, not a cilock collection. Its `subject` entries are the allowed toolchain digests.
  cilock searches for a statement of that predicate type whose subject includes the digest under
  verification, and requires that the vendor key signed it. `"required": true` means no statement,
  no pass.
- The step `fetch-toolchain` ties the archive to a recorded download. A policy that holds only an
  external is accepted by cilock, but it then refuses a verify of an artifact that no step
  binds ("not bound by any verified step"); the step is what binds the archive.

The vendor's archive is on the allowlist, so it passes. The forum mirror's archive has the same
name but different bytes, so no vendor-signed statement names its digest, and the external is
"not found". The hypothetical variant shows the signer matters: a statement listing the mirror's
digest, signed with a mirror key, is not accepted.

### Difference from the episode's rule

- **No signature check on the toolchain, an allowlist lookup.** The episode says a swapped Xcode
  "fails the signature check at build time". Here nothing verifies a signature on the toolchain
  itself. The forum copy is refused because **its digest is on no vendor-signed list**, and the
  signature that matters is the vendor's on the list.
- **The check runs on the download, not on the installed Xcode.** A file dropped into a genuine
  Xcode after install is not seen. See the next sections.
- **The vendor's list is a stand-in.** Apple's published check is `spctl --assess` (step 6), not a
  signed list of digests. The mechanism (a vendor-signed statement of digests, matched by subject)
  is real; the list is invented for the example.

## Commands

From this directory, on any machine with Docker:

```bash
./docker.sh run       # build cilock from this tree, run run.sh in a clean Linux container
./docker.sh check     # rerun and diff verdicts and exit codes against expected/
```

Or directly, with `cilock`, `openssl`, GNU `tar` and `sha256sum` installed:

```bash
./run.sh              # evidence in ./out
./check.sh
```

The commands that matter, as `run.sh` runs them (keys are in a temp directory):

```bash
# the vendor signs a statement whose subject is its toolchain digest
cilock sign -t application/vnd.in-toto+json -k vendor.key -f statement.json -o vendor-allowlist.json --offline

# the developer's download, recorded: once from the vendor, once from the forum mirror
cilock run --step fetch-toolchain -k workstation.key --workload manual --offline -a command-run \
  -o legit.att.json -- sh fetch.sh vendor-site/xcode-standin-7.0.tgz dist/xcode-standin-7.0.tgz
cilock run --step fetch-toolchain -k workstation.key --workload manual --offline -a command-run \
  -o attack.att.json -- sh fetch.sh forum-mirror/xcode-standin-7.0.tgz dist/xcode-standin-7.0.tgz

# the gate, once per download, with the same signed policy and the same evidence store
cilock verify legit/xcode-standin-7.0.tgz -p policy.signed.json -k policy-owner.pub \
  -a vendor-allowlist.json -a legit.att.json -a attack.att.json --offline
cilock verify attack/xcode-standin-7.0.tgz -p policy.signed.json -k policy-owner.pub \
  -a vendor-allowlist.json -a legit.att.json -a attack.att.json --offline
```

## Captured output

From `expected/run.log`, verbatim, with digests shortened (`…`) and long lines cut (` …`). Full
stderr of each verify is in `expected/<case>/verify.stderr`.

```
== 5. cilock verify against the policy (same evidence store for every toolchain)
verify legit: exit code 0
    verified: sha256:873b6b8b…6eb82f0f bound to step "fetch-toolchain" as a product/material leaf "dist/xcode-standin-7.0.tgz" (Merkle inclusion, root-verified)
verify attack: exit code 1
    denied: 1 external refused
        - required external attestation "vendor-allowlist" (predicateType=urn:attack-anatomy:toolchain-allowlist:v1) not found: searched for subjects [sha256:fe7dce3e…4c4f5031, sha256:96015b87…5a03eb98]; 0 candidate(s) found
-- hypothetical variant 4b (store also holds the mirror's own allowlist)
verify attack-signed: exit code 1
    denied: 1 external refused
        - failed to verify envelope: no valid signatures for the provided verifiers found for keyids:
== 6. build gate: build only with a toolchain that verified
build: app built with the legit toolchain
loader in app after legit: absent
build: the attack toolchain BLOCKED, no app built
loader in app after attack: absent
-- control: the same toolchain from the forum mirror used with no gate
loader in app after ungated build: PRESENT (INERT MARKER (aa02-xcodeghost): the real CoreServices object collected device data and sent it out. This stand-in is text and does nothing.)
RESULT: vendor toolchain passed, forum-mirror toolchain blocked
```

Reading it:

- **The vendor's toolchain passes, exit code 0.** Its digest is bound to the recorded download and
  named by a statement the vendor key signed.
- **The forum copy is refused, exit code 1.** The denial is not about the download: that was
  recorded and signed by the workstation. It says the required external attestation
  `vendor-allowlist` was not found: "0 candidate(s) found" for the digests searched. No
  vendor-signed statement names this archive.
- **Variant (not what happened).** If the mirror signs its own list naming its own file, the denial
  is "no valid signatures for the provided verifiers": the statement exists, but its signer is not
  the vendor key.
- **The control** shows what the gate protects: with no gate the forum toolchain builds an app and
  the loader's marker line ends up inside it. With the gate, no app is built.

## What the rule does not catch

The episode's own verdict, in `facts.md`, is that the check catches this for a team that records
the toolchain digest and enforces the policy at build time, and not otherwise.

- **A genuine tool that is itself malicious.** The signature proves who made a tool, not that it is
  safe. A signed, vendor-issued tool that carries a payload passes this rule, because its digest is
  on the vendor's list.
- **A check nobody runs.** The rule covers only machines that enforce it. A developer who skips the
  check, or checks once at install and never again, still ships the trojan. The real developers
  fetched the file from a forum, not through a recorded step; nothing here would have forced that
  download through `cilock run`.
- **A file dropped in after install.** Unit 42 warns that other malware could write the extra file
  into a genuine Xcode without special permissions. This example verifies the downloaded
  archive. A genuine archive that passes and is modified afterwards is not seen; catching it would
  mean checking the installed toolchain at every build, not only the download.
- **A team with no toolchain record.** If the download is not recorded and no allowlist exists, the
  policy has nothing to verify against.
- **Nothing for users or for app review.** Apple's review saw the finished app. This rule runs
  before the build on a developer's side and does nothing for anyone who already installed an
  infected app.
- **The allowlist is only as good as its owner.** A digest list signed by a vendor key is
  trustworthy to the extent that key stays safe. The key here is a local file.

## Files

```
README.md                  this file
run.sh                     the re-enactment (offline, deterministic)
check.sh                   rerun and diff against expected/; also replays the committed evidence
docker.sh                  build cilock from this tree; run in a clean Linux container
Dockerfile                 Debian slim plus openssl
policy.template.json       the policy; run.sh fills in the two throwaway public keys
pack.sh                    reproducible archive packer: overlays directories into one tarball
fetch.sh                   stand-in for the download: copies a local file
build.sh                   stand-in for building the app: links every sdk/lib/*.o into it
src/toolchain              the vendor's stand-in toolchain
src/injected               the two files the forum copy adds (one is the inert marker)
src/app                    the stand-in app source
expected/
  run.log                  the transcript run.sh prints
  policy.json              the policy as rendered
  policy.signed.json       the policy, signed by the policy-owner key
  vendor-allowlist.json    the vendor's signed statement (its subject is the vendor toolchain digest)
  vendor.pub  workstation.pub  policy-owner.pub   public halves, so expected/ can be verified offline
  legit/                   the vendor archive, attestation.json (its recorded download), verify.*
  attack/                  the forum archive, attestation.json (its recorded download), verify.*
  attack-signed/           the hypothetical variant: the mirror's own signed list and its verify output
```

Private keys are never written to `expected/` or anywhere in this directory.

## Captured how

`expected/` was captured by `./docker.sh refresh`: a Linux container (Debian 12 slim, GNU tar 1.34,
no network at run time) with `cilock` built from this repository's source (commit `a57a27ee277`, go1.27.3, linux/arm64). `check.sh`
passes on that capture: the regenerated `run.log` and exit codes equal `expected/`, and replaying
the committed evidence against the committed signed policy gives exit code 0 for the vendor
toolchain and non-zero for both attack cases.

The keys are throwaway local key pairs. See
[Keys in these examples](../README.md#keys-in-these-examples) for what a real pipeline would use.
