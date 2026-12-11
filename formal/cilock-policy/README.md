# Formal model: cilock policy verification (Lean 4)

A Lean 4 model of what `cilock verify` decides: `Policy.VerifyWithExternals`
(`attestation/policy/policy.go`) and the verified source that feeds it. It
covers DSSE signature checks against the policy's keys, roots and timestamp
authorities, functionaries and certificate constraints, the hardening flags,
the timestamp constraint, the signed-subject anchor, the step gate (Rego and AI
are one opaque predicate), attestationsFrom, artifactsFrom pruning, externals,
commit binding, the subject fan-out guard, the lazy witness and `about`, and the
SLSA provenance check (#9827) on every collection attestation and every external.

The model has two verdicts over the same pieces:

- **`verifyAsBuilt`** is the code at the commit the citations pin. Its
  attestationsFrom Rego context is read before artifactsFrom pruning.
- **`verifyFixed`** is the same pipeline iterated to a joint fixed point:
  every step is re-gated with a context read from the surviving collections,
  until the survivors repeat. It is the proposed semantics for
  testifysec/judge#9813. The soundness theorems are proved for it, and the
  as-built verdict is refuted where it differs.

The exported theorem is `policy_sound` (`CilockPolicy/TrustProofs.lean`). It
says: under the `Assumptions` bundle, a passing verify means the policy was
admissible and there is a joint fixed point on which every step has a survivor.
Every survivor is named for its step, anchored on a seed by a signed subject,
signed by a credential a functionary admits (for a certificate: its root vouched
for it, and its TSA-proven time is inside the validity window and not after the
clock), gated with Rego that read only survivors, and chained to a surviving
upstream collection on every artifactsFrom edge. A master theorem (`cilock_sound`,
formal/cilock) is meant to consume it.

**Read the signer clause narrowly.** Signature, chain and RFC 3161 checking are
not in this model: `Sig.ok`, `Cert.chainsTo` and `TsToken.ok` are inputs. The
world facts in `policy_sound` ("its key holder signed it", "its root vouched for
it") come from the `Assumptions` bundle, and `assumptions_iff_tsaNotFuture`
proves that bundle is inhabited exactly when TsaNotFuture holds: `signed`,
`vouches` and `existedAt` can all be `True`. `policy_sound_observed` states the
same theorem with no Assumptions, in terms of what the verdict observed (an
`ok` signature by a functionary-admitted credential; for a certificate, a
policy root and a policy-TSA time inside the validity window). The only
difference is the clock bound on the TSA time. The signer path never checks
it: not this model's triage, not `attestation/dsse/verify.go`, and not
`attestation/timestamp/tsp.go` (modelled in formal/signing-trust, which
validates the TSA chain at the token's own genTime). Only a step with a
`timestampConstraint.maxAge` compares a TSA time with the clock: it refuses
when the EARLIEST verified time is after now + 5 minutes
(`timestamp_constraint.go`, `tscOk`, `timestamp_sound`). On every other step a
policy TSA that issues a future-dated token is trusted, not caught.

`maxAge` bounds the TSA time, not the signing time. A token is an unsigned
attribute over the signature bytes and proves only that the signature existed
by genTime, so anyone holding an old envelope can replace its token with a
fresh one and pass `maxAge` (or `notBefore`). `timestamp_sound` is exact about
the TSA times it is given; it says nothing about when the key signed. The
EnforceTimestampSignerFreshness hardening flag (`Hardening.sigFresh`, off by
default and outside EnforcedHardening, so `Hardening.enforce` leaves it off)
ties `maxAge` and `notBefore` to the signer's credential, and is modelled
(`SignerFreshness.lean`): `retimestamp_refused` (an envelope whose matched
signers all hold a certificate issued before now − maxAge − 5 minutes fails the
step whatever tokens it carries), `raw_key_refused`, and `sigFresh_monotone`.
It holds only as far as a certificate's NotBefore bounds its key's use
(keyless: one key per signature); the certificate is unsigned envelope data
too, so a CA that re-issues certificates over one key lets a newer certificate
ride on an old signature, and the model takes the certificate as presented.

The spec is the asset, not the proofs. If the engine changes, the model can be
rebuilt from `CilockPolicy/Verify.lean` and its citations in a day. The proofs
then say which properties still hold.

## Build and gates

```bash
cd formal/cilock-policy
lake build                            # Lean 4.34.1 via elan; no Mathlib
jade check formal-citations           # recompute every cite: hash
go test ./attestation/policy -run 'TestFormal(Differential|Holdout)'   # from the rookery root
```

A clean build (`rm -rf .lake/build && lake build`) takes **21.0 s wall** (measured 2026-11-16) on an
M-series Mac. `CilockPolicy/Audit.lean` prints `#print axioms` for 140
results. Every one lists only `propext`, `Quot.sound` and `Classical.choice`,
and a `#core_axioms` command (`AuditCmd.lean`) over the same list fails the build on
any other axiom; `Negative.lean` builds a theorem on a foreign constant and asserts the
command rejects it.

Every Go citation is a `-- cite: <path>:<start>-<end> sha256:<hex>` line at the
end of its comment block. The path is
relative to the rookery root, and the hex is the SHA-256 of those lines.
`jade check formal-citations` fails when the cited Go changes. Re-read the code,
update the model, then run `--fix`.

## Differential test

`lake exe cilock-policy-eval` is the model as a program. It reads JSON cases
and prints verdicts. `attestation/policy/formal_diff_test.go` runs the real
engine (batch and streamed arms) and the Lean binary on the same cases and
fails on any disagreement. It uses random cases (`-formal-diff-n`,
`-formal-diff-seed`) plus the counterexample traces, including allowedUntracked
under enforce, under warn, excused by a glob, and not excused by `/*`, and the
hardened-git SHA-1 subject arm (bare, case-folded digest, git namespace; null
OID, foreign or case-variant namespace, no segment boundary, not hardened). The
engine runs under `EnforcedHardening()`, read from the engine, never a
hand-copied flag list: such a list missed EnforceAllowedUntracked, and the test
then agreed with a model that ignored the flag. Rego is a fixed three-module
catalog mirrored in `CilockPolicyMain.lean`.

The test has two arms over the same generator. `TestFormalDifferential` hands
the engine hand-built verification results: DSSE and the subject guard are a
fake that applies the two rules, raw-key signers only, and like `MemorySource`
returns only collections carrying every required type. It is fast and carries
the #9813 sensitivity check. `TestFormalDifferentialRealSource`
(`formal_diff_real_test.go`) mints every case for real: the statement is
marshalled and signed with `dsse.Sign`, raw keys by ECDSA keys the policy
embeds, certificates by leaves under test roots (directly, or through an
intermediate the signature presents or withholds), each signature carrying
real RFC 3161 tokens from test TSAs at the case's times. The envelopes go
through a `MemorySource` and `source.NewVerifiedSource` with the options
policyverify builds from the policy (its keys, roots and TSAs), so DSSE, chain
building at the TSA time, the signed-subject guard and the decode of the
signed payload all run, batch and streamed. The model reads the same case:
`Sig.ok`, `Cert.chainsTo` and `TsToken.ok` are what the case minted. Beyond
the raw-key cases it adds random certificate cases (certificate functionaries
over common name, SAN lists and roots; tokens from listed, unlisted and
corrupted TSAs inside and outside the validity window; maxAge on a quarter of
the steps) and 25 pinned ones, each with its intended verdict. The raw-key
cases are also run through the fake arm, which must agree with the real one.
As a sensitivity check, a lying source hands back the signed envelope with a
different projection (the required attestor, or the seed subject, that the
signed payload lacks): the model and the real arm refuse, and reading the
projection the way the fake arm reads a source passes. Fulcio extensions,
policy OIDs and assurance levels are not generated; they keep their own
differentials (`TestFormalDifferentialAssurance`, the holdout). Every case carries the engine's spelling relation (`diffTypeEqv`), and the random cases mix witness.dev and aflock.ai spellings of one type; `TestFormalDifferentialTypeEqv` pins the class cases against the engine's verdicts and checks that the model without the relation refuses the legacy spelling. Commit binding is in the differential too: about a third of random cases bind a commit (`WithCommitBinding`) and carry git attestors of every spelling naming the commit, another, or none; `TestFormalDifferentialCommitBinding` pins six verdicts against the engine. On the fake arm this exercises the engine's decoded-collection branch of `witnessCommitHashes`; on the real-source arm the git attestors are signed, so the signed-payload branch (`signedCommitHashes`) runs too. The
engine ships the #9813 fix (#9860), so the reference is `--fix9813`
(`verifyShipped`: the attestationsFrom ∪ artifactsFrom acyclicity validator,
then the round-bounded fix). As a sensitivity check, the test requires the
pre-#9860 as-built model (no flag) to disagree with the engine on the #9813
trace.

`TestFormalDifferentialSignerFreshness` (`formal_diff_freshness_test.go`) runs
EnforceTimestampSignerFreshness on the real source: a grid of six timestamp
constraints (maxAge, notBefore, both, notAfter only, maxAge with notAfter, none)
by 25 signer shapes (a certificate issued long before, 60 seconds either side of
the now − maxAge − 5 minutes bound, at and just before the policy's notBefore,
and keyless-fresh, each with a token at two times; a raw key with a token, a
stale token and none; stale and fresh certificates side by side, with the fresh
one unmatched; a fresh certificate whose own token is late beside a raw key)
by the flag on and off, plus 600 random cases with the flag mostly on and
notBefore and notAfter added. It pins eleven verdicts, requires that the flag
never turns a grid FAIL into a PASS, and, as a sensitivity check, requires a
model with the flag stripped to disagree with the engine. The clock-dependent
bound is exercised with a 60 second margin, since the engine reads `time.Now()`
a moment after the case's base; the exact boundary is `skew_boundary`.

`TestFormalDifferentialSLSAProvenance` (`formal_diff_slsa_test.go`) runs the SLSA provenance
check (#9827) on the real source: the step requires one attestation and the collection carries
one or two extra ones, SLSA v1, the pre-#9827 `v1.0` type, or an unrelated type with a
provenance-shaped body, with every builder class (absent, null, malformed, ambiguous key,
invalid URI, workflow ids in four spellings, an empty id, node ids exact and not) signed by
certificates under test roots that carry a Fulcio Build Signer URI and/or URI SANs (a matched
certificate, an unmatched one, a certificate whose extension names a node, one with two URI
SANs, a raw key). The `id` / `node` / `invalid` classes are computed from the engine's own
`url.Parse`, `LooksLikeNode` and `ParseNodeSPIFFEID`. 1,002 cases (684 grid over 19 builder
shapes by 3 types by 12 signer shapes, 300 random, 18 pinned verdicts), batch and streamed
arms, **0 mismatches**; 745 carry provenance (108 admitted, 637 refused); 541 are refused
only by the check, and a model with `Options.slsa` off disagrees with the engine on those 541,
so the harness sees the check. It also requires that the check never turns a fail into a pass.
Externals are not in this arm: `CilockPolicyMain.lean` decodes none, so `extSlsaOk` is proved and traced.

`TestFormalDifferentialGlobs` runs `cilock-policy-eval --glob` against the two
matchers the verdict reads: the cert-constraint matcher (`certGlob`, RE2 since
#9867) and the allowedUntracked matcher (`untrackedAllowed`, the same RE2
translation with `/` as separator). It enumerates every pattern of up to three
tokens over `a b * ** ? /` against every value of up to four characters over
`a b /`, about 44,700 questions. For the allowedUntracked matcher it adds the
whole grammar the RE2 translation reads (`sepGlob`, Verify.lean: classes and
negated classes, ranges, escapes, nested braces, and `}` and `,` outside
braces): every pattern of up to three characters over
`a * ? / { } , [ ] ! - \` that the engine compiles, against every clean value
of up to three characters over `a b / , } -`, plus pinned realistic patterns
(`vendor/**/*.go`, `/tmp/build/cilock{,.exe}`, `**/[!.]*.go`). Two more kinds
hold the ref-glob rule (a URI SAN or extension glob that contains `@`
compiles with `@` as the separator, #18819 and #19467): `uri` asks
`listOk` on a one-entry URI list (Go: `checkSANConstraint("uri", …)`) and
`ext` asks `extFieldOk` (Go: `checkExtensions` on one field), each on every
pattern of up to three tokens over `a A * ** ? @` against every value of up
to four characters over `a A @` (the upper-case letter exercises the URI
fold, which stops at the first `@`), plus pinned workflow identities: the
injection `…/acme/evil/…/x.yml@refs/heads/p/.github/workflows/release.yml@refs/heads/main`
against `…/acme/*/…/release.yml@refs/heads/main` (refused), the legitimate
identity (admitted), a ref that differs only in case, and a ref that
contains `@`. That is 56,644 more, 352,997 questions in all, and none
disagree. `v6_re2_grammar` checks the headline answers by
`decide`.

Run against the gobwas matcher allowedUntracked used before, the same
enumeration disagrees on 2,496 cases. 2,312 are gobwas admitting a path the
model refuses: the `**` overlap (`a**a` matched `a`, `/**/` matched `/`,
`vendor/**/x.go` matched `vendor/x.go`) and gobwas's reading of an unclosed
`{` (`a{a` matched `aa`), which the RE2 translation refuses to compile. 184 are
gobwas refusing a path the pattern describes: a run of three `*` (`a***`
refused `a`) and an empty alternative (`*{}` refused `a`). Which patterns are
valid is not modelled; the differential only asks about patterns the engine
compiles.

## Files

| file | what |
|---|---|
| `Types.lean` | shared vocabulary: digest, subject, certificate, credential, signature, TSA token, collection, envelope |
| `Policy.lean` | policy, step, functionary, certificate constraint, hardening, options |
| `Trust.lean` | DSSE, functionary validation, certificate constraint, timestamp constraint, triage |
| `Verify.lean` | subject anchor, gate, step phase, artifact pruning, externals, both verdicts |
| `Assumptions.lean` | the named cryptographic and third-party hypotheses, over the evidence being verified |
| `NonVacuity.lean` | a certificate policy with a TSA where a verify passes and the Assumptions hold; and, for the theorems with a shape or Rego hypothesis, a policy and evidence where `RegoPermInvariant` (`rego_permInvariant_inhabited`, `order_independent_inhabited`), `Monotone`/`MonotoneTs` (`monotone_inhabited`) and `Junk` (`flood_inhabited`) hold and the verdict is `true` |
| `Lemmas.lean`, `Soundness.lean` | pruning facts; Theorem 1 for the fixed semantics |
| `TrustProofs.lean` | `policy_sound`, Theorems 2 and 4, V7 |
| `Vacuity.lean` | V1, V2 at the functionary level |
| `Linking.lean`, `LinkingOptions.lean`, `Order.lean` | Theorems 3, 5, 6, 7; L1-L6; V2-V5 |
| `Launder.lean`, `TrustCounterexamples.lean`, `LinkingCounterexamples.lean` | kernel-decided traces |
| `Holdout.lean` | three real policies, encoded after the model |
| `Bound9813.lean`, `BoundProof.lean` | the #9813 fix's round loop (1c49f05539): its bound for step lists in topological order, a counterexample outside the ordered validator, and the gap to the shipped one |
| `TypeEqv.lean` | the gate's type spellings (`typeMeets`, `Options.typeEqv`) |
| `CommitSpelling.lean` | commit binding across git spellings, by trace |
| `SignerFreshness.lean` | EnforceTimestampSignerFreshness: re-timestamp defence, raw-key refusal, monotonicity, non-vacuity |
| `Slsa.lean` | the SLSA provenance check (#9827): `slsaRefusal`, `stepSlsaOk` (every attestation, the step's matched signers), `extSlsaOk` |
| `SlsaProofs.lean` | `slsa_sound`, the refusals, monotonicity, and the traces |
| `AuditCmd.lean`, `Negative.lean` | `#core_axioms` (fails the build on a non-core axiom) and its negative test |
| `Audit.lean` | `#print axioms` and `#core_axioms` |
| `CilockPolicyMain.lean` | the differential-test entry point |

## Results

"proved" means for the fixed semantics unless noted. Traces are `decide`d by
the kernel.

| # | statement | result |
|---|---|---|
| 1 | pass ⇒ every step has a survivor that is authorized, anchored, gated, chained, and (under enforce) consumes no untracked material | **proved** (`policy_sound`; with no Assumptions, `policy_sound_observed`). "Authorized" means an `ok` signature input by an admitted credential; the world predicates add only TsaNotFuture (`assumptions_iff_tsaNotFuture`). Not vacuous: the Assumptions range over the evidence, and `assumptions_inhabited` exhibits them holding for a certificate policy with a TSA that passes (an unscoped TsaNotFuture is refuted by `unscoped_tsaNotFuture_refuted`). **Refuted for as-built**: `Launder.flooded_passes` (#9813). Also: a raw key needs no timestamp, and evidence timestamps are compared with expiry only through `TsaNotFuture` (`timestamp_after_expiry_passes`) |
| 2 | no cross-step reuse | proved (`no_cross_step`) |
| 3 | subject binding | proved: a matchable SIGNED subject's algorithm:value key is a normalized seed (`anchor_sound`). The algorithm label is compared (`l2_algorithm_label_compared`; the #9816 gap, fixed by #9863) |
| 4 | expired never passes; unmatched signer never contributes | proved (`expired_fails_*`, `untrusted_never_triaged`, `unknown_key_no_verifier`) |
| 5 | attestationsFrom well-founded | proved (`attestationsFrom_wellFounded`): cyclic or self-referencing policies fail before any search |
| 6 | order independence | proved (`order_independent`), assuming Rego is blind to input.steps order (the engine sorts by Reference; References assumed unique) |
| 7 | flood resistance | proved for evidence no step authorizes, in both directions, for both verdicts (`flood_resistant*`). **Refuted** for authorized-but-pruned evidence as-built (#9813), and PASS→FAIL with the fan-out guard on (`fanout_flood_flips`, documented, opt-in). The guard counts only authorized candidates that carry every required type (`fanoutCounted`), so a collection the gate must refuse cannot make a digest a hub and the verdict does not depend on whether the source pre-filters by type (`fanout_untyped_not_counted`; engine: `fix/fanout-count-required-types`) |
| L1 | anchor soundness | proved (`anchor_sound`): no BackRef hop exists |
| L2 | exact digest match | proved for subjects since #9863 (`l2_algorithm_label_compared`; refuted before, #9816); proved-by-trace no downgrade on artifact hops (`l2_no_downgrade`) |
| L3 | no transitive laundering | proved (`no_laundering`); refuted as-built (#9813) |
| L4 | BackRef non-forgeability | proved per collection (`l4_backrefs_irrelevant`); BackRefs are never followed (`l4_backref_not_followed`) |
| L5 | termination and bounds | pruning always reaches its fixed point within fuel (`prune_fixed`). An artifactsFrom cycle passes the joint fixed point, and since #9860 the engine refuses it at validation (`l5_artifact_cycle_passes`). A non-settling joint iteration fails closed (`l5_oscillation_fails_closed`) |
| L6 | flood independence on the link graph | as Theorem 7, including the fan-out count over typed authorized candidates (`fanoutCounted`) |
| V1 | no arbitrary signer | literal form **refuted**: an all-`"*"` functionary passes the static validator and admits anyone from the root (`v1_all_star_admits_anyone`). Proved: under enforce there is no IMPLICIT wildcard (`listOk_nonvacuous`, `fValidate_enforce`); an empty list passes only for an absent field in a constraint that names the signer elsewhere (`listOk_empty_needs_pin`, `fp11_pinned_empty_admits`, `fp11_pinned_empty_forbids_email`). With a flag off: `r3_181_off_admits`, `r3_184_off_admits` |
| V2 | hardening monotone | proved per functionary (`fValidate_mono`) and at verdict level for the monotone class (`hardening_monotone`). Benign counterexample with a timestamp constraint (`v2_timestamp_counterexample`) |
| V3 | commit binding | proved for witnesses and externals (`commit_bound`, `external_commit_bound`). A git attestation is read under every spelling the engine resolves to git/v0.1 (`gitHashes` through `typeMeets`): the witness.dev alias binds, every git attestation must name the commit whatever its spelling, and git/v0.2 is not git (`CommitSpelling`). Before, the model read only the aflock.ai spelling, so it refused a witness.dev binding the engine accepts |
| V4 | about only widens reach | proved: it changes no per-collection decision; outside v0.2 it is refused (`about_irrelevant`, `about_needs_v02`) |
| V5 | lazy = eager | proved (`lazy_eq_eager`) |
| V6 | allowedUntracked enforced | **holds since #9862** under EnforceAllowedUntracked (EnforcedHardening, the cilock CLI and Judge default): an untracked material refuses; warn passes it; a glob excuses it; `*` stays in one segment (`v6_untracked_material`). `a**a` does not excuse `a` (`v6_overlap_not_allowed`), which the engine matches since it left gobwas. requireAll holds (`requireAll_consumes`) |
| V7 | timestamps | proved (`timestamp_sound`, `verifier_times_tsa`, `triage_skew_irrelevant`). Only TSA-verified times of functionary-matched signatures count. The earliest is judged, the bounds are exact, and the skew option is never read |
| V8 | signer freshness (flag on) | proved: with the flag on and a `maxAge` or `notBefore`, a step that triages has a functionary-matched certificate signer whose NotBefore is at least now − maxAge − 5 minutes and at least notBefore, and whose own verified times meet the constraint (`triage_needs_fresh_cert`); so an envelope whose matched signers all hold certificates issued before the bound fails whatever tokens it carries (`retimestamp_refused`, `_expired`, `_notBefore`), and a raw or KMS key never passes (`raw_key_refused`). The flag only refuses (`sigFresh_triage_mono`, and at verdict level `sigFresh_monotone` for steps with no attestationsFrom, externalFrom or fan-out, a timestamp constraint allowed). Not vacuous: the same re-stamped envelope passes with the flag off and fails on (`restamp_flag_decides`, `restamp_refused_by_theorem`), a raw key likewise (`raw_key_flag_decides`), a keyless certificate passes with it on (`keyless_passes_flagged`), and the 5-minute boundary is exact (`skew_boundary`) |
| V9 | SLSA provenance (#9827) | proved: a passing verify has a joint fixed point on which every attestation of every surviving collection, required by its step or not, is backed (`slsa_sound`): no `provenance/v1.0` type (`legacy_refused`, `legacy_never_survives`), a builder that reads and parses, a node id only when exact and a functionary-matched certificate has exactly it as its one URI SAN, a workflow identity only when a functionary-matched certificate carries it as its Build Signer URI. A certificate that matches no functionary and a raw key back nothing (`keys_back_nothing`, `key_signed_claim_refused`). It only refuses (`slsa_monotone`, `passedFor_slsa_mono`, `extPassed_slsa_mono`), and the refusal never reads `step.atts` (`slsa_ignores_requirements`). Externals: a required one has a backed passing candidate. Not vacuous: backed provenance passes, the same evidence with another workflow's signer is refused and passes with the check off (`provenance_backed_passes`, `provenance_unbacked_refused`, `slsa_check_decides`), and so for the legacy type, an unmatched certificate, a raw key, node exact / inexact / two URI SANs / URI only in the extension, unreadable builders and externals |
| T1 | type spellings | the gate files an attestor under every `attestation.EquivalentTypes` spelling of its type, as the engine does (`typeMeets`, `Options.typeEqv`). The relation is an input, computed from the engine's own `EquivalentTypes` by the differential test, never a hand copy. Proved: with no relation the gate is the exact-type gate (`typeMeets_nil`), and a different type meets a requirement only through a declared pair (`typeMeets_sound`). By trace: witness.dev and aflock.ai spellings meet both ways (`legacy_spelling_meets`), the cred-leak v0.2 upgrade reads as v0.1 and not the reverse (`upgrade_one_way`); the exact gate the model used before refuses the legacy spelling the engine accepts (`exact_gate_refuses_legacy`) |
| #9813 bound | the fix converges within len(steps)+1 rounds | **proved** for policies whose step list is a topological order of attestationsFrom ∪ artifactsFrom (`validateAcyclic`): `fix9813_converges`. **Not proved** for every policy the shipped validator accepts: `unionAcyclic` takes an acyclic graph in any order, and `bound_scope_gap` is such a policy outside the theorem; its result is the unique joint fixed point, so it decides exactly as `verifyFixed` (`jointFixed_unique`, `verifyFix9813_eq_verifyFixed`). **Refuted** under the old validator: a combined cycle that settles on PASS after m+1 rounds is refused at 3 (`Bound9813.m3_refused`, `m3_converges_later`, `bound_counterexample_validators`); reproduced on the engine |

VSA emission, VSA-as-evidence and Rego/AI internals belong to the sibling
evaluator model (formal/cilock-evaluators).

## Holdout

Three real policies were set aside before modelling:
`scripts/dr/verification.policy.json` and `deploy/dist/self-host-minimal.policy.json`
(testifysec/judge; the second was deleted in #17004), and this repository's `deploy/cilock/release.policy.json`.
Their functionaries were encoded afterwards, together with a GitHub Actions
keyless certificate shape. All 7 predictions match the engine
(`attestation/policy/formal_holdout_test.go`). One prediction was
**`deploy/cilock/release.policy.json` is refused by default `cilock verify`**:
as held out it left dnsnames/emails/organizations empty, and
RejectEmptyConstraintEmptyField is on by default. #9866 then set those lists to
`"*"`; `release_prediction` keeps the held-out policy and
`release_prediction_after_9866` shows the shipped one is admitted.

## Not modelled

- Certificate chain building, KMS keys, and RFC 3161 parsing are abstracted
  to observations (`Cert.chainsTo`, `Sig.ok`, `TsToken.ok`) that the
  Assumptions interpret.
- HardeningOptions.EnforceTimestampSignerFreshness is modelled (`Hardening.sigFresh`,
  `signerFresh`, `signerFreshOk`, Trust.lean), with these gaps. The model has one
  non-certificate credential, `Cred.key`, for both a raw and a KMS key; the
  engine treats every verifier that is not an X.509 verifier alike, so the two
  agree. A maxAge that is not a Go duration is not a case (the engine fails
  closed, the model's maxAge is a number). The differential mints a fresh key
  per leaf, so two signatures by one key id (the engine's per-key dedupe and
  merged times) are not exercised against the real source. Threshold signers are
  not modelled (every step leaves it at 0), so the per-threshold-signer arm of
  the flag is not covered. Nested externals are out of the flag's scope in the
  engine and out of this model. Rego that reads `input.collection.tsaTime`
  is the author's own rule and is not covered.
- Two lines the conformance baseline found no vector or package test pinning, both left unmodelled on purpose because
  neither changes a verdict (2026-12-11): the artifact-pruning loop's fall-through when nothing was pruned
  (`policy.go` `verifyArtifactsPrune`, the `continue` after `len(surviving) == len(result.Passed)`), which on a step with no
  passing collections would add a spurious aggregate rejection entry, not change pass or fail; and the dedupe key's
  binding of the source reference for an empty envelope (`policy.go`, the `len(env.Payload) == 0 && len(env.Signatures) == 0`
  arm), which can only under-merge candidates (a duplicate survives), never grant. Pin them if rejection text or
  deduplication ever becomes a contract.
- Step map key ≠ Step.Name (refused under EnforceStepNameCoherence). The model
  takes them equal. RejectDuplicateRegoPackage is a Rego concern.
- Cert globs without `@`: `*` and `?` only; `{…}` and `[…]` are literal. A
  URI SAN or extension glob with `@` (a ref glob) is read with the whole
  grammar and `@` as the separator (`sepGlobOn`, the allowedUntracked
  matcher's translator), as the engine compiles it.
- Legacy URI aliases, detached manifests, inventories and the inclusion-proof
  seed bridge (`cilock/cli/inclusion_bridge.go`).
- How inline leaves fold to the signed root. `Statement.leavesOk` is an
  observation; the model does not know that `VerifyInlineRoot`
  (`plugins/attestors/inclusion-proof/inline_root.go`) accepts two leaf
  constructions, content-only and the pre-#5559 path-bound one, nor the
  fixed-digest-length argument that keeps them apart. Those are pinned by
  Go tests (`inline_root_test.go`, the captured path-bound fixtures in the
  product and material attestors), not by a proof.
- The artifact pass updates in place in name order; the model updates all
  steps from the state at the start of the pass. Both converge to the same
  greatest fixed point. That equivalence is argued, not mechanized.
- The external-assignment bound of 64, AI and Rego-timeout refusals (#9872),
  and the empty-result diagnostic probe (it only adds rejections).
- Step.RequiredArtifacts (#9946) and ExternalAttestation.CommitSubject
  (#10067): every step and external here leaves them empty.
- allowedUntracked path cleaning: material paths are taken as already clean,
  so the engine's refusal of a path that only cleans to a covered one is not
  modelled. `{…}`, `[…]` and `\` in its globs are literal here.
- The per-round gate memo (#9860): it replays verdicts and changes none.
- The gate's `collection.Errors` refusal (`step.go`) is covered, not missing:
  every error `verifyCandidate` (`attestation/source/verified.go`) attaches
  (signature failure, no passing verifier, the subject guard, an undecodable
  signed payload) comes with no passed verifier, so `triage` already refuses
  the collection. `authorized` cites that function by hash, so an error path
  that kept its verifiers would fail `jade check formal-citations`.
- The trace-companion refusal (`gateOneContext`, `ResolveTraces`): a
  command-run/v0.3 collection whose companion trace cannot be loaded is
  refused even though it verified. It is refusal-only for that collection,
  but in the joint fixed point a refused collection is no longer a survivor,
  so a downstream Rego gate no longer reads it. That is evidence going
  missing, which the model's guarantees already exclude: they are about the
  survivors, and the source chooses which evidence to return.
- The SLSA provenance check (#9827, `checkSLSAProvenance`) is composed into
  `verifyFixed` (`Slsa.lean`), with these gaps. The JSON walk that reads
  `runDetails.builder.id` and the classifiers (`url.Parse`, `LooksLikeNode`,
  `ParseNodeSPIFFEID`) are observations (`Attestor.builder`), as `Sig.ok` is; the
  walk is modelled and differential-tested in `formal/ci-provenance`, and the
  classes the differential here feeds the model come from the engine's own functions.
  Lower-casing is ASCII (Go folds the Kelvin sign). A certificate URI is compared
  as the string the case gives, where Go compares `url.URL.String()`.
  The externals arm is proved and traced but not run against the engine
  (`CilockPolicyMain.lean` decodes no externals), and the nested latest-decides marking
  (`mark(false)`) and `env.Attestor == nil` are not modelled. `Options.slsa` is a
  model switch the engine does not have, for monotonicity and the sensitivity check.
- `data.rookery.predicateType` (#9827): Rego is an opaque predicate here, so
  the signed type the verifier hands it is part of that opaque input.
