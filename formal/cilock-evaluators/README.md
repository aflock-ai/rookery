# cilock policy evaluators: a Lean 4 model

A machine-checked model of how cilock's policy engine turns evaluator
results into a verdict, and of what a Verification Summary Attestation (VSA)
proves when a later verification consumes it. It covers:

- **Rego.** `EvaluateRegoPolicy` / `evaluateRegoInput` in
  `attestation/policy/rego.go`, the deny-only convention, the
  duplicate-package hardening flag, the unread-`allow` refusal
  (`regoallow.go`), the missing-field refusal (`regostrict.go`) and the
  deadline refusal (`regorefusal.go`).
- **AI policies.** Validation (`ai_validate.go`), the generative provider
  (`ai.go`), the typed-decision Jev provider (`ai_jev.go`), the checks
  `EvaluateAIPolicyWithProvider` holds every provider to (one answer per
  policy, status exactly PASS or FAIL, answered by the policy's own model),
  and the pass/fail mapping.
- **The step gate.** `gateOneContext` in `step.go`: how Rego and AI verdicts
  combine per attestor, per required type, and per collection.
- **External attestations.** The envelope gate and the external result
  (`policy.go`), plus the verify aggregation `VerifyWithExternals`.
- **Externals keyed by evidence** (`subjectFrom`, `external_subject_from.go`):
  per-collection admission after the steps.
- **VSAs.** Emission (`plugins/attestors/policyverify`) and consumption as an
  external attestation (`plugins/attestors/vsa`).

Trust and linking are not modelled here: functionaries, signatures, subject
search and cross-step artifact linking are covered by `formal/cilock-policy`.
They enter as inputs. A collection reaches the gate already
functionary-authorised, and a step's pass bits are whatever trust, linking and
this gate produced.

Lean `v4.34.1` (pinned in `lean-toolchain`). Core only, no Mathlib.

## Build and run

```bash
lake build                                   # model, proofs, audit, oracle binary (~21 s clean)
go test ./attestation/policy -run TestFormalDifferential -v   # Go vs Lean, from the rookery root
```

Every theorem is closed. `CilockEvaluators/Audit.lean` prints
`#print axioms` for each exported result, and every line lists only Lean's
core axioms (`propext`, `Quot.sound`, `Classical.choice`). There is no
`sorry`, no `native_decide` and no user axiom.

## Layout

| File | What it models |
| --- | --- |
| `Types.lean` | Shared vocabulary: `Digest`, `PolicyDigest`, `Subject`, `VerifierIdentity`, `Timestamp`, `Verdict`. A later common library can replace this one file by refinement; no proof looks inside these types. |
| `Rego.lean` | The Rego evaluator with its unread-`allow`, missing-field and deadline refusals, E1/E2/E3 for Rego, and the hoisted-negation hazard it now closes. |
| `Ai.lean` | AI policies, both providers, the response checks (`checked`), the gate, E1/E2/E4/E5 for AI. |
| `Gate.lean` | Step gate, external gate, verify aggregation, **`evaluators_fail_closed`**. |
| `Vsa.lean` | VSA emission and consumption, `Assumptions`, **`accepts_default_passed`**, **`vsa_default_policy_sound`**, **`vsa_exact_policy_sound`**, `vsa_non_amplification`, `vsa_default_non_amplification`, and the non-vacuity `Witness` section. |
| `Verdict.lean` | Failure verdicts: deny reasons over the error tree (`denies`), no-verdict failures and the `cilock verify` exit code (`noVerdict_exits_two`, `failure_never_zero`), `first_denied_drops_the_rest`; reading a VSA's stepResults (`passed_vsa_no_denials`, `denied_reads_failed`). |
| `Nested.lean` | Nested externals (`childPolicyDigest`, `timestampConstraint`): the newest admitted child VSA decides, at its signed time. **`latest_sound`**, **`parent_sound`**, `admit_time_is_signed`; `tsa_ordering_restamp_passes` refutes ordering by TSA time. |
| `SubjectFrom.lean` | Externals keyed by evidence (`subjectFrom`): decided per passed collection of a step, by a build admitted for that collection's own key. **`sound`**; `mix_refused` against `naive_admits_mix` (the once-per-release reading admits a clean untrusted scan beside a failing trusted one); `untrusted_builds_refused`; `no_reach_refuses` and `source_error_refuses` (a refusal, never a verdict); the served-main question is each external's, at its own path (`served_asked_per_external`), and no hook (`no_served_hook_refuses`, before any search) is told apart from a hook that errs (`served_error_refuses`, only where asked; `no_hook_versus_failed_hook`). What a served answer must mean: a main on main AND containing the admission base, or the scan misses a revert (`current_scans_the_push`, `holds_admits_older_main`). |
| `Holdout.lean` | Predictions for four real test fixtures (below). |
| `Oracle.lean`, `CilockEvaluatorsOracleMain.lean` | The model as an executable (`cilock-evaluators-oracle`) for differential testing. |
| `Seeded/Json.lean`, `Seeded/Rules.lean` | The seeded Rego rules of `cilock policy` (`cilock/cli/policy_rules.go`), one function per rule over a JSON value type, following the Rego text rule by rule, including the total accessor `field()`, the unguarded `object.get` the tracing rules use (`oget`: a type error on a non-object, which StrictBuiltinErrors makes a refusal) and Rego's undefined-is-deny reading. |
| `Seeded/Proofs.lean` | What each seeded rule admits: E8 below. All nineteen rules are bound to OPA by `TestFormalDifferentialSeededRules`. |
| `Seeded/Oracle.lean` | The `seeded` case kind of the oracle. |
| `Audit.lean` | `#print axioms` for every result. |

## Results

"Proved" means a Lean theorem over the model. "Refuted" means a concrete Lean
trace, checked by `decide`, showing that the stated property does not hold as
built.

| # | Property | Status | Theorems |
| --- | --- | --- | --- |
| E1 | Fail-closed evaluators | **Proved.** Parse errors, OPA faults, an undefined `deny`, a non-collection `deny`, an unread `allow`, an admit that rests on a missing input field, invalid policy sets, provider errors and refusals, malformed, mistyped or out-of-schema answers, a wrong response count, and model mismatch all reject. The 30 s deadline is a refusal, never a pass or a deny (#9872). The former boundary, an undefined sub-expression *inside* a deny body, was **refuted as built** by the first version of this model (`hoisted_negation_admits_missing_field`, testifysec/judge#9820) and is **fixed by #9869**: after an admit, `regostrict.go` asks Rego whether any read an admitting deny body depended on was undefined, and refuses. The model takes the probe's report as an input; which reads it covers (not positive reads in helper rules, for one) is stated in `regostrict.go` and not modelled. | `Rego.eval_pass_iff`, `Rego.*_rejects`, `Rego.refused_only_on_deadline`, `Gate.env_rego_deadline_refuses`, `Gate.optional_external_rego_deadline_is_refusal`, `Rego.hoisted_negation_missing_field_rejected`, `Rego.missing_read_never_passes`, `Ai.gate_pass_iff`, `Ai.provider_error_rejects`, `Ai.jev_failures_refuse` |
| E2 | Conjunction | **Proved, exact combinator.** A collection passes iff it is named for the step, the step requires something, the collection has no verification errors, every required type is present, and every attestor of every type passes every Rego module (one conjunctive query) and every AI policy, with one exact `PASS` per policy. A passing duplicate cannot shadow a failing one. | `Gate.gate_passed_iff`, `Rego.modules_conjunctive`, `Gate.no_shadowing`, `Gate.verify_accepts_iff`, `Ai.gate_pass_all_pass` |
| E3 | Polarity | **Proved as deny-only.** The verdict reads only `<pkg>.deny`; the value of `allow` is never queried. A module that defines no `deny` cannot pass. A module that defines an `allow` no deny rule reaches is refused before evaluation (#9870, `regoallow.go`, which uses `regopolarity.go`'s reachability index), so `deny := []` with `allow := false`, which **passed as built** in the first version of this model (`both_defined_allow_false_passes`, testifysec/judge#9820), is now an error. Duplicate packages merge unless `RejectDuplicateRegoPackage` is set. | `Rego.only_deny_is_read`, `Rego.allow_is_inert`, `Rego.neither_rejects`, `Rego.allow_unread_rejects`, `Rego.both_defined_allow_unread_rejected`, `Rego.duplicate_package_merged_by_default` |
| E4 | AI determinism | **Proved for typed decisions.** The verdict is `decideAnswer decision answer`, with a constant reason string. Every bound is inclusive (`>=` and `<=`), and `deny` wins over `allow`. On the generative path the verdict is the model's own `status` text. | `Ai.jevOne_verdict`, `Ai.*_inclusive`, `Ai.choice_deny_wins`, `Ai.generative_status_is_model_output` |
| E5 | Model pinning | **Proved on both paths.** Jev requires a `jev-X.Y.Z` name and `resolved == requested`. The generative path was **refuted as built** by the first version of this model (`generative_model_not_verified`, testifysec/judge#9820): the verdict recorded the policy's model and never learned which model the server ran. **Fixed by #9871**: the Ollama reply's `model` must equal the policy's, and `EvaluateAIPolicyWithProvider` refuses any answer whose recorded model is empty or differs, for every provider. | `Ai.jev_model_pinned`, `Ai.generative_model_pinned`, `Ai.generative_other_model_refused`, `Ai.gate_pass_all_pass` |
| E6 | VSA exact policy | **Proved under `Assumptions`, on both paths.** The engine itself guarantees the signature, the requested subject and an allowed signer, and, unless the external sets `admitFailedVerdicts`, a PASSED result: `checkVerdict` (`attestation/policy/vsa_verdict.go`) refuses any SLSA or Pushgate verification summary whose signed `verificationResult` is not exactly `PASSED` before Rego and AI run (`accepts_iff`). **Default path:** acceptance implies the admitted VSA's result is PASSED for ANY consumer Rego, including none, with no `ExactPolicyRego` (`accepts_default_passed`, `accepts_default_iff`); with a Rego that checks only digest and freshness (`PolicyFreshRego`) the admitted VSA is also about the expected policy and fresh (`vsa_default_policy_sound`). **Opt-in path** (`admitFailedVerdicts: true`): the result is whatever the consumer's Rego makes of it, and the former theorem needs `ExactPolicyRego` (`accepts_optin_iff`, `vsa_exact_policy_sound`). Policy digest and freshness are never checked by the engine. `unforgeable` is scoped to the candidates a verify is handed (`World.presented`): over every candidate it contradicts `honestVerifier` for any allowed signer (`Witness.unscoped_assumptions_unsatisfiable`), so the earlier statement of E6 and E7 held vacuously. `Witness.witAssumptions` builds the bundle on a concrete world, and each theorem has an instance (`Witness.default_sound_inhabited`, `optin_sound_inhabited`). | `Vsa.accepts_iff`, `Vsa.accepts_default_passed`, `Vsa.accepts_default_iff`, `Vsa.accepts_optin_iff`, `Vsa.vsa_default_policy_sound`, `Vsa.vsa_exact_policy_sound`, `Vsa.vsa_sound_core`, `Gate.env_verdict_refusal_rejects`, `Vsa.Witness.failed_default_refused`, `Vsa.Witness.failed_optin_follows_rego` |
| E7 | VSA non-amplification | **Proved under the same premises, on both paths.** An accepted VSA stands for a real upstream run that accepted, under the byte-identical policy, about the requested subject. On the default path the consumer's Rego needs no result check (`vsa_default_non_amplification`). | `Vsa.vsa_non_amplification`, `Vsa.vsa_default_non_amplification`, `Vsa.vsa_non_amplification_core`, `Vsa.emit_sound`, `Vsa.emit_refusal_none` |
| E8 | Seeded rules fail closed | **Proved for all 19 rules.** No rule admits the empty predicate, whatever its fill value (`admits_empty`); evidence that is not a JSON object is refused by every rule (`admits_nonobject`); a rule that reads only its own predicate gives the same verdict with or without an attestationsFrom edge (`admits_wrapped_eq`). Per rule, an admitted predicate has every decision field present with the kind the rule compares, and meets exactly the condition of the rule table in `docs/design/cilock-policy-init.md` (`*_sound`, `*_iff`). The malformed-evidence cases Codex found on #10194 are theorems: a non-empty findings list, even of `null`, is never clean (`secretscan_nonempty_findings_refused`), and every SARIF level an admitted result carries is in the enum (`sarif_levels_in_enum`). Numbers are integers (the oracle refuses a fraction). | `Seeded.admits_empty`, `Seeded.admits_nonobject`, `Seeded.admits_wrapped_eq`, `Seeded.*_empty`, `Seeded.*_sound`, `Seeded.commandSucceeded_iff`, `Seeded.productRecorded_iff`, `Seeded.secretscanClean_iff`, `Seeded.slsaProvenance_iff`, `Seeded.traced_iff`, `Seeded.settled_iff`, `Seeded.secretscan_nonempty_findings_refused`, `Seeded.sarif_levels_in_enum` |

Two further facts matter to anyone composing on this model. `Vsa.policy_subject_matches_every_artifact`: every VSA of a policy names that policy's digest as a subject. And `Gate.refusal_is_not_a_verdict`: a refusal, an AI refusal or a Rego deadline, never becomes a completed pass or fail.

### Assumptions

Everything the VSA results trust is stated as a named field of
`Vsa.Assumptions`, and no definition depends on it:

- `unforgeable`: a verified DSSE signature means the named signer produced exactly those bytes.
- `honestVerifier`: an allowed identity signs only VSAs that `emit` produced from a real run.
- `digestInjective`: collision resistance of the digest over exact bytes.

AI provider honesty is **not** assumed, and since #9873 nothing is assumed
about the provider code either: `EvaluateAIPolicyWithProvider` enforces the
provider contract (one answer per policy, each exactly `PASS` or `FAIL`)
for any provider (`Ai.checked_contract`). Both in-tree providers also honour
it on their own (`Ai.ollama_contract`, `Ai.jev_contract`).

## Code binding

Every citation of code in these Lean files is a line of the form

```
-- cite: <path>:<start>-<end> sha256:<hash>
```

The path is relative to the rookery root. The hash is SHA-256 over the exact
bytes of lines `start..end`, each line including its trailing newline. When
the code under a citation changes, the hash stops matching. Re-read the code,
correct the model if its meaning changed, then re-stamp.

The hash is the anchor and the line span is a hint. The checker searches the
file for a span of the same length with that hash and passes when exactly one
exists, wherever it now sits, so an edit that only moves the code fails
nothing. `jade check formal-citations --fix` rewrites the hint. No match, or
more than one, fails.

## Differential testing

`attestation/policy/formal_differential_test.go` generates random cases, runs
the real Go code on each, pipes the same cases to `cilock-evaluators-oracle`,
and fails on any disagreement. Without the binary it skips. The four suites:

- **rego.** Random module sets: duplicate packages, parse errors, every `deny` shape including builtin faults, the hoisted negation and a positive read of the same missing field, an unread and a read `allow`, and the hardening flag on and off.
- **ai.** Typed decisions through the real Jev provider against a local server. Replies cover transport failures, HTTP errors, malformed bodies, model mismatch, and missing, bad, mistyped and out-of-range answers. Bounds are biased to their edges.
- **gate.** `gateOneContext` with random collections, Rego, and an in-process provider, including outcomes that break the contract and answers that name no model or another model.
- **vsa.** Externals-only policies consuming VSA candidates with varied subject, signer, signature, result, policy digest and age, under three consumer Rego shapes and with `admitFailedVerdicts` set at random. The oracle takes the flag per external (`admitFailed`) and the model's external gate applies the engine's verdict check itself, so the consumer is the one the Rego text states (a default external with no Rego is the model's `none` consumer behind the verdict check; an earlier driver remapped it to `resultOnly`).

Results at the time of writing: 3 seeds × 3,000 cases × 4 suites, then the
default 600 per suite, with **0 mismatches** after one triaged model gap. That
gap was a Jev refusal of a score ladder shorter than two levels, which
`Validate` accepts and the provider refuses (`invalid_score_levels`). The Go
behaviour is the fail-closed one, and the model was corrected. Planting a
wrong hardening flag or a wrong signer check in the oracle produced 29 and
84 mismatches respectively, so the harness does see differences.

Re-run on 2026-09-25, after the model was brought up to #9869 to #9873: the
model as first merged disagreed with the code on 12 of 600 rego cases (the
missing-field refusal) and 53 of 600 gate cases (the response checks and
the missing-field refusal). The updated model reads three more inputs, which
the driver now emits: each module's unread `allow`, the missing-field
probe's report, and the model each gate response names. The rego suite also
gained an unread and a read `allow`, and a positive read of the missing
field; the gate suite, answers that name no model or another model. After
the update, seed 1 at 600 cases and seeds 7, 31, 977 and 4242 at 3,000
cases gave **0 mismatches** in all four suites. No suite generates a Rego
deadline, so the deadline refusal (`Rego.refused_only_on_deadline`,
`Gate.env_rego_deadline_refuses`) is checked by proof only.

### Seeded rules

`TestFormalDifferentialSeededRules` (`cilock/cli/formal_seeded_rules_differential_test.go`) evaluates every rule in `ruleTemplates` with the verifier's own evaluator (`policy.EvaluateRegoPolicy`) and the oracle on the same case: an admitted base per rule, then one to three random mutations (deleted keys, values of the wrong kind, boundary numbers, empty and path-traversal strings, SARIF references by index, id, rule object and sub-rule id), a quarter of them behind an attestationsFrom wrapper. Each rule must have at least one admitted case, and a rule the oracle does not know is a failure. Measured against the seven rules on main at 5de89acda3: seeds 20260928, 1, 2, 3 and 7 at 2,000 cases per rule, 14,000 cases each (about 29% admitted), 0 mismatches. The model as first written tracked the stack rather than main and disagreed on 95 of 2,800 cases (seed 20260928, 400 per rule): tests-pass counts must be nonnegative and `skipped` numeric, SARIF reads `rule.index`, `rule.id`, sub-rule ids, `toolComponent`, overrides and policies, and govulncheck-no-reachable does not read `scanRoots` on main. #10195 added bases for the twelve later rules and measured all nineteen: seeds 20260928, 1, 2, 3 and 7 at 2,000 cases per rule, 38,000 cases each, 0 mismatches. The model as first written for those twelve disagreed on 115 of 7,600 cases (seed 20260928, 400 per rule). Some were the model's errors: Rego raises on `object.get` of a non-object, the govulncheck side checks every count against the list and totalFindings, and digests are hex (slsa at least 32 digits, products-from exactly 64). The rest were fail-opens in the rules, fixed in the Rego: trace-present admitted non-object processes, trace-writes had no normalization check and dropped a `false` path (a set reference `touched[x]` evaluates to its element, so a `false` element fails the body), credential reads had the same hole, govulncheck-vex-covered did not require `scanRoots`, and VEX statements, review entries and products-from leaves raised or not depending on iteration order (now read through `field()`).

## Holdout

Four real fixtures were chosen before the model was written and never used to
tune it:

| Fixture | Cases | Model prediction | Go test |
| --- | --- | --- | --- |
| `TestJevProviderContractThresholdsAreLocal` | 6 threshold cases | pass, fail, fail, pass, pass, fail | PASS |
| `TestJevProviderContractRefusalsAreNotFindings` | 12 reply classes of its 19 | refusal, no response | PASS |
| `TestExternal_09_TwoExternalsSamePredicateDifferentRego` | 1 | `accepted false`, no error | PASS |
| `TestRed_D_NonStringDenyMustFailClosed` | 1 | `deny` | PASS |

All predictions held on the first build, and all four tests still pass
against the code of #9869 to #9873.

## Abstractions to know about

- **Numbers.** float64 is modelled as fixed point with ten decimals. Comparisons are exact; decimal-to-binary rounding is not modelled.
- **OPA.** Not modelled. The model takes OPA's `deny` value per package, a fault flag and whether the fault is the deadline, whether a module's `allow` is unread (`regoallow.go`), and what the missing-field probe reported (`regostrict.go`). The Rego texts the differential emits are what tie those abstract values back to OPA.
- **Jev.** Answer shape checks beyond kind, range and option membership (distribution sums, legends) collapse into "does not parse". Request grouping by model and state is not modelled.
- **SLSA provenance (#9827).** `checkSLSAProvenance` adds one more refusal
  per collection attestation and per external candidate (the pre-#9827
  `provenance/v1.0` type, by name, and an unbacked builder identity), alongside
  Rego and AI. It can only reject, and `Gate.gate_passed_iff` does not list it
  as a conjunct. Under nested semantics (`Nested.externalLatest`) the refusal is recorded as that candidate's failed verdict, so a refused latest candidate still decides (`TestLatestExternalRefusedBySLSACheckStillDecides`). Its decision is modelled in `formal/ci-provenance`
  (`BuilderIdentity.lean`, `TestFormalDifferentialSLSABuilderIdentity`).
- **Opt-in Rego hardening.** `HardeningOptions.EnforceRegoComparableTypes`
  refuses an admit when evaluating the deny rules ran an ordering
  comparison of two values of different types (`regotypes.go`). It is off by default and
  not yet in `EnforcedHardening`, and not modelled: it runs only after an
  admit and can only turn it into a refusal, so every property that holds
  without it still holds with it.
- **Opt-in Rego hardening.** `HardeningOptions.EnforceRegoTraceUndefined`
  adds an observer on the engine's own evaluation (`regotrace.go`) beside the
  probe rules as the missing-field check after an admit, and either refuses.
  It is off by default and not in `EnforcedHardening`. The model takes the
  combined report as an input, so `Rego.missing_read_never_passes` holds with it on or off.
- **Signed predicateType.** Rego modules also read `data.rookery.predicateType`
  (#9827). The model's per-package `deny` value is already whatever OPA
  returned on that input, so nothing here changes.
- **Envelope order.** When a candidate both fails its signature and names another subject, the model treats it as unbound. That order belongs to the verified source, which the trust model owns.
