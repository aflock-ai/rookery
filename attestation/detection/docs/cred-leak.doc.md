---
title: cred-leak
description: The cilock cred-leak attestor runs a Gitleaks pattern scan over every product and prior attestor's JSON, with recursive decoding, recording redacted findings into signed in-toto evidence.
sidebar_position: 22
examples_repo: 39-secretscan
---

Runs a Gitleaks pattern scan over every product and every prior attestor's JSON, with recursive base64/hex/URL decoding (default 3 layers) so secrets hidden inside encoded blobs still surface.

**Renamed from `secretscan`.** A cilock that does not list `cred-leak` in `cilock attestors list` is older than the rename and takes `-a secretscan` and `--attestor-secretscan-<option>` instead. Newer releases still accept those spellings, with a deprecation warning, until cilock 6.0 removes them.

## What it captures

The predicate type is `https://aflock.ai/attestations/cred-leak/v0.2`. It has a `findings` array, always present (empty `[]` on a clean scan), and a `fingerprints` object, `{"scope": "run"}`, saying how the findings' fingerprints were keyed. Each `Finding` carries:

- `ruleId` — Gitleaks rule that fired, lowercased.
- `description` — human-readable rule description from Gitleaks.
- `location` — `attestation:<attestor-name>` for hits inside a prior attestor's JSON, or for a file the kind of read and the read's place among this attestor's subjects of that kind, counting from 1 in sorted subject-key order: `product:<n>` for a product, `file:<n>` for a working-tree file read under a `diff` or `tree` scope that is not a product, `index:<n>` for a staged copy, or `commit:<sha>:<n>` for bytes a newly reachable commit introduced, naming that commit. A location never holds a path or a digest of the bytes: a build chooses its file names and contents, so either can carry a credential, and a location is printed in denials (#25595). Sort the statement's subjects of that kind and take the n-th to find the file (`product:<path>`, `file:<path>`, `commit:<sha>:<path>`); the step's log also prints the path beside each finding. `consumedReports[].path`, `scope.productDigestMismatches[].path` and the keys of `scope.baselines` carry the same location, not the path. The predicate's top-level `locations` is `subject-ordinal` when its locations read this way; a predicate without it comes from an older producer, whose location is the subject key itself, so `product:1` there names the file `1`. `secretscan.ResolveLocation` resolves either for a finding, and `secretscan.ResolveFieldLocation` for any field: an older producer's `consumedReports[].path` and `scope.productDigestMismatches[].path` hold the bare product path (`gitleaks.sarif` for the subject `product:gitleaks.sarif`), not the subject key. Under `subject-ordinal` the keys of `scope.baselines` are locations too (`file:1`, not `file:go.sum`): a reader that looks a baseline up by subject key finds none and would take every finding as reported, so resolve each key with `ResolveFieldLocation` first. JSON replaces each byte of a name that is not UTF-8 with U+FFFD, so two files can store as one name and the stored names can sort apart from the raw keys the producer counted: `ResolveFieldLocation` resolves no location of a kind whose subjects hold U+FFFD or a byte that is not UTF-8, nor an ordinal spelled other than as the producer writes it (`product:01` and `product:+1` are not `product:1`), nor an ordinal from a statement whose subjects list a key twice or carry more than one of this attestor's type names (#25649). A `diff` scope covers every commit newly reachable from `HEAD`, not merely the difference between the base tree and the HEAD tree — a secret added in one commit and deleted in the next leaves both trees clean while the push still carries it — and for each commit the blobs it introduces relative to ALL of its parents, recursively, so neither a secret on a merged side branch nor one nested in a subdirectory of a root commit is missed. Ancestry is read from the commit objects' parent lines — never their dates, which rebases and wrong clocks set wrongly and anyone can set deliberately — rather than from `git rev-list`, because `.git/info/grafts` rewrites the parents git reports and `--no-replace-objects` does not disable it; a grafted or shallow repository is refused outright rather than scanned. Blobs already reachable from the base are not in scope. Every such blob is read from the object store unconditionally — git's own view of whether a path is dirty is never consulted, because `git update-index --assume-unchanged` makes it lie, and object replacement (`refs/replace/*`) is disabled on every git command so a substitute blob cannot stand in for the object a push carries. The index is read as its own source too — staging a secret and then restoring the working copy leaves bytes neither the commit nor the file on disk has — and those appear as `index:<n>`. Content already scanned for a path is not scanned again, so one set of bytes yields one finding whether it was read as a product, as a file, from the commit or from the index. Nothing but this attestor's own read may skip a read: a product another attestor labelled binary is still read, and binary-ness is decided from the bytes.
- `startLine` — line number in the source (Go field `Line`, JSON tag `startLine`).
- `fingerprint` — `hmac-sha256:` and the hex HMAC-SHA256 of the secret under a key drawn for this run. The key never leaves the process and is dropped when the scan ends. Equal fingerprints in one attestation are the same secret; nobody can recompute one afterwards, so a reader holding a guessed secret cannot confirm it. No byte of the secret, no plain digest of it and no score computed from it is recorded.
- `encodingPath` — the decode chain that surfaced the secret, listed outermost to innermost (e.g., `["base64","hex"]` means base64-then-hex was peeled off before the secret matched). Empty/absent on direct hits.
- `locationApproximate` — `true` whenever the finding came from a decoded layer, since line numbers in decoded payloads don't map cleanly back to the source file.

Scanned products are also added as `Subjects()` under the key `product:<path>`.

## When to use

On every CI build. Findings are **always** recorded as evidence in the signed collection — recording is the attestor's job, and it happens whether or not the build is gated. Pair with `--attestor-cred-leak-fail-on-detection` to *additionally* fail closed, so a leaked key blocks the run as well as being recorded against it. Without the flag, findings are recorded and the build still passes — useful for triage before turning the guard on, and the natural pairing with a verify-time policy that gates on `findings`.

## Recursive decoding

`scanBytes` in `scanner.go` walks each layer of content through three encoding scanners defined in `encoding.go`:

- **base64** — matches `[A-Za-z0-9+/]{15,}={0,2}` and the URL-safe variant; tries `StdEncoding` then falls back to `RawURLEncoding`.
- **hex** — matches `[0-9a-fA-F]{16,}` and requires even length.
- **url** — matches both consecutive `%XX` runs (3+) and tokens containing an encoded `%3D` (equals sign), then `url.QueryUnescape`s.

For each decoded payload that's long enough, the scanner recurses with `currentDepth+1`. Recursion stops at `min(maxDecodeLayers, maxScanRecursionDepth=3)` — the hard safety cap in `constants.go` is 3 regardless of flag value. Each level prepends its codec name to `encodingPath` and flags findings as `locationApproximate=true`.

## Flags

| Flag | Default | What it does |
|---|---|---|
| `--attestor-cred-leak-fail-on-detection` | `false` | Fail the run if any finding is recorded OR if any per-file/per-attestor scan errored. Findings are recorded in the attestation either way. |
| `--attestor-cred-leak-max-file-size-mb` | `10` | Skip files larger than this; `0` disables the limit. Also passed to Gitleaks as `MaxTargetMegaBytes`. |
| `--attestor-cred-leak-max-decode-layers` | `3` | Maximum encoding layers to peel; capped at the hard recursion limit of 3. |
| `--attestor-cred-leak-ignore-gitleaks-allow` | `false` | Report a finding even on a line that carries an inline `gitleaks:allow` marker. Set it when the scan gates a change, since the change's author writes the marker. Recorded as `scope.config.ignoreGitleaksAllow`. |
| `--attestor-cred-leak-config-path` | (none) | Path to a custom Gitleaks TOML config (decoded with `pelletier/go-toml`). When set, manual allowlist flags are ignored. Path exceptions (`paths` in `[allowlist]` or `[[allowlists]]`, under either `condition`) and path-scoped rules match the file's path relative to the working directory; they never exempt a prior attestation or command output. Path exceptions gitleaks wrote (`node_modules`, lockfiles, vendored trees, any path containing `gitleaks.toml`, and the unanchored `testdata`, `.*test\.go`, `go\.mod` and `(.*?)(jpg|gif|doc)` of its README examples and repository configs) never apply, however they reach the config: through `[extend] useDefault = true`, an `[extend].path` to a vendored copy, or a copy of the built-in config, a README example or gitleaks' own `.gitleaks.toml`. Any path pattern whose text gitleaks has shipped in any of those, at any v8 release or master commit, is dropped, including one the operator wrote on purpose; write it differently (`^testdata/` for `testdata`) to keep it. The built-in rules, regexes and stopwords are kept. Whoever pushes chooses a file's name, so any path exception, and any config file inside the scanned repository, is under the pusher's control. A relative `[extend].path` resolves against the directory of the config that names it, not the working directory, and a relative one inside the extended file is refused. A config that loads no rules, a key gitleaks does not read, `[extend].url`, and an `[extend].disabledRules` that cannot take effect fail the run instead of being ignored. Every file the config extends, at any depth, is checked the same way. An extend chain longer than the two levels gitleaks follows, a cycle, an extended file not named `.toml`, `targetRules` in an extended file (gitleaks applies them only in the config it is given), and a chain whose rules did not all load fail the run. |
| `--attestor-cred-leak-allowlist-regex` | (none) | Regex pattern for content to ignore. Repeatable. Ignored when `--config-path` is set. |
| `--attestor-cred-leak-allowlist-stopword` | (none) | Exact string to ignore. Repeatable. Ignored when `--config-path` is set. |
| `--attestor-cred-leak-scope` | `products` | Which files to scan: `products` (the files earlier attestors recorded), `tree` (every file under the working directory, `.git` excluded), or `diff:<base-ref>` (products plus every file changed since the merge-base of `<base-ref>` and `HEAD`, including untracked files). A `diff` base that cannot be resolved fails the run. |
| `--attestor-cred-leak-scan-attestations` | `true` | Scan the JSON of attestors that ran earlier in the step, which is where command-run stdout/stderr and the material inventory live. `false` scans files only. |
| `--attestor-cred-leak-include-glob` | (none) | Only scan paths matching this glob, relative to the working directory. One pattern; use brace alternation for several (`{src,cmd}/**`). |
| `--attestor-cred-leak-exclude-glob` | (none) | Never scan paths matching this glob; exclude wins over include. One pattern; brace alternation for several (`{**/,}{vendor,node_modules}/**`). |

When any scope flag is set the predicate gains a `scope` object (`files`, `baseRef`, `baseCommit`, `attestations`, `includeGlob`, `excludeGlob`, `productDigestMismatches`, `filesScanned`, `config`) stating what the findings cover, where `config` is how they were scanned: the custom config's `configDigest`, or the command-line `allowlist` when no config file is used, plus `maxFileSizeMB` and `maxDecodeLayers`. A gate can refuse a widened configuration, and treat a `scope` with no `config` as a producer too old to state one; a default scan records none, so existing predicates keep their shape. **Every subject carries the digest of the bytes this attestor actually read**, including `product:<path>`, which used to publish the digest the product attestor recorded — so when a file changed between the product snapshot and the scan, the subject named bytes nobody scanned. The two agree in the common case, so correlation with the product attestor is unchanged; when they disagree the scanned digest is published and the disagreement is listed in `scope.productDigestMismatches` (path, the product attestor's digest, ours), which also makes a default scan emit the `scope` object, because a file that changed between snapshot and scan is evidence a policy may want to deny on. Files read under `diff` or `tree` that are not products are located as `file:<path>` and recorded as subjects under the same key with the digest of the bytes read. Under `diff`, a file, index or commit copy does not report a finding (same rule, same secret) that the same path at `baseCommit` also yields at least as many times, because main already carries it, and `scope.lines` says so (`added`); `scope.baselines` names the base blob each read was compared with, keyed by the read's location. Products are never compared. A subject not listed there reported every finding: a path the base does not hold, a product, or one whose base copy is binary or over the size limit and so was never scanned itself.

## Output shape

```json
{
  "findings": [
    {
      "ruleId": "aws-access-token",
      "description": "AWS Access Token",
      "location": "product:1",
      "startLine": 42,
      "fingerprint": "hmac-sha256:9c1f…",
      "encodingPath": ["base64"],
      "locationApproximate": true
    }
  ],
  "fingerprints": { "scope": "run" },
  "locations": "subject-ordinal"
}
```

## Gotchas

- **v0.1 evidence is still read, and still leaks.** Before `cred-leak/v0.2` the attestor emitted `https://aflock.ai/attestations/secretscan/v0.1`, whose findings carried the first 8 characters of each match, unkeyed digests of each secret and its entropy (#14387). Verifiers decode v0.1 with a verify-only decoder (`cred-leak-v0.1`). A policy step naming `secretscan/v0.1` or `cred-leak/v0.1` accepts v0.2 evidence; a step naming `cred-leak/v0.2` refuses v0.1 evidence, which is how a policy asks for findings that cannot confirm a secret. Stored v0.1 envelopes cannot be edited without breaking their signatures: rotate any secret a v0.1 finding reported.

- **Fail-closed is strict.** With `--fail-on-detection`, `Attest()` errors not only on findings but also on accumulated scan errors (`scanErrors`). This is intentional (per the source comment): an empty findings list from a crashed Gitleaks call is otherwise indistinguishable from a clean scan, so an attacker who could induce a crash would bypass the guard.
- **The guard never costs you the evidence.** A detected secret is reported as an `attestation.DetectionError` — "I looked, and I found something you told me to reject." The workflow keeps that attestor's payload in the signed collection, so the run exits non-zero *and* the findings are recorded for post-incident analysis and verify-time policy. A **plain** error from `Attest()` means something different and stronger: the scan COULD NOT RUN, so its incomplete payload is deliberately excluded from the collection rather than being recorded as a clean result. That classification does not depend on `--attestor-cred-leak-fail-on-detection`: the flag decides whether a FINDING fails the run, never whether a file the scan could not read does. An empty findings list over files nobody could read is not a clean scan.
- **`config-path` replaces, not merges.** Supplying a Gitleaks TOML disables the manual allowlist entirely and logs `command-line allowlists ignored`. If you need both, fold your allowlist into the TOML.
- **The default scan reads products, not the tree.** With `-- true` (the Pushgate remedy line) nothing is written, so there are no products and the default scan covers only the prior attestations. A push gate that wants the changed files scanned must say so: `--attestor-cred-leak-scope=diff:origin/main`. The `scope` object in the predicate is how a verifier can tell which it got.
- **Post-product timing.** The lifecycle is `postproduct`, so the wrapped command has already run by the time fail-closed triggers. The guard prevents the leak from being signed and shipped, not from being executed locally. Use `cilock verify` with a policy that checks `findings == []` to gate downstream consumers.
- **No self-scan, no peer-scan.** `shouldSkipAttestor` skips the `cred-leak` attestor itself and any other `postproduct` attestor to avoid races and recursion.
- **Binary products and directories are skipped** via `shouldSkipProduct` (MIME-type check), so secrets compiled into binaries won't be caught here.
- **Every product is scanned; a scanner's own report is deduplicated, never skipped.** A SARIF report (`gitleaks --report-format sarif`, …) quotes every secret it found, so scanning it naively reports each one a second time as `product:<report>`. The attestor still scans the report like any other product — nothing in it is trusted, `tool.driver.name` included — and afterwards drops a finding inside it only when the report declares a result with the same rule id **and** the same (rule id, fingerprint) was found by this scan in some other location. A secret that exists only inside a "report", however it labels itself, is a real finding and `--fail-on-detection` fires on it. Parsed reports are recorded under `consumedReports` (path, sha256 of the bytes parsed, claimed driver, result count, `deduplicated` count) and remain in `Subjects()`. The sha256 is computed at read time and must equal the product attestor's digest; if the file changed in between, or no digest is recorded, the product is treated as ordinary (scanned, nothing deduplicated).
- **Hard 3-layer recursion cap.** `maxScanRecursionDepth` in `constants.go` is 3 — setting `--max-decode-layers` higher has no effect.
- **Partial env-value matches need most of the secret.** On decoded content the attestor also looks for a leading part of each sensitive environment value (a truncated leak such as `echo ${TOKEN:0:24} | base64`). Such a match is reported, with a `-partial` rule-id suffix, only when the decoded bytes carry at least half of the value and at least 8 characters of it. Decoded content is mostly not text — every sha256 in a material inventory, every `h1:` hash in `go.sum`, every lockfile integrity hash decodes to 32 bytes of noise — and a shorter prefix of *some* sensitive value in the caller's environment turns up in that noise on any large tree, which made the finding depend on who ran the scan. The half rule also keeps the prefix every secret of a kind shares (the HS256 JWT header, PEM armor, `ghp_`) from matching a different secret of the same kind.
- **Which environment values are matched.** A value becomes a literal match rule only when its key is sensitive by the default list or `--env-add-sensitive-key`, is not named by `--env-allow-sensitive-key`, and the value has at least 8 characters. Locations and identities never are, whichever pattern catches them: `PWD`, `OLDPWD`, `HOME`, `TMPDIR`, `TMP`, `TEMP`, `SHELL`, `USER`, `LOGNAME`, `SSH_AUTH_SOCK`, `GIT_AUTHOR_NAME`, `GIT_AUTHOR_EMAIL`, `GIT_AUTHOR_DATE`, GitLab CI's `CI_RUNNER_SHORT_TOKEN` (the runner's public identifier, part of every build directory), `CI_COMMIT_AUTHOR`, `CI_PROJECT_PATH_SLUG` and `GITLAB_USER_LOGIN` (the username of whoever started the pipeline, which the gitlab and git attestations record; it stays masked in the environment attestation), and any key ending in `PATH`. GitLab's credentials (`CI_JOB_TOKEN`, `CI_JOB_JWT`, `CI_REGISTRY_PASSWORD`, `id_tokens` values) stay secrets. The masking globs are broad on purpose (`*PWD*` for `PASSWORD` spellings, `*PAT*` for `GITHUB_PAT`), which is harmless when the action is to mask a value but reported the working directory as a leak in every attestation. `--env-capture-allowlist` decides only what the environment attestor records; a key it leaves out is not thereby a secret.

## CLI example

Real secret-pattern scan against the wrapped command's outputs. Surfaces real findings (or none) and gates the build via `--attestor-cred-leak-fail-on-detection`.

```bash
# cred-leak is a postproduct attestor — it inspects the command's
# captured products and opened files (via the ptrace spy) for secret
# patterns. The wrapped command should be the real workload whose
# output you want scanned (a build, an install, a config render),
# not a synthetic echo.
cilock run --step build \
  --signer-file-key-path key.pem --outfile attestation.json \
  --attestations cred-leak,environment,git \
  --attestor-cred-leak-fail-on-detection \
  -- go build -o bin/myapp ./cmd/myapp
```

Validated against a real directory tree with `--fail-on-detection` enabled. See the full real-data example at [https://github.com/aflock-ai/attestor-compliance-examples/tree/main/39-secretscan](https://github.com/aflock-ai/attestor-compliance-examples/tree/main/39-secretscan).

## See also

- [Catalog row](../reference/attestor-catalog)
- [Concepts: secretscan attestor](../concepts/attestors#secretscan-attestor)
- [Defending against supply-chain attacks](../tutorials/defending-against-supply-chain-attacks)
- Upstream: [witness/secretscan.md](https://github.com/in-toto/witness/blob/main/docs/attestors/secretscan.md)
