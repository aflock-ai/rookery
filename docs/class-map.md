# Class maps and review classes

A class map says which paths in a repository need extra scrutiny, and what
kind. Each entry pairs a glob pattern with one or more **review classes**. A
class is a plain name such as `critical`. A change that touches a path an entry
matches is in that entry's classes.

The map answers "which classes did this change touch". A policy answers "what
evidence does each class need". Keeping them apart lets the map change often
while the signed policy stays stable.

| Part | Status |
|---|---|
| File format, `classmap.Parse`, `ClassMap.Digest` (package `attestation/classmap`) | available |
| Matching changed paths against a map (`ClassMap.Classify`) | available |
| A policy step that names a class (`appliesTo`, policy v0.3) and the engine option that applies it | available |
| `cilock verify --class-map --changed-paths` (change list derived from git) | available |
| `cilock verify --unverified-changed-paths FILE` (caller-supplied list, warns, recorded as unverified) | available |

## File format

```json
{
  "entries": [
    { "pattern": "auth/**",   "classes": ["critical"] },
    { "pattern": "deploy/**", "classes": ["critical", "ops"] },
    { "pattern": "**/*.md",   "classes": ["docs"] }
  ]
}
```

`Parse` refuses an unknown member, data after the document, and an empty class
name. A pattern is not checked at parse time. See "How classes resolve" for what
a pattern that does not compile does.

## How classes resolve

`ClassMap.Classify` implements this section. The classes of a
change are the **union** of every entry that matches. There is no ordering, no
last match wins and no negation. Adding an entry can add classes to a path and
can never remove one.

- A rename matches on its old path or its new path. A move shown as a delete
  plus an add matches through the delete.
- Matching ignores ASCII case.
- Patterns use `*` and `?` within one path segment, `[...]` classes (`[^a]`
  negates), and `**` as a whole segment for any number of segments, zero
  included, so `a/**` matches `a`. Braces are not supported, and `[!` is not
  negation here (write `[^`). A pattern may not
  start with `/` or have an empty, `.` or `..` segment.
- A pattern that does not compile, that uses braces, or that contains `[!`
  matches every changed path, so a map that cannot be read does not pass a
  change unchecked. Doublestar-style matchers read `[!a]` as negation and this
  matcher would read it as a class holding `!` and `a`, so a map written for one
  would match less under the other; the pattern is refused rather than guessed.
  With a complete change list that has no paths there is nothing to hit.
- If the list of changed paths is incomplete (a timeout, or too large to
  list), every class the map names applies: each class-bearing entry is a hit.

## Worked example

With the map above:

| Changed path | Classes |
|---|---|
| `auth/login.go` | `critical` |
| `deploy/prod.yaml` | `critical`, `ops` |
| `docs/auth/README.md` | `docs` |
| `main.go` | none |
| `Auth/Login.go` | `critical` (case ignored) |
| `misc/login.go`, renamed from `auth/login.go` | `critical` (old path matches) |

A policy would then require, for example, a review by a different model for
class `critical` and leave `docs` alone. See "Policy steps that name a class".

## Evaluating a change

```go
c := m.Classify(classmap.Observed{
    Complete: true, // false, or omitted, means the change list is not whole
    Changes:  []classmap.Change{{Path: "auth/login.go"}, {Path: "b.go", OldPath: "a.go", Status: "R"}},
})
// c.Classes, c.Hits (pattern, why, matched paths), c.MapDigest
```

`Complete` defaults to false on purpose: a change list nobody vouched for is
treated as unreadable. `testdata/classify_vectors.json` holds vectors for a
second implementation. Cost, measured on a worker for 500 entries against 2,000
changed paths (a quarter of the patterns start with `**/`, which gets no prefix
shortcut): about 115 ms. Patterns that begin with a literal directory are
rejected from a path without calling the glob engine.

## Policy steps that name a class

A step in a policy of type `https://aflock.ai/policy/v0.3` may carry
`"appliesTo": {"class": "critical"}`. The step is then required only when the
change touches that class. A step with no `appliesTo` is always required.

```json
"steps": {
  "build":  { "name": "build", ... },
  "review": { "name": "review", "appliesTo": {"class": "critical"}, ... }
}
```

The caller gives the engine a class scope (`policy.WithClassScope`): the classes
touched, whether the change list was incomplete, and the map digest. Steps that
do not apply are dropped before any evidence is read. Rules:

- An incomplete change list makes every class the map names apply, so every
  conditional step with such a class is required. A class no map entry names
  holds no path, so its step cannot apply to any complete change either, and an
  incomplete one does not demand it.
- No class scope, with conditional steps in the policy, is a refusal
  (`class-scope-missing`), never "no classes touched".
- A policy whose steps are all conditional is refused (`all-steps-conditional`):
  a change that touches no class would pass with no evidence.
- A step may read a conditional step (`artifactsFrom`, `attestationsFrom`) only
  from the same class; otherwise it is refused (`conditional-step-referenced`).
- `appliesTo` outside a v0.3 policy is refused (`applies-to-needs-policy-v0.3`).
  A verifier built before v0.3 refuses the payload type itself, so it never
  verifies the policy with the clause dropped.
- Adding a class to the scope can only add required steps.

`Policy.Applicability(scope)` lists which steps applied and which did not.
`cilock sign` and `cilock policy publish` choose policy v0.3 on their own when
a step declares `appliesTo`.

## Verifying with cilock

```
cilock verify -p policy.signed.json -k policy-pub.pem \
  --class-map class-map.json --changed-paths --subjects sha1:$(git rev-parse HEAD) ./artifact
```

`--changed-paths` takes no file. Verify computes the change list itself, from
the git repository in the working directory, so the party being verified does
not supply it:

- base is the merge-base of `HEAD` and `--base-ref`; head is `HEAD`. Without
  `--base-ref` the base ref is the remote default branch (`origin/HEAD`, else
  `origin/main`, else `origin/master`).
- The list comes from `git diff --raw -z -M base head`. Statuses are `A`, `M`,
  `D`, `R` and `T`; a rename carries its old path, and a mode change shows as
  `M`.
- The list describes `HEAD`, so `HEAD` must be the commit under verification:
  one `--subjects algorithm:hex` must name `HEAD` in full (`sha1:<40 hex>`, or
  `sha256:<64 hex>` in a sha256 repository). Otherwise the list is incomplete.
  This stops a checkout of the base from standing in for another commit.
- Git configuration cannot narrow the list: verify runs `git diff` with
  `--no-relative` and `--ignore-submodules=none`, so a subdirectory working
  directory, `diff.relative` or `diff.ignoreSubmodules` change nothing. A
  submodule update is a changed path.
- The list is incomplete, so every class-scoped step is required, when
  anything cannot be read: no repository, no `HEAD`, a base ref that does not
  resolve, no merge-base (a shallow clone), a git failure or timeout, output
  over 64 MiB, or a status this reader does not know. Verify logs the reason.
- On the default branch itself `HEAD` is the base, so the list is empty and
  complete. Name the parent with `--base-ref` (for example `HEAD~1`) when you
  verify a commit that has already landed.

Verify logs the map digest, where the change list came from, the classes
touched and the steps it evaluated. With `--json` the verdict carries
`changeList` (`source`, `baseRef`, `base`, `head`, `complete`, `count`, and
`reason` when incomplete).

### Supplying the list yourself

```
cilock verify -p policy.signed.json -k policy-pub.pem \
  --class-map class-map.json --unverified-changed-paths changed.json ./artifact
```

```json
{"complete": true, "changes": [
  {"path": "auth/login.go", "status": "M"},
  {"path": "misc/b.go", "old_path": "auth/a.go", "status": "R"}
]}
```

This reads the file as given. The file is not evidence of anything: whoever
writes it decides which steps run. Verify prints a warning and the verdict
records `changeList.source` as `unverified`. Without `"complete": true` every
class-scoped step is required. `--changed-paths` and `--unverified-changed-paths`
cannot be combined, `--base-ref` applies only to `--changed-paths`, and either
needs `--class-map`. The cilockd MCP `verify` tool refuses
`--unverified-changed-paths`.

## The map digest

Two parties that hold the same map must compute the same digest. Encoding,
version 1:

```
tuples    = every (pattern, class) pair, sorted by class and then by pattern,
            comparing raw UTF-8 bytes, exact duplicates dropped
netstring = decimal(byte length) ":" bytes ","
canonical = "classmap.tuples.v1\n"
            then, for each tuple in order: netstring(class) netstring(pattern)
digest    = "sha256:" + lowercase hex of sha256(canonical)
```

Patterns are hashed as written, with no case folding and no trimming. The
length prefix keeps the framing unambiguous for any bytes, newlines included.
Digests cover pairs, so grouping classes into one entry or splitting them into
several does not change the digest. The empty map hashes the header alone.
`attestation/classmap/testdata/vectors.json` holds the vectors, with the
canonical string and the digest of each. A second implementation is correct
when it reproduces every one.

```go
m, err := classmap.Parse(data)
digest := m.Digest()
```

## Compared to CODEOWNERS

Both map paths to a review requirement. They differ in how overlaps resolve,
what they demand and how the demand is proved. The CODEOWNERS facts below are
from GitHub's "About code owners" page.

| | CODEOWNERS | Class map |
|---|---|---|
| Where it is read | The pull request's base branch ("pull requests use the version of CODEOWNERS from the base branch") | A map the verifier is given, which carries its own digest |
| Overlapping patterns | "The last matching pattern takes the most precedence", so a later line can remove owners | Union of every match. No ordering, no negation, adding an entry never removes a class |
| Negation | `!` does not work | None. A leading `!` is an ordinary character |
| Case | Paths are case sensitive | Ignores ASCII case, so a change cannot dodge an entry by changing the case of a path |
| What a line names | Who may approve: users or teams | What is required: a class, which a policy maps to evidence |
| Proof that it was met | An approval in GitHub's pull request state, enforced by the "Require review from Code Owners" branch rule. Approval from any one owner satisfies it | A signed attestation tied to the exact commit, base and repository, checkable offline |
| Protecting the file itself | You must add an entry that owns the CODEOWNERS file | The map is an input to verification. Widening it only adds classes, so it is safe by construction. A platform that manages the map can require a person for narrowing, the only way to ask for less |
| Change list unreadable or too large | Not a concept | Every entry hits |

The practical difference: with CODEOWNERS a later, more specific line is a way
to ask for less review. In a class map the only way to ask for less is to
narrow the map.
