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
| Matching changed paths against a map | next change |
| A policy step that names a class (`appliesTo`) and `cilock verify` support | after that |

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

This section describes the matching change that follows. The classes of a
change are the **union** of every entry that matches. There is no ordering, no
last match wins and no negation. Adding an entry can add classes to a path and
can never remove one.

- A rename matches on its old path or its new path. A move shown as a delete
  plus an add matches through the delete.
- Matching ignores ASCII case.
- Patterns use `*` and `?` within one path segment, `[...]` classes, and `**`
  as a whole segment for any number of segments. Braces are not supported.
- A pattern that does not compile, or that uses braces, counts as a hit. A map
  that cannot be read must not pass a change unchecked.
- If the list of changed paths is incomplete (a timeout, or too large to
  list), every entry counts as a hit.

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
class `critical` and leave `docs` alone. The policy step that names a class is
planned as `appliesTo: {class: "critical"}`. Until it ships, a verifier cannot
select steps by class.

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
