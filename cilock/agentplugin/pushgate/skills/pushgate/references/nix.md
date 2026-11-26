# Record a step in a Nix project

Use this when the repository has a `flake.lock` or the machine runs its tools
from `/nix/store`, and the assigned policy asks for the `nix` attestor (a
`missing_evidence` command lists it, or `cilock policy guide` names it).

The `nix` attestor records facts: the hash, size and path of the working
directory's `flake.lock` bytes (not its parsed inputs), the profile the step ran with, the closure behind it with each
path's `narHash` recomputed from the bytes in the store, and the trust settings
in `nix.conf` (each file as written, not the effective settings). It does
not judge them. The policy compares them with what the human approved. `cilock tools show nix` prints the current fields and flags;
the CLI wins over this page.

## Wire it

1. Commit first. `flake.lock` is read from the working directory, and the
   evidence binds to the commit, so an uncommitted lock change records
   evidence for a tree nobody can check out.
2. Run the step under `cilock run`, with the profile the step really uses:

   ```
   cilock run --step <step> --attestations git,nix -- <command>
   ```

   Use the `command` from the refusal when there is one; this line only shows
   the shape. Passing `--attestations` replaces the default list, so keep every
   attestor the refusal's command names.
3. `nix` takes the profile from `--attestor-nix-profile`, else from the
   `NIX_PROFILES` entries, and records each profile with the store object it
   leads to. It searches for nothing else: not `~/.nix-profile` unless
   `NIX_PROFILES` names it, not `PATH`, not the system default. Name the
   profile the step uses, not one chosen because its closure would pass.
4. `nix` reads the closure with the runner's own `nix-store` (a root-owned one
   in `/nix/store`, reached through the system profile), never one found on
   `PATH`. Without one the attestation is signed with the reason in `gaps` and
   no closure, and a policy that requires a closure refuses it. Fix the
   environment; do not put a `nix-store` on `PATH` or drop the attestor.
5. `--attestor-nix-flake-lock <path>` names the lock when it is not
   `flake.lock` in the working directory.

## Reading what it records

- A store path hash (`/nix/store/<hash>-name`) comes from a build's inputs. It
  is not a content hash. The content evidence is `narHash`; `closureDigest`
  covers the recomputed value of every path.
- `closure[].narHashMismatch: true` means the bytes in the store do not hash to
  what Nix's database says (or the database has no value). Report the path;
  do not try to make it match.
- `gaps` says what the attestor could not record. An attestation with gaps is
  not a whole closure.
- Do not edit `flake.lock` to match the machine. The lock is the commit's
  claim; the machine either matches it or it does not.
