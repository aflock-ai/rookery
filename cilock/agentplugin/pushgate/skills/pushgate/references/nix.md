# Record a step in a Nix project

**Not available yet.** cilock does not have a `nix` attestor: it is not in
`cilock attestors list`, and the `--attestor-nix-*` flags below do not exist.
Every command on this page fails with `attestor not found: nix`. If a refusal
or policy asks for `nix` evidence, stop and tell your human. The rest of this
page describes the planned attestor.

Use this when the repository has a `flake.lock` or the machine runs its tools
from `/nix/store`, and the assigned policy asks for the `nix` attestor (a
`missing_evidence` command lists it, or `cilock policy guide` names it).

The `nix` attestor records facts: the hash of the commit's `flake.lock` and its
locked inputs, the profile the step ran with and the closure behind it, and,
when the step is traced, each `/nix/store` binary it executed. It does not
judge them. The policy compares them with what the human approved.
`cilock tools show nix` prints the current fields and flags; the CLI wins over
this page.

## Wire it

1. Commit first. `flake.lock` is read from the working directory, and the
   evidence binds to the commit, so an uncommitted lock change records
   evidence for a tree nobody can check out.
2. Run the step under `cilock run` (which always records `command-run`, so
   the executed binaries can be mapped to store paths), with the profile the
   step really uses:

   ```
   cilock run --step <step> --attestations git,nix -- <command>
   ```

   Use the `command` from the refusal when there is one; this line only shows
   the shape. Passing `--attestations` replaces the default list, so keep every
   attestor the refusal's command names.
3. `nix` finds the profile from `NIX_PROFILES`, then `~/.nix-profile`, then the
   `/nix/store` entries of `PATH` (a `nix develop` shell). If the step runs
   under a profile that is not the default, name it with
   `--attestor-nix-profile <path>`. Name the profile the step uses, not one
   chosen because its closure would pass.
4. `nix` needs the `nix` binary on `PATH` to read the closure. Without it the
   attestation is signed with the reason in `gaps` and no closure, and a policy
   that requires a closure refuses it. Fix the environment; do not drop the
   attestor.
5. `--attestor-nix-full-closure` lists every closure member. Add it only when
   your human wants to see which path differs. It makes the attestation large.

## Reading what it records

- A store path hash (`/nix/store/<hash>-name`) comes from a build's inputs. It
  is not a content hash. The content evidence is `narHash`, which the closure
  digest covers.
- `execs[].inClosure: false` means the step ran a store binary that is in no
  recorded profile's closure. Report it; do not try to make it true.
- Do not edit `flake.lock` to match the machine. The lock is the commit's
  claim; the machine either matches it or it does not.
