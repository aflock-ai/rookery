---
title: Use cases
description: Real Claude Code sessions driving CI/lock to secure software supply chains — release gates that pass, gates that block a non-compliant build, and more.
sidebar_position: 0
---

# Use cases

Each use case below is a **real, unedited [Claude Code](https://claude.com/claude-code) session** in which
Claude is given a supply-chain task and runs the real `cilock` CLI to do it.
The recordings are replayed as selectable terminal text (not video), so you
can read every command and every result. Where a page says so, TestifySec
wrote the prompts and any permission approvals; what Claude and `cilock` did
in response is not edited.

- **[Rebuild a compromised package](./litellm-supply-chain.mdx)** — LiteLLM was
  backdoored on PyPI, so build it yourself from a forked source under eBPF, verify
  the chain against a signed policy, install it with zero egress, and use it.
- **[Catch a compromised CI dependency](./credential-harvester.mdx)** — a
  force-pushed tag turns a pinned action into a credential harvester; CI/lock's
  eBPF tracing and secret scanning catch it and a signed policy blocks the
  release.
- **[Signed compliance evidence (GRC)](./compliance-gate.mdx)** — a CIS Ubuntu
  scan becomes a signed attestation mapped to NIST 800-53 / FedRAMP; a policy
  blocks the release on high-severity failures. The compliance scanners are
  compiled in with the rookery builder.
- **[Release gates](./release-gates.mdx)** — verifying a signed attestation
  against a Witness policy: one build that passes the gate, and one that the
  gate blocks.
- **[Write a policy and prove it](./prove-a-policy.mdx)**: Claude writes a
  policy for a Go test step from `cilock policy guide`, then `cilock policy
  prove` shows a passing run is admitted and a failing run, a faked command
  and an empty test suite are refused.
- **[Triage scanner findings with signed VEX](./vex-triage.mdx)**: Claude
  checks that none of a module's govulncheck findings reach the code, signs an
  OpenVEX statement for each with `cilock attest vex`, and shows the policy
  refusing the release when one statement is missing.
- **[Ship the binary you built and tested](./ship-what-you-built.mdx)**: Claude
  records a Go build and its tests, chains them with `artifactsFrom` in a signed
  policy, and shows a swapped binary and a source edit between build and test
  are both refused.
- **[Make a release approval expire](./expiring-approval.mdx)**: Claude signs
  a release policy that expires in seven days and shows the same policy with a
  past expiry refusing the same build with `policy expired`.
- **[Block a banned dependency with a signed SBOM](./ban-a-dependency.mdx)**:
  Claude records a CycloneDX SBOM as signed evidence, writes a policy that
  bans `github.com/dgrijalva/jwt-go`, shows it blocking the repo, migrates the
  code and shows the same policy passing.
- **[Verify a download before you install it](./verify-a-download.mdx)**:
  Claude checks a cosign release's Sigstore bundle with `cilock verify-bundle`
  against the signer named in Sigstore's docs, then shows a changed byte and a
  wrong signer are both refused.
