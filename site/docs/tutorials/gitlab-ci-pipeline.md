---
title: GitLab CI end-to-end
sidebar_position: 3
---

# GitLab CI: from build to verified release

This tutorial wires CI/lock into a GitLab pipeline using the reusable template at `aflock-ai/cilock-action/gitlab/cilock.gitlab-ci.yml`. The shape mirrors the [GitHub Actions tutorial](./github-actions-pipeline.md), same build, SBOM and container steps, same attestation outputs, with `CILOCK_*` variables instead of action `with:` inputs.

## What you'll build

A GitLab pipeline where each stage is wrapped by CI/lock and produces a signed in-toto attestation. The template produces a `cilock.env` dotenv artifact so downstream stages can read the GitOID of the attestation produced by an earlier stage.

## Prerequisites

- A GitLab project (the example is Go, but any language works)
- For keyless signing: `id_tokens:` in the job (GitLab 17 removed `CI_JOB_JWT` and `CI_JOB_JWT_V2`); see the next section
- Optional: an Archivista instance reachable from the runner

## Keyless with the job's own ID tokens (gitlab.com and self-managed)

A GitLab job has no identity cilock can ask for: it gets exactly the ID tokens it declares under `id_tokens:`, one per audience, and the runner exports each as a variable. Declare one for each place cilock sends a token:

```yaml
variables:
  PLATFORM_URL: https://platform.example.com   # your platform or appliance

attest:
  id_tokens:
    SIGSTORE_ID_TOKEN:                          # keyless signing (Fulcio)
      aud: sigstore
    CILOCK_LOGIN_ID_TOKEN:                      # cilock login
      aud: ${PLATFORM_URL}/login
    CILOCK_ARCHIVISTA_ID_TOKEN:                 # attestation upload
      aud: ${PLATFORM_URL}/archivista
  script:
    - cilock login --platform-url "$PLATFORM_URL" --product "$PRODUCT_ID"
    - cilock run -- go build -trimpath -o hello .
```

The same file works on gitlab.com and on a self-managed GitLab. Any variable names work: cilock takes a token only when its claims say it was issued by this job's GitLab (`CI_SERVER_URL`) to this job (`CI_JOB_ID`) for exactly the audience it is about to be sent to. A token that names several audiences is never sent anywhere, because the party it goes to could replay it at the other. A job that declared no `sigstore` token is refused before its build runs, with the `id_tokens:` entry to add.

Before this works end to end, a tenant admin trusts the project (`cilock trust gitlab <project-id> --host <your-gitlab-host>` on a self-managed GitLab), which lets its jobs upload evidence and verify their own commit, and the platform's Fulcio must trust the GitLab issuer: gitlab.com is trusted by default, a self-managed GitLab through the platform's GitLab connection. `--product` names the product to bind the run to.

### Verifying the commit as the last step

A job can ask the platform for its commit's verdict with the same tokens. Put it last, so every build's evidence is uploaded first:

```yaml
verify:
  stage: .post
  id_tokens:
    CILOCK_LOGIN_ID_TOKEN:
      aud: ${PLATFORM_URL}/login
    CILOCK_ARCHIVISTA_ID_TOKEN:
      aud: ${PLATFORM_URL}/archivista
  script:
    - cilock verify --platform-url "$PLATFORM_URL" --commit "$CI_COMMIT_SHA"
```

In a GitLab job `cilock` uses the job's own tokens, never a saved `cilock login` session: it resolves the project's product with the login token and calls the platform with the Archivista token. The platform verifies the commit under every policy bound to that product, signs a VSA for each verdict, and the job exits non-zero unless every policy passed. It verifies only the commit the token names, under policies whose product includes this project; another commit, another project, or `--subjects` is refused. A project trusted before this existed needs `attestation:verify` added to its trust once, by an owner or admin in the platform; the job's error and a re-run of `cilock trust gitlab` both print the link.

### Moving a path credential to the project id

A credential registered before `cilock trust gitlab` took an id has a subject like `project_path:<group>/<project>:*`. It stays active and keeps matching by path, so after a rename or a transfer, another project in your tenant that takes the old path matches it. Move it to the id:

1. Register the project by id: `cilock trust gitlab <project-id> --host <your-gitlab-host>`. The id is under **Settings > General** in GitLab, or `$CI_PROJECT_ID` in a job. This adds a `project_id:<project-id>:*` credential, which admits every ref. If the path credential pinned a ref (for example `project_path:<group>/<project>:ref_type:branch:ref:main`), keep the pin: add `--subject project_id:<project-id>:ref_type:branch:ref:main`.
2. Revoke the `project_path:` credential (`revokeCredential`, or revoke it in the platform's credential settings). Do this before you test: while both are active a job matches either one, so a passing pipeline would not show that the id credential works.
3. Run one pipeline and confirm its upload reaches the platform. If the job is refused, check the id you registered against `$CI_PROJECT_ID`. A wrong id trusts another project, so revoke that `project_id:` credential before you register the right one. To go back instead, revoke the `project_id:` credential and register the path credential again.

A `project_id:` credential matches only the subject the platform derives from the job token's verified claims: the token must carry the job claims GitLab issues (`project_id`, `namespace_id`, `pipeline_source`, `project_path`) and its `sub` must name the token's own `project_path`. A `sub` that merely reads `project_id:...` cannot satisfy a `project_id:` credential.

Observed on GitLab CE 19.4.1 with a self-managed appliance: `cilock login` bound the session to the tenant and product, and a following `cilock run` uploaded its evidence under that session, platform-bound and timestamped.

## Step 1: Include the template

```yaml
include:
  - remote: 'https://raw.githubusercontent.com/aflock-ai/cilock-action/v4.6.2/gitlab/cilock.gitlab-ci.yml'

variables:
  CILOCK_ACTION_BASE_URL: "https://mirror.example.internal/cilock-action"
```

This pulls in the `.cilock` job template that downstream jobs `extends:`. Pin the include to a tag: the older `v1` ref serves a previous template that downloads from a release path that does not exist.

`CILOCK_ACTION_BASE_URL` is required. The template has no public default, and every job stops before it runs if the variable is not an `https://` URL. It names a directory laid out like `cilock.dev/dl`: for a release tag the template first fetches `<version>/cilock_action-<ver>-linux-<arch>.tar.gz` and its `.sha256`, and falls back to the GitHub-release layout, `<version>/cilock-action_linux_<arch>.tar.gz` and `<version>/checksums.txt`. It checks the tarball's sha256 before it installs it. `CILOCK_VERSION` (default `latest`) is the directory name under that URL; `latest` is resolved to a release tag through `<base>/manifest.json`. The template sets `CILOCK_VERSION` in `.cilock`'s own `variables:`, which outrank a top-level `variables:` block, so pin a full release tag in each job's `variables:` (or as a project CI/CD variable). `CILOCK_ACTION_BASE_URL` is not set by the template, so a top-level value reaches every job. A GitHub release has the fallback layout under `https://github.com/aflock-ai/cilock-action/releases/download`.

The `v4.6.2` template pinned above predates the fan-out layout and the platform-derived defaults: it downloads only the GitHub-release layout, and its `.cilock` `variables:` set `CILOCK_ARCHIVISTA_SERVER` to `https://web.platform.testifysec.com` and `CILOCK_TIMESTAMP_SERVERS` to `https://tsa.platform.testifysec.com/api/v1/timestamp`. The template on `main` behaves as this page describes, so pin a recent tag to get it.

## Step 2: A multi-stage attested pipeline

Adapted from `cilock-action/examples/gitlab/pipeline.gitlab-ci.yml` and the GitLab template README:

```yaml
include:
  - remote: 'https://raw.githubusercontent.com/aflock-ai/cilock-action/v4.6.2/gitlab/cilock.gitlab-ci.yml'

stages:
  - lint
  - test
  - build
  - publish
  - verify

variables:
  CILOCK_ACTION_BASE_URL: "https://mirror.example.internal/cilock-action"
  # File-signer setup (replace with KMS or Sigstore for production)
  CILOCK_KEY: "${CI_PROJECT_DIR}/signing-key.pem"

# 1. Lint + secret scan
lint:
  stage: lint
  extends: .cilock
  variables:
    CILOCK_STEP: lint
    CILOCK_COMMAND: "golangci-lint run ./..."
    CILOCK_ATTESTATIONS: "environment git gitlab secretscan"
    CILOCK_OUTFILE: attestation-lint.json
  artifacts:
    paths:
      - attestation-lint.json
    reports:
      dotenv: cilock.env

# 2. Tests
test:
  stage: test
  extends: .cilock
  needs: [lint]
  variables:
    CILOCK_STEP: test
    CILOCK_COMMAND: "go test -count=1 -v ./..."
    CILOCK_OUTFILE: attestation-test.json
  artifacts:
    paths:
      - attestation-test.json
    reports:
      dotenv: cilock.env

# 3. Build the binary — cilock observes go's exact argv via command-run;
#    bin/myapp lands in product/v0.3 as a Merkle leaf.
build:
  stage: build
  extends: .cilock
  needs: [test]
  variables:
    CILOCK_STEP: build
    CILOCK_COMMAND: "go build -o bin/myapp ./cmd/myapp"
    CILOCK_ATTESTATIONS: "environment git gitlab"
    CILOCK_OUTFILE: attestation-build.json
    CGO_ENABLED: "0"
  artifacts:
    paths:
      - bin/
      - attestation-build.json
    reports:
      dotenv: cilock.env

# 3b. SBOM the build's output — separate cilock step so syft's argv is
#     its own command-run, the build artifact is recorded as material/v0.3,
#     and the SBOM lands in product/v0.3. Release-gate Rego in step 5 then
#     verifies the SBOM was generated against the build's product.
sbom:
  stage: build
  extends: .cilock
  needs: [build]
  variables:
    CILOCK_STEP: sbom
    CILOCK_COMMAND: "syft bin/myapp -o cyclonedx-json=bin/bom.cdx.json"
    CILOCK_ATTESTATIONS: "environment git gitlab sbom"
    CILOCK_OUTFILE: attestation-sbom.json
  artifacts:
    paths:
      - bin/
      - attestation-sbom.json
    reports:
      dotenv: cilock.env

# 4. Container build
publish:
  stage: publish
  extends: .cilock
  needs: [build]
  variables:
    CILOCK_STEP: docker-build
    CILOCK_COMMAND: "docker buildx build --metadata-file docker-metadata.json -t myapp:test --load ."
    CILOCK_ATTESTATIONS: "environment git gitlab docker"
    CILOCK_OUTFILE: attestation-publish.json
  artifacts:
    paths:
      - attestation-publish.json
      - docker-metadata.json
    reports:
      dotenv: cilock.env

# 5. Verify all attestations against a signed policy
verify:
  stage: verify
  needs: [publish]
  script:
    - |
      ATTESTATIONS=$(ls attestation-*.json | paste -sd,)
      # Anchor the match on the build's own product-tree sha256 subject,
      # pulled straight out of its attestation, not the git commit's sha1
      # (see below for why commit-sha1 anchoring is rejected).
      SUBJECT_SHA256=$(jq -r '.payload | @base64d | fromjson | .subject[0].digest.sha256' attestation-build.json)
      cilock verify \
        --policy ./policy-signed.json \
        --publickey ./policy-pubkey.pem \
        --attestations "$ATTESTATIONS" \
        --subjects "sha256:$SUBJECT_SHA256"
```

The `--attestations` flag takes a comma-separated list, so the snippet above globs every `attestation-*.json` artifact carried forward via `dependencies:`/`needs:` and joins them. You can equally pass `--attestations a.json,b.json,c.json` literally, or repeat `-a` per file.

Earlier versions of this tutorial anchored the match on `--subjects "sha1:$CI_COMMIT_SHA"` — the git commit hash, which every CI/lock attestation records as a subject via the `git` attestor — instead of `--artifactfile bin/myapp`, because in multi-stage pipelines the build's output binary can arrive in a later job classified as a *material* rather than a *product* (GitLab's `needs:`/`dependencies:` can make the prior stage's artifact visible before the current job's own command runs, and cilock's product/material attestors classify by presence-at-step-start, not provenance).

**sha1-commit anchoring is rejected for security** (CVE-2026-22703): a chosen-prefix collision lets an attacker forge a second artifact that shares a legitimate build's git-commit sha1 subject, so a policy trusting the real build's signature would also accept the attacker's substitute — no compromised key required. The fix isn't a different identifier, it's a collision-resistant one: since cilock v0.3, product **and** material tree attestations inline their full per-file Merkle leaves, so `cilock verify`'s inclusion-proof bridge resolves a plain sha256 file digest against either tree — the materials-vs-products mismatch that originally motivated the commit-hash workaround is fixed at the verify layer itself. If the artifact file is present in the job, point at it directly (`--artifactfile bin/myapp`, or the flagless positional form `cilock verify bin/myapp`) and let cilock compute the sha256 for you. When it isn't — as in the `verify` job above, which only pulls `publish`'s own artifacts — pull the sha256 subject straight out of an already-fetched attestation, as shown above.

## Configurable `CILOCK_*` variables

Sourced from [`cilock-action/gitlab/README.md`](https://github.com/aflock-ai/cilock-action/blob/main/gitlab/README.md) and the template's own `variables:` block:

| Variable | Default | Notes |
|---|---|---|
| `CILOCK_STEP` | required | Step name; matches `policy.steps.<name>`. |
| `CILOCK_COMMAND` | required | Shell command to wrap. |
| `CILOCK_ACTION_BASE_URL` | required | `https://` directory holding `<version>/cilock_action-<ver>-<os>-<arch>.tar.gz` with its `.sha256` (or the GitHub-release layout, `<version>/cilock-action_<os>_<arch>.tar.gz` and `<version>/checksums.txt`), plus `manifest.json` for `latest`. The job stops without it. |
| `CILOCK_VERSION` | `latest` | Release directory under `CILOCK_ACTION_BASE_URL`. Pin a full release tag. |
| `CILOCK_ATTESTATIONS` | `environment git gitlab` | Space-separated attestor list. |
| `CILOCK_ENABLE_ARCHIVISTA` | `true` | Push to Archivista. |
| `CILOCK_ARCHIVISTA_SERVER` | `<CILOCK_PLATFORM_URL>/archivista` | Archivista URL. |
| `CILOCK_TIMESTAMP_SERVERS` | `<CILOCK_PLATFORM_URL>/api/v1/timestamp` | Space-separated timestamp server URLs. |
| `CILOCK_ENABLE_SIGSTORE` | `false` | Off by default, most GitLab teams use file or KMS signing. Set `true` to use Sigstore Fulcio. |
| `CILOCK_KEY` | (none) | Path to signing key (file signer). |
| `CILOCK_OUTFILE` | (none) | Exact path the signed envelope is written to; no suffix or extension is added. Unset prints the envelope to the job log. |
| `CILOCK_TRACE` | `false` | Enable Linux behavioral capture (eBPF where available, else ptrace+seccomp). |
| `CILOCK_HASHES` | `sha256` | Hash algorithms. |

For the full reference, see the [GitLab component reference](../reference/gitlab-component.md).

## Differences from the GitHub Actions pipeline

| Capability | GitHub Action | GitLab template |
|---|---|---|
| Default attestations | `environment git github` | `environment git gitlab` |
| Default `enable-sigstore` | `true` | `false` |
| Wrapping another tool | `action-ref:` input | `CILOCK_ACTION_REF` runs a GitHub Action, but no variable sets its inputs; call commands directly |
| OIDC | GH `id-token` permission | GitLab `id_tokens:` (one per audience; `CI_JOB_JWT_V2` was removed in GitLab 17) |
| Inter-step evidence | Action outputs (`git_oid`, `attestation_file`) | `cilock.env` dotenv artifact via `dependencies`/`needs` |

## Going further

- The defaults assume **file-based signing**. For Sigstore keyless signing in GitLab, set `CILOCK_ENABLE_SIGSTORE: "true"` and configure `id_tokens:` in your job.
- For policy enforcement, the verify stage above is what gates promotion. See [Verify in a release gate](../guides/verify-in-a-release-gate.md).
- For the threat-model walkthrough that motivates this whole shape, see [Defending against supply-chain attacks](./defending-against-supply-chain-attacks.md).
