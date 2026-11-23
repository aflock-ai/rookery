---
title: docker-bench
sidebar_position: 33
---

# `docker-bench` attestor

Captures CIS Docker Benchmark results produced by `docker-bench-security --json` and rolls them up into a signed attestation.

| | |
|---|---|
| Name | `docker-bench` |
| Predicate type | `https://aflock.ai/attestations/docker-bench/v0.1` |
| Lifecycle | `postproduct` |
| Default binary? | **Yes** |

## What it captures

The attestor scans the step's products for a docker-bench-security JSON report: a top-level `dockerbenchsecurity` version plus a non-empty `tests` array (the shape the real tool writes). A legacy shape, a top-level `desc` containing `CIS Docker Benchmark` with a non-empty `results` array, is still accepted as a fallback. It then records:

- `report_file` — the path of the docker-bench JSON output that was matched.
- `report_digest_set` — cryptographic digests of the report file, computed with the context's hash set.
- `benchmark_id` — always the constant `docker-bench-security`.
- `version` — the report's `dockerbenchsecurity` value (for example `1.3.4`); for the legacy shape, the `desc` with the `CIS Docker Benchmark` prefix stripped. Omitted when the report carries no version.
- `container_names` — the running container names listed in the `items` of section `5` (Container Runtime), reduced to the bare name (`<id>:<name>` and `<name>:<port>` items keep only the name); sorted and de-duplicated.
- `summary` — aggregated counts plus the list of non-passing checks:
  - `total_checks`, `total_pass`, `total_warn`, `total_info`, `total_note`
  - `checks` and `score` — the tool's own top-level rollup, copied as is
  - `failed_checks[]` with `id`, `desc`, `result` for every `WARN` result and any unknown status. `PASS`, `INFO`, and `NOTE` are not added to `failed_checks`.

### Subjects

Two kinds of in-toto subjects are emitted, each as a SHA-256 digest over a synthetic key:

- `benchmark:cis-docker@<version>` (falls back to `benchmark:cis-docker` when no version is parsed).
- `container:<name>` for every entry in `container_names`.

## When to use

Run as a post-product step on a Docker host (or in a privileged sidecar) after the build that produced your images, so the host-hardening posture is bound to the rest of the supply chain. Pair with [`kube-bench`](./kube-bench.mdx) for Kubernetes nodes.

## Flags

None. The attestor takes no CLI options — point your step at the `docker-bench-security --json` output via the step's product declaration and it will pick the file up automatically.

## Output shape

```json
{
  "report_file": "docker-bench.json",
  "report_digest_set": { "sha256": "..." },
  "benchmark_id": "docker-bench-security",
  "version": "1.3.4",
  "container_names": ["web"],
  "summary": {
    "total_checks": 120,
    "total_pass": 95,
    "total_warn": 20,
    "total_info": 3,
    "total_note": 2,
    "checks": 120,
    "score": 75,
    "failed_checks": [
      { "id": "2.1", "desc": "Restrict network traffic between containers", "result": "WARN" }
    ]
  }
}
```

## Gotchas

- **Strict product validation.** A candidate file is skipped if it has a MIME type other than `text/plain` or `application/json` (an empty MIME type is accepted), if its on-disk digest does not match the product digest in the attestation context, or if it is not recognized as docker-bench output (see above). If no product passes, `Attest` returns `no docker-bench report found in products`.
- **Only `WARN` (and unknown statuses) populate `failed_checks`.** `INFO` and `NOTE` results are counted but not enumerated, and the upstream `docker-bench-security` tool does not emit a `FAIL` status.
- **Container names come from section 5 only.** Items in other sections (for example image references in section 4) do not produce `container:` subjects. The legacy report shape has no sections, so it yields no container names.
- **Products only.** The attestor reads from the context's products, not materials, so the report must be declared as a product of the step.

## CLI example

See the constraint summary + reproduction recipe at [https://github.com/aflock-ai/attestor-compliance-examples/tree/main/17-docker-bench](https://github.com/aflock-ai/attestor-compliance-examples/tree/main/17-docker-bench). This attestor is currently blocked or doc-only — the linked example explains why and shows the recipe to validate once the constraint is removed.

## See also

- [Catalog row](../reference/attestor-catalog.md)
- [Build a custom CI/lock](../guides/build-a-custom-cilock.md)
- [`kube-bench`](./kube-bench.mdx)
