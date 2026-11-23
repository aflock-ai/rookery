# Homepage hero recording

This page records how the original landing-page hero was made: a real
[Claude Code](https://claude.com/claude-code) session in which the developer
asks Claude to secure curl's supply chain and Claude runs the real `cilock`
CLI to do it, wrapping a Trivy vulnerability scan under **eBPF kernel-side
tracing** and signing the result as an in-toto attestation. The session was
scripted: a `CLAUDE.md` told Claude the exact command to run, so the demo is
deterministic. The `cilock` and Trivy output in it is real.

## Where the recordings are now

- The landing-page hero (`src/pages/index.tsx`) now plays
  `static/img/ci-credential-harvester.cast` through `src/components/CastPlayer`
  ([asciinema-player](https://github.com/asciinema/asciinema-player)).
- `static/img/hero-demo.cast` (about 236 KB) has since been re-recorded as the
  LiteLLM session. It plays on `docs/use-cases/litellm-supply-chain.mdx` and in
  `src/components/UseCaseCarousel`, also through `CastPlayer`.
- `src/components/HeroPlayer` is no longer imported by any page.
- `demo/hero-claude-md-prompt.md` is the `CLAUDE.md` that was placed in the
  demo working directory to steer Claude to the exact command.

To refresh a recording, re-record the cast (below) and replace the `.cast`
file under `static/img/`. There is no rendering step; the player reads the
cast directly. The recording shell is kept clean with a throwaway `ZDOTDIR`
(tidy prompt, no personal rc) and `claude --strict-mcp-config` (no personal
MCP servers leak into the capture).

## How the cast was captured

The recording was made on a Linux host (an aarch64 colima VM, kernel 6.8) so
that `--trace` exercises real eBPF capture:

1. **Stage the tools** (a real, recent build):
   - build `cilock` from `aflock-ai/rookery` `main` (`go build ./cilock/cmd/cilock`),
   - install `trivy`, pre-fetch its vuln DB (`trivy fs --download-db-only`) so the run is offline/quiet,
   - `git clone --depth 1 https://github.com/curl/curl`,
   - generate an ed25519 signing key (`openssl genpkey -algorithm ed25519`).
2. Drop `hero-claude-md-prompt.md` as `CLAUDE.md` in the working dir.
3. Record a Claude Code session and ask it: *"Secure the curl supply chain:
   wrap a vulnerability scan with cilock under eBPF tracing and sign the result."*

   ```bash
   asciinema rec hero.cast        # then run `claude` and send the prompt
   ```
4. Trim the tail (the quit keystrokes) so the cast ends on Claude's summary.

The exact `cilock` invocation Claude runs is in `hero-claude-md-prompt.md`:
`cilock run --step vulnerability-scan --trace ... -- trivy fs ... curl`, which
produces the signed `environment · git · material · command-run · product`
attestation set with the full process tree captured by eBPF.
