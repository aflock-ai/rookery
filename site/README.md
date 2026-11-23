# cilock-docs

Docusaurus site for cilock product documentation. Deployed to `https://cilock.dev` via Cloudflare Pages.

## Local development

```bash
npm install
npm run start
```

Dev server runs at `http://localhost:3000/`.

## Build

```bash
npm run build
npm run serve
```

Static output is written to `build/` and is what gets uploaded to Cloudflare Pages (or any static host).

## Project layout

```
docs/
  intro.md
  getting-started/   # install, first attestation, first verification, quickstart
  concepts/          # the "why" docs (what cilock is doing under the hood)
  tutorials/         # end-to-end paths (GH Actions, GitLab, container, audit, etc.)
  guides/            # task-oriented "how do I..." pages
  reference/         # CLI flags, action.yml inputs, attestor catalog, schemas
  attestors/         # one page per attestor (most generated from the cilock catalog)
  tools/             # one page per wrapped tool (generated)
  use-cases/         # scenario pages
  ecosystem/         # how cilock relates to rookery, archivista, witness, cosign, and the TestifySec platform
  faq.md
src/css/custom.css   # theme tokens
docusaurus.config.js # site config
sidebars.js          # auto-generated per directory
```

## Deploying to cilock.dev

The site is built with `baseUrl: '/'` and deployed to a Cloudflare Pages project named `cilock` with `cilock.dev` set as the custom domain. Pushes to `main` that touch `subtrees/rookery/site/**` trigger the monorepo's `.github/workflows/site-deploy.yml`, a thin shim over `jade site deploy`, which builds `build/` and runs `wrangler pages deploy`.

Required repo settings:

- `CLOUDFLARE_API_TOKEN` secret, scoped to `Pages:Edit` on the `cilock` project. When the `CF_BROKER_SITE_DEPLOY` variable is `enable`, the token comes from ci-cf-broker instead and the secret is not read.
- `CLOUDFLARE_ACCOUNT_ID` repository variable (not a secret): the TestifySec / aflock Cloudflare account ID.
