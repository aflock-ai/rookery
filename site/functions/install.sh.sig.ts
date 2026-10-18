/**
 * GET /install.sh.sig — detached signature for /install.sh, served from R2.
 *
 * Not published yet. No release stages install.sh.sig (release-fanout.yml
 * stages install.sh only), so this route answers 404 today and there is no
 * recipe that verifies the installer before it runs. Signing the installer,
 * and having it verify the release manifest, is tracked in #12623. Until it
 * ships, verify the installed binary with a cilock you already trust:
 * docs/getting-started/verify-the-cilock-binary.md, Path 2.
 */

import { type Env, serveRootObject } from './_lib/dist';

export const onRequest: PagesFunction<Env> = (context) =>
  serveRootObject(context.env, context.request.method, 'install.sh.sig');
