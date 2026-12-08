/**
 * GET /install.ps1: the Windows bootstrap installer, served from R2 as text.
 *
 *   powershell -ExecutionPolicy Bypass -c "irm https://cilock.dev/install.ps1 | iex"
 *
 * Promoted to the root with install.sh for a new latest (publish-release.mjs),
 * so it is served with the same five-minute revalidating cache.
 */

import { type Env, serveRootObject } from './_lib/dist';

export const onRequest: PagesFunction<Env> = (context) =>
  serveRootObject(context.env, context.request.method, 'install.ps1');
