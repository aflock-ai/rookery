/**
 * GET /apt/<path>: the cilock APT repository, served from R2 under `apt/`.
 *
 *   /apt/dists/stable/InRelease       -> apt/dists/stable/InRelease
 *   /apt/pool/main/c/cilock/*.deb     -> apt/pool/main/c/cilock/*.deb
 *   /apt/cilock.sources               -> apt/cilock.sources (the deb822 source list)
 *
 * The repository is signed by the key at /cilock.asc; apt verifies InRelease
 * and never a package by itself, so Release and Packages revalidate within five
 * minutes, and so do packages: a release run again for the same version signs
 * them again under the same URLs, so nothing is immutable (serveRepoObject). Published by scripts/release/publish-linux-repos.sh,
 * packages first and the signed metadata last.
 */

import { type Env, repoKey, serveRepoObject } from '../_lib/dist';

export const onRequest: PagesFunction<Env> = (context) => {
  const key = repoKey('apt', new URL(context.request.url).pathname);
  if (!key) return new Response('Not Found', { status: 404 });
  return serveRepoObject(context.env, context.request.method, key);
};
