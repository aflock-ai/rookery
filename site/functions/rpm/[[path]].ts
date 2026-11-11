/**
 * GET /rpm/<path>: the cilock DNF repository, served from R2 under `rpm/`.
 *
 *   /rpm/repodata/repomd.xml          -> rpm/repodata/repomd.xml
 *   /rpm/repodata/repomd.xml.asc      -> rpm/repodata/repomd.xml.asc
 *   /rpm/cilock-<version>.<arch>.rpm  -> rpm/cilock-<version>.<arch>.rpm
 *   /rpm/cilock.repo                  -> rpm/cilock.repo (the yum.repos.d file)
 *
 * dnf checks repomd.xml.asc (repo_gpgcheck=1) and every package's header
 * signature (gpgcheck=1) against the key at /cilock.asc. Metadata revalidates
 * within five minutes, packages too: a re-run release signs them again under
 * the same URLs, so nothing is immutable (serveRepoObject). Published by
 * scripts/release/publish-linux-repos.sh, packages first and repodata last.
 */

import { type Env, repoKey, serveRepoObject } from '../_lib/dist';

export const onRequest: PagesFunction<Env> = (context) => {
  const key = repoKey('rpm', new URL(context.request.url).pathname);
  if (!key) return new Response('Not Found', { status: 404 });
  return serveRepoObject(context.env, context.request.method, key);
};
