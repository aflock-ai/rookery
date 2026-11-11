/**
 * GET /cilock.asc: the OpenPGP public key that signs the APT and DNF
 * repositories (/apt, /rpm), served from R2 (application/pgp-keys).
 *
 *   sudo curl -fsSLo /usr/share/keyrings/cilock.asc https://cilock.dev/cilock.asc
 *
 * The release signer holds the private half in AWS KMS (alias/release-openpgp,
 * docs/design/planned/release-signing-service.md §5); the fan-out's linux-repos
 * job writes this object from the signer's answer on every GA release
 * (scripts/release/publish-linux-repos.sh). Same five-minute revalidating cache
 * as the other root objects, so a rotation reaches clients promptly.
 */

import { type Env, serveRootObject } from './_lib/dist';

export const onRequest: PagesFunction<Env> = (context) =>
  serveRootObject(context.env, context.request.method, 'cilock.asc');
