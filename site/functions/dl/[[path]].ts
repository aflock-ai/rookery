/**
 * Release artifact download: GET /dl/<version>/<file>  (and /dl/latest/<file>)
 *
 * Streams the requested object from the private R2 bucket bound as DIST and logs a
 * download event. The bucket is never public; this function is the only read path.
 *
 *   /dl/v1.2.0/cilock-1.2.0-linux-amd64.tar.gz   -> v1.2.0/cilock-1.2.0-linux-amd64.tar.gz
 *   /dl/latest/cilock-1.2.0-linux-amd64.tar.gz   -> <manifest.latest>/cilock-1.2.0-linux-amd64.tar.gz
 *   /dl/manifest.json                             -> manifest.json (served, no dl event)
 *
 * Behaviour (serveDownload in ../_lib/dist.ts, tested by _lib/dist.test.mjs):
 *   - Only files the manifest lists under that version are served; anything else,
 *     present in R2 or not, is a 404 (judge#12621). An unreadable manifest is a 503.
 *   - Correct Content-Type per artifact; Content-Disposition: attachment for tarballs/zips.
 *   - Long-lived cache for versioned paths; short cache for latest/ and the manifest.
 *   - GET/HEAD only; everything else is 405.
 */

import { type Env, serveDownload } from '../_lib/dist';

export const onRequest: PagesFunction<Env> = (context) => serveDownload(context);
