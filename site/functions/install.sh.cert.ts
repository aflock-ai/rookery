/**
 * GET /install.sh.cert — signing certificate for /install.sh, served from R2.
 *
 * Not published yet, like /install.sh.sig: no release stages it, so this
 * route answers 404 today (#12623).
 */

import { type Env, serveRootObject } from './_lib/dist';

export const onRequest: PagesFunction<Env> = (context) =>
  serveRootObject(context.env, context.request.method, 'install.sh.cert');
