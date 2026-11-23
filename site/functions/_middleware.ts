/**
 * Edge capture "sidecar" + consent-gated cookie middleware (Cloudflare Pages).
 *
 * Captures HTML page-view entry points (full loads). In-SPA route changes are
 * captured separately by the first-party beacon -> /cl/e (Docusaurus is an SPA,
 * so route changes don't reach the origin).
 *
 * Per page view it records IP, visitor id, session, UA, ASN/asOrganization, geo,
 * a self-computed TLS fingerprint, a network class (residential/datacenter/
 * apple_relay/cgnat/corporate/mobile/unknown), and a bot class — then:
 *   1. always logs a structured line (wrangler tail / Logpush),
 *   2. writes to Workers Analytics Engine if the ANALYTICS binding is present,
 *   3. writes a row to D1 if the DB binding is present.
 *
 * First-party cookies (ours, no third party): cl_vid (2y, repeat visitors) and
 * cl_sid (30m, session). Both, and the capture itself, follow the shared
 * consent rule (_lib/signals.mayMeasure): a grant first in the opt-in region or
 * with no country, on by default elsewhere. Where it says no, this sets no
 * tracking cookie and expires any cl_vid/cl_sid the visitor already carries.
 * Every HTML page carries the edge's country in a ts-country meta, which the
 * page decides on (none on a page this did not serve). Only
 * text/html responses are touched, so /install.sh, /dl/* and the manifests pass
 * through exactly as the route produced them (_lib/consent.test.mjs).
 */

import { redirectDocumentation } from './_lib/docs-redirects';
import { type Cf, classifyNetwork, classifyBot, tlsFp, mayMeasure, readCookie } from './_lib/signals';
import { withCountryHtml } from './_lib/consent.mjs';
import { INTERNAL_PATH_SQL, UA_MAX, URLISH_MAX, boundedId, boundedText, trackingCookie } from './_lib/beacon';
import { maybePrune } from './_lib/store';

interface Env {
  ANALYTICS?: AnalyticsEngineDataset;
  DB?: D1Database;
}

export const onRequest: PagesFunction<Env> = async (context) => {
  const redirect = redirectDocumentation(context.request);
  if (redirect) return redirect;

  const response = await context.next();

  const contentType = response.headers.get('content-type') || '';
  if (!contentType.includes('text/html')) return response;

  const req = context.request;
  const cf = (req as Request & { cf?: Cf }).cf || {};
  const cookieHeader = req.headers.get('cookie');

  const headers = new Headers(response.headers);

  if (!mayMeasure(req)) {
    // A decline, or no grant where one is required, leaves no id behind. The
    // ids are HttpOnly, so the page script cannot clear them itself.
    const stale = ['cl_vid', 'cl_sid'].filter((name) => readCookie(cookieHeader, name) !== undefined);
    for (const name of stale) headers.append('Set-Cookie', trackingCookie(name, '', 0));
  } else {
    let vid = boundedId(readCookie(cookieHeader, 'cl_vid'));
    const returning = !!vid;
    if (!vid) vid = crypto.randomUUID();

    let sid = boundedId(readCookie(cookieHeader, 'cl_sid'));
    const newSession = !sid;
    if (!sid) sid = crypto.randomUUID();

    const ip = req.headers.get('cf-connecting-ip') || '';
    const ua = req.headers.get('user-agent') || '';
    const networkClass = classifyNetwork(cf, ip);
    const botClass = classifyBot(cf, ua, !!req.headers.get('sec-ch-ua'), networkClass);
    const fp = tlsFp(cf);
    const url = new URL(req.url);

    const visit = {
      ts: Date.now(),
      type: 'pageload',
      visitor_id: vid,
      session_id: sid,
      returning: returning ? 1 : 0,
      ip,
      asn: cf.asn ?? null,
      as_org: cf.asOrganization ?? null,
      country: cf.country ?? null,
      region: cf.regionCode ?? null,
      city: cf.city ?? null,
      network_class: networkClass,
      bot_class: botClass,
      tls_fp: fp,
      bot_score: cf.botManagement?.score ?? null, // Enterprise-only; null otherwise
      path: boundedText(url.pathname, URLISH_MAX),
      referer: boundedText(req.headers.get('referer'), URLISH_MAX) || null,
      user_agent: boundedText(ua, UA_MAX) || null,
    };

    console.log(`VISIT ${JSON.stringify(visit)}`);

    if (context.env.ANALYTICS) {
      context.env.ANALYTICS.writeDataPoint({
        blobs: ['pageload', visit.path, visit.visitor_id, visit.session_id, visit.country || '',
          visit.region || '', visit.as_org || '', networkClass, botClass, fp, visit.referer || '', visit.user_agent || ''],
        doubles: [visit.asn || 0, visit.returning, visit.bot_score ?? -1],
        indexes: [visit.path.slice(0, 96)],
      });
    }

    if (context.env.DB) {
      context.waitUntil(
        context.env.DB.prepare(
          `INSERT INTO visits (ts, visitor_id, session_id, is_returning, ip, asn, as_org, country, region, city, network_class, bot_class, tls_fp, bot_score, path, referer, user_agent)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
        )
          .bind(visit.ts, visit.visitor_id, visit.session_id, visit.returning, visit.ip, visit.asn,
            visit.as_org, visit.country, visit.region, visit.city, networkClass, botClass, fp,
            visit.bot_score, visit.path, visit.referer, visit.user_agent)
          .run()
          .catch((e) => console.log(`VISIT_DB_ERR ${String(e)}`))
      );
      // Retention (#12624): Pages has no cron trigger, so page loads start the job;
      // it runs at most once an hour across isolates.
      const prune = maybePrune(context.env.DB, visit.ts, INTERNAL_PATH_SQL);
      if (prune) context.waitUntil(prune);
    }

    headers.append('Set-Cookie', trackingCookie('cl_vid', vid, 63072000));
    if (newSession) {
      headers.append('Set-Cookie', trackingCookie('cl_sid', sid, 1800));
    }
  }

  // Every page carries the edge's country in its own HTML (#13256).
  return withCountryHtml(new Response(response.body, { status: response.status, statusText: response.statusText, headers }), cf.country);
};
