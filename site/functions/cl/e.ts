/**
 * First-party behavioral beacon receiver: POST /cl/e
 *
 * The client beacon (injected in docusaurus.config.js) sends small JSON events:
 *   { t:'pv'|'eng'|'search'|'click'|'copy', p:path, r:referer, ms:dwell, sd:scrollDepth, vw,vh, q?:query, d?:detail }
 * Any other kind, and any field not on that list, is dropped (_lib/beacon.ts beaconEvent).
 * cl_vid/cl_sid cookies ride along automatically. We enrich with cf signals and
 * write to Workers Analytics Engine (binding ANALYTICS) and D1. The per-address
 * write limit is counted in D1 (_lib/store.ts), so the DB binding is required.
 *
 * Consent: the client only fires this when allowed, but we re-check server-side
 * (defense in depth): no ts_measurement=granted, or GPC/DNT => 204, no write.
 */

import { type Cf, classifyNetwork, classifyBot, tlsFp, mayMeasure, readCookie } from '../_lib/signals';
import { BEACON_MAX_BYTES, UA_MAX, beaconEvent, beaconFromAllowedOrigin, boundedId, boundedText, isInternalVisitor, readBoundedBody } from '../_lib/beacon';
import { beaconAllowed } from '../_lib/store';
import { type Env as HubEnv, logPageView, pageViewCounter } from '../_lib/dist';

interface Env extends HubEnv {
  ANALYTICS?: AnalyticsEngineDataset;
  DB?: D1Database;
}

export const onRequestPost: PagesFunction<Env> = async (context) => {
  const req = context.request;
  const cf = (req as Request & { cf?: Cf }).cf || {};
  const cookieHeader = req.headers.get('cookie');

  // Only our own pages may write through a visitor's browser (#12624).
  if (!beaconFromAllowedOrigin(req)) return new Response(null, { status: 204 });

  // Server-side consent gate (the client already gated, this is belt-and-suspenders).
  if (!mayMeasure(req)) return new Response(null, { status: 204 });

  // Per-address write limit (#12624). It is counted in D1, so with no database
  // or a failing one nothing is written.
  if (!(await beaconAllowed(context.env.DB, req, Date.now()))) {
    return new Response(null, { status: 429, headers: { 'Retry-After': '60', 'Cache-Control': 'no-store' } });
  }

  // Read at most BEACON_MAX_BYTES bytes; a larger body is not our client's
  // and is never buffered whole (readBoundedBody cancels the stream).
  let parsed: unknown;
  try {
    const body = await readBoundedBody(req, BEACON_MAX_BYTES);
    if (body === null) return new Response(null, { status: 204 });
    parsed = JSON.parse(body);
  } catch { return new Response(null, { status: 204 }); }
  // A closed field list and a closed set of kinds (#12624): anything our page
  // script does not send is not stored.
  const ev = beaconEvent(parsed);
  if (!ev) return new Response(null, { status: 204 });

  const rawUa = req.headers.get('user-agent') || '';
  const ua = boundedText(rawUa, UA_MAX);
  const hasClientHints = !!req.headers.get('sec-ch-ua');
  const ip = req.headers.get('cf-connecting-ip') || '';
  const networkClass = classifyNetwork(cf, ip);
  // Store the classifier's answer as is. Running our script is cheap for a
  // headless browser, so it is not evidence of a human (#12624).
  const botClass = classifyBot(cf, rawUa, hasClientHints, networkClass);

  const rec = {
    ...ev,
    visitor_id: boundedId(readCookie(cookieHeader, 'cl_vid')),
    session_id: boundedId(readCookie(cookieHeader, 'cl_sid')),
    country: cf.country || '',
    region: cf.regionCode || '',
    as_org: cf.asOrganization || '',
    network_class: networkClass,
    bot_class: botClass,
    tls_fp: tlsFp(cf),
    ua,
  };

  console.log(`EVENT ${JSON.stringify(rec)}`);

  // Human views of the counted pages (home, /download, the install docs) also
  // go to salespot as identity-free daily counts, next to the binary downloads
  // logDownload reports, tagged internal when the visitor has opened /dash.
  // This beacon fires 'pv' on the first load AND on every in-app route change,
  // so it sees visits that arrive by clicking through the site; _middleware.ts
  // only sees full loads, and relaying from both would count a load twice.
  const counter = rec.type === 'pv' && botClass === 'human' ? pageViewCounter(rec.path) : null;
  if (counter) logPageView(context, counter, await isInternalVisitor(context.env.DB, rec.visitor_id));

  if (context.env.ANALYTICS) {
    context.env.ANALYTICS.writeDataPoint({
      blobs: [rec.type, rec.path, rec.query, rec.visitor_id, rec.session_id, rec.country,
        rec.region, rec.as_org, rec.network_class, rec.bot_class, rec.tls_fp, rec.referer, rec.ua],
      doubles: [rec.dwell_ms, rec.scroll, rec.vw, rec.vh, cf.asn || 0],
      indexes: [rec.path.slice(0, 96)],
    });
  }

  if (context.env.DB) {
    context.waitUntil(
      context.env.DB.prepare(
        `INSERT INTO events (ts, visitor_id, session_id, type, path, query, dwell_ms, scroll, vw, vh, country, network_class, bot_class, referer, ua)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
      )
        .bind(Date.now(), rec.visitor_id, rec.session_id, rec.type, rec.path, rec.query, rec.dwell_ms,
          rec.scroll, rec.vw, rec.vh, rec.country, rec.network_class, rec.bot_class, rec.referer, rec.ua)
        .run()
        .catch((e) => console.log(`EVENT_DB_ERR ${String(e)}`))
    );
  }

  return new Response(null, { status: 204 });
};
