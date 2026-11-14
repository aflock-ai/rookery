/**
 * Input guards for the anonymous analytics write path (judge#12624).
 *
 * /cl/e and the page-load middleware write caller-controlled strings into D1
 * and Analytics Engine. These helpers bound what a caller can put there and
 * who may call the beacon at all. No relative imports: the node --test runner
 * loads this file directly.
 */

/** Largest beacon body we read. The real client sends well under 1 KiB. */
export const BEACON_MAX_BYTES = 4096;

/** Free-text column caps (user agent, referer, path). */
export const UA_MAX = 512;
export const URLISH_MAX = 256;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * The beacon is posted by our own page script with navigator.sendBeacon, which
 * sends an Origin header. Accept exactly the request's own origin. With no
 * Origin header, accept only a browser-declared same-origin fetch; a non-browser
 * client gets nothing it could not get by faking these, but a cross-site page
 * can no longer write through a visitor's browser.
 */
export function beaconFromAllowedOrigin(req: Request): boolean {
  const own = new URL(req.url).origin;
  const origin = req.headers.get('origin');
  if (origin !== null) return origin === own;
  return req.headers.get('sec-fetch-site') === 'same-origin';
}

/**
 * Reads at most `max` BYTES of the request body and returns it as UTF-8, or
 * null when the body is larger. The stream is read chunk by chunk and
 * cancelled at the first byte past the cap, so a body without Content-Length
 * (or one that lies about it) is never buffered whole.
 */
export async function readBoundedBody(req: Request, max: number): Promise<string | null> {
  const declared = req.headers.get('content-length');
  if (declared !== null && Number(declared) > max) return null;
  if (!req.body) return '';
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      await reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
  const buf = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { buf.set(c, off); off += c.byteLength; }
  return new TextDecoder().decode(buf);
}

/** A cl_vid / cl_sid value as minted by crypto.randomUUID(), else ''. */
export function boundedId(v: string | null | undefined): string {
  const s = String(v ?? '').toLowerCase();
  return UUID.test(s) ? s : '';
}

export function boundedText(v: unknown, max: number): string {
  if (v === null || v === undefined) return '';
  return String(v).slice(0, max);
}

/** The event kinds the page script sends (docusaurus.config.js, send()). */
export const BEACON_TYPES: ReadonlySet<string> = new Set(['pv', 'eng', 'search', 'click', 'copy']);

/** A viewport side larger than this is not a screen. */
export const VIEWPORT_MAX = 16384;

/**
 * A string field with control characters dropped, then cut to `max`, the rule
 * site/website/functions/api/beacon.ts applies. Anything not a string is ''.
 */
export function cleanText(v: unknown, max: number): string {
  if (typeof v !== 'string') return '';
  return [...v].filter((ch) => { const c = ch.codePointAt(0) ?? 0; return c > 0x1f && c !== 0x7f && (c < 0x80 || c > 0x9f); })
    .join('').slice(0, max);
}

function clampInt(v: unknown, max: number): number {
  const n = Number(v);
  return Number.isFinite(n) ? Math.max(0, Math.min(Math.round(n), max)) : 0;
}

export interface BeaconEvent {
  type: string; path: string; query: string; referer: string;
  dwell_ms: number; scroll: number; vw: number; vh: number;
}

/**
 * The fields /cl/e stores from a parsed beacon body, from a closed list, or
 * null when the body is not an event our page sends (judge#12624). An unknown
 * or missing kind is refused rather than stored under a made-up type, and every
 * number is a bounded integer (JSON.parse turns 1e999 into Infinity).
 */
export function beaconEvent(ev: unknown): BeaconEvent | null {
  if (!ev || typeof ev !== 'object' || Array.isArray(ev)) return null;
  const e = ev as Record<string, unknown>;
  if (typeof e.t !== 'string' || !BEACON_TYPES.has(e.t)) return null;
  const type = e.t;
  return {
    type,
    path: cleanText(e.p, URLISH_MAX),
    // `query` doubles as the detail field: the search text for type=search, or
    // the click target / copied snippet for type=click|copy.
    query: type === 'search' ? cleanText(e.q, 80) : (type === 'click' || type === 'copy') ? cleanText(e.d, 200) : '',
    referer: cleanText(e.r, URLISH_MAX),
    dwell_ms: clampInt(e.ms, 86400000),
    scroll: clampInt(e.sd, 100),
    vw: clampInt(e.vw, VIEWPORT_MAX),
    vh: clampInt(e.vh, VIEWPORT_MAX),
  };
}

/** First-party tracking cookie. Page JS never reads cl_vid/cl_sid. */
export function trackingCookie(name: string, value: string, maxAge: number): string {
  return `${name}=${value}; Path=/; Max-Age=${maxAge}; SameSite=Lax; Secure; HttpOnly`;
}

/**
 * A visitor IP as the staff dashboard may show it: the IPv4 /24 or the IPv6 /48
 * network, never the address (judge#12624). Anything that does not parse as an
 * address shows as ''. An IPv4-mapped IPv6 address is treated as the IPv4 one.
 */
export function coarseIP(raw: unknown): string {
  const s = String(raw ?? '').trim().toLowerCase();
  const octets = (q: string): number[] | null => {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(q);
    if (!m || m.slice(1).some((o) => Number(o) > 255 || (o.length > 1 && o[0] === '0'))) return null;
    return m.slice(1).map(Number);
  };
  const net4 = (o: number[]): string => `${o[0]}.${o[1]}.${o[2]}.0/24`;
  if (!s.includes(':')) {
    const o = octets(s);
    return o ? net4(o) : '';
  }
  // Parse every IPv6 spelling to eight 16-bit groups first, so an IPv4-mapped
  // address is recognised however it is written (::ffff:1.2.3.4,
  // ::ffff:102:304, 0:0:0:0:0:ffff:1.2.3.4).
  const halves = s.split('::');
  if (halves.length > 2) return '';
  const split = (part: string): string[] => (part === '' ? [] : part.split(':'));
  const left = split(halves[0]);
  const right = halves.length === 2 ? split(halves[1]) : [];
  const tail = halves.length === 2 ? right : left;
  const last = tail[tail.length - 1];
  if (last !== undefined && last.includes('.')) {
    const o = octets(last);
    if (!o) return '';
    tail.splice(tail.length - 1, 1, ((o[0] << 8) | o[1]).toString(16), ((o[2] << 8) | o[3]).toString(16));
  }
  const missing = 8 - left.length - right.length;
  if (halves.length === 2 ? missing < 1 : missing !== 0) return '';
  const groups = [...left, ...Array(halves.length === 2 ? missing : 0).fill('0'), ...right];
  if (groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return '';
  const n = groups.map((g) => parseInt(g, 16));
  if (n.slice(0, 5).every((x) => x === 0) && n[5] === 0xffff) {
    return net4([n[6] >> 8, n[6] & 255, n[7] >> 8, n[7] & 255]);
  }
  return `${n.slice(0, 3).map((x) => x.toString(16)).join(':')}::/48`;
}

/** The internal dashboard lives at /dash and below; /dashx is a public path. */
export function isInternalPath(p: string): boolean {
  return p === '/dash' || p.startsWith('/dash/');
}

/** SQL twin of isInternalPath for a `path` column. */
export const INTERNAL_PATH_SQL = `(path = '/dash' OR path LIKE '/dash/%')`;

/**
 * Whether a visitor id has ever opened /dash (behind Cloudflare Access, so a
 * TestifySec person): the same rule /dash/api uses for its internal segment.
 * Answers false on no database, no id, or a failed read, so a page-view count
 * is never dropped for want of a classification; it only loses its tag.
 */
export async function isInternalVisitor(db: D1Database | undefined, visitorId: string): Promise<boolean> {
  if (!db || !visitorId) return false;
  try {
    const row = await db.prepare(`SELECT 1 AS one FROM visits WHERE visitor_id = ? AND ${INTERNAL_PATH_SQL} LIMIT 1`).bind(visitorId).first();
    return !!row;
  } catch {
    return false;
  }
}
