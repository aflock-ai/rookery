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
