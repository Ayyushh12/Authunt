// Calibrated HTTP helpers shared by the advanced security modules.
//
// Every advanced module used to treat "HTTP 200" as proof of a vulnerability.
// Real targets commonly return 200 for soft-404 pages, SPA shells, catch-all
// routes and marketing pages, which produced false positives. These helpers
// give the modules a baseline (root page, random 404s, target page), a
// normalised body fingerprint, and similarity scoring so a decision is based
// on a *difference from the target's own behaviour* rather than a status code.
//
// The request layer is raw `http`/`https` (not `fetch`) because 403 bypass and
// cache tests deliberately send malformed paths that WHATWG URL/fetch would
// normalise before they reach the wire.

import * as http from 'http';
import * as https from 'https';
import * as zlib from 'zlib';
import { createHash } from 'crypto';

export const DEFAULT_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

export interface HttpResponse {
  url: string;
  status: number;
  headers: Record<string, string>;
  setCookies: string[];
  bytes: Uint8Array;
  body: string;
  text: string;
  contentType: string;
  location: string;
  timeMs: number;
  hash: string;
  title: string;
  binary: boolean;
  truncated: boolean;
}

export interface RequestOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string | Buffer;
  timeoutMs?: number;
  maxBytes?: number;
  /** Override the raw request target, preserving payload characters. */
  rawPath?: string;
  /** Do not add the default User-Agent/Accept headers. */
  bareHeaders?: boolean;
}

function headerMap(raw: http.IncomingHttpHeaders): { headers: Record<string, string>; setCookies: string[] } {
  const headers: Record<string, string> = {};
  const setCookies: string[] = [];
  for (const [key, value] of Object.entries(raw)) {
    if (key.toLowerCase() === 'set-cookie') {
      if (Array.isArray(value)) setCookies.push(...value.map(String));
      else if (value) setCookies.push(String(value));
      continue;
    }
    headers[key.toLowerCase()] = Array.isArray(value) ? value.join(', ') : value == null ? '' : String(value);
  }
  if (setCookies.length) headers['set-cookie'] = setCookies.join('\n');
  return { headers, setCookies };
}

function decompress(buffer: Buffer, encoding: string): Buffer {
  const enc = encoding.toLowerCase();
  try {
    if (enc.includes('br')) return zlib.brotliDecompressSync(buffer);
    if (enc.includes('gzip')) return zlib.gunzipSync(buffer);
    if (enc.includes('deflate')) return zlib.inflateSync(buffer);
  } catch {
    return buffer;
  }
  return buffer;
}

const decoder = new TextDecoder('utf-8', { fatal: false });

export function decodeBytes(bytes: Uint8Array): string {
  const sample = bytes.subarray(0, Math.min(bytes.length, 2048));
  let control = 0;
  for (const b of sample) {
    if (b === 0) return '';
    if (b < 9 || (b > 13 && b < 32)) control++;
  }
  if (sample.length > 0 && control / sample.length > 0.1) return '';
  return decoder.decode(bytes);
}

export function extractTitle(html: string): string {
  const m = html.match(/<title[^>]*>([\s\S]{0,300}?)<\/title>/i);
  if (!m) return '';
  return m[1].replace(/\s+/g, ' ').replace(/&amp;/g, '&').trim().slice(0, 160);
}

export function visibleText(html: string): string {
  return html
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
    .replace(/<noscript\b[^>]*>[\s\S]*?<\/noscript>/gi, ' ')
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 120_000);
}

/** Stable, whitespace-insensitive body fingerprint. */
export function bodyHash(body: string): string {
  const norm = body.replace(/\s+/g, ' ').trim().toLowerCase().slice(0, 300_000);
  return createHash('sha256').update(norm).digest('hex').slice(0, 24);
}

export function textTokens(text: string): Set<string> {
  const tokens = text.toLowerCase().match(/[a-z0-9_:-]{3,}/g) || [];
  return new Set(tokens.slice(0, 3000));
}

export function jaccard(a: Set<string>, b: Set<string>): number {
  if (a.size === 0 || b.size === 0) return 0;
  let intersection = 0;
  for (const token of a) if (b.has(token)) intersection++;
  return intersection / (a.size + b.size - intersection);
}

export function similarity(a: HttpResponse, b: HttpResponse): number {
  if (!a || !b) return 0;
  if (a.body && b.body && a.hash === b.hash && a.status === b.status) return 1;
  const tokenScore = jaccard(textTokens(a.text), textTokens(b.text));
  const lengthScore = 1 - Math.min(1, Math.abs(a.bytes.length - b.bytes.length) / Math.max(a.bytes.length, b.bytes.length, 1));
  return Math.min(1, tokenScore * 0.75 + lengthScore * 0.25);
}

export function looksLikeHtml(body: string, contentType = ''): boolean {
  if (/text\/html|application\/xhtml/i.test(contentType)) return true;
  return /<(?:!doctype\s+html|html|head|body|title|form|div|script)\b/i.test(body.slice(0, 4000));
}

export function isGenericErrorPage(body: string, status = 200): boolean {
  if (status >= 400 && status < 500) return true;
  const text = visibleText(body).toLowerCase();
  if (!text) return false;
  const patterns = [
    /^not found\b/, /\b404\b.*\b(not found|page|file)\b/, /\bpage (?:not found|does not exist|unavailable)\b/,
    /\bfile (?:not found|does not exist)\b/, /\bno such file or directory\b/, /\bcannot find\b/,
    /\baccess denied\b/, /\bforbidden\b/, /\bunauthori[sz]ed\b/, /\binvalid request\b/,
    /\b(?:internal server|application) error\b/, /\bsomething went wrong\b/,
    /\bnot authenticated\b/, /\bauthentication required\b/, /\bmissing (?:or invalid )?(?:token|credentials)\b/,
    /\binvalid (?:token|jwt|signature)\b/, /\b(?:token|jwt) (?:is )?(?:invalid|expired|malformed)\b/,
  ];
  return patterns.some(p => p.test(text.slice(0, 2000)));
}

export function isAuthPage(body: string, url = ''): boolean {
  if (!body) return false;
  const hasPassword = /<input\b[^>]*type\s*=\s*["']?password/i.test(body);
  const hasLoginForm = /<form\b[^>]*(?:login|signin|sign-in|auth)[^>]*>/i.test(body);
  const title = extractTitle(body).toLowerCase();
  const urlish = url.toLowerCase();
  return hasPassword || hasLoginForm || /\b(sign in|log in|login|authenticate|two-factor|mfa)\b/.test(title) ||
    /\/(login|signin|sign-in|auth|sso|oauth)\b/.test(urlish);
}

export function sanitizePreview(value: string, limit = 300): string {
  return value
    .replace(/-----BEGIN [^-]+-----[\s\S]*?-----END [^-]+-----/g, '-----REDACTED PRIVATE KEY-----')
    .replace(/((?:api[_-]?key|secret|token|password|passwd|pwd|authorization)\s*[:=]\s*)(['"]?)[^\s'"&,;]+/gi, '$1$2***REDACTED***')
    .replace(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, 'AKIA***REDACTED***')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, limit);
}

function looksBinary(bytes: Uint8Array): boolean {
  const sample = bytes.subarray(0, Math.min(bytes.length, 4096));
  if (sample.length === 0) return false;
  let control = 0;
  for (const b of sample) {
    if (b === 0) return true;
    if (b < 7 || (b > 13 && b < 32)) control++;
  }
  return control / sample.length > 0.15;
}

export async function request(urlStr: string, options: RequestOptions = {}): Promise<HttpResponse | null> {
  let parsed: URL;
  try {
    parsed = new URL(urlStr);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;

  const isHttps = parsed.protocol === 'https:';
  const lib = isHttps ? https : http;
  const timeoutMs = Math.max(750, Math.min(options.timeoutMs ?? 8000, 20_000));
  const maxBytes = options.maxBytes ?? 3_000_000;
  const startedAt = Date.now();

  return new Promise(resolve => {
    let settled = false;
    const done = (value: HttpResponse | null) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };

    const headers: Record<string, string> = {
      ...(options.bareHeaders ? {} : {
        'User-Agent': DEFAULT_UA,
        Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7',
        'Accept-Encoding': 'identity',
        Connection: 'close',
      }),
      ...(options.headers || {}),
    };

    const requestOptions: https.RequestOptions = {
      hostname: parsed.hostname,
      port: parsed.port || (isHttps ? 443 : 80),
      path: options.rawPath ?? `${parsed.pathname || '/'}${parsed.search || ''}`,
      method: options.method || 'GET',
      headers,
      rejectUnauthorized: false,
      timeout: timeoutMs,
    };
    if (isHttps) requestOptions.servername = parsed.hostname;

    try {
      const req = lib.request(requestOptions, res => {
        const chunks: Buffer[] = [];
        let total = 0;
        let truncated = false;
        res.on('data', (chunk: Buffer) => {
          if (total >= maxBytes) {
            truncated = true;
            return;
          }
          const remaining = maxBytes - total;
          const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk;
          chunks.push(slice);
          total += slice.length;
        });
        res.on('end', () => {
          const raw = Buffer.concat(chunks);
          const decoded = decompress(raw, String(res.headers['content-encoding'] || ''));
          const { headers: flat, setCookies } = headerMap(res.headers);
          const body = decodeBytes(decoded);
          const binary = looksBinary(decoded);
          done({
            url: urlStr,
            status: res.statusCode || 0,
            headers: flat,
            setCookies,
            bytes: decoded,
            body: binary ? '' : body,
            text: binary ? '' : visibleText(body),
            contentType: String(res.headers['content-type'] || '').toLowerCase(),
            location: String(res.headers.location || ''),
            timeMs: Date.now() - startedAt,
            hash: binary ? bodyHash(decoded.toString('base64').slice(0, 10_000)) : bodyHash(body),
            title: binary ? '' : extractTitle(body),
            binary,
            truncated,
          });
        });
        res.on('error', () => done(null));
      });
      req.on('timeout', () => { req.destroy(); done(null); });
      req.on('error', () => done(null));
      if (options.body) req.write(options.body);
      req.end();
    } catch {
      done(null);
    }
  });
}

export interface Calibration {
  origin: string;
  root: HttpResponse | null;
  target: HttpResponse | null;
  notFound: HttpResponse | null;
  /** True when the server returns a shell/200 page for arbitrary paths. */
  catchAll: boolean;
  /** True when every random path is redirected to the same login page. */
  catchAllAuth: boolean;
  randomHashes: string[];
}

/**
 * Build a per-target baseline. It probes three shapes because many servers
 * answer 404 for `/x` but a soft-404 200 for `/x.html` or `/x/`.
 */
export async function calibrate(origin: string, targetPath = '/', timeoutMs = 6000): Promise<Calibration> {
  const nonce = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
  const shapes = [
    `/authunt-missing-${nonce}`,
    `/authunt-missing-${nonce}.html`,
    `/authunt-missing-${nonce}/`,
  ];
  const [root, target, ...probes] = await Promise.all([
    request(`${origin}/`, { timeoutMs }),
    request(`${origin}${targetPath.startsWith('/') ? targetPath : `/${targetPath}`}`, { timeoutMs }),
    ...shapes.map(path => request(`${origin}${path}`, { timeoutMs })),
  ]);

  const randomHashes = probes.filter((p): p is HttpResponse => !!p).map(p => p.hash);
  const uniqueHashes = new Set(randomHashes);
  const allSame = probes.length >= 2 && probes.every(p => !!p) && uniqueHashes.size === 1;
  const rootLike = probes.filter((p): p is HttpResponse => !!p).every(p => root && similarity(p, root) >= 0.93);
  const catchAll = allSame && (probes[0]?.status === 200 || rootLike);

  const bestNotFound = probes.find(p => p && [404, 410].includes(p.status))
    || probes.find(p => p && p.status >= 400)
    || probes[0]
    || null;

  const catchAllAuth = !!probes[0] && probes.length >= 2 &&
    probes.every(p => p && p.status >= 300 && p.status < 400 && p.location) &&
    probes.every(p => isAuthPage(p.body, p.location)) &&
    probes.every(p => p.location === probes[0]?.location);

  return { origin, root, target, notFound: bestNotFound, catchAll, catchAllAuth, randomHashes };
}

/** Is this response just the target's default shell / soft-404? */
export function isSoft404(res: HttpResponse | null, cal: Calibration): boolean {
  if (!res) return true;
  if (res.status === 404 || res.status === 410) return true;
  if (res.status >= 500) return true;
  if (res.bytes.length < 20) return true;
  if (cal.notFound && res.hash === cal.notFound.hash && res.status === cal.notFound.status) return true;
  if (cal.notFound && res.status === 200 && similarity(res, cal.notFound) >= 0.97) return true;
  if (cal.catchAll && res.status === 200 && similarity(res, cal.notFound) >= 0.96) return true;
  if (cal.root && res.status === 200 && similarity(res, cal.root) >= 0.98 && res.url.replace(/\/$/, '') !== cal.origin) return true;
  if (res.status === 200 && isGenericErrorPage(res.body)) return true;
  return false;
}

/** Short human label for a response, used in logs. */
export function describeResponse(res: HttpResponse | null): string {
  if (!res) return 'no response';
  const bits = [`HTTP ${res.status}`, `${res.bytes.length}B`];
  if (res.title) bits.push(`title="${res.title.slice(0, 60)}"`);
  if (res.contentType) bits.push(res.contentType.split(';')[0]);
  return bits.join(' | ');
}
