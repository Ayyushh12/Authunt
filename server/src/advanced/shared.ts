// Shared plumbing for the advanced security modules.
//
// The modules deliberately report evidence, not status codes:
//   [CRITICAL] / [HIGH] / [MEDIUM] / [LOW]  → confirmed or strongly-supported finding
//   [SUCCESS]                               → a positive, verified observation
//   [WARN]                                  → needs manual review, not confirmed
//   [INFO] / [DEBUG] / [ACTIVE] / [DONE]    → progress or context, never a finding
//
// The UI maps the first group to finding cards.

import {
  request,
  calibrate,
  isSoft404,
  similarity,
  describeResponse,
  looksLikeHtml,
  isAuthPage,
  isGenericErrorPage,
  bodyHash,
  sanitizePreview,
  visibleText,
  extractTitle,
  type HttpResponse,
  type Calibration,
} from '../lib/http-calibration.js';
import { validateSensitivePayload } from '../functions/scan-sensitive-files.js';

export type LogFn = (message: string) => void;
export type Confidence = 'high' | 'medium' | 'low';

export {
  request,
  calibrate,
  isSoft404,
  similarity,
  describeResponse,
  looksLikeHtml,
  isAuthPage,
  isGenericErrorPage,
  bodyHash,
  sanitizePreview,
  visibleText,
  extractTitle,
};
export type { HttpResponse, Calibration };

export const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));
export const clamp = (value: number, min: number, max: number) => Math.max(min, Math.min(max, value));

export interface Target {
  url: URL;
  origin: string;
  path: string;
  host: string;
}

export function parseTarget(urlStr: string): Target | null {
  try {
    let raw = String(urlStr || '').trim();
    if (!/^https?:\/\//i.test(raw)) raw = `https://${raw}`;
    const url = new URL(raw);
    return { url, origin: url.origin, path: `${url.pathname || '/'}${url.search || ''}`, host: url.hostname };
  } catch {
    return null;
  }
}

export function absolute(origin: string, path: string): string {
  return `${origin}${path.startsWith('/') ? path : `/${path}`}`;
}

export function appendQuery(url: string, key: string, value: string): string {
  const separator = url.includes('?') ? '&' : '?';
  return `${url}${separator}${encodeURIComponent(key)}=${encodeURIComponent(value)}`;
}

export function normalizePath(raw: string): string | null {
  if (!raw) return null;
  let value = raw.trim();
  if (!value.startsWith('/')) value = `/${value}`;
  value = value.split('#')[0];
  if (value.length > 300) return null;
  if (/[<>"'\\\s]/.test(value)) return null;
  return value;
}

export function sameOriginPath(location: string, origin: string): string | null {
  try {
    const resolved = new URL(location, origin);
    if (resolved.origin !== origin) return null;
    return `${resolved.pathname}${resolved.search}`;
  } catch {
    return null;
  }
}

export function severityForPath(path: string): 'critical' | 'high' | 'medium' | 'low' {
  const p = path.toLowerCase();
  if (/\.env(\.|$)|credential|secret|id_rsa|\.aws\/|\.kube\/config|\.git\/config|\.git\/head|terraform\.tfstate|\.sql$|dump|backup\.sql|wp-config|private.?key|\.pem$|\.p12$|\.pfx$/.test(p)) return 'critical';
  if (/\.(bak|old|orig|save|swp|zip|tar|gz|rar|7z)$|\.log$|config|\.ya?ml$|\.ini$|\.conf$|\.toml$|composer\.(json|lock)|package-lock|\.map$/.test(p)) return 'high';
  if (/admin|dashboard|debug|actuator|server-status|phpinfo|graphql|swagger|api-docs/.test(p)) return 'medium';
  return 'low';
}

// Static assets and standard metadata files are reachable by definition. They
// are skipped so a URL fuzzer does not turn a site's own CSS/JS/robots.txt into
// "findings"; the crawl and robots/sitemap parsing already report them as
// context.
const BENIGN_FILE = /(?:^|\/)(?:robots\.txt|sitemap(?:_index)?\.xml|favicon\.ico|site\.webmanifest|manifest\.json|browserconfig\.xml|humans\.txt|ads\.txt|security\.txt|sw\.js|service-worker\.js)$/i;
const STATIC_ASSET = /\.(?:css|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf|eot|mp4|webm|mp3|wav|ogg|pdf|js|mjs)$/i;
// Paths where a validated body is meaningful even at a lower signature score.
const SENSITIVE_HINT = /(?:\.env|\.git|\.svn|\.hg|\.aws|\.ssh|\.kube|\.DS_Store|wp-config|config|credential|secret|backup|dump|database|\.sql|\.bak|\.old|\.orig|\.save|\.swp|\.zip|\.tar|\.gz|\.rar|\.7z|\.log|\.ya?ml|\.ini|\.conf|\.toml|\.properties|\.htpasswd|id_rsa|\.pem|\.key|\.p12|\.pfx|phpinfo|server-status|server-info|actuator|metrics|swagger|openapi|api-docs|graphql|debug|private|internal)/i;

export interface LiveProof {
  kind: 'file' | 'admin' | 'page' | 'protected' | 'redirect' | 'skip';
  confidence: Confidence;
  reason: string;
  severity?: 'critical' | 'high' | 'medium' | 'low';
  score?: number;
  preview?: string;
  location?: string;
}

/**
 * Decide whether a response is a real reachable resource, an admin surface,
 * a generic page, a protected endpoint, or just the target's soft-404 shell.
 * This is the single most important false-positive control in the engine.
 */
export function classifyLive(path: string, res: HttpResponse, cal: Calibration): LiveProof {
  if (!res) return { kind: 'skip', confidence: 'low', reason: 'no response' };

  if (res.status === 401 || res.status === 403) {
    return { kind: 'protected', confidence: 'medium', reason: `protected endpoint (HTTP ${res.status})` };
  }
  if (res.status >= 300 && res.status < 400) {
    return { kind: 'redirect', confidence: 'low', reason: `redirect to ${res.location || '(no location)'}`, location: res.location };
  }
  if (![200, 201, 202, 204, 206].includes(res.status)) {
    return { kind: 'skip', confidence: 'low', reason: `HTTP ${res.status}` };
  }
  if (isSoft404(res, cal)) {
    return { kind: 'skip', confidence: 'low', reason: 'soft-404 / default shell' };
  }

  // A validated sensitive file beats every other heuristic. Strong proofs
  // (score >= 60) or sensitive-looking paths are reported; a weak generic
  // "looks like source code" match is not enough on its own.
  const verdict = validateSensitivePayload(path, res.body, res.bytes, res.contentType);
  if (verdict.valid && (verdict.score >= 60 || SENSITIVE_HINT.test(path))) {
    return {
      kind: 'file',
      confidence: verdict.score >= 60 ? 'high' : 'medium',
      reason: verdict.reason,
      severity: severityForPath(path),
      score: verdict.score,
      preview: sanitizePreview(res.body || `binary ${res.bytes.length} bytes`, 260),
    };
  }

  const title = (res.title || '').toLowerCase();
  const adminish = /admin|dashboard|control panel|management|console|staff|backoffice/.test(title) ||
    /(^|\/)(admin|dashboard|manage|management|console|staff|backoffice)(\/|$)/i.test(path);
  if (adminish && isAuthPage(res.body, res.url)) {
    return {
      kind: 'admin',
      confidence: 'high',
      reason: 'admin/login page with a password form',
      severity: 'high',
      preview: sanitizePreview(res.text, 220),
    };
  }
  if (adminish && res.bytes.length > 200) {
    return {
      kind: 'admin',
      confidence: 'medium',
      reason: `admin-shaped page (title="${res.title.slice(0, 80)}")`,
      severity: 'medium',
      preview: sanitizePreview(res.text, 220),
    };
  }

  if (!looksLikeHtml(res.body, res.contentType) && res.bytes.length > 20) {
    if (BENIGN_FILE.test(path) || STATIC_ASSET.test(path)) {
      return { kind: 'skip', confidence: 'low', reason: 'static asset or standard metadata file' };
    }
    return {
      kind: 'page',
      confidence: 'medium',
      reason: `reachable non-HTML resource (${res.contentType || 'unknown type'})`,
      severity: 'low',
    };
  }

  const rootSimilarity = cal.root ? similarity(res, cal.root) : 0;
  if (res.bytes.length >= 200 && rootSimilarity < 0.9) {
    if (BENIGN_FILE.test(path) || STATIC_ASSET.test(path)) {
      return { kind: 'skip', confidence: 'low', reason: 'static asset or standard metadata file' };
    }
    return {
      kind: 'page',
      confidence: 'medium',
      reason: `reachable page distinct from the site shell (title="${res.title.slice(0, 80)}")`,
      severity: 'low',
    };
  }

  return { kind: 'skip', confidence: 'low', reason: 'matches the site shell' };
}

export interface LiveFinding {
  path: string;
  status: number;
  proof: LiveProof;
  res: HttpResponse;
}

/** Run a bounded worker pool; results are appended as they finish. */
export async function mapPool<T, R>(
  items: T[],
  concurrency: number,
  deadline: number,
  worker: (item: T, index: number) => Promise<R | null>,
): Promise<R[]> {
  const results: R[] = [];
  let cursor = 0;
  const runners = Array.from({ length: Math.max(1, Math.min(concurrency, items.length || 1)) }, async () => {
    while (true) {
      if (Date.now() >= deadline) return;
      const index = cursor++;
      if (index >= items.length) return;
      try {
        const value = await worker(items[index], index);
        if (value != null) results.push(value);
      } catch {
        // Individual probe failures never abort the whole module.
      }
    }
  });
  await Promise.all(runners);
  return results;
}

export function statusCounts(statuses: number[]): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const status of statuses) counts[String(status)] = (counts[String(status)] || 0) + 1;
  return counts;
}

export function isBlockPage(res: HttpResponse | null): boolean {
  if (!res) return false;
  if ([403, 406, 418, 429, 501].includes(res.status)) return true;
  const title = (res.title || '').toLowerCase();
  const body = (res.text || '').toLowerCase().slice(0, 20_000);
  const marker = /request blocked|access denied|attention required|web application firewall|security policy violation|ray id|incapsula incident|mod_security|not acceptable/.test(body) ||
    /blocked|access denied|attention required/.test(title);
  return marker && (res.status >= 400 || /blocked|denied/.test(title));
}

export function isRateLimitPage(res: HttpResponse | null): boolean {
  if (!res) return false;
  if (res.status === 429) return true;
  const text = (res.text || '').toLowerCase().slice(0, 6000);
  return /too many requests|rate limit|rate-limit|slow down|try again later|quota exceeded/.test(text);
}

export function redactUrl(url: string): string {
  try {
    const parsed = new URL(url);
    return `${parsed.origin}${parsed.pathname}`;
  } catch {
    return url;
  }
}
