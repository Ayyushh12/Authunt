import {
  type LogFn,
  type Target,
  type HttpResponse,
  request,
  calibrate,
} from './shared.js';

function entropy(value: string): number {
  if (!value) return 0;
  const freq: Record<string, number> = {};
  for (const char of value) freq[char] = (freq[char] || 0) + 1;
  let result = 0;
  for (const count of Object.values(freq)) {
    const p = count / value.length;
    result -= p * Math.log2(p);
  }
  return result;
}

function cookieParts(raw: string): { name: string; value: string; attrs: string } {
  const first = raw.split(';')[0] || '';
  const index = first.indexOf('=');
  const name = index >= 0 ? first.slice(0, index).trim() : first.trim();
  const value = index >= 0 ? first.slice(index + 1).trim() : '';
  return { name, value, attrs: raw.slice(first.length) };
}

function sessionCookieName(name: string): boolean {
  return /sess|sid|auth|jwt|login|remember|token/i.test(name) && !/csrf|xsrf|nonce|analytics|_ga|_gid|consent/i.test(name);
}

function jwtCookie(value: string): boolean {
  return /^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(value);
}

function sessionValues(res: HttpResponse | null): Map<string, string> {
  const values = new Map<string, string>();
  if (!res) return values;
  for (const raw of res.setCookies) {
    const { name, value } = cookieParts(raw);
    if (sessionCookieName(name) && value.length >= 8) values.set(name, value);
  }
  return values;
}

export async function runCookieFetcher(target: Target, log: LogFn, opt: Record<string, any>): Promise<void> {
  log(`[INFO] Cookie & Session Analyzer — attribute, entropy and fixation checks`);
  const cal = await calibrate(target.origin, target.path, 5000);
  const page = cal.target || cal.root;
  if (!page) {
    log(`[ERROR] Target unreachable.`);
    return;
  }

  if (!page.setCookies.length) {
    log(`[INFO] No Set-Cookie header on the target response.`);
    const auth = page.headers['www-authenticate'];
    if (auth) log(`[INFO] Server requires HTTP authentication: ${auth.slice(0, 120)}`);
    return;
  }

  log(`[ACTIVE] Inspecting ${page.setCookies.length} cookie(s)`);
  let issues = 0;
  const https = target.url.protocol === 'https:';

  for (const raw of page.setCookies) {
    const { name, value, attrs } = cookieParts(raw);
    const lower = attrs.toLowerCase();
    const isSession = sessionCookieName(name);
    const isJwt = jwtCookie(value);
    const flags: string[] = [];

    if (!/;\s*httponly\b/i.test(lower)) {
      flags.push('no HttpOnly');
      if (isSession) {
        issues++;
        log(`[MEDIUM] Session cookie "${name}" is missing HttpOnly. JavaScript (including XSS) can read it.`);
      }
    }
    if (!/;\s*secure\b/i.test(lower)) {
      flags.push('no Secure');
      if (isSession) {
        issues++;
        log(`[${https ? 'MEDIUM' : 'LOW'}] Session cookie "${name}" is missing Secure${https ? '' : ' (site is HTTP, so Secure cannot protect it today)'}.`);
      }
    }
    if (!/;\s*samesite\s*=/i.test(lower)) {
      flags.push('no SameSite');
      if (isSession) {
        issues++;
        log(`[LOW] Session cookie "${name}" has no SameSite attribute. Cross-site requests may include it.`);
      }
    }

    if (name.startsWith('__Host-')) {
      const hasPath = /;\s*path\s*=\s*\/\s*(?:;|$)/i.test(lower);
      const hasDomain = /;\s*domain\s*=/i.test(lower);
      if (!/;\s*secure\b/i.test(lower) || !hasPath || hasDomain) {
        issues++;
        log(`[MEDIUM] Cookie "${name}" violates the __Host- prefix rules (must be Secure, Path=/, and have no Domain).`);
      }
    } else if (name.startsWith('__Secure-') && !/;\s*secure\b/i.test(lower)) {
      issues++;
      log(`[MEDIUM] Cookie "${name}" uses the __Secure- prefix without the Secure flag.`);
    }

    if (isJwt) {
      if (isSession && !/;\s*httponly\b/i.test(lower)) {
        issues++;
        log(`[HIGH] JWT session cookie "${name}" is readable by JavaScript (no HttpOnly). A single XSS steals the token.`);
      } else {
        log(`[INFO] Cookie "${name}" contains a JWT. Ensure the server verifies the signature and expiry; storage alone is not a vulnerability.`);
      }
    }

    if (isSession && value.length >= 8) {
      const bits = entropy(value);
      if (bits < 2.0) {
        issues++;
        log(`[HIGH] Session cookie "${name}" has very low entropy (${bits.toFixed(2)} bits/char). It may be predictable.`);
      } else if (bits < 3.0) {
        issues++;
        log(`[MEDIUM] Session cookie "${name}" has low entropy (${bits.toFixed(2)} bits/char). Review token generation.`);
      } else {
        log(`[DEBUG] Cookie "${name}" entropy: ${bits.toFixed(2)} bits/char (length ${value.length}).`);
      }
    }

    if (flags.length) log(`[DEBUG] Cookie "${name}" flags: ${flags.join(', ')}`);
  }

  // Session fixation: a session-like value that is identical across two fresh
  // unauthenticated requests is suspicious, but not automatically exploitable.
  log(`[ACTIVE] Comparing session identifiers across two independent requests`);
  const [first, second] = await Promise.all([
    request(target.url.toString(), { timeoutMs: 5000 }),
    request(target.url.toString(), { timeoutMs: 5000 }),
  ]);
  const firstValues = sessionValues(first);
  const secondValues = sessionValues(second);
  let compared = 0;
  for (const [name, value] of firstValues) {
    if (!secondValues.has(name)) continue;
    compared++;
    if (secondValues.get(name) === value) {
      log(`[INFO] Cookie "${name}" issued the same value to two unauthenticated clients. Many frameworks do this for anonymous sessions; it is only fixation if the value survives login. Not counted as a finding.`);
    } else {
      log(`[DEBUG] Cookie "${name}" rotated correctly between requests.`);
    }
  }
  if (compared === 0) log(`[DEBUG] No session-like cookie was set on both requests; fixation was not testable.`);

  log(`[DONE] Cookie analysis complete: ${issues} issue(s).`);
}
