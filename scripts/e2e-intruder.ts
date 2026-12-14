/**
 * End-to-end accuracy harness for the login intruder.
 *
 * Every mock endpoint is hostile to a naive credential tester:
 *  - a uniform "invalid credentials" page must never become a hit,
 *  - a one-shot success must be suppressed by confirmation replay,
 *  - a lockout must stop the run instead of hammering the account,
 *  - a 429 must be reported and respected, not retried immediately,
 *  - a CSRF-protected form must work when the token is refreshed per attempt,
 *  - a JSON API must be classified without an HTML login form.
 *
 * Real positives are planted next to those traps:
 *  - a valid credential on an HTML form and on a JSON API,
 *  - an MFA gate that only appears after correct credentials,
 *  - a feedback timing difference between existing and missing usernames,
 *  - password-spray ordering that spreads guesses across accounts.
 *
 * Run: npx tsx scripts/e2e-intruder.ts
 */
import * as http from 'http';
import { AddressInfo } from 'net';

process.env.GEMINI_API_KEY = '';
process.env.GROQ_API_KEY = '';
process.env.NVIDIA_API_KEY = '';
process.env.OPENAI_API_KEY = '';

interface Creds {
  username: string;
  password: string;
}

const VALID: Creds = { username: 'admin', password: 'correct-horse' };
const MFA_VALID: Creds = { username: 'mfa-user', password: 'mfa-pass' };
const CSRF_VALID: Creds = { username: 'csrf-user', password: 'csrf-pass' };
const JSON_VALID: Creds = { username: 'api-user', password: 'api-pass' };
const FLAKY_VALID: Creds = { username: 'flaky-user', password: 'flaky-pass' };
const SPRAY_VALID: Creds = { username: 'user2', password: 'Pass2' };

const LOGIN_FORM = `<!doctype html><html><head><title>Sign in</title></head><body>
<h1>Sign in</h1>
<form method="POST" action="/login">
  <input type="text" name="username" value="">
  <input type="password" name="password" value="">
  <button type="submit">Sign in</button>
</form></body></html>`;

const INVALID_PAGE = `<!doctype html><html><head><title>Sign in</title></head><body>
<h1>Sign in</h1>
<div class="error">Invalid credentials. Try again.</div>
<form method="POST" action="/login">
  <input type="text" name="username" value="">
  <input type="password" name="password" value="">
  <button type="submit">Sign in</button>
</form></body></html>`;

const DASHBOARD = `<!doctype html><html><head><title>Dashboard</title></head><body>
<h1>Dashboard</h1><p>Welcome back, admin.</p><a href="/logout">Logout</a>
<ul><li>My account</li><li>Profile settings</li></ul></body></html>`;

const MFA_PAGE = `<!doctype html><html><head><title>Two-factor authentication</title></head><body>
<h1>Enter verification code</h1>
<p>Two-factor authentication is required. Enter the 6-digit one-time code from your authenticator app.</p>
<form method="POST" action="/mfa"><input name="code"></form></body></html>`;

const LOCKED_PAGE = `<!doctype html><html><head><title>Account locked</title></head><body>
<h1>Account locked</h1><p>Too many failed attempts. Try again later.</p></body></html>`;

interface IntruderEvent {
  event: string;
  data: any;
}

interface MockState {
  lockout: Map<string, number>;
  rateCount: number;
  flakyHits: number;
  sprayOrder: string[];
  csrfTokens: Map<string, string>;
  csrfSequence: number;
}

function readBody(req: http.IncomingMessage): Promise<string> {
  return new Promise(resolve => {
    const chunks: Buffer[] = [];
    req.on('data', chunk => chunks.push(Buffer.from(chunk)));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', () => resolve(''));
  });
}

function send(res: http.ServerResponse, status: number, body: string, headers: Record<string, string> = {}) {
  res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...headers });
  res.end(body);
}

function isCreds(username: string, password: string, expected: Creds): boolean {
  return username === expected.username && password === expected.password;
}

function parseForm(body: string): URLSearchParams {
  return new URLSearchParams(body);
}

function makeServer(state: MockState): http.Server {
  const attempts = new Map<string, number>();
  return http.createServer(async (req, res) => {
    const rawUrl = req.url || '/';
    const url = new URL(rawUrl, 'http://mock.local');
    const path = url.pathname;
    const method = (req.method || 'GET').toUpperCase();
    const body = method === 'GET' || method === 'HEAD' ? '' : await readBody(req);

    // ── Plain HTML form ──────────────────────────────────────────────────
    if (path === '/login' || path === '/dashboard') {
      if (path === '/dashboard') return send(res, 200, DASHBOARD);
      if (method === 'GET') return send(res, 200, LOGIN_FORM);
      const form = parseForm(body);
      if (isCreds(form.get('username') || '', form.get('password') || '', VALID)) {
        return send(res, 302, '', { Location: '/dashboard' });
      }
      return send(res, 200, INVALID_PAGE);
    }

    // ── MFA gate (only appears after correct credentials) ────────────────
    if (path === '/mfa') {
      if (method === 'GET') {
        return send(res, 200, LOGIN_FORM.replace('action="/login"', 'action="/mfa"'));
      }
      const form = parseForm(body);
      if (isCreds(form.get('username') || '', form.get('password') || '', MFA_VALID)) {
        return send(res, 200, MFA_PAGE);
      }
      return send(res, 200, INVALID_PAGE.replace('action="/login"', 'action="/mfa"'));
    }

    // ── Lockout after three failures for the same username ───────────────
    if (path === '/lockout') {
      if (method === 'GET') return send(res, 200, LOGIN_FORM.replace('action="/login"', 'action="/lockout"'));
      const form = parseForm(body);
      const user = form.get('username') || '';
      if (isCreds(user, form.get('password') || '', { username: 'never', password: 'never' })) {
        return send(res, 200, DASHBOARD);
      }
      const count = (attempts.get(user) || 0) + 1;
      attempts.set(user, count);
      if (count > 3) return send(res, 423, LOCKED_PAGE);
      return send(res, 200, INVALID_PAGE.replace('action="/login"', 'action="/lockout"'));
    }

    // ── Rate limiter with Retry-After ────────────────────────────────────
    if (path === '/rl') {
      if (method === 'GET') return send(res, 200, LOGIN_FORM.replace('action="/login"', 'action="/rl"'));
      state.rateCount += 1;
      if (state.rateCount > 2) {
        return send(res, 429, '<html><body>Too many requests. Slow down.</body></html>', { 'Retry-After': '1' });
      }
      return send(res, 200, INVALID_PAGE.replace('action="/login"', 'action="/rl"'));
    }

    // ── CSRF-protected form with rotating tokens ─────────────────────────
    if (path === '/csrf') {
      if (method === 'GET') {
        state.csrfSequence += 1;
        const sid = `s${state.csrfSequence}`;
        const token = `token-${state.csrfSequence}-${Date.now().toString(36)}`;
        state.csrfTokens.set(sid, token);
        return send(
          res,
          200,
          LOGIN_FORM.replace(
            'action="/login"',
            'action="/csrf"',
          ).replace(
            '<button type="submit">',
            `<input type="hidden" name="csrf_token" value="${token}"><button type="submit">`,
          ),
          { 'Set-Cookie': `sid=${sid}; Path=/; HttpOnly` },
        );
      }
      const form = parseForm(body);
      const cookie = String(req.headers.cookie || '');
      const sid = cookie.match(/(?:^|;\s*)sid=([^;]+)/)?.[1] || '';
      const expected = state.csrfTokens.get(sid);
      if (!expected || form.get('csrf_token') !== expected) {
        return send(res, 403, '<html><body>Invalid CSRF token</body></html>');
      }
      if (isCreds(form.get('username') || '', form.get('password') || '', CSRF_VALID)) {
        return send(res, 200, DASHBOARD);
      }
      return send(
        res,
        200,
        INVALID_PAGE.replace('action="/login"', 'action="/csrf"').replace(
          '<button type="submit">',
          `<input type="hidden" name="csrf_token" value="${expected}"><button type="submit">`,
        ),
      );
    }

    // ── JSON API login ───────────────────────────────────────────────────
    if (path === '/json') {
      let parsed: any = {};
      try { parsed = JSON.parse(body); } catch { /* invalid */ }
      if (isCreds(parsed.user || '', parsed.pass || '', JSON_VALID)) {
        return send(res, 200, JSON.stringify({
          authenticated: true,
          logout: true,
          message: 'Welcome back',
          redirect: '/dashboard',
        }), { 'Content-Type': 'application/json' });
      }
      return send(res, 401, JSON.stringify({ authenticated: false, error: 'invalid credentials' }), {
        'Content-Type': 'application/json',
      });
    }

    // ── One-shot success that does not replay ────────────────────────────
    if (path === '/flaky') {
      if (method === 'GET') return send(res, 200, LOGIN_FORM.replace('action="/login"', 'action="/flaky"'));
      const form = parseForm(body);
      if (isCreds(form.get('username') || '', form.get('password') || '', FLAKY_VALID) && state.flakyHits === 0) {
        state.flakyHits += 1;
        return send(res, 200, DASHBOARD);
      }
      return send(res, 200, INVALID_PAGE.replace('action="/login"', 'action="/flaky"'));
    }

    // ── Uniform failure page: nothing to find ───────────────────────────
    if (path === '/uniform') {
      if (method === 'GET') return send(res, 200, LOGIN_FORM.replace('action="/login"', 'action="/uniform"'));
      return send(res, 200, INVALID_PAGE.replace('action="/login"', 'action="/uniform"'));
    }

    // ── Spray endpoint: records the exact order of credential pairs ──────
    if (path === '/spray') {
      if (method === 'GET') return send(res, 200, LOGIN_FORM.replace('action="/login"', 'action="/spray"'));
      const form = parseForm(body);
      const user = form.get('username') || '';
      const pass = form.get('password') || '';
      state.sprayOrder.push(`${user}:${pass}`);
      if (isCreds(user, pass, SPRAY_VALID)) {
        return send(res, 200, DASHBOARD);
      }
      return send(res, 200, INVALID_PAGE.replace('action="/login"', 'action="/spray"'));
    }

    // ── Timing side channel: existing users are slower, same body ───────
    if (path === '/timing') {
      if (method === 'GET') return send(res, 200, LOGIN_FORM.replace('action="/login"', 'action="/timing"'));
      const form = parseForm(body);
      const user = form.get('username') || '';
      const delay = user === 'admin' || user === 'root' ? 650 : 20;
      setTimeout(() => send(res, 200, INVALID_PAGE.replace('action="/login"', 'action="/timing"')), delay);
      return;
    }

    return send(res, 404, 'Not found');
  });
}

function listen(server: http.Server): Promise<string> {
  return new Promise(resolve => {
    server.listen(0, '127.0.0.1', () => {
      const port = (server.address() as AddressInfo).port;
      resolve(`http://127.0.0.1:${port}`);
    });
  });
}

async function runIntruder(targetUrl: string, extra: Record<string, any> = {}): Promise<{
  events: IntruderEvent[];
  results: any[];
  stats: any;
  error?: string;
}> {
  const mod: any = await import('../server/src/functions/login-intruder');
  const handler = mod.handler ?? mod.default?.handler;
  if (!handler) throw new Error('login-intruder did not export a handler');

  const response = await handler(new Request('http://localhost/api/login-intruder', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      targetUrl,
      autoDetect: true,
      delayMs: 0,
      concurrency: 1,
      deadlineMs: 20000,
      baselineRequests: 1,
      ...extra,
    }),
  }));

  const contentType = response.headers.get('content-type') || '';
  if (!contentType.startsWith('text/event-stream')) {
    const data = await response.json();
    return { events: [], results: [], stats: null, error: data.error || `HTTP ${response.status}` };
  }

  const text = await response.text();
  const events: IntruderEvent[] = [];
  let current = '';
  for (const line of text.split(/\r?\n/)) {
    if (line.startsWith('event: ')) current = line.slice(7).trim();
    else if (line.startsWith('data: ')) {
      try {
        events.push({ event: current, data: JSON.parse(line.slice(6)) });
      } catch { /* ignore */ }
    }
  }

  const complete = events.find(entry => entry.event === 'complete');
  const failure = events.find(entry => entry.event === 'error');
  return {
    events,
    results: complete?.data?.results || [],
    stats: complete?.data?.stats || null,
    error: failure?.data?.error,
  };
}

async function main() {
  const state: MockState = {
    lockout: new Map(),
    rateCount: 0,
    flakyHits: 0,
    sprayOrder: [],
    csrfTokens: new Map(),
    csrfSequence: 0,
  };
  const server = makeServer(state);
  const origin = await listen(server);

  let passed = 0;
  let failed = 0;
  const failures: string[] = [];

  function check(name: string, ok: boolean, detail: string) {
    if (ok) {
      passed++;
      console.log(`  PASS  ${name}`);
    } else {
      failed++;
      failures.push(`${name} :: ${detail}`);
      console.log(`  FAIL  ${name}\n        ${detail}`);
    }
  }

  try {
    console.log('\n[intruder] a real credential is confirmed by replay');
    {
      const run = await runIntruder(`${origin}/login`, {
        username: VALID.username,
        password: 'wrong-password',
        payloads: ['wrong-1', 'wrong-2', VALID.password],
        attackMode: 'sniper',
        payloadMode: 'passwords',
      });
      const hit = run.results.find(r => r.findingType === 'login-success');
      check('valid credential is reported as login-success', !!hit, JSON.stringify(run.results.map(r => ({ p: r.payload, t: r.findingType, c: r.confidence }))));
      check('valid credential is confirmed on replay', hit?.confirmed === true, hit ? String(hit.confirmation) : 'no hit');
      check('stats count the confirmed match', run.stats?.confirmedMatchCount >= 1, JSON.stringify(run.stats?.confirmedMatchCount));
      check('the known-bad payloads are not reported', run.results.filter(r => r.match).length === 1, JSON.stringify(run.results.filter(r => r.match).map(r => r.payload)));
    }

    console.log('\n[intruder] MFA gate after correct credentials');
    {
      const run = await runIntruder(`${origin}/mfa`, {
        username: MFA_VALID.username,
        password: 'wrong',
        payloads: ['wrong-1', MFA_VALID.password],
        attackMode: 'sniper',
        payloadMode: 'passwords',
      });
      const hit = run.results.find(r => r.findingType === 'mfa-required');
      check('MFA challenge is classified', !!hit, JSON.stringify(run.results.map(r => ({ p: r.payload, t: r.findingType, c: r.confidence }))));
      check('MFA hit is confirmed on replay', hit?.confirmed === true, hit ? String(hit.confirmation) : 'no hit');
      check('MFA is counted in stats', run.stats?.findingCounts?.['mfa-required'] >= 1, JSON.stringify(run.stats?.findingCounts));
    }

    console.log('\n[intruder] lockout is reported and stops the run');
    {
      const run = await runIntruder(`${origin}/lockout`, {
        username: 'admin',
        password: 'wrong',
        payloads: ['wrong-1', 'wrong-2', 'wrong-3', 'wrong-4', 'wrong-5', 'wrong-6'],
        attackMode: 'sniper',
        payloadMode: 'passwords',
        stopOnSuccess: true,
      });
      check('lockout is detected', run.stats?.lockoutDetected === true, JSON.stringify({ stats: run.stats, error: run.error }));
      check('lockout is counted as a finding', run.stats?.findingCounts?.['account-locked'] >= 1, JSON.stringify(run.stats?.findingCounts));
      check('the run stops before exhausting the list', (run.stats?.totalTested || 0) < 6, JSON.stringify(run.stats?.totalTested));
    }

    console.log('\n[intruder] a one-shot success is suppressed by replay');
    {
      const run = await runIntruder(`${origin}/flaky`, {
        username: FLAKY_VALID.username,
        password: 'wrong',
        payloads: [FLAKY_VALID.password],
        attackMode: 'sniper',
        payloadMode: 'passwords',
      });
      const candidate = run.results.find(r => r.username === FLAKY_VALID.username);
      check('the candidate was seen', !!candidate, JSON.stringify(run.results));
      check('the non-reproducible success is not a match', candidate?.match === false, JSON.stringify(candidate && { match: candidate.match, findingType: candidate.findingType, confidence: candidate.confidence }));
      check('the replay marked it unconfirmed', candidate?.confirmed === false, String(candidate?.confirmation || ''));
      check('the suppression reason is recorded', /did not reproduce|not reproducible/i.test(String(candidate?.confirmation || '') + ' ' + (candidate?.matchSignals || []).join(' ')), JSON.stringify(candidate?.matchSignals));
    }

    console.log('\n[intruder] 429 is reported and respected');
    {
      const run = await runIntruder(`${origin}/rl`, {
        username: 'admin',
        password: 'wrong',
        payloads: ['wrong-1', 'wrong-2', 'wrong-3', 'wrong-4'],
        attackMode: 'sniper',
        payloadMode: 'passwords',
        adaptiveThrottle: true,
      });
      check('rate limiting is observed', (run.stats?.rateLimitedCount || 0) > 0, JSON.stringify(run.stats && { rateLimited: run.stats.rateLimitedCount }));
      check('a 429 is not reported as a match', run.results.every(r => r.isRateLimited || !r.match), JSON.stringify(run.results.filter(r => r.match)));
      check('Retry-After is captured', run.results.some(r => r.retryAfter >= 1), JSON.stringify(run.results.map(r => r.retryAfter)));
      check('adaptive throttling engaged', run.stats?.adaptiveThrottleActivated === true, JSON.stringify(run.stats?.adaptiveThrottleActivated));
    }

    console.log('\n[intruder] CSRF token refresh keeps a valid credential usable');
    {
      const run = await runIntruder(`${origin}/csrf`, {
        username: CSRF_VALID.username,
        password: 'wrong',
        payloads: ['wrong-1', CSRF_VALID.password],
        attackMode: 'sniper',
        payloadMode: 'passwords',
        refreshCsrf: true,
      });
      const hit = run.results.find(r => r.findingType === 'login-success');
      check('the CSRF-enforced login succeeds with refreshed tokens', !!hit, JSON.stringify(run.results.map(r => ({ p: r.payload, s: r.statusCode, t: r.findingType }))));
      check('the CSRF hit is confirmed', hit?.confirmed === true, hit ? String(hit.confirmation) : 'no hit');
    }

    console.log('\n[intruder] JSON API login without an HTML form');
    {
      const run = await runIntruder(`${origin}/json`, {
        autoDetect: false,
        method: 'POST',
        contentType: 'json',
        usernameField: 'user',
        passwordField: 'pass',
        username: JSON_VALID.username,
        password: 'wrong',
        payloads: ['wrong-1', JSON_VALID.password],
        attackMode: 'sniper',
        payloadMode: 'passwords',
      });
      const hit = run.results.find(r => r.findingType === 'login-success');
      check('JSON success is classified without a login form', !!hit, JSON.stringify(run.results.map(r => ({ p: r.payload, s: r.statusCode, t: r.findingType, c: r.confidence }))));
      check('JSON hit is confirmed on replay', hit?.confirmed === true, hit ? String(hit.confirmation) : 'no hit');
    }

    console.log('\n[intruder] a uniform failure page produces no hits');
    {
      const run = await runIntruder(`${origin}/uniform`, {
        username: 'admin',
        password: 'wrong',
        payloads: ['wrong-1', 'wrong-2', 'wrong-3', 'wrong-4'],
        attackMode: 'sniper',
        payloadMode: 'passwords',
      });
      check('no match is invented', run.stats?.matchCount === 0, JSON.stringify(run.results.filter(r => r.match)));
      check('no success finding is invented', !run.stats?.findingCounts?.['login-success'], JSON.stringify(run.stats?.findingCounts));
    }

    console.log('\n[intruder] spray mode is password-first and finds a valid pair');
    {
      state.sprayOrder.length = 0;
      const run = await runIntruder(`${origin}/spray`, {
        autoDetect: true,
        username: 'user1',
        password: 'Pass1',
        payloads: ['user1', 'user2', 'user3'],
        payloads2: ['Pass1', 'Pass2'],
        attackMode: 'spray',
        payloadMode: 'passwords',
      });
      const order = state.sprayOrder.filter(entry => !entry.startsWith('authunt_invalid_'));
      const firstTwo = order.slice(0, 3);
      check('the first password is sprayed across every user before the second', firstTwo.every(entry => entry.endsWith(':Pass1')), JSON.stringify(order));
      check('the valid pair is found', run.results.some(r => r.findingType === 'login-success' && r.username === SPRAY_VALID.username), JSON.stringify(run.results.map(r => ({ u: r.username, p: r.password, t: r.findingType }))));
      check('the spray hit is confirmed', run.results.some(r => r.confirmed === true), JSON.stringify(run.stats?.confirmedMatchCount));
    }

    console.log('\n[intruder] conservative timing enumeration only on username runs');
    {
      const run = await runIntruder(`${origin}/timing`, {
        username: 'someone',
        password: 'wrong',
        payloads: ['admin', 'alice', 'bob', 'carol', 'dave', 'root'],
        attackMode: 'sniper',
        payloadMode: 'usernames',
      });
      check('timing outliers are surfaced as enumeration', run.stats?.timingEnumerationSuspected === true, JSON.stringify(run.stats && { suspected: run.stats.timingEnumerationSuspected, counts: run.stats.findingCounts }));
      check('at least two timing outliers are reported', (run.stats?.findingCounts?.['username-enumeration'] || 0) >= 2, JSON.stringify(run.stats?.findingCounts));
      check('timing findings carry the evidence signal', run.results.some(r => r.timingAnomaly && /Timing outlier/.test((r.matchSignals || []).join(' '))), JSON.stringify(run.results.filter(r => r.timingAnomaly).map(r => r.matchSignals)));
    }
  } finally {
    server.close();
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) {
    console.log('\nFailures:');
    failures.forEach(failure => console.log(`  - ${failure}`));
    process.exitCode = 1;
  }
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
