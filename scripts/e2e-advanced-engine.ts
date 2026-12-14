/**
 * End-to-end accuracy harness for the advanced security modules.
 *
 * Every mock origin is deliberately hostile to naive scanners:
 *  - unknown paths return a friendly 200 shell (soft-404 / SPA catch-all),
 *  - marketing pages contain the literal string "49" and reflected payloads,
 *  - a strict WAF blocks every evasion variant,
 *  - a strict rate limiter ignores forwarding headers,
 *  - a CSRF/CAPTCHA endpoint really validates its token,
 *  - /api/me rejects anonymous requests but accepts a valid JWT.
 *
 * True positives are planted next to the false-positive traps:
 *  - a real .env and .git/HEAD,
 *  - a cache poison that is replayed on a second request,
 *  - an alg:none JWT bypass on /api/me,
 *  - a template expression that is actually evaluated,
 *  - an unsigned form that returns a success state,
 *  - a CAPTCHA form that accepts an empty token,
 *  - a rate limiter that trusts X-Forwarded-For,
 *  - a WordPress user API.
 *
 * Run: npx tsx scripts/e2e-advanced-engine.ts
 */
import * as http from 'http';
import { AddressInfo } from 'net';
import { createHmac } from 'crypto';

process.env.GEMINI_API_KEY = '';
process.env.GROQ_API_KEY = '';
process.env.NVIDIA_API_KEY = '';
process.env.OPENAI_API_KEY = '';

const HOMEPAGE = `<!doctype html><html><head><title>Authunt Mock Store</title></head><body>
<h1>Welcome to the mock store</h1>
<p>We ship worldwide and support 49 integrations.</p>
<a href="/products">Products</a> <a href="/about">About</a>
<script src="/assets/app.js"></script>
</body></html>`;

const WAF_APP_PAGE = `<!doctype html><html><head><title>WAF Protected App</title></head><body>
<h1>Operations Dashboard</h1>
<p>Authenticated application area with order management.</p>
</body></html>`;

const ADMIN_HTML = `<!doctype html><html><head><title>Admin Console</title></head><body>
<h1>Administration</h1><p>User management, billing and audit logs.</p>
<table><tr><th>User</th><th>Role</th></tr><tr><td>alice</td><td>admin</td></tr></table>
</body></html>`;

const ENV_FILE = `# production secrets
DB_HOST=db.internal.example
DB_USER=app
DB_PASSWORD=sup3r-s3cret-value
API_KEY=ak_live_9f8e7d6c5b4a3210
JWT_SECRET=another-long-secret-value
`;

function b64(input: string): string {
  return Buffer.from(input).toString('base64url');
}

const JWT_SECRET = 'harness-secret';
const JWT_HEADER = b64(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
const JWT_PAYLOAD = b64(JSON.stringify({ sub: 'admin', role: 'admin', exp: Math.floor(Date.now() / 1000) + 3600 }));
const VALID_JWT = `${JWT_HEADER}.${JWT_PAYLOAD}.${createHmac('sha256', JWT_SECRET).update(`${JWT_HEADER}.${JWT_PAYLOAD}`).digest('base64url')}`;
const WEAK_JWT = `${JWT_HEADER}.${JWT_PAYLOAD}.${createHmac('sha256', 'secret').update(`${JWT_HEADER}.${JWT_PAYLOAD}`).digest('base64url')}`;

interface MockState {
  poisonedHost: string;
  poisonedPrefix: string;
  poisonedPrefixUrl: string;
  counts: Map<string, number>;
}

function send(res: http.ServerResponse, status: number, body: string, headers: Record<string, string> = {}) {
  res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...headers });
  res.end(body);
}

function readBody(req: http.IncomingMessage): Promise<string> {
  return new Promise(resolve => {
    const chunks: Buffer[] = [];
    req.on('data', chunk => chunks.push(Buffer.from(chunk)));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', () => resolve(''));
  });
}

function makeServer(state: MockState): http.Server {
  return http.createServer(async (req, res) => {
    const rawUrl = req.url || '/';
    const url = new URL(rawUrl, 'http://mock.local');
    const path = url.pathname;
    const method = (req.method || 'GET').toUpperCase();
    const body = method === 'GET' || method === 'HEAD' ? '' : await readBody(req);
    const decodedQuery = decodeURIComponent(rawUrl);
    const lower = `${rawUrl} ${body}`.toLowerCase();

    if (path === '/robots.txt') {
      return send(res, 200, 'User-agent: *\nDisallow: /secret-admin\nDisallow: /backup\n', { 'Content-Type': 'text/plain' });
    }

    if (path === '/.env') {
      return send(res, 200, ENV_FILE, { 'Content-Type': 'text/plain' });
    }

    if (path === '/assets/app.js') {
      return send(res, 200, 'function init(){return 1}\nconst boot=()=>init();\nrequire("./boot");\n', { 'Content-Type': 'application/javascript' });
    }

    if (path === '/.git/HEAD') {
      return send(res, 200, 'ref: refs/heads/main\n', { 'Content-Type': 'text/plain' });
    }

    if (path === '/.azure/credentials') {
      return send(res, 200, JSON.stringify({
        clientId: '11111111-2222-3333-4444-555555555555',
        clientSecret: 'azure-client-secret-value',
        tenantId: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
      }), { 'Content-Type': 'application/json' });
    }

    if (path === '/wp-json/wp/v2/users') {
      return send(res, 200, JSON.stringify([{ id: 1, name: 'admin', slug: 'admin' }]), { 'Content-Type': 'application/json' });
    }

    if (path === '/graphql') {
      return send(res, 200, JSON.stringify({ data: { __schema: { queryType: { name: 'Query' } } } }), { 'Content-Type': 'application/json' });
    }

    if (path === '/api/me') {
      const auth = String(req.headers.authorization || '');
      if (!auth.startsWith('Bearer ')) {
        return send(res, 401, JSON.stringify({ error: 'unauthorized' }), { 'Content-Type': 'application/json' });
      }
      const token = auth.slice(7);
      const parts = token.split('.');
      let alg = '';
      try {
        alg = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')).alg || '';
      } catch { /* malformed */ }
      if (token === VALID_JWT || (parts[2] === '' && (alg === 'none' || alg === 'HS256'))) {
        return send(res, 200, JSON.stringify({ user: 'admin', role: 'admin' }), { 'Content-Type': 'application/json' });
      }
      return send(res, 401, JSON.stringify({ error: 'invalid token' }), { 'Content-Type': 'application/json' });
    }

    if (path === '/api/weak') {
      const auth = String(req.headers.authorization || '');
      if (!auth.startsWith('Bearer ')) {
        return send(res, 401, JSON.stringify({ error: 'unauthorized' }), { 'Content-Type': 'application/json' });
      }
      const parts = auth.slice(7).split('.');
      if (parts.length === 3) {
        const expected = createHmac('sha256', 'secret').update(`${parts[0]}.${parts[1]}`).digest('base64url');
        if (parts[2] === expected) {
          return send(res, 200, JSON.stringify({ user: 'admin', role: 'admin' }), { 'Content-Type': 'application/json' });
        }
      }
      return send(res, 401, JSON.stringify({ error: 'invalid signature' }), { 'Content-Type': 'application/json' });
    }

    if (path === '/api/kid') {
      const auth = String(req.headers.authorization || '');
      if (!auth.startsWith('Bearer ')) {
        return send(res, 401, JSON.stringify({ error: 'unauthorized' }), { 'Content-Type': 'application/json' });
      }
      const token = auth.slice(7);
      if (token === VALID_JWT) {
        return send(res, 200, JSON.stringify({ user: 'admin', role: 'admin' }), { 'Content-Type': 'application/json' });
      }
      const parts = token.split('.');
      if (parts.length === 3) {
        try {
          const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
          if (String(header.kid || '').endsWith('/dev/null')) {
            const expected = createHmac('sha256', '').update(`${parts[0]}.${parts[1]}`).digest('base64url');
            if (parts[2] === expected) {
              return send(res, 200, JSON.stringify({ user: 'admin', role: 'admin' }), { 'Content-Type': 'application/json' });
            }
          }
        } catch { /* malformed */ }
      }
      return send(res, 401, JSON.stringify({ error: 'invalid token' }), { 'Content-Type': 'application/json' });
    }

    if (path === '/cache-reflect') {
      const forwarded = String(req.headers['x-forwarded-host'] || '');
      const html = `<!doctype html><html><head><title>Reflect only</title></head><body>${forwarded ? `<a href="http://${forwarded}/">home</a>` : '<p>No forwarded host.</p>'}</body></html>`;
      return send(res, 200, html, { 'Cache-Control': 'no-store', 'X-Cache': 'MISS' });
    }

    if (rawUrl.startsWith('/cache-shell')) {
      // Catch-all shell cached for every path shape: a cache HIT here proves
      // nothing about cache-key confusion.
      return send(res, 200, HOMEPAGE, { 'Cache-Control': 'public, max-age=60', 'X-Cache': 'HIT' });
    }

    if (path === '/cache-poison') {
      const forwarded = String(req.headers['x-forwarded-host'] || '');
      if (forwarded) state.poisonedHost = forwarded;
      const host = state.poisonedHost;
      const html = `<!doctype html><html><head><title>Poison target</title></head><body><h1>Content</h1>${host ? `<a href="http://${host}/">home</a>` : ''}</body></html>`;
      return send(res, 200, html, {
        'Cache-Control': 'public, max-age=60',
        'X-Cache': host ? 'HIT' : 'MISS',
      });
    }
    if (path.startsWith('/cache-poison/') || path.startsWith('/cache-poison;')) {
      return send(res, 404, 'Not found', { 'Cache-Control': 'no-store' });
    }

    if (path === '/cache-prefix') {
      const prefix = String(req.headers['x-forwarded-prefix'] || '');
      if (prefix) {
        state.poisonedPrefix = prefix;
        state.poisonedPrefixUrl = rawUrl;
      }
      const active = state.poisonedPrefix && state.poisonedPrefixUrl === rawUrl;
      const html = `<!doctype html><html><head><title>Prefix target</title></head><body><h1>Content</h1>${active ? `<a href="${state.poisonedPrefix}/">home</a>` : ''}</body></html>`;
      return send(res, 200, html, {
        'Cache-Control': 'public, max-age=60',
        'X-Cache': active ? 'HIT' : 'MISS',
      });
    }

    if (path === '/csrf-ok') {
      if (method === 'GET') {
        return send(res, 200, `<html><body><form method="POST" action="/csrf-ok">
<input type="hidden" name="csrf_token" value="good-token">
<input type="email" name="email" value="user@example.com">
<button type="submit">Save</button></form></body></html>`);
      }
      const params = new URLSearchParams(body);
      if (params.get('csrf_token') === 'good-token') {
        return send(res, 200, '<html><body><h1>Profile saved successfully</h1></body></html>');
      }
      return send(res, 403, '<html><body>Invalid CSRF token</body></html>');
    }

    if (path === '/csrf-bad') {
      if (method === 'GET') {
        return send(res, 200, `<html><body><form method="POST" action="/csrf-bad">
<input type="email" name="email" value="user@example.com">
<button type="submit">Subscribe</button></form></body></html>`);
      }
      return send(res, 200, '<html><body><h1>Thank you, your request was submitted.</h1></body></html>');
    }

    if (path === '/csrf-null') {
      if (method === 'GET') {
        return send(res, 200, `<html><body><form method="POST" action="/csrf-null">
<input type="hidden" name="csrf_token" value="good-token">
<input type="email" name="email" value="user@example.com">
<button type="submit">Save</button></form></body></html>`);
      }
      // Broken validator: any value (including no token) is accepted.
      return send(res, 200, '<html><body><h1>Profile saved successfully</h1></body></html>');
    }

    if (path === '/captcha-marketing') {
      // Marketing/documentation text mentions CAPTCHA engines but has no
      // widget markup; structural detection must stay silent.
      return send(res, 200, `<!doctype html><html><head><title>How we protect accounts</title>
<meta name="description" content="We use reCAPTCHA v3, hCaptcha and Cloudflare Turnstile behind the scenes."></head><body>
<h1>How we protect accounts</h1>
<p>We use reCAPTCHA v3, hCaptcha and Cloudflare Turnstile behind the scenes.</p>
<pre>class="g-recaptcha" data-sitekey="docs-only"</pre>
</body></html>`);
    }

    if (path === '/captcha-v3') {
      return send(res, 200, `<!doctype html><html><head><title>v3 target</title>
<script src="https://www.google.com/recaptcha/api.js?render=test-site-key"></script></head>
<body><script>grecaptcha.execute('test-site-key', {action: 'login'})</script></body></html>`);
    }

    if (path === '/captcha-ok' || path === '/captcha-bad') {
      if (method === 'GET') {
        return send(res, 200, `<html><body><form method="POST" action="${path}">
<input type="email" name="email" value="user@example.com">
<div class="g-recaptcha" data-sitekey="test-site-key"></div>
<input type="hidden" name="g-recaptcha-response" value="">
<button type="submit">Send</button></form></body></html>`);
      }
      if (path === '/captcha-ok') {
        const params = new URLSearchParams(body);
        if (!params.get('g-recaptcha-response')) {
          return send(res, 403, '<html><body>captcha required</body></html>');
        }
        return send(res, 200, '<html><body>Thank you, submitted.</body></html>');
      }
      return send(res, 200, '<html><body><h1>Thank you, submitted.</h1></body></html>');
    }

    if (path === '/ssti' || path === '/safe-ssti') {
      const value = url.searchParams.get('authunt_ssti') || '';
      if (path === '/ssti') {
        const evaluated = value.includes('${31337*3}') ? '94011' : '';
        return send(res, 200, `<!doctype html><html><head><title>SSTI target</title></head><body><p>Result: ${evaluated}</p></body></html>`);
      }
      // Reflect the payload literally and keep an unrelated "49" on the page.
      return send(res, 200, `<!doctype html><html><head><title>Safe page</title></head><body><p>49 integrations. Echo: ${value.replace(/[<>]/g, '')}</p></body></html>`);
    }

    if (path === '/cookies') {
      return send(res, 200, HOMEPAGE, {
        'Set-Cookie': 'sessionid=aaaaaaaa; Path=/, _ga=GA1.2.123456789.123456789; Path=/, theme=dark; Path=/',
      });
    }

    if (path === '/rl-strict' || path === '/rl-bypass' || path === '/rl-bypass2') {
      const forwarded = String(req.headers['x-forwarded-for'] || '');
      const realIp = String(req.headers['x-real-ip'] || '');
      if (path === '/rl-bypass' && forwarded) {
        return send(res, 200, HOMEPAGE);
      }
      if (path === '/rl-bypass2' && realIp) {
        return send(res, 200, HOMEPAGE);
      }
      const count = (state.counts.get(path) || 0) + 1;
      state.counts.set(path, count);
      if (count > 5) {
        return send(res, 429, '<html><body>Too many requests. Slow down.</body></html>');
      }
      return send(res, 200, HOMEPAGE);
    }

    if (path === '/param-target') {
      const debug = url.searchParams.get('debug');
      if (debug) {
        return send(res, 200, `<!doctype html><html><head><title>Debug target</title></head><body>
<pre>DEBUG = True
Traceback (most recent call last):
  File "/app/server.py", line 12, in handler
    raise RuntimeError("probe")</pre></body></html>`);
      }
      return send(res, 200, `<!doctype html><html><head><title>Parameter target</title></head><body>
<h1>Account settings</h1><p>Normal page with no debug output.</p></body></html>`);
    }

    if (path === '/param-control') {
      const keys = [...url.searchParams.keys()];
      const key = keys[0] || 'none';
      return send(res, 200, `<!doctype html><html><head><title>Echo target</title></head><body>
<p>Query key: ${key}</p>
<p>This page intentionally echoes every query key so a naive scanner mistakes
it for hidden-parameter discovery. The fixed paragraph is long enough that the
response similarity stays high no matter which key is supplied.</p></body></html>`);
    }

    if (path === '/waf-bypass') {
      // Double-encoded input is decoded by the application but missed by this
      // mock WAF, which only looks at the raw query string once.
      const lowerRaw = rawUrl.toLowerCase();
      if (lowerRaw.includes('%2527') || lowerRaw.includes('%253c')) {
        return send(res, 200, WAF_APP_PAGE);
      }
      const blockedMarkers = ["'", '%27', '%3c', '<svg', 'jndi', '../', '..%2f', '/**/', ' or '];
      if (blockedMarkers.some(marker => `${lowerRaw} ${body}`.toLowerCase().includes(marker))) {
        return send(res, 403, '<html><head><title>Not Acceptable</title></head><body>Request blocked by ModSecurity.</body></html>');
      }
      return send(res, 200, WAF_APP_PAGE);
    }

    if (path === '/waf-strict') {
      const blockedMarkers = [
        "'", ' or ', '%27', '%3c', '<svg', 'jndi', '../', '%2e%2e', 'script', 'scrip', '/**/', "%'='", '%u003c', '%00',
      ];
      if (blockedMarkers.some(marker => lower.includes(marker))) {
        return send(res, 403, '<html><head><title>Not Acceptable</title></head><body>Request blocked by ModSecurity. Not Acceptable.</body></html>');
      }
      return send(res, 200, HOMEPAGE);
    }

    if (path === '/waf-passive') {
      return send(res, 200, HOMEPAGE, {
        'x-datadome': 'protected',
        'set-cookie': 'datadome=abc123; Path=/; HttpOnly',
      });
    }

    if (path === '/cms') {
      return send(res, 200, `<!doctype html><html><head><title>Mock CMS</title>
<meta name="generator" content="WordPress 6.4"><link rel="stylesheet" href="/wp-content/themes/mock/style.css"></head>
<body><h1>Mock CMS</h1></body></html>`);
    }

    // ── Injection targets ────────────────────────────────────────────────
    if (path === '/sqli') {
      const id = url.searchParams.get('id') || '';
      if (id.includes("'")) {
        return send(res, 500, `<!doctype html><html><head><title>Database error</title></head><body>
<h1>Database error</h1>
<pre>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version near '${id}' at line 1</pre>
</body></html>`);
      }
      return send(res, 200, `<!doctype html><html><head><title>Product</title></head><body>
<h1>Product 1</h1><p>Normal product page with pricing and stock information.</p></body></html>`);
    }

    if (path === '/safe-sqli') {
      const id = url.searchParams.get('id') || '';
      return send(res, 200, `<!doctype html><html><head><title>Search</title></head><body>
<h1>Search results</h1><p>You searched for: ${id.replace(/[<>]/g, '')}</p>
<p>No matching products were found.</p></body></html>`);
    }

    if (path === '/lfi') {
      const file = url.searchParams.get('file') || '';
      if (/etc\/passwd/i.test(file) || file.includes('etc/passwd')) {
        return send(res, 200, 'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n', {
          'Content-Type': 'text/plain',
        });
      }
      return send(res, 200, '<!doctype html><html><head><title>Document</title></head><body><h1>About</h1><p>Normal document.</p></body></html>');
    }

    if (path === '/lfi-safe') {
      const file = url.searchParams.get('file') || '';
      return send(res, 200, `<!doctype html><html><head><title>File viewer</title></head><body>
<h1>File viewer</h1><p>Requested file: ${file.replace(/[<>]/g, '')}</p><p>File not found.</p></body></html>`);
    }

    if (path === '/form-sqli') {
      const invoice = url.searchParams.get('invoiceno') || '';
      if (invoice.includes("'")) {
        return send(res, 500, `<!doctype html><html><head><title>Database error</title></head><body>
<pre>SQLSTATE[42000]: Syntax error or access violation: near '${invoice}'</pre></body></html>`);
      }
      return send(res, 200, `<!doctype html><html><head><title>Invoice lookup</title></head><body>
<h1>Invoice lookup</h1>
<form method="GET" action="/form-sqli"><input type="text" name="invoiceno" value=""><button type="submit">Find</button></form>
</body></html>`);
    }

    if (path === '/admin') {
      const spoofed = ['x-forwarded-for', 'x-real-ip', 'x-client-ip', 'x-originating-ip', 'true-client-ip']
        .some(name => !!req.headers[name]);
      return send(res, spoofed ? 200 : 403, spoofed ? ADMIN_HTML : '<html><head><title>Access Denied</title></head><body>Access denied</body></html>');
    }

    // Soft-404 / SPA shell: every unknown path returns the same 200 page.
    return send(res, 200, HOMEPAGE);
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

async function runModule(handler: any, featureId: string, targetUrl: string, options: Record<string, any> = {}): Promise<string[]> {
  const response = await handler(new Request('http://localhost/api/advanced-engine', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ featureId, targetUrl, options }),
  }));
  if (!response.ok) throw new Error(`module ${featureId} returned HTTP ${response.status}`);
  const contentType = response.headers.get('content-type') || '';
  if (!contentType.startsWith('text/plain')) throw new Error(`module ${featureId} returned ${contentType}`);
  const text = await response.text();
  return text.split(/\r?\n/).filter(line => line.trim().length > 0);
}

function has(lines: string[], pattern: RegExp): boolean {
  return lines.some(line => pattern.test(line));
}

function count(lines: string[], pattern: RegExp): number {
  return lines.filter(line => pattern.test(line)).length;
}

async function main() {
  const state: MockState = { poisonedHost: '', counts: new Map() };
  const server = makeServer(state);
  const origin = await listen(server);

  const mod: any = await import('../server/src/functions/advanced-engine');
  const handler = mod.handler ?? mod.default?.handler;
  if (!handler) throw new Error('advanced-engine did not export a handler');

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
    // ── Fuzzer ─────────────────────────────────────────────────────────────
    console.log('\n[fuzzer] soft-404 shell must not hide a real .env and .git/HEAD');
    {
      const lines = await runModule(handler, 'fuzzer', `${origin}/`, { depth: '1', ext: 'common', threads: '10' });
      check('fuzzer finds /.env with content proof', has(lines, /FILE → \/\.env\b/), lines.filter(l => l.includes('/.env')).join(' | '));
      check('fuzzer finds /.git/HEAD with content proof', has(lines, /FILE → \/\.git\/HEAD\b/), lines.filter(l => l.includes('.git/HEAD')).join(' | '));
      check('fuzzer reports the catch-all shell', has(lines, /catch-all 200 shell detected|soft-404/), lines.filter(l => /catch-all|soft-404/.test(l)).join(' | '));
      const randomNoise = lines.filter(line => /\[SUCCESS\].*(LIVE|FILE).*authunt-missing/i.test(line));
      check('fuzzer does not report the soft-404 shell as live', randomNoise.length === 0, randomNoise.join(' | '));
      check('fuzzer does not report standard metadata files', !has(lines, /\[SUCCESS\].*(robots\.txt|sitemap\.xml)/), lines.filter(l => /\[SUCCESS\].*(robots|sitemap)/.test(l)).join(' | '));
      check('fuzzer does not report a static JavaScript asset as a finding', !has(lines, /\[SUCCESS\].*\/assets\/app\.js/), lines.filter(l => /app\.js/.test(l)).join(' | '));
    }

    console.log('\n[fuzzer] hidden parameters need a differential against a random control');
    {
      const lines = await runModule(handler, 'fuzzer', `${origin}/param-target`, { depth: '2', ext: 'none', threads: '10' });
      check('debug parameter with debug output is reported', has(lines, /\[MEDIUM\] Hidden parameter "debug" triggered debug\/stack-trace output/), lines.filter(l => /Hidden parameter/.test(l)).join(' | '));

      const control = await runModule(handler, 'fuzzer', `${origin}/param-control`, { depth: '2', ext: 'none', threads: '10' });
      check('a page that echoes every query key is not reported', !has(control, /Hidden parameter/), control.filter(l => /Hidden parameter/.test(l)).join(' | '));
    }

    // ── Sensitive files ────────────────────────────────────────────────────
    console.log('\n[nessus] only content-validated files count');
    {
      const lines = await runModule(handler, 'nessus', `${origin}/`, { scope: 'all' });
      check('sensitive scan finds /.env', has(lines, /\[SUCCESS\] \[CRITICAL\] \/\.env exposed/), lines.filter(l => l.includes('/.env')).join(' | '));
      check('sensitive scan finds /.git/HEAD', has(lines, /\[SUCCESS\] \[CRITICAL\] \/\.git\/HEAD exposed/), lines.filter(l => l.includes('.git/HEAD')).join(' | '));
      check('sensitive scan finds curated /.azure/credentials', has(lines, /\[SUCCESS\] \[CRITICAL\] \/\.azure\/credentials exposed/), lines.filter(l => l.includes('.azure')).join(' | '));
      const falsePositives = lines.filter(line => /\[SUCCESS\] \[[A-Z]+\] \/(config|backup|debug|admin)\.(php|bak|old) exposed/.test(line));
      check('sensitive scan does not flag the soft-404 shell', falsePositives.length === 0, falsePositives.join(' | '));
    }

    // ── Cache poisoning ────────────────────────────────────────────────────
    console.log('\n[timestamp] cache poisoning needs a replay, not just reflection');
    {
      const lines = await runModule(handler, 'timestamp', `${origin}/cache-poison`, { tactic: 'unkeyed' });
      check('cache poisoning confirmed on same-key replay', has(lines, /\[CRITICAL\] Web cache poisoning confirmed/), lines.filter(l => /cache poisoning/i.test(l)).join(' | '));

      const reflected = await runModule(handler, 'timestamp', `${origin}/cache-reflect`, { tactic: 'unkeyed' });
      check('reflection without a replay is not cache poisoning', !has(reflected, /\[CRITICAL\] Web cache poisoning confirmed/), reflected.filter(l => /cache poisoning|not stored/.test(l)).join(' | '));

      const prefix = await runModule(handler, 'timestamp', `${origin}/cache-prefix`, { tactic: 'unkeyed' });
      check('X-Forwarded-Prefix poisoning is confirmed on replay', has(prefix, /Web cache poisoning confirmed via X-Forwarded-Prefix/), prefix.filter(l => /cache poisoning|X-Forwarded-Prefix/.test(l)).join(' | '));

      const shell = await runModule(handler, 'timestamp', `${origin}/cache-shell`, { tactic: 'unkeyed' });
      check('cached catch-all shell is not cache-key confusion', !has(shell, /Cache-key confusion confirmed/), shell.filter(l => /Cache-key/.test(l)).join(' | '));
    }

    // ── JWT ────────────────────────────────────────────────────────────────
    console.log('\n[jwt] alg:none is only reported after an authorization boundary is proven');
    {
      const lines = await runModule(handler, 'jwt', `${origin}/api/me`, { token: VALID_JWT, attack: 'none' });
      check('valid token reaches protected content', has(lines, /Authorization boundary confirmed/), lines.filter(l => /Authorization boundary/.test(l)).join(' | '));
      check('alg:none bypass confirmed', has(lines, /\[CRITICAL\] The server accepted an unsigned alg:none token/), lines.filter(l => /alg:none/.test(l)).join(' | '));
      check('empty signature bypass confirmed', has(lines, /\[CRITICAL\] The server accepted a token with an empty signature/), lines.filter(l => /empty signature/.test(l)).join(' | '));

      const weak = await runModule(handler, 'jwt', `${origin}/api/weak`, { token: WEAK_JWT, attack: 'none' });
      check('weak HS256 secret is recovered offline', has(weak, /\[CRITICAL\] JWT signing secret recovered offline/), weak.filter(l => /signing secret|weak-secret/.test(l)).join(' | '));

      const kid = await runModule(handler, 'jwt', `${origin}/api/kid`, { token: VALID_JWT, attack: 'none' });
      check('kid path-traversal injection is confirmed', has(kid, /kid injection confirmed: path traversal to \/dev\/null/), kid.filter(l => /kid injection/.test(l)).join(' | '));

      const publicPage = await runModule(handler, 'jwt', `${origin}/`, { token: VALID_JWT, attack: 'none' });
      check('public page is not called an auth bypass', !has(publicPage, /\[CRITICAL\]/), publicPage.filter(l => /CRITICAL|protected content/.test(l)).join(' | '));
    }

    // ── Logger / SSTI ──────────────────────────────────────────────────────
    console.log('\n[logger] evaluated arithmetic counts; reflected payloads and "49" do not');
    {
      const vulnerable = await runModule(handler, 'logger', `${origin}/ssti`, { intensity: 'deep', cors: 'disabled' });
      check('SSTI confirmed when the expression is evaluated', has(vulnerable, /\[CRITICAL\] Server-Side Template Injection confirmed/), vulnerable.filter(l => /Template Injection/.test(l)).join(' | '));

      const safe = await runModule(handler, 'logger', `${origin}/safe-ssti`, { intensity: 'deep', cors: 'disabled' });
      check('literal reflection + marketing "49" is not SSTI', !has(safe, /\[CRITICAL\] Server-Side Template Injection/), safe.filter(l => /Template Injection|94011/.test(l)).join(' | '));

      const reflectedHost = await runModule(handler, 'logger', `${origin}/cache-reflect`, { intensity: 'deep', cors: 'disabled' });
      check('reflected X-Forwarded-Host is flagged', has(reflectedHost, /\[WARN\] The X-Forwarded-Host canary was reflected/), reflectedHost.filter(l => /X-Forwarded-Host/.test(l)).join(' | '));

      const quietHost = await runModule(handler, 'logger', `${origin}/cms`, { intensity: 'deep', cors: 'disabled' });
      check('no forwarded-host warning without reflection', !has(quietHost, /X-Forwarded-Host canary was reflected/), quietHost.filter(l => /X-Forwarded-Host/.test(l)).join(' | '));
    }

    // ── CSRF ───────────────────────────────────────────────────────────────
    console.log('\n[csrf] a real token check is not a finding; an unsigned success state is');
    {
      const enforced = await runModule(handler, 'csrf', `${origin}/csrf-ok`);
      check('token-enforced form is not reported', !has(enforced, /\[HIGH\] CSRF token is not enforced/), enforced.filter(l => /CSRF token/.test(l)).join(' | '));

      const vulnerable = await runModule(handler, 'csrf', `${origin}/csrf-bad`);
      check('unsigned form returning success is reported', has(vulnerable, /\[HIGH\] Form .* accepted an unsigned POST/), vulnerable.filter(l => /unsigned POST/.test(l)).join(' | '));
      check('foreign Origin/Referer is checked on an unsigned success', has(vulnerable, /accepted the unsigned POST with a foreign Origin\/Referer/), vulnerable.filter(l => /foreign Origin/.test(l)).join(' | '));

      const nullToken = await runModule(handler, 'csrf', `${origin}/csrf-null`);
      check('blank/omitted/duplicate token bypass is reported', has(nullToken, /\[HIGH\] CSRF token bypass confirmed .*(?:empty token|token omitted entirely|duplicate token)/), nullToken.filter(l => /CSRF token bypass/.test(l)).join(' | '));
    }

    // ── CAPTCHA ────────────────────────────────────────────────────────────
    console.log('\n[captcha] empty-token acceptance is reported only on a success state');
    {
      const enforced = await runModule(handler, 'captcha', `${origin}/captcha-ok`);
      check('enforced CAPTCHA is not reported as bypassed', !has(enforced, /\[HIGH\] CAPTCHA form .* accepted/), enforced.filter(l => /CAPTCHA form/.test(l)).join(' | '));

      const vulnerable = await runModule(handler, 'captcha', `${origin}/captcha-bad`);
      check('CAPTCHA accepting an empty token is reported', has(vulnerable, /\[HIGH\] CAPTCHA form .* accepted/), vulnerable.filter(l => /CAPTCHA form/.test(l)).join(' | '));

      const marketing = await runModule(handler, 'captcha', `${origin}/captcha-marketing`);
      check('marketing text does not invent a CAPTCHA engine', !has(marketing, /detected in the page structure/), marketing.filter(l => /detected/.test(l)).join(' | '));

      const v3 = await runModule(handler, 'captcha', `${origin}/captcha-v3`);
      check('reCAPTCHA v3 is labelled v3, not v2', has(v3, /Google reCAPTCHA v3 detected/) && !has(v3, /Google reCAPTCHA v2 detected/), v3.filter(l => /reCAPTCHA/.test(l)).join(' | '));
    }

    // ── Rate limit ─────────────────────────────────────────────────────────
    console.log('\n[rate-limit] bypass requires a control request to still be limited');
    {
      const strict = await runModule(handler, 'rate-limit', `${origin}/rl-strict`, { burst: 12 });
      check('strict limiter is not reported as bypassed', !has(strict, /\[HIGH\] Rate-limit bypass confirmed/), strict.filter(l => /bypass confirmed/.test(l)).join(' | '));

      const weak = await runModule(handler, 'rate-limit', `${origin}/rl-bypass`, { burst: 12 });
      check('forwarding-header bypass is reported', has(weak, /\[HIGH\] Rate-limit bypass confirmed via X-Forwarded-For/), weak.filter(l => /bypass confirmed/.test(l)).join(' | '));

      const realIp = await runModule(handler, 'rate-limit', `${origin}/rl-bypass2`, { burst: 12 });
      check('corpus header X-Real-IP bypass is reported', has(realIp, /\[HIGH\] Rate-limit bypass confirmed via X-Real-IP/), realIp.filter(l => /bypass confirmed/.test(l)).join(' | '));
    }

    // ── WAF ────────────────────────────────────────────────────────────────
    console.log('\n[waf] a block page for every variant is not a bypass');
    {
      const lines = await runModule(handler, 'waf', `${origin}/waf-strict`, { level: 'active', encoding: 'double' });
      check('WAF blocks are observed', has(lines, /\[WARN\].*blocked/), lines.filter(l => /blocked/.test(l)).join(' | '));
      check('no bypass is invented when every variant stays blocked', !has(lines, /\[(?:HIGH|MEDIUM)\] WAF rule bypass/), lines.filter(l => /WAF rule bypass/.test(l)).join(' | '));

      const bypass = await runModule(handler, 'waf', `${origin}/waf-bypass`, { level: 'active', encoding: 'double' });
      check('a variant that reaches the app is reported', has(bypass, /\[(?:HIGH|MEDIUM)\] WAF rule bypass/), bypass.join(' | '));

      const passive = await runModule(handler, 'waf', `${origin}/waf-passive`, { level: 'passive' });
      check('bot-management provider is attributed from headers/cookies', has(passive, /WAF\/CDN signatures:.*DataDome/i), passive.join(' | '));
    }

    // ── Cookies ────────────────────────────────────────────────────────────
    console.log('\n[cookie] weak session cookie is flagged; analytics cookie is not');
    {
      const lines = await runModule(handler, 'cookie', `${origin}/cookies`);
      check('session cookie without HttpOnly is flagged', has(lines, /Session cookie "sessionid" is missing HttpOnly/), lines.filter(l => /sessionid/.test(l)).join(' | '));
      check('session cookie with no entropy is flagged', has(lines, /Session cookie "sessionid" has very low entropy/), lines.filter(l => /entropy/.test(l)).join(' | '));
      check('analytics cookie is not flagged as a session', !has(lines, /Cookie "_ga"/), lines.filter(l => /_ga/.test(l)).join(' | '));
    }

    // ── CMS ────────────────────────────────────────────────────────────────
    console.log('\n[cms] WordPress user API exposure is confirmed by its JSON shape');
    {
      const lines = await runModule(handler, 'cms', `${origin}/cms`, { framework: 'wordpress', aggressiveness: 'high' });
      check('WordPress REST user exposure reported', has(lines, /\[HIGH\] WordPress REST API exposes user accounts/), lines.filter(l => /WordPress REST/.test(l)).join(' | '));
      check('GraphQL introspection requires a data shape', has(lines, /\[MEDIUM\] GraphQL introspection is enabled/), lines.filter(l => /GraphQL/.test(l)).join(' | '));
    }

    // ── Injection ──────────────────────────────────────────────────────────
    console.log('\n[injection] database errors and OS-file content require a differential');
    {
      const sqli = await runModule(handler, 'injection', `${origin}/sqli?id=1`, {});
      check('SQL error disclosure on an existing parameter is reported', has(sqli, /\[HIGH\] SQL error disclosure via "id"/), sqli.filter(l => /SQL|HIGH/.test(l)).join(' | '));

      const safe = await runModule(handler, 'injection', `${origin}/safe-sqli?id=1`, {});
      check('a reflected quote without a database error is not SQLi', !has(safe, /\[(?:HIGH|CRITICAL)\]/), safe.filter(l => /HIGH|CRITICAL|SQL/.test(l)).join(' | '));

      const lfi = await runModule(handler, 'injection', `${origin}/lfi?file=about`, {});
      check('local file disclosure returns a known OS-file marker', has(lfi, /\[CRITICAL\] Local file disclosure via "file"/), lfi.filter(l => /file|CRITICAL/.test(l)).join(' | '));

      const lfiSafe = await runModule(handler, 'injection', `${origin}/lfi-safe?file=about`, {});
      check('a reflected traversal without file content is not LFI', !has(lfiSafe, /\[(?:HIGH|CRITICAL)\]/), lfiSafe.filter(l => /HIGH|CRITICAL|traversal/.test(l)).join(' | '));

      const form = await runModule(handler, 'injection', `${origin}/form-sqli`, {});
      check('a GET form field is tested and a SQL error is reported', has(form, /\[HIGH\] SQL error disclosure via GET form field "invoiceno"/), form.join(' | '));

      const quiet = await runModule(handler, 'injection', `${origin}/cms`, {});
      check('a clean page produces no injection finding', !has(quiet, /\[(?:HIGH|CRITICAL)\]/), quiet.filter(l => /HIGH|CRITICAL/.test(l)).join(' | '));
    }

    // ── 403 early exit ─────────────────────────────────────────────────────
    console.log('\n[403-engine] an already-public page must not be called a bypass');
    {
      const lines = await runModule(handler, '403-engine', `${origin}/`);
      check('public 200 page exits without a bypass claim', has(lines, /No authorization bypass is required|bypass engine targets 401\/403/), lines.filter(l => /bypass|HTTP 200/.test(l)).join(' | '));
      check('no bypass success is emitted', !has(lines, /\[SUCCESS\]/), lines.filter(l => /\[SUCCESS\]/.test(l)).join(' | '));

      const protectedPath = await runModule(handler, '403-engine', `${origin}/admin`, { strategy: 'headers', deadlineMs: 15000 });
      check('403 wrapper runs the canonical core', has(protectedPath, /\[DONE\] 403 engine:/), protectedPath.filter(l => /DONE|ERROR/.test(l)).join(' | '));
      check('403 wrapper surfaces the confirmed header bypass', has(protectedPath, /\[SUCCESS\] \[(?:HIGH|MEDIUM)\]/), protectedPath.filter(l => /SUCCESS|partial/i.test(l)).join(' | '));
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
