// Live end-to-end check: real Express server + real HTTP origins + live SSE.
//
// This harness boots the actual server and talks to it over HTTP, so it proves
// the file-scan behaviour that the offline SSE harness cannot: streaming while
// the scan is still running, soft-404 handling on a real origin, and canonical
// apex -> www redirects.
//
// Run manually (it binds ports and starts a child server):
//   node scripts/e2e-live-file-scan.mjs
//
// Ports can be overridden if they are already in use:
//   SCAN_LIVE_API_PORT=5096 SCAN_LIVE_ORIGIN_PORT=5199 SCAN_LIVE_APEX_PORT=5198
import http from 'node:http';
import path from 'node:path';
import { spawn, execSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const APEX = Number(process.env.SCAN_LIVE_APEX_PORT || 5198);
const ORIGIN = Number(process.env.SCAN_LIVE_ORIGIN_PORT || 5199);
const API = Number(process.env.SCAN_LIVE_API_PORT || 5096);
const ROUTE_LOG = 'Loaded route: /functions/v1/scan-sensitive-files';

const text = (s, code, body, headers = {}) => {
  s.writeHead(code, { 'content-type': 'text/plain; charset=utf-8', ...headers });
  s.end(body);
};

const origin = http.createServer((req, res) => {
  const p = (req.url || '/').split('?')[0];
  if (p === '/.env') {
    return text(res, 200, 'APP_KEY=base64:Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA==\nDB_PASSWORD=LiveS3cret!\nMAIL_PASSWORD=MailS3cret!\nREDIS_PASSWORD=r3dis\n');
  }
  if (p === '/dump.sql') {
    return text(res, 200, 'CREATE TABLE users (id int, email varchar(255));\nINSERT INTO users VALUES (1, "a@b.c");\n');
  }
  if (p === '/.git/HEAD') {
    return text(res, 200, 'ref: refs/heads/main\n');
  }
  if (p === '/config.php.bak') {
    return text(res, 200, '<?php\n$db_host = "localhost";\n$db_user = "root";\n$db_pass = "hunter2";\n');
  }
  if (p === '/assets/app.js') {
    return text(res, 200, 'console.log("ok");\n', { 'content-type': 'application/javascript' });
  }
  // soft-404: every other path returns an SPA HTML shell with 200.
  return text(res, 200, '<!doctype html><html><head><title>Acme</title></head><body><div id="root"></div></body></html>', { 'content-type': 'text/html' });
});

const apex = http.createServer((req, res) => {
  const p = (req.url || '/').split('?')[0];
  res.writeHead(302, { location: `http://127.0.0.1:${ORIGIN}${p}` });
  res.end();
});

function listen(server, port) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => resolve());
  });
}

async function waitForApi(url, timeoutMs = 40000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(url + '/functions/v1/health', { method: 'GET' });
      if (r.status) return true;
    } catch { /* not up yet */ }
    await new Promise(r => setTimeout(r, 400));
  }
  return false;
}

async function sse(body) {
  const startedAt = Date.now();
  const res = await fetch(`http://127.0.0.1:${API}/functions/v1/scan-sensitive-files`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let textBody = '';
  let firstEventAt = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (value) {
      textBody += decoder.decode(value, { stream: !done });
      if (!firstEventAt && textBody.includes('event: ')) firstEventAt = Date.now();
    }
    if (done) break;
  }
  const endedAt = Date.now();
  const events = [];
  for (const chunk of textBody.split('\n\n')) {
    const ev = /^event: (.+)$/m.exec(chunk);
    const data = /^data: (.+)$/m.exec(chunk);
    if (ev && data) events.push({ event: ev[1].trim(), data: JSON.parse(data[1]) });
  }
  return {
    status: res.status,
    contentType: res.headers.get('content-type'),
    events,
    firstEventDelayMs: firstEventAt ? firstEventAt - startedAt : -1,
    totalMs: endedAt - startedAt,
  };
}

const results = [];
const check = (name, ok, detail = '') => {
  results.push({ name, ok, detail });
  console.log(`${ok ? 'PASS' : 'FAIL'} — ${name}${detail ? `: ${detail}` : ''}`);
};

let server;
let serverLog = '';

try {
  await listen(origin, ORIGIN);
  await listen(apex, APEX);
} catch (err) {
  console.error(`Could not bind test origins (apex=${APEX}, origin=${ORIGIN}): ${err?.code || err}`);
  console.error('Another process may be using these ports; override with SCAN_LIVE_*_PORT.');
  process.exit(1);
}

server = spawn(process.execPath, [path.join(ROOT, 'node_modules/tsx/dist/cli.mjs'), 'server/src/index.ts'], {
  cwd: ROOT,
  env: { ...process.env, PORT: String(API) },
  stdio: ['ignore', 'pipe', 'pipe'],
});
server.stdout.on('data', d => { serverLog += d.toString(); });
server.stderr.on('data', d => { serverLog += d.toString(); });

try {
  const up = await waitForApi(`http://127.0.0.1:${API}`);
  check('Express server booted', up);

  // Wait for the dynamic route to be registered instead of racing the log line.
  const routeDeadline = Date.now() + 15000;
  while (!serverLog.includes(ROUTE_LOG) && Date.now() < routeDeadline) {
    await new Promise(r => setTimeout(r, 200));
  }
  check('scan-sensitive-files route registered', serverLog.includes(ROUTE_LOG),
    serverLog.includes(ROUTE_LOG) ? '' : 'route log not seen');

  // Both-mode style request: generated corpus + crawl-discovered + no custom paths.
  {
    const { status, contentType, events, firstEventDelayMs, totalMs } = await sse({
      domain: `127.0.0.1:${ORIGIN}`,
      discoveredPaths: ['/dump.sql', '/.git/HEAD'],
    });
    const complete = events.find(e => e.event === 'complete');
    const found = new Set((complete?.data?.results || []).map(r => r.path));
    check('live SSE response is text/event-stream', (contentType || '').includes('text/event-stream'), `ct=${contentType} status=${status}`);
    check('live progress events streamed', events.filter(e => e.event === 'progress').length >= 2,
      `progress=${events.filter(e => e.event === 'progress').length}`);
    check('live result events streamed', events.some(e => e.event === 'result'),
      `results=${events.filter(e => e.event === 'result').length}`);
    check('live .env detected', found.has('/.env'), `found=${[...found].join(',') || 'none'}`);
    check('live dump.sql detected', found.has('/dump.sql'));
    check('live .git/HEAD detected', found.has('/.git/HEAD'));
    check('live config.php.bak detected', found.has('/config.php.bak'));
    check('live soft-404 HTML not reported', !found.has('/assets/app.js'));
    check('live totalPaths reported', (complete?.data?.totalPaths || 0) > 100, `total=${complete?.data?.totalPaths} scanned=${complete?.data?.scannedCount}`);
    check('live scan reached the end of its corpus', (complete?.data?.scannedCount || 0) === (complete?.data?.totalPaths || -1),
      `scanned=${complete?.data?.scannedCount}/${complete?.data?.totalPaths}`);

    const probes = events.filter(e => e.event === 'probe').map(e => e.data);
    check('live probe event streamed per attempt', probes.length > 0 && probes.length === complete?.data?.scannedCount,
      `probes=${probes.length} scanned=${complete?.data?.scannedCount}`);
    check('live soft-404 shell explained as rejected', probes.some(p => p.path === '/assets/app.js' ? false : p.verdict === 'rejected' && /HTML|soft-404/i.test(p.reason || '') && p.status === 200),
      `rejected=${probes.filter(p => p.verdict === 'rejected').length}`);
    check('live non-200 answers are explained', probes.filter(p => p.verdict === 'missing' || p.verdict === 'rejected').length > 100,
      `missing=${probes.filter(p => p.verdict === 'missing').length} rejected=${probes.filter(p => p.verdict === 'rejected').length}`);
    check('live probe verdict summary totals the scan',
      probes.length > 0 && ['found', 'missing', 'blocked', 'redirect', 'rejected', 'throttled', 'error']
        .reduce((n, k) => n + (complete?.data?.summary?.[k] || 0), 0) === probes.length,
      `summary=${JSON.stringify(complete?.data?.summary)}`);
    check('live events arrive while the scan is still running',
      firstEventDelayMs > 0 && firstEventDelayMs < totalMs * 0.5,
      `firstEvent=${firstEventDelayMs}ms total=${totalMs}ms`);
  }

  // Files-only style request: user custom paths + canonical apex redirect.
  {
    const { events } = await sse({
      domain: `127.0.0.1:${APEX}`,
      customPaths: ['/.env', `http://127.0.0.1:${ORIGIN}/dump.sql`, '/not-real.txt'],
    });
    const complete = events.find(e => e.event === 'complete');
    const found = new Set((complete?.data?.results || []).map(r => r.path));
    check('live canonical apex origin followed', String(complete?.data?.origin || '').includes(`:${ORIGIN}`),
      `origin=${complete?.data?.origin}`);
    check('live custom .env detected via canonical origin', found.has('/.env'));
    check('live full-URL custom path normalised', found.has('/dump.sql'));
    check('live non-existent custom path not reported', !found.has('/not-real.txt'));
  }
} finally {
  if (server) {
    try {
      if (process.platform === 'win32') execSync(`taskkill /PID ${server.pid} /T /F`, { stdio: 'ignore' });
      else server.kill('SIGTERM');
    } catch { /* already gone */ }
  }
  origin.close();
  apex.close();
}

const failed = results.filter(r => !r.ok);
console.log(`\n${results.length - failed.length}/${results.length} live checks passed`);
if (failed.length) {
  console.log('\n--- server log tail ---');
  console.log(serverLog.slice(-4000));
  process.exitCode = 1;
}
