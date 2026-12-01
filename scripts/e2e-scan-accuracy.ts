import http from 'node:http';

type Handler = (r: Request) => Promise<Response>;

async function loadHandler(name: string): Promise<Handler> {
  const mod: any = await import(`../server/src/functions/${name}`);
  const h = mod.handler ?? mod.default?.handler ?? mod.default;
  if (typeof h !== 'function') throw new Error(`No handler export in ${name}`);
  return h;
}

const LOGIN_HTML = `<!doctype html><html><head><title>Sign in</title></head><body>
<form method="post" action="/login"><input name="username" type="text"/>
<input name="password" type="password"/><input type="hidden" name="csrf_token" value="abc"/>
<button>Sign in</button></form></body></html>`;

const GENERIC_HTML = (title: string, body: string) =>
  `<!doctype html><html><head><title>${title}</title></head><body><nav>Home About Contact</nav>${body}<footer>Powered by Admin Panel</footer></body></html>`;

function listen(port: number, routes: Record<string, (req: http.IncomingMessage, res: http.ServerResponse) => void>, fallback: (req: http.IncomingMessage, res: http.ServerResponse) => void) {
  return new Promise<http.Server>((resolve) => {
    const server = http.createServer((req, res) => {
      const path = (req.url || '/').split('?')[0];
      const route = routes[path];
      if (route) return route(req, res);
      return fallback(req, res);
    });
    server.listen(port, '127.0.0.1', () => resolve(server));
  });
}

async function callJson(handler: (r: Request) => Promise<Response>, body: unknown) {
  const res = await handler(new Request('http://localhost/x', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  }));
  const text = await res.text();
  return JSON.parse(text);
}

async function callSse(handler: (r: Request) => Promise<Response>, body: unknown) {
  const res = await handler(new Request('http://localhost/x', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  }));
  const text = await res.text();
  const events: any[] = [];
  let current = '';
  for (const line of text.split(/\r?\n/)) {
    if (line.startsWith('event: ')) current = line.slice(7).trim();
    else if (line.startsWith('data: ')) {
      try { events.push({ event: current, data: JSON.parse(line.slice(6)) }); } catch { /* ignore */ }
    }
  }
  return events;
}

const results: Array<{ name: string; pass: boolean; detail: string }> = [];
function check(name: string, pass: boolean, detail: string) {
  results.push({ name, pass, detail });
  console.log(`${pass ? 'PASS' : 'FAIL'} — ${name}: ${detail}`);
}

async function run() {
  const scanPathsHandler = await loadHandler('scan-paths');
  const baselineHandler = await loadHandler('establish-baseline');
  const sensitiveHandler = await loadHandler('scan-sensitive-files');

  // ── Scenario A: catch-all auth redirect ──
  const A = 5121;
  const aRoutes: Record<string, any> = {
    '/login': (_q: any, s: any) => { s.writeHead(200, { 'content-type': 'text/html' }); s.end(LOGIN_HTML); },
    '/admin': (_q: any, s: any) => { s.writeHead(200, { 'content-type': 'text/html' }); s.end(LOGIN_HTML); },
  };
  const aServer = await listen(A, aRoutes, (_q, s) => { s.writeHead(302, { location: '/login' }); s.end(); });

  // ── Scenario B: genuine exposures + path-specific 403 ──
  const B = 5122;
  const bRoutes: Record<string, any> = {
    '/.env': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/plain' });
      s.end('DB_HOST=localhost\nDB_USER=root\nDB_PASSWORD=s3cr3tPass\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n');
    },
    '/.git/config': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/plain' });
      s.end('[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n[remote "origin"]\n\turl = https://github.com/acme/private.git\n');
    },
    '/backup.sql': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/plain' });
      s.end('CREATE TABLE users (id int, email varchar(255));\nINSERT INTO users VALUES (1, "a@b.c");\n');
    },
    '/admin': (_q: any, s: any) => {
      s.writeHead(403, { 'content-type': 'text/html' });
      s.end('<html><body>Forbidden — administrative area requires privileges.</body></html>');
    },
    '/generic': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/html' });
      s.end(GENERIC_HTML('Welcome to our site', '<p>Search our catalog</p><input type="text" name="q"/><p>Admin</p>'));
    },
  };
  const bServer = await listen(B, bRoutes, (_q, s) => {
    s.writeHead(404, { 'content-type': 'text/html' });
    s.end('<html><body>Not Found</body></html>');
  });

  // ── Scenario C: 200 soft-404 for everything ──
  const C = 5123;
  const cServer = await listen(C, {}, (_q, s) => {
    s.writeHead(200, { 'content-type': 'text/html' });
    s.end(GENERIC_HTML('Example site', '<main><h1>Page not found</h1><p>The page you requested does not exist.</p></main>'));
  });

  // ── Scenario D: catch-all 403 (WAF-like) ──
  const D = 5124;
  const dForbidden = '<html><body><h1>403 Forbidden</h1><p>Access to this resource is denied by the security policy.</p></body></html>';
  const dServer = await listen(D, {}, (_q, s) => {
    s.writeHead(403, { 'content-type': 'text/html' });
    s.end(dForbidden);
  });

  // ── Scenario E: catch-all 401 JSON, including path echo ──
  const E = 5125;
  const eServer = await listen(E, {}, (req, s) => {
    s.writeHead(401, { 'content-type': 'application/json' });
    s.end(JSON.stringify({ error: 'Unauthorized', path: (req.url || '').split('?')[0] }));
  });

  try {
    for (const [label, port] of [['A catch-all-auth', A], ['B real-files', B], ['C soft-404', C], ['D catch-all-403', D], ['E catch-all-401', E]] as const) {
      const domain = `127.0.0.1:${port}`;
      const baseline = await callJson(baselineHandler, { domain });
      console.log(`\n[${label}] baseline first=${baseline.baseline?.firstStatusCode} soft404=${baseline.baseline?.isSoft404} catchAllAuth=${baseline.baseline?.catchAllAuthRedirect}`);

      const scan = await scanPathsHandler(new Request('http://localhost/x', {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ domain, paths: ['/admin', '/generic', '/.env', '/dashboard'], baseline: baseline.baseline, source: 'wordlist', scanMode: 'both' }),
      }));
      const scanData = await scan.json();
      const byPath = new Map<string, any>((scanData.results || []).map((r: any) => [r.path, r]));

      const events = await callSse(sensitiveHandler, { domain, additionalPaths: [] });
      const complete = events.find(e => e.event === 'complete');
      const found = (complete?.data?.results || []) as any[];
      const foundPaths = new Set(found.map(f => f.path));

      if (label.startsWith('A')) {
        check('A baseline catch-all auth', baseline.baseline?.catchAllAuthRedirect === true, `catchAllAuth=${baseline.baseline?.catchAllAuthRedirect}`);
        check('A /admin detected as login', !!byPath.get('/admin')?.isValidAdmin, `class=${byPath.get('/admin')?.finalClassification} score=${byPath.get('/admin')?.confidenceScore}`);
        check('A .env NOT reported as sensitive', !foundPaths.has('/.env'), `found=${[...foundPaths].slice(0, 6).join(',') || 'none'}`);
      }
      if (label.startsWith('B')) {
        check('B .env reported', foundPaths.has('/.env'), `confidence=${found.find(f => f.path === '/.env')?.confidenceScore}`);
        check('B .git/config reported', foundPaths.has('/.git/config'), `confidence=${found.find(f => f.path === '/.git/config')?.confidenceScore}`);
        check('B backup.sql reported', foundPaths.has('/backup.sql'), `confidence=${found.find(f => f.path === '/backup.sql')?.confidenceScore}`);
        const admin = byPath.get('/admin');
        check('B /admin is protected not verified', admin?.finalClassification === 'PROTECTED_RESOURCE', `class=${admin?.finalClassification} score=${admin?.confidenceScore}`);
        check('B generic page not verified', byPath.get('/generic')?.finalClassification !== 'VERIFIED_ADMIN', `class=${byPath.get('/generic')?.finalClassification} score=${byPath.get('/generic')?.confidenceScore}`);
      }
      if (label.startsWith('C')) {
        check('C baseline soft-404', baseline.baseline?.isSoft404 === true, `isSoft404=${baseline.baseline?.isSoft404}`);
        check('C .env NOT reported', !foundPaths.has('/.env'), `found=${[...foundPaths].slice(0, 6).join(',') || 'none'}`);
        check('C /admin filtered as soft-404', byPath.get('/admin')?.matchesBaseline === true || byPath.get('/admin')?.finalClassification === 'SOFT_404', `class=${byPath.get('/admin')?.finalClassification} matches=${byPath.get('/admin')?.matchesBaseline}`);
      }
      if (label.startsWith('D')) {
        check('D .env NOT reported (catch-all 403)', !foundPaths.has('/.env'), `found=${[...foundPaths].slice(0, 6).join(',') || 'none'}`);
        check('D /admin not verified', byPath.get('/admin')?.finalClassification !== 'VERIFIED_ADMIN', `class=${byPath.get('/admin')?.finalClassification} score=${byPath.get('/admin')?.confidenceScore}`);
      }
      if (label.startsWith('E')) {
        check('E .env NOT reported (catch-all 401)', !foundPaths.has('/.env'), `found=${[...foundPaths].slice(0, 6).join(',') || 'none'}`);
        check('E /admin not verified', byPath.get('/admin')?.finalClassification !== 'VERIFIED_ADMIN', `class=${byPath.get('/admin')?.finalClassification} score=${byPath.get('/admin')?.confidenceScore}`);
      }
    }
  } finally {
    aServer.close(); bServer.close(); cServer.close(); dServer.close(); eServer.close();
  }

  const failed = results.filter(r => !r.pass);
  console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
  if (failed.length > 0) {
    console.log('FAILURES:');
    failed.forEach(f => console.log(` - ${f.name}: ${f.detail}`));
    process.exitCode = 1;
  }
}

run().catch(e => { console.error(e); process.exit(1); });
