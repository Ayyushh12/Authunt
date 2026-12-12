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
    '/private.key': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'application/x-pem-file' });
      s.end('-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234567890abcdefghijklmnopqrstuvwxyz\n-----END RSA PRIVATE KEY-----\n');
    },
    '/backup.zip': (_q: any, s: any) => {
      // Real ZIP magic bytes (PK\x03\x04) plus >1 KB of payload, matching the
      // scanner's minimum-size expectation for archive backups.
      const buf = Buffer.concat([
        Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00]),
        Buffer.from('archive payload containing site files and database dumps\n'.repeat(40)),
      ]);
      s.writeHead(200, { 'content-type': 'application/zip' });
      s.end(buf);
    },
    '/phpinfo.php': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/html' });
      s.end('<!doctype html><html><head><title>phpinfo()</title></head><body><h1>PHP Version 8.2.12</h1><table><tr><td>Configuration File</td><td>/etc/php.ini</td></tr><tr><td>SERVER_SOFTWARE</td><td>nginx</td></tr></table></body></html>');
    },
    '/app.log': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/plain' });
      s.end('[2026-11-30 10:12:01] ERROR database connection failed\n[2026-11-30 10:12:02] INFO retrying\n[2026-11-30 10:12:03] WARN timeout\n');
    },
    '/fake.env': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/html' });
      s.end(GENERIC_HTML('Not Found', '<p>The page you requested could not be found.</p>'));
    },
    '/error.json': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'application/json' });
      s.end(JSON.stringify({ error: 'resource unavailable' }));
    },
    '/notes.txt': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/plain' });
      s.end('Welcome to our website. This page contains general information about our team.\n');
    },
    '/wp-config.php': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/plain' });
      s.end("<?php\ndefine('DB_NAME', 'wordpress');\ndefine('DB_USER', 'wpuser');\ndefine('DB_PASSWORD', 'S3cret!');\n$table_prefix = 'wp_';\n");
    },
    '/docker-compose.yml': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/yaml' });
      s.end('version: "3"\nservices:\n  web:\n    image: nginx:latest\n    environment:\n      - DB_PASSWORD=secret\n    volumes:\n      - ./data:/data\n');
    },
    '/kubeconfig': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/yaml' });
      s.end('apiVersion: v1\nkind: Config\nclusters:\n- name: prod\n  cluster:\n    server: https://k8s.example.com\nusers:\n- name: admin\n  user:\n    token: eyJhbGciOiJSUzI1NiJ9.secret\n');
    },
    '/.bash_history': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/plain' });
      s.end('cd /var/www\nsudo systemctl restart nginx\nmysql -u root -pSecret123\ngit pull origin main\ncurl https://internal.example.com\n');
    },
    '/.DS_Store': (_q: any, s: any) => {
      const buf = Buffer.concat([
        Buffer.from([0x00, 0x00, 0x00, 0x01]),
        Buffer.from('Bud1'),
        Buffer.alloc(600, 0x20),
      ]);
      s.writeHead(200, { 'content-type': 'application/octet-stream' });
      s.end(buf);
    },
    '/.vscode/sftp.json': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'application/json' });
      s.end(JSON.stringify({ name: 'prod', host: 'sftp.example.com', username: 'deploy', password: 'hunter2', remotePath: '/var/www' }));
    },
    '/php.ini': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/plain' });
      s.end('[PHP]\ndisplay_errors = On\nextension=mysqli.so\nmemory_limit = 256M\n');
    },
    '/fake-kubeconfig': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'application/json' });
      s.end(JSON.stringify({ error: 'unauthorized', message: 'login required' }));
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

  // ── Scenario F: SSO-gated admin + robots-discovered console ──
  // /admin hands off to a Keycloak realm with the requested path as the return
  // target. robots.txt advertises /staff-portal, which is NOT in the wordlist
  // and answers 401 with Basic auth. Both must be found and neither may leak
  // into the sensitive-file results.
  const F = 5126;
  const SSO_LOGIN_HTML = `<!doctype html><html><head><title>Sign in to Acme</title></head><body>
<h1>Sign in</h1><form method="post" action="/realms/acme/login-actions/authenticate">
<input name="username" type="text"/><input name="password" type="password"/>
<input type="hidden" name="execution" value="abc"/><button>Sign in</button></form></body></html>`;
  const fRoutes: Record<string, any> = {
    '/robots.txt': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/plain' });
      s.end('User-agent: *\nDisallow: /staff-portal\nDisallow: /cdn-cgi/\n');
    },
    '/admin': (_q: any, s: any) => {
      s.writeHead(302, {
        location: '/realms/acme/protocol/openid-connect/auth?client_id=console&redirect_uri=%2Fadmin&state=xyz',
      });
      s.end();
    },
    '/realms/acme/protocol/openid-connect/auth': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/html' });
      s.end(SSO_LOGIN_HTML);
    },
    '/staff-portal': (_q: any, s: any) => {
      s.writeHead(401, { 'content-type': 'text/html', 'www-authenticate': 'Basic realm="Operations"' });
      s.end('<html><body><h1>Authentication required</h1></body></html>');
    },
  };
  const fServer = await listen(F, fRoutes, (_q, s) => {
    s.writeHead(404, { 'content-type': 'text/html' });
    s.end('<html><body>Not Found</body></html>');
  });

  // ── Scenario G: backup discovery from already-known site assets ──
  // The frontend passes paths it discovered during the crawl. The scanner must
  // derive backup/source-map variants from them, and must keep admin surfaces
  // out of the sensitive results.
  const G = 5127;
  const gRoutes: Record<string, any> = {
    '/assets/app.js': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'application/javascript' });
      s.end('console.log("bundle");\n');
    },
    '/assets/app.js.map': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'application/json' });
      s.end(JSON.stringify({
        version: 3,
        file: 'app.js',
        sources: ['webpack:///./src/index.ts'],
        sourcesContent: ["const API_KEY = 'sk_live_51H8xQ2eZvKYlo2C';\nfetch('/internal/metrics');\n"],
        mappings: 'AAAA,SAAS,GAAG',
        names: [],
      }));
    },
    '/.env.bak': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/plain' });
      s.end('APP_ENV=production\nDB_HOST=db.internal\nDB_USER=app\nDB_PASSWORD=Sup3rS3cret!\nSTRIPE_SECRET_KEY=sk_live_51H8xQ2eZvKYlo2C\n');
    },
    '/admin/users': (_q: any, s: any) => {
      // A real login page living under /admin. It belongs to the admin finder,
      // never in the sensitive-file report.
      s.writeHead(200, { 'content-type': 'text/html' });
      s.end(LOGIN_HTML);
    },
  };
  const gServer = await listen(G, gRoutes, (_q, s) => {
    s.writeHead(404, { 'content-type': 'text/html' });
    s.end('<html><body>Not Found</body></html>');
  });

  // ── Scenario H: canonical host/scheme redirect ──
  // The apex origin answers every request with a 302 to the canonical origin
  // (the `www`/https pattern used by most production sites). A real file scan
  // must follow that same-site redirect once and still find planted files.
  const H_APEX = 5128;
  const H_CANONICAL = 5129;
  const hCanonicalRoutes: Record<string, any> = {
    '/.env': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/plain' });
      s.end('APP_ENV=production\nDB_HOST=db.internal\nDB_USER=app\nDB_PASSWORD=CanonicalS3cret!\n');
    },
    '/backup.sql': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/plain' });
      s.end('CREATE TABLE accounts (id int, email varchar(255));\nINSERT INTO accounts VALUES (1, "x@y.z");\n');
    },
  };
  const hCanonicalServer = await listen(H_CANONICAL, hCanonicalRoutes, (_q, s) => {
    s.writeHead(404, { 'content-type': 'text/html' });
    s.end('<html><body>Not Found</body></html>');
  });
  const hApexServer = await listen(H_APEX, {}, (req, s) => {
    const path = (req.url || '/').split('?')[0];
    s.writeHead(302, { location: `http://127.0.0.1:${H_CANONICAL}${path}` });
    s.end();
  });

  // ── Scenario I: files-only custom paths + crawl-discovered paths ──
  // The user supplies `/.env` in the file-mode wordlist and the crawler
  // reports a concrete path. Both must be probed directly (not just used to
  // derive `.bak` variants) and validated with the right category.
  const I = 5130;
  const iRoutes: Record<string, any> = {
    '/.env': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/plain' });
      s.end('APP_KEY=base64:Zm9vYmFyYmF6cXV4\nDB_PASSWORD=DirectS3cret!\nREDIS_PASSWORD=r3dis\n');
    },
    '/custom-secret.env': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/plain' });
      s.end('CUSTOM_APP_KEY=Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA==\nMAIL_PASSWORD=MailS3cret!\n');
    },
    '/custom-full.env': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/plain' });
      s.end('FULL_APP_KEY=Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA==\nFULL_DB_PASSWORD=FullS3cret!\n');
    },
    '/hostless.env': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/plain' });
      s.end('HOSTLESS_APP_KEY=Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA==\nHOSTLESS_DB_PASSWORD=HostlessS3cret!\n');
    },
    '/sitemap-exposed.sql': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/plain' });
      s.end('CREATE TABLE orders (id int, total int);\nINSERT INTO orders VALUES (1, 99);\n');
    },
    '/assets/app.js': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'application/javascript' });
      s.end('console.log("bundle");\n');
    },
    '/about.html': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/html' });
      s.end('<!doctype html><html><head><title>About us</title></head><body><h1>About</h1></body></html>');
    },
    '/private.env': (_q: any, s: any) => {
      s.writeHead(403, { 'content-type': 'text/plain' });
      s.end('Forbidden');
    },
  };
  const iServer = await listen(I, iRoutes, (_q, s) => {
    s.writeHead(404, { 'content-type': 'text/html' });
    s.end('<html><body>Not Found</body></html>');
  });

  try {
    for (const [label, port] of [['A catch-all-auth', A], ['B real-files', B], ['C soft-404', C], ['D catch-all-403', D], ['E catch-all-401', E], ['F sso-admin', F]] as const) {
      const domain = `127.0.0.1:${port}`;
      const baseline = await callJson(baselineHandler, { domain });
      console.log(`\n[${label}] baseline first=${baseline.baseline?.firstStatusCode} soft404=${baseline.baseline?.isSoft404} catchAllAuth=${baseline.baseline?.catchAllAuthRedirect}`);

      const scan = await scanPathsHandler(new Request('http://localhost/x', {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ domain, paths: ['/admin', '/generic', '/.env', '/dashboard'], baseline: baseline.baseline, source: 'wordlist', scanMode: 'both' }),
      }));
      const scanData = await scan.json();
      const byPath = new Map<string, any>((scanData.results || []).map((r: any) => [r.path, r]));

      const events = await callSse(sensitiveHandler, { domain, additionalPaths: ['/fake.env', '/error.json', '/notes.txt', '/fake-kubeconfig'] });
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
        check('B private.key reported', foundPaths.has('/private.key'), `confidence=${found.find(f => f.path === '/private.key')?.confidenceScore}`);
        check('B backup.zip reported (magic bytes)', foundPaths.has('/backup.zip'), `confidence=${found.find(f => f.path === '/backup.zip')?.confidenceScore}`);
        check('B phpinfo.php reported', foundPaths.has('/phpinfo.php'), `confidence=${found.find(f => f.path === '/phpinfo.php')?.confidenceScore}`);
        check('B app.log reported', foundPaths.has('/app.log'), `confidence=${found.find(f => f.path === '/app.log')?.confidenceScore}`);
        check('B wp-config.php reported', foundPaths.has('/wp-config.php'), `confidence=${found.find(f => f.path === '/wp-config.php')?.confidenceScore}`);
        check('B docker-compose.yml reported', foundPaths.has('/docker-compose.yml'), `confidence=${found.find(f => f.path === '/docker-compose.yml')?.confidenceScore}`);
        check('B kubeconfig reported', foundPaths.has('/kubeconfig'), `confidence=${found.find(f => f.path === '/kubeconfig')?.confidenceScore}`);
        check('B .bash_history reported', foundPaths.has('/.bash_history'), `confidence=${found.find(f => f.path === '/.bash_history')?.confidenceScore}`);
        check('B .DS_Store reported (magic)', foundPaths.has('/.DS_Store'), `confidence=${found.find(f => f.path === '/.DS_Store')?.confidenceScore}`);
        check('B .vscode/sftp.json reported', foundPaths.has('/.vscode/sftp.json'), `confidence=${found.find(f => f.path === '/.vscode/sftp.json')?.confidenceScore}`);
        check('B php.ini reported', foundPaths.has('/php.ini'), `confidence=${found.find(f => f.path === '/php.ini')?.confidenceScore}`);
        check('B HTML fake .env NOT reported', !foundPaths.has('/fake.env'), `found=${foundPaths.has('/fake.env')}`);
        check('B JSON error NOT reported', !foundPaths.has('/error.json'), `found=${foundPaths.has('/error.json')}`);
        check('B plain prose NOT reported', !foundPaths.has('/notes.txt'), `found=${foundPaths.has('/notes.txt')}`);
        check('B fake kubeconfig NOT reported', !foundPaths.has('/fake-kubeconfig'), `found=${foundPaths.has('/fake-kubeconfig')}`);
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
      if (label.startsWith('F')) {
        const admin = byPath.get('/admin');
        check('F /admin identified as admin/login surface', !!admin?.isValidAdmin,
          `class=${admin?.finalClassification} score=${admin?.confidenceScore}`);
        check('F SSO provider identified', admin?.authProvider === 'Keycloak',
          `provider=${admin?.authProvider}`);
        check('F login redirect preserves the admin path', admin?.authFlowPreserved === true,
          `preserved=${admin?.authFlowPreserved}`);
        const portal = byPath.get('/staff-portal');
        check('F robots.txt admin hint discovered', !!portal,
          `path=${portal?.path} source=${portal?.source}`);
        check('F hinted 401 classified as protected auth surface',
          portal?.category === 'auth' && portal?.finalClassification === 'PROTECTED_RESOURCE' &&
          (portal?.confidenceScore || 0) >= 40,
          `class=${portal?.finalClassification} score=${portal?.confidenceScore}`);
        check('F Basic auth scheme recorded as evidence', portal?.authScheme === 'Basic',
          `scheme=${portal?.authScheme}`);
        check('F login surfaces NOT reported as sensitive files',
          !foundPaths.has('/admin') && !foundPaths.has('/staff-portal'),
          `found=${[...foundPaths].filter(p => p === '/admin' || p === '/staff-portal').join(',') || 'none'}`);
      }
    }

    // G runs on its own because it needs the crawler's discovered paths.
    {
      const events = await callSse(sensitiveHandler, {
        domain: `127.0.0.1:${G}`,
        discoveredPaths: ['/assets/app.js', '/admin/users'],
        additionalPaths: ['/assets/app.js.map'],
      });
      const complete = events.find(e => e.event === 'complete');
      const found = (complete?.data?.results || []) as any[];
      const foundPaths = new Set(found.map(f => f.path));
      check('G generated backup of static credential file found', foundPaths.has('/.env.bak'),
        `confidence=${found.find(f => f.path === '/.env.bak')?.confidenceScore}`);
      check('G source map discovered from crawled asset', foundPaths.has('/assets/app.js.map'),
        `confidence=${found.find(f => f.path === '/assets/app.js.map')?.confidenceScore}`);
      check('G admin surface from crawl NOT reported as sensitive',
        !foundPaths.has('/admin/users'),
        `found=${[...foundPaths].filter(p => p.startsWith('/admin')).join(',') || 'none'}`);
      check('G unserved generated variants NOT reported',
        !foundPaths.has('/.env.old') && !foundPaths.has('/assets/app.js.bak'),
        `found=${[...foundPaths].slice(0, 6).join(',') || 'none'}`);
    }

    // H runs against an apex origin that redirects to a canonical origin.
    {
      const events = await callSse(sensitiveHandler, { domain: `127.0.0.1:${H_APEX}` });
      const complete = events.find(e => e.event === 'complete');
      const found = (complete?.data?.results || []) as any[];
      const foundPaths = new Set(found.map(f => f.path));
      check('H canonical redirect resolved to the real origin',
        typeof complete?.data?.origin === 'string' && complete.data.origin.includes(`:${H_CANONICAL}`),
        `origin=${complete?.data?.origin}`);
      check('H .env found through canonical redirect', foundPaths.has('/.env'),
        `confidence=${found.find(f => f.path === '/.env')?.confidenceScore}`);
      check('H backup.sql found through canonical redirect', foundPaths.has('/backup.sql'),
        `confidence=${found.find(f => f.path === '/backup.sql')?.confidenceScore}`);
      check('H scanned a real path count', (complete?.data?.scannedCount || 0) > 50,
        `scanned=${complete?.data?.scannedCount} total=${complete?.data?.totalPaths}`);
    }

    // I runs with caller-supplied customPaths in files-only mode.
    {
      const events = await callSse(sensitiveHandler, {
        domain: `127.0.0.1:${I}`,
        customPaths: ['/custom-secret.env', 'https://127.0.0.1/custom-full.env', '127.0.0.1/hostless.env', '/assets/app.js', '/about.html', '/private.env'],
        discoveredPaths: ['/sitemap-exposed.sql'],
      });
      const complete = events.find(e => e.event === 'complete');
      const found = (complete?.data?.results || []) as any[];
      const foundPaths = new Set(found.map(f => f.path));
      const probes = events.filter(e => e.event === 'probe').map(e => e.data) as any[];
      const probeOf = (p: string) => probes.find(pr => pr.path === p);
      const env = found.find(f => f.path === '/custom-secret.env');
      check('I custom .env probed directly in files-only mode', foundPaths.has('/custom-secret.env'),
        `confidence=${env?.confidenceScore}`);
      check('I custom .env classified as credentials', env?.category === 'credentials',
        `category=${env?.category}`);
      check('I full-URL custom path normalised and probed', foundPaths.has('/custom-full.env'),
        `found=${[...foundPaths].join(',') || 'none'}`);
      check('I scheme-less host-prefixed path normalised', foundPaths.has('/hostless.env'),
        `found=${[...foundPaths].join(',') || 'none'}`);
      check('I crawl-discovered SQL file probed directly', foundPaths.has('/sitemap-exposed.sql'),
        `confidence=${found.find(f => f.path === '/sitemap-exposed.sql')?.confidenceScore}`);
      check('I discovered SQL file classified as database',
        found.find(f => f.path === '/sitemap-exposed.sql')?.category === 'database',
        `category=${found.find(f => f.path === '/sitemap-exposed.sql')?.category}`);
      check('I ordinary JS asset NOT reported as sensitive', !foundPaths.has('/assets/app.js'),
        `found=${foundPaths.has('/assets/app.js')}`);

      // Live probe telemetry: every attempted path must stream exactly one
      // outcome, so the terminal can explain "not found" instead of going quiet.
      check('I one probe event streamed per scanned path',
        probes.length > 0 && probes.length === complete?.data?.scannedCount,
        `probes=${probes.length} scanned=${complete?.data?.scannedCount}`);
      check('I probe verdict summary totals the scan',
        (() => {
          const s = complete?.data?.summary || {};
          const sum = ['found', 'missing', 'blocked', 'redirect', 'rejected', 'throttled', 'error']
            .reduce((n, k) => n + (s[k] || 0), 0);
          return sum === probes.length;
        })(),
        `summary=${JSON.stringify(complete?.data?.summary)}`);
      check('I protected file reported as blocked, not found',
        probeOf('/private.env')?.verdict === 'blocked' && !foundPaths.has('/private.env'),
        `verdict=${probeOf('/private.env')?.verdict} status=${probeOf('/private.env')?.status}`);
      check('I HTML page rejected with a visible reason',
        probeOf('/about.html')?.verdict === 'rejected' && /HTML|soft-404|score/i.test(probeOf('/about.html')?.reason || ''),
        `verdict=${probeOf('/about.html')?.verdict} reason=${probeOf('/about.html')?.reason}`);
      check('I user paths are prioritised ahead of the generated corpus',
        probes.findIndex(pr => pr.path === '/private.env') <= 24,
        `index=${probes.findIndex(pr => pr.path === '/private.env')} of ${probes.length}`);
      check('I no probe path leaked a host or scheme',
        probes.every(pr => typeof pr.path === 'string' && pr.path.startsWith('/') && !pr.path.includes('://') && !pr.path.startsWith('/127.0.0.1/')),
        `bad=${probes.filter(pr => !(typeof pr.path === 'string' && pr.path.startsWith('/') && !pr.path.includes('://') && !pr.path.startsWith('/127.0.0.1/'))).slice(0, 3).map(pr => pr.path).join(',') || 'none'}`);
    }
  } finally {
    aServer.close(); bServer.close(); cServer.close(); dServer.close(); eServer.close(); fServer.close(); gServer.close();
    hApexServer.close(); hCanonicalServer.close(); iServer.close();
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
