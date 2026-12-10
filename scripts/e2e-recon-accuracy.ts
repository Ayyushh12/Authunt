/**
 * Offline adversarial harness for the reconnaissance layer:
 *   • technology fingerprinting (Wappalyzer signature layer)
 *   • adaptive wordlist generation (curated recon data + tech paths)
 *   • whole-site crawl (robots, sitemap, links, JS)
 *   • admin-scan content proof (directory listing vs SPA shell)
 *
 * Every scenario is a real HTTP origin on localhost. No network access, no AI.
 */
import http from 'node:http';

type Handler = (r: Request) => Promise<Response>;

async function loadHandler(name: string): Promise<Handler> {
  const mod: any = await import(`../server/src/functions/${name}`);
  const h = mod.handler ?? mod.default?.handler ?? mod.default;
  if (typeof h !== 'function') throw new Error(`No handler export in ${name}`);
  return h;
}

async function callJson(handler: Handler, body: unknown) {
  const res = await handler(new Request('http://localhost/x', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  }));
  const text = await res.text();
  return JSON.parse(text);
}

function listen(
  port: number,
  routes: Record<string, (req: http.IncomingMessage, res: http.ServerResponse) => void>,
  fallback: (req: http.IncomingMessage, res: http.ServerResponse) => void
) {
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

const results: Array<{ name: string; pass: boolean; detail: string }> = [];
function check(name: string, pass: boolean, detail: string) {
  results.push({ name, pass, detail });
  console.log(`${pass ? 'PASS' : 'FAIL'} — ${name}: ${detail}`);
}

const html = (title: string, body: string) =>
  `<!doctype html><html><head><title>${title}</title></head><body>${body}</body></html>`;

async function run() {
  // Force the AI provider cascade offline: the wordlist must stand on its own.
  process.env.GEMINI_API_KEY = '';
  process.env.GROQ_API_KEY = '';
  process.env.NVIDIA_API_KEY = '';

  const fingerprint = await loadHandler('fingerprint-tech');
  const wordlist = await loadHandler('generate-wordlist');
  const intel = await loadHandler('deep-intel');
  const scanPaths = await loadHandler('scan-paths');

  // ── Scenario A: WordPress + robots + sitemap + JS ─────────────────────
  const A = 5201;
  const wpHtml = `<!doctype html><html><head>
    <title>Acme Blog</title>
    <meta name="generator" content="WordPress 6.4.2">
    <link rel="stylesheet" href="/wp-content/themes/twentytwentyfour/style.css">
    <link rel="https://api.w.org/" href="https://127.0.0.1:5201/wp-json/">
    <link rel="modulepreload" href="/assets/modern-chunk.js">
  </head><body><a href="/about">About</a><a href="/contact">Contact</a>
  <a href="/portal/login">Client portal</a>
  <a href="https://127.0.0.1:5201.evil.example/evil-path">Sponsored</a>
  <!-- internal note: /hidden/commented </div> -->
  <script id="__NEXT_DATA__" type="application/json">{"props":{"api":"/api/v2/inline-route"}}</script>
  </body></html>`;

  const aRoutes: Record<string, any> = {
    '/': (_q: any, s: any) => {
      s.writeHead(200, {
        'content-type': 'text/html',
        'x-pingback': '/xmlrpc.php',
        server: 'nginx/1.24.0',
      });
      s.end(wpHtml);
    },
    '/robots.txt': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/plain' });
      s.end('User-agent: *\nDisallow: /wp-admin/\nDisallow: /secret-backup/\nDisallow: /private-area/\n');
    },
    '/sitemap.xml': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'application/xml' });
      s.end(`<?xml version="1.0"?><urlset>
        <url><loc>http://127.0.0.1:5201/about</loc></url>
        <url><loc>http://127.0.0.1:5201/contact</loc></url>
        <url><loc>http://127.0.0.1:5201/docs/</loc></url>
      </urlset>`);
    },
    '/about': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/html' });
      s.end(html('About', '<a href="/portal/login">Login</a><script src="/app.js"></script>'));
    },
    '/app.js': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'application/javascript' });
      s.end(`fetch("/api/v1/users");const route="/internal/admin";axios.get("/api/v1/settings");`);
    },
    '/assets/modern-chunk.js': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'application/javascript' });
      s.end(`fetch("/api/v1/modern");`);
    },
  };
  const aServer = await listen(A, aRoutes, (_q, s) => { s.writeHead(404, { 'content-type': 'text/html' }); s.end('not found'); });
  const aDomain = `127.0.0.1:${A}`;

  const fpA = await callJson(fingerprint, { domain: aDomain });
  check('A CMS detected as WordPress', fpA.fingerprint?.cms === 'WordPress', `cms=${fpA.fingerprint?.cms}`);
  check('A server detected as Nginx', /nginx/i.test(String(fpA.fingerprint?.server)), `server=${fpA.fingerprint?.server}`);
  check('A WordPress has evidence trail', (fpA.fingerprint?.detectedStack || []).some((t: any) => t.name === 'WordPress' && t.evidence.length > 0), `stack=${(fpA.fingerprint?.detectedStack || []).map((t: any) => t.name).join(',')}`);
  check('A adaptive wordlist includes /wp-admin', (fpA.adaptiveWordlist?.high || []).includes('/wp-admin'), `high=${(fpA.adaptiveWordlist?.high || []).length}`);

  const wlA = await callJson(wordlist, { domain: aDomain, techFingerprint: fpA.fingerprint, apiKeys: { gemini: '', groq: '', nvidia: '' } });
  check('A wordlist includes /wp-admin', (wlA.highProbability || []).includes('/wp-admin'), `t1=${wlA.tiers?.tier1}`);
  check('A wordlist includes curated tech path /wp-json/', (wlA.highProbability || []).includes('/wp-json/'), `sample=${(wlA.highProbability || []).slice(0, 5).join(',')}`);
  check('A wordlist includes researched sensitive file /.env', [...(wlA.lowProbability || []), ...(wlA.experimentalProbability || [])].includes('/.env'), `t3=${wlA.tiers?.tier3} t4=${wlA.tiers?.tier4}`);
  check('A wordlist includes researched path /actuator/env', [...(wlA.lowProbability || []), ...(wlA.mediumProbability || [])].includes('/actuator/env'), `t3=${wlA.tiers?.tier3}`);

  const intelA = await callJson(intel, { domain: aDomain, html: wpHtml, validatedPaths: [] });
  const discovered: string[] = intelA.discoveredPaths || [];
  check('A crawl finds robots path /secret-backup/', discovered.includes('/secret-backup/'), `n=${discovered.length}`);
  check('A crawl finds sitemap path /docs/', discovered.includes('/docs/'), `found=${discovered.includes('/docs/')}`);
  check('A crawl finds linked /portal/login', discovered.includes('/portal/login'), `found=${discovered.includes('/portal/login')}`);
  check('A crawl mines JS endpoint /api/v1/users', discovered.includes('/api/v1/users'), `found=${discovered.includes('/api/v1/users')}`);
  check('A crawl mines JS admin route /internal/admin', discovered.includes('/internal/admin'), `found=${discovered.includes('/internal/admin')}`);
  check('A modulepreload chunk is fetched and mined', discovered.includes('/api/v1/modern'), `found=${discovered.includes('/api/v1/modern')}`);
  check('A inline script route is mined', discovered.includes('/api/v2/inline-route'), `found=${discovered.includes('/api/v2/inline-route')}`);
  check('A comment route is mined', discovered.includes('/hidden/commented'), `found=${discovered.includes('/hidden/commented')}`);
  check('A closing tag in a comment is not a route', !discovered.includes('/div'), `found=${discovered.includes('/div')}`);
  check('A cross-origin absolute link is ignored', !discovered.includes('/evil-path'), `found=${discovered.includes('/evil-path')}`);
  check('A admin candidates include portal login', (intelA.adminCandidates || []).includes('/portal/login'), `admins=${(intelA.adminCandidates || []).length}`);
  check('A crawl counts real pages', (intelA.stats?.pagesCrawled || 0) >= 1, `pages=${intelA.stats?.pagesCrawled}`);

  // ── Scenario B: marketing copy only (no structural signals) ───────────
  const B = 5202;
  const plainHtml = html('Acme Consulting', `
    <p>We migrate from WordPress, Joomla, Drupal and Magento. WordPress experts.
    Magento, Drupal, Joomla and Shopify integrations available.</p>`);
  const bServer = await listen(B, {
    '/': (_q: any, s: any) => { s.writeHead(200, { 'content-type': 'text/html', server: 'nginx' }); s.end(plainHtml); },
  }, (_q, s) => { s.writeHead(404, { 'content-type': 'text/html' }); s.end('not found'); });

  const fpB = await callJson(fingerprint, { domain: `127.0.0.1:${B}` });
  const bTechs: string[] = fpB.fingerprint?.technologies || [];
  check('B marketing copy does NOT detect WordPress', !bTechs.some(t => /wordpress/i.test(t)), `techs=${bTechs.join(',') || 'none'}`);
  check('B marketing copy does NOT detect Drupal/Joomla/Magento', !bTechs.some(t => /drupal|joomla|magento/i.test(t)), `techs=${bTechs.join(',') || 'none'}`);

  // ── Scenario C: Next.js structural fingerprint ────────────────────────
  const C = 5203;
  const nextHtml = html('Acme App', '<div id="__next"></div><script src="/_next/static/chunks/main.js"></script><script>window.__NEXT_DATA__={}</script>');
  const cServer = await listen(C, {
    '/': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/html', 'x-powered-by': 'Next.js' });
      s.end(nextHtml);
    },
  }, (_q, s) => { s.writeHead(404, { 'content-type': 'text/html' }); s.end('not found'); });

  const fpC = await callJson(fingerprint, { domain: `127.0.0.1:${C}` });
  const cTechs: string[] = fpC.fingerprint?.technologies || [];
  check('C Next.js detected from structural signals', cTechs.includes('Next.js') || fpC.fingerprint?.framework === 'Next.js', `techs=${cTechs.join(',')}`);

  // ── Scenario D: ASP.NET header + cookie corroboration ─────────────────
  const D = 5204;
  const dServer = await listen(D, {
    '/': (_q: any, s: any) => {
      s.writeHead(200, {
        'content-type': 'text/html',
        'x-aspnet-version': '4.0.30319',
        'set-cookie': 'ASP.NET_SessionId=abc123; path=/',
      });
      s.end(html('Acme Portal', '<p>Welcome</p>'));
    },
  }, (_q, s) => { s.writeHead(404, { 'content-type': 'text/html' }); s.end('not found'); });

  const fpD = await callJson(fingerprint, { domain: `127.0.0.1:${D}` });
  const dTechs: string[] = fpD.fingerprint?.technologies || [];
  check('D ASP.NET detected from header + cookie', dTechs.some(t => /asp\.net/i.test(t)), `techs=${dTechs.join(',')}`);

  // ── Scenario E: directory listing vs SPA shell in admin scan ──────────
  const E = 5205;
  const eRoutes: Record<string, any> = {
    '/uploads/': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/html' });
      s.end(`<html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1>
        <a href="backup.zip">backup.zip</a><a href="dump.sql">dump.sql</a></body></html>`);
    },
    '/admin': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/html' });
      s.end(`<html><head><title>Acme</title></head><body><div id="root"></div>
        <script src="/static/js/main.abc.js"></script></body></html>`);
    },
  };
  const eServer = await listen(E, eRoutes, (_q, s) => { s.writeHead(404, { 'content-type': 'text/html' }); s.end('not found'); });

  const eScan = await callJson(scanPaths, {
    domain: `127.0.0.1:${E}`,
    paths: ['/uploads/', '/admin'],
    baseline: null,
    source: 'wordlist',
    scanMode: 'both',
  });
  const listing = (eScan.results || []).find((r: any) => r.path === '/uploads/');
  const spa = (eScan.results || []).find((r: any) => r.path === '/admin');
  check('E directory listing is a real finding', !!listing?.isValidAdmin && listing?.category === 'file', `valid=${listing?.isValidAdmin} category=${listing?.category} score=${listing?.confidenceScore}`);
  check('E SPA shell is not reported as admin', !spa?.isValidAdmin, `valid=${spa?.isValidAdmin} score=${spa?.confidenceScore} reason=${spa?.confidenceReason}`);

  // ── Scenario F: documentation/code samples must not fingerprint ────────
  // A real false-positive trap: a blog post or agency page that prints
  // framework markup inside <pre>/<code> and names every CMS in prose.
  const F = 5206;
  const sampleHtml = html('How we migrate CMS platforms', `
    <p>We migrate from WordPress, Joomla, Drupal, Magento and Shopify.
    Our stack includes Next.js, Nuxt, Gatsby, Angular, Vue, SvelteKit and Remix.</p>
    <pre><code>
      &lt;link rel="stylesheet" href="/wp-content/themes/x/style.css"&gt;
      &lt;script&gt;window.__NEXT_DATA__={}&lt;/script&gt;
      &lt;div id="__next"&gt;&lt;/div&gt;
      &lt;div data-v-abc123&gt;&lt;/div&gt;
      &lt;div ng-version="17.0.0"&gt;&lt;/div&gt;
      __nuxt __gatsby __sveltekit_ __remixContext
    </code></pre>`);
  const fServer = await listen(F, {
    '/': (_q: any, s: any) => { s.writeHead(200, { 'content-type': 'text/html', server: 'nginx' }); s.end(sampleHtml); },
  }, (_q, s) => { s.writeHead(404, { 'content-type': 'text/html' }); s.end('not found'); });

  const fpF = await callJson(fingerprint, { domain: `127.0.0.1:${F}` });
  const fTechs: string[] = fpF.fingerprint?.technologies || [];
  check('F code samples do NOT detect CMS/frameworks', !fTechs.some(t => /wordpress|joomla|drupal|magento|shopify|next\.js|nuxt|gatsby|angular|vue|sveltekit|remix/i.test(t)), `techs=${fTechs.join(',') || 'none'}`);

  // ── Scenario G: modern structural fingerprints ─────────────────────────
  const G = 5207;
  const gSvelte = await listen(G, {
    '/': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/html' });
      s.end(html('Svelte App', '<script>__sveltekit_1a2b={}</script><script src="/_app/immutable/entry/start.js"></script>'));
    },
  }, (_q, s) => { s.writeHead(404, { 'content-type': 'text/html' }); s.end('not found'); });
  const gRemix = await listen(G + 1, {
    '/': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/html' });
      s.end(html('Remix App', '<script>window.__remixContext={}</script>'));
    },
  }, (_q, s) => { s.writeHead(404, { 'content-type': 'text/html' }); s.end('not found'); });
  const gAstro = await listen(G + 2, {
    '/': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/html' });
      s.end(html('Astro App', '<astro-island uid="x"></astro-island><script src="/_astro/index.abc.js"></script>'));
    },
  }, (_q, s) => { s.writeHead(404, { 'content-type': 'text/html' }); s.end('not found'); });

  const fpG = await callJson(fingerprint, { domain: `127.0.0.1:${G}` });
  check('G SvelteKit detected from runtime marker', (fpG.fingerprint?.technologies || []).includes('SvelteKit'), `techs=${(fpG.fingerprint?.technologies || []).join(',')}`);
  check('G SvelteKit adaptive wordlist adds framework paths', (fpG.adaptiveWordlist?.high || []).includes('/api'), `high=${(fpG.adaptiveWordlist?.high || []).length}`);
  const fpG2 = await callJson(fingerprint, { domain: `127.0.0.1:${G + 1}` });
  check('G Remix detected from runtime marker', (fpG2.fingerprint?.technologies || []).includes('Remix'), `techs=${(fpG2.fingerprint?.technologies || []).join(',')}`);
  const fpG3 = await callJson(fingerprint, { domain: `127.0.0.1:${G + 2}` });
  check('G Astro detected from runtime marker', (fpG3.fingerprint?.technologies || []).includes('Astro'), `techs=${(fpG3.fingerprint?.technologies || []).join(',')}`);

  // ── Scenario H: version extraction + cookie anchoring ──────────────────
  const H = 5211;
  const hServer = await listen(H, {
    '/': (_q: any, s: any) => {
      s.writeHead(200, {
        'content-type': 'text/html',
        // A benign cookie whose name contains "tin" must not trigger the F5
        // BigIP cookie signature, and the Domain/Path attributes must not be
        // read as cookie names (they used to match the Wix "Domain" signature).
        'set-cookie': 'marketing=1; Path=/; Domain=.example.com; HttpOnly; SameSite=Lax',
      });
      s.end(`<!doctype html><html><head><meta name="generator" content="WordPress 6.4.2">
        <link rel="stylesheet" href="/wp-content/themes/x/style.css"></head><body>Hi</body></html>`);
    },
  }, (_q, s) => { s.writeHead(404, { 'content-type': 'text/html' }); s.end('not found'); });

  const fpH = await callJson(fingerprint, { domain: `127.0.0.1:${H}` });
  const hStack = fpH.fingerprint?.detectedStack || [];
  const wp = hStack.find((t: any) => t.name === 'WordPress');
  check('H WordPress version extracted from generator', wp?.version === '6.4.2', `version=${wp?.version}`);
  check('H benign "marketing" cookie does not detect F5', !hStack.some((t: any) => /f5|bigip/i.test(t.name)), `stack=${hStack.map((t: any) => t.name).join(',')}`);
  check('H cookie attributes are not treated as cookie names', !hStack.some((t: any) => /wix|squarespace/i.test(t.name)), `stack=${hStack.map((t: any) => t.name).join(',')}`);

  // ── Scenario I: server disambiguation + runtime version banners ─────────
  // `Server: Apache-Coyote/1.1` is Tomcat, not the Apache HTTP Server. The two
  // have completely different exposed surfaces (manager/html vs server-status),
  // so the primary server label must be right.
  const I = 5212;
  const iTomcat = await listen(I, {
    '/': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/html', server: 'Apache-Coyote/1.1' });
      s.end('<!doctype html><html><body>Tomcat app</body></html>');
    },
  }, (_q, s) => { s.writeHead(404, { 'content-type': 'text/html' }); s.end('not found'); });
  const fpI = await callJson(fingerprint, { domain: `127.0.0.1:${I}` });
  check('I Apache-Coyote is labelled Tomcat', /tomcat/i.test(String(fpI.fingerprint?.server)), `server=${fpI.fingerprint?.server}`);
  check('I Coyote is not labelled Apache HTTP Server', !(fpI.fingerprint?.technologies || []).some((t: string) => /^apache$/i.test(t)), `techs=${(fpI.fingerprint?.technologies || []).join(',')}`);

  const I2 = 5213;
  const iKestrel = await listen(I2, {
    '/': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/html', server: 'Kestrel/8.0.1' });
      s.end('<!doctype html><html><body>ASP.NET Core</body></html>');
    },
  }, (_q, s) => { s.writeHead(404, { 'content-type': 'text/html' }); s.end('not found'); });
  const fpI2 = await callJson(fingerprint, { domain: `127.0.0.1:${I2}` });
  const kestrel = (fpI2.fingerprint?.detectedStack || []).find((t: any) => t.name === 'Kestrel');
  check('I Kestrel server version extracted', kestrel?.version === '8.0.1', `version=${kestrel?.version}`);

  const I3 = 5214;
  const iAngular = await listen(I3, {
    '/': (_q: any, s: any) => {
      s.writeHead(200, { 'content-type': 'text/html', server: 'nginx/1.25.3' });
      s.end('<!doctype html><html><body><app-root ng-version="17.3.1"></app-root><script src="/main.js"></script></body></html>');
    },
  }, (_q, s) => { s.writeHead(404, { 'content-type': 'text/html' }); s.end('not found'); });
  const fpI3 = await callJson(fingerprint, { domain: `127.0.0.1:${I3}` });
  const angular = (fpI3.fingerprint?.detectedStack || []).find((t: any) => t.name === 'Angular');
  check('I Angular ng-version extracted', angular?.version === '17.3.1', `version=${angular?.version}`);

  await Promise.all([aServer, bServer, cServer, dServer, eServer, fServer, gSvelte, gRemix, gAstro, hServer, iTomcat, iKestrel, iAngular].map(s => new Promise<void>(r => s.close(() => r()))));

  const passed = results.filter(r => r.pass).length;
  console.log(`\n${passed}/${results.length} checks passed`);
  if (passed !== results.length) process.exitCode = 1;
}

run().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
