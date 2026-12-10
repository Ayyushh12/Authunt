

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, content-type',
};

interface IntelResult {
  extractedEndpoints: string[];
  jsFiles: string[];
  hiddenPaths: string[];
  apiRoutes: string[];
  internalLinks: string[];
  backupVariants: string[];
  configVariants: string[];
  // Whole-site crawl output, used to feed both the admin scanner and the
  // sensitive-file scanner with paths that actually exist on the target.
  discoveredPaths: string[];
  adminCandidates: string[];
  fileCandidates: string[];
  robotsPaths: string[];
  sitemapPaths: string[];
  securityTxt: string | null;
  stats: {
    jsFilesParsed: number;
    endpointsExtracted: number;
    backupVariantsGenerated: number;
    apiRoutesFound: number;
    pagesCrawled: number;
    discoveredPaths: number;
  };
}

// Extract all JS file URLs from HTML. Both classic <script src> and modern
// module-preload links are included: Vite, Next.js and Astro emit the route
// chunks as <link rel="modulepreload"> rather than <script>.
function extractJsFiles(html: string, domain: string, forceHttp: boolean = false): string[] {
  const jsFiles: string[] = [];
  const protocol = forceHttp ? 'http://' : 'https://';

  const add = (src: string) => {
    if (!src) return;
    let absolute = src;
    if (src.startsWith('//')) {
      absolute = `${forceHttp ? 'http:' : 'https:'}${src}`;
    } else if (src.startsWith('/')) {
      absolute = `${protocol}${domain}${src}`;
    } else if (!/^https?:\/\//i.test(src)) {
      absolute = `${protocol}${domain}/${src}`;
    }
    // `.json` contains `.js` as a substring; only real script URLs are fetched.
    if (!/\.m?js(?:[?#]|$)/i.test(absolute)) return;
    if (/cdn\.|analytics|gtag/i.test(absolute)) return;
    jsFiles.push(absolute);
  };

  // Match <script src="..."> patterns
  const scriptMatches = html.matchAll(/<script[^>]*src\s*=\s*["']([^"']+)["'][^>]*>/gi);
  for (const match of scriptMatches) add(match[1]);

  // <link rel="modulepreload" href="..."> / <link rel="preload" as="script">
  const linkMatches = html.matchAll(/<link\b([^>]*)>/gi);
  for (const match of linkMatches) {
    const attrs = match[1] || '';
    if (!/\brel\s*=\s*["'](?:modulepreload|preload)["']/i.test(attrs)) continue;
    if (!/\bmodulepreload\b/i.test(attrs) && !/\bas\s*=\s*["']script["']/i.test(attrs)) continue;
    const href = attrs.match(/\bhref\s*=\s*["']([^"']+)["']/i)?.[1];
    if (href) add(href);
  }

  return [...new Set(jsFiles)];
}

// Inline <script> bodies carry the RSC/Nuxt/Remix payloads on modern
// frameworks. They are executable application data, so route strings in them
// are real entry points, unlike prose or documentation samples.
function extractInlineScripts(html: string): string[] {
  const bodies: string[] = [];
  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let match: RegExpExecArray | null;
  while ((match = scriptRe.exec(html))) {
    const attrs = match[1] || '';
    if (/\bsrc\s*=/i.test(attrs)) continue;
    const body = match[2] || '';
    if (body.trim().length > 0) bodies.push(body);
  }
  return bodies;
}

// Mine endpoints from JavaScript content
function mineJsEndpoints(jsContent: string): string[] {
  const endpoints: string[] = [];

  // Pattern 1: Fetch/Axios/XHR calls
  const fetchPatterns = [
    /fetch\s*\(\s*["'`]([^"'`]+)["'`]/gi,
    /axios\s*\.\s*(?:get|post|put|delete|patch)\s*\(\s*["'`]([^"'`]+)["'`]/gi,
    /\.open\s*\(\s*["'][^"']+["']\s*,\s*["'`]([^"'`]+)["'`]/gi,
    /url\s*:\s*["'`]([^"'`]+)["'`]/gi,
    /endpoint\s*:\s*["'`]([^"'`]+)["'`]/gi,
    /path\s*:\s*["'`]([^"'`]+)["'`]/gi,
    /href\s*:\s*["'`]([^"'`]+)["'`]/gi,
    // JSON payloads embedded in bundles and inline scripts: {"api":"/v1/x"}.
    /[:=]\s*["'`](\/[^"'`\s]{2,100})["'`]/g,
  ];

  for (const pattern of fetchPatterns) {
    const matches = jsContent.matchAll(pattern);
    for (const match of matches) {
      const endpoint = match[1];
      if (endpoint.startsWith('/') && !endpoint.includes('${') && endpoint.length < 100) {
        endpoints.push(endpoint);
      }
    }
  }

  // Pattern 2: Route definitions (React Router, Vue Router, etc.)
  const routePatterns = [
    /path\s*:\s*["'`]\/([^"'`]+)["'`]/gi,
    /route\s*:\s*["'`]\/([^"'`]+)["'`]/gi,
    /to\s*:\s*["'`]\/([^"'`]+)["'`]/gi,
    /Link\s+to\s*=\s*["'`]\/([^"'`]+)["'`]/gi,
  ];

  for (const pattern of routePatterns) {
    const matches = jsContent.matchAll(pattern);
    for (const match of matches) {
      endpoints.push('/' + match[1]);
    }
  }

  // Pattern 3: API base paths
  const apiPatterns = [
    /api[_-]?(?:url|path|base|endpoint)\s*[=:]\s*["'`]([^"'`]+)["'`]/gi,
    /base[_-]?url\s*[=:]\s*["'`]([^"'`]+)["'`]/gi,
  ];

  for (const pattern of apiPatterns) {
    const matches = jsContent.matchAll(pattern);
    for (const match of matches) {
      endpoints.push(match[1]);
    }
  }

  // Pattern 4: Admin-specific paths
  const adminPatterns = [
    /["'`](\/admin[^"'`]*)["'`]/gi,
    /["'`](\/dashboard[^"'`]*)["'`]/gi,
    /["'`](\/internal[^"'`]*)["'`]/gi,
    /["'`](\/management[^"'`]*)["'`]/gi,
    /["'`](\/api\/admin[^"'`]*)["'`]/gi,
    /["'`](\/auth[^"'`]*)["'`]/gi,
    /["'`](\/login[^"'`]*)["'`]/gi,
    /["'`](\/panel[^"'`]*)["'`]/gi,
    /["'`](\/console[^"'`]*)["'`]/gi,
  ];

  for (const pattern of adminPatterns) {
    const matches = jsContent.matchAll(pattern);
    for (const match of matches) {
      const path = match[1];
      if (path.length < 80 && !path.includes('${')) {
        endpoints.push(path);
      }
    }
  }

  return [...new Set(endpoints)].filter(e =>
    e.startsWith('/') &&
    !e.startsWith('//') &&
    !e.includes('${') &&
    !/\.(?:js|mjs|css|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|eot|map)(?:[?#]|$)/i.test(e) &&
    e.length > 2 &&
    e.length < 100
  );
}

// Extract hidden paths from HTML comments
function extractHtmlComments(html: string): string[] {
  const paths: string[] = [];
  // Closing tags and HTML examples inside comments produce tokens like `/div`
  // or `/span`; they are markup, not routes.
  const HTML_TAGS = new Set([
    'div', 'span', 'a', 'p', 'li', 'ul', 'ol', 'dl', 'dt', 'dd', 'script', 'style',
    'body', 'html', 'head', 'form', 'input', 'img', 'br', 'hr', 'table', 'tr', 'td',
    'th', 'thead', 'tbody', 'section', 'article', 'header', 'footer', 'nav', 'main',
    'svg', 'path', 'button', 'select', 'option', 'textarea', 'label', 'iframe',
    'meta', 'link', 'strong', 'em', 'small', 'code', 'pre', 'blockquote', 'video',
    'source', 'picture', 'template', 'noscript',
  ]);

  // Match HTML comments
  const commentMatches = html.matchAll(/<!--([\s\S]*?)-->/g);
  for (const match of commentMatches) {
    const comment = match[1];
    // Look for route-shaped tokens only: a leading slash, then one or more
    // segments made of path characters. This excludes prose and closing tags.
    const pathMatches = comment.matchAll(/\/[A-Za-z0-9][A-Za-z0-9._~-]*(?:\/[A-Za-z0-9._~-]+)*/g);
    for (const pathMatch of pathMatches) {
      const candidate = pathMatch[0].replace(/[._~-]+$/, '');
      if (candidate.length <= 2 || candidate.length >= 60) continue;
      const firstSegment = candidate.slice(1).split('/')[0].toLowerCase();
      if (HTML_TAGS.has(firstSegment)) continue;
      paths.push(candidate);
    }
  }

  return [...new Set(paths)];
}

// Extract internal links from HTML. Every candidate is resolved against the
// target origin and rejected if it lands on another host, so a link to
// `https://notexample.com/...` cannot inject a path that was never on the site.
function extractInternalLinks(html: string, domain: string): string[] {
  const links: string[] = [];
  const seen = new Set<string>();
  const add = (candidate: string) => {
    if (!candidate || /^(?:mailto|tel|javascript|data|blob):/i.test(candidate)) return;
    const path = sameOriginPath(candidate, domain);
    if (!path || path.length <= 1 || path.length >= 160) return;
    if (ASSET_EXT.test(path)) return;
    if (seen.has(path)) return;
    seen.add(path);
    links.push(path);
  };

  // Match href attributes
  const hrefMatches = html.matchAll(/href\s*=\s*["']([^"']+)["']/gi);
  for (const match of hrefMatches) add(match[1]);

  // Match action attributes
  const actionMatches = html.matchAll(/action\s*=\s*["']([^"']+)["']/gi);
  for (const match of actionMatches) add(match[1]);

  return links;
}

// ── Whole-site crawl helpers ─────────────────────────────────────────────
const ASSET_EXT = /\.(?:css|js|mjs|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|eot|map|mp4|webm|mp3|wav|pdf|zip|gz|tar|rar|7z)$/i;

function normaliseHost(host: string): string {
  return host
    .replace(/:\d+$/, '')
    .replace(/^www\./i, '')
    .toLowerCase();
}

/** Convert an absolute or relative URL to a same-origin path, or null. */
function sameOriginPath(candidate: string, domain: string): string | null {
  try {
    const url = new URL(candidate, `https://${domain}`);
    if (normaliseHost(url.hostname) !== normaliseHost(domain)) return null;
    const pathname = url.pathname;
    if (!pathname.startsWith('/')) return null;
    return pathname;
  } catch {
    return null;
  }
}

function isUsefulPath(pathname: string): boolean {
  if (!pathname || pathname.length > 160) return false;
  if (ASSET_EXT.test(pathname)) return false;
  if (pathname === '/' || pathname === '') return false;
  if (pathname.startsWith('/cdn-cgi/')) return false;
  return true;
}

/** Extract <loc> entries from a sitemap (or sitemap index). */
function parseSitemap(xml: string, domain: string): { paths: string[]; sitemaps: string[] } {
  const paths: string[] = [];
  const sitemaps: string[] = [];
  const locRe = /<loc>\s*([^<\s]+)\s*<\/loc>/gi;
  let match: RegExpExecArray | null;
  while ((match = locRe.exec(xml))) {
    const loc = match[1].trim();
    if (/\.xml(?:\.gz)?$/i.test(loc) || /sitemap/i.test(loc)) {
      sitemaps.push(loc);
      continue;
    }
    const pathname = sameOriginPath(loc, domain);
    if (pathname && isUsefulPath(pathname)) paths.push(pathname);
  }
  return { paths, sitemaps };
}

/** Extract concrete Allow/Disallow paths from robots.txt. */
function parseRobots(txt: string, domain: string): string[] {
  const paths: string[] = [];
  const ruleRe = /^(?:Disallow|Allow)\s*:\s*(\S+)/gim;
  let match: RegExpExecArray | null;
  while ((match = ruleRe.exec(txt))) {
    let value = match[1].trim();
    if (!value || value === '/' || value === '*') continue;
    if (value.includes('*') || value.includes('$') || value.includes('?')) continue;
    if (!value.startsWith('/')) value = `/${value}`;
    const pathname = sameOriginPath(value, domain);
    if (pathname && isUsefulPath(pathname)) paths.push(pathname);
  }
  return [...new Set(paths)].slice(0, 120);
}

async function fetchText(url: string, timeoutMs: number = 9000): Promise<string | null> {
  const attempt = async (target: string): Promise<string | null> => {
    try {
      const res = await fetch(target, {
        redirect: 'follow',
        signal: AbortSignal.timeout(timeoutMs),
        headers: {
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
          'Accept': 'text/html,application/xml,text/plain,*/*;q=0.8',
        },
      });
      if (!res.ok) {
        try { await res.text(); } catch { /* consume */ }
        return null;
      }
      const text = await res.text();
      return text.slice(0, 800_000);
    } catch {
      return null;
    }
  };

  const httpsResult = await attempt(url);
  if (httpsResult !== null) return httpsResult;
  // Some targets only answer over plain HTTP; retry once before giving up.
  if (url.startsWith('https://')) return attempt(url.replace('https://', 'http://'));
  return null;
}

// Generate backup/config file variants
function generateBackupVariants(foundPaths: string[]): string[] {
  const variants: string[] = [];
  const extensions = ['.bak', '.old', '.backup', '.orig', '~', '.swp', '.save', '.tmp'];
  const backupExtensions = ['.zip', '.tar.gz', '.tar', '.gz', '.sql', '.sql.gz'];

  for (const path of foundPaths) {
    // Skip if already a backup file
    if (extensions.some(e => path.includes(e))) continue;

    const pathParts = path.split('/');
    const filename = pathParts[pathParts.length - 1];
    const dir = pathParts.slice(0, -1).join('/');

    // Generate backup extensions
    for (const ext of extensions) {
      variants.push(`${path}${ext}`);
      if (filename.includes('.')) {
        const [name, fileExt] = filename.split('.');
        variants.push(`${dir}/${name}${ext}.${fileExt}`);
      }
    }

    // Generate directory-level backups
    if (dir) {
      for (const ext of backupExtensions) {
        const dirName = pathParts[pathParts.length - 2] || 'backup';
        variants.push(`${dir}/${dirName}${ext}`);
      }
    }
  }

  return [...new Set(variants)];
}

// Generate config file variants
function generateConfigVariants(domain: string): string[] {
  const domainName = domain.split('.')[0];
  const variants: string[] = [];

  const configFiles = [
    '.env', '.env.local', '.env.production', '.env.staging', '.env.development', '.env.backup',
    'config.php', 'config.json', 'config.yml', 'config.yaml', 'config.xml',
    'settings.php', 'settings.json', 'settings.py', 'settings.yml',
    'database.yml', 'database.json', 'db.json', 'db.sql',
    'secrets.json', 'secrets.yml', 'credentials.json', 'credentials.yml',
    '.htaccess', '.htpasswd', 'htpasswd.bak',
    'web.config', 'applicationhost.config',
    'composer.json', 'composer.lock', 'package.json', 'package-lock.json',
    'Dockerfile', 'docker-compose.yml', 'docker-compose.yaml',
    '.git/config', '.git/HEAD', '.gitignore',
    '.svn/entries', '.svn/wc.db',
    '.vscode/settings.json', '.idea/workspace.xml',
    'phpinfo.php', 'info.php', 'test.php', 'debug.php', 'error.php',
    'readme.md', 'README.md', 'CHANGELOG.md', 'INSTALL.md', 'LICENSE',
    'robots.txt', 'sitemap.xml', 'crossdomain.xml',
    'error_log', 'debug.log', 'access.log', 'error.log',
    'dump.sql', 'backup.sql', 'database.sql', `${domainName}.sql`,
    'backup.zip', 'backup.tar.gz', `${domainName}.zip`, `${domainName}.tar.gz`,
  ];

  const extensions = ['.bak', '.old', '.backup', '.orig', '~', '.swp'];

  for (const file of configFiles) {
    variants.push(`/${file}`);

    // Add backup variants for sensitive files
    if (file.endsWith('.php') || file.endsWith('.yml') || file.endsWith('.json') || file === '.env') {
      for (const ext of extensions) {
        variants.push(`/${file}${ext}`);
      }
    }
  }

  // Year-based variants
  const currentYear = new Date().getFullYear();
  for (let year = currentYear; year >= currentYear - 3; year--) {
    variants.push(`/backup_${year}.sql`);
    variants.push(`/backup_${year}.zip`);
    variants.push(`/${domainName}_${year}.sql`);
    variants.push(`/${domainName}_${year}.zip`);
  }

  return [...new Set(variants)];
}

// Recursive directory expansion
function generateRecursiveExpansion(validatedDirs: string[]): string[] {
  const expansions: string[] = [];
  const childNames = [
    'admin', 'login', 'dashboard', 'panel', 'config', 'settings',
    'users', 'user', 'accounts', 'account', 'profile', 'profiles',
    'api', 'v1', 'v2', 'internal', 'private', 'secure',
    'assets', 'static', 'uploads', 'files', 'backup', 'backups',
    'logs', 'log', 'debug', 'test', 'dev', 'staging',
    'index.php', 'login.php', 'admin.php', 'config.php',
    'index.html', 'login.html', 'index.aspx', 'login.aspx',
  ];

  for (const dir of validatedDirs) {
    const cleanDir = dir.endsWith('/') ? dir : dir + '/';
    for (const child of childNames) {
      expansions.push(`${cleanDir}${child}`);
    }
  }

  return expansions;
}

export const handler = async (req: Request): Promise<Response> => {
  if (req.method === 'OPTIONS') {
    return new Response(null, { headers: corsHeaders });
  }

  try {
    const { domain, html, validatedPaths = [] } = await req.json();

    if (!domain) {
      return new Response(
        JSON.stringify({ error: 'Domain is required' }),
        { status: 400, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
      );
    }

    console.log(`[AuthHunt-DeepIntel] Starting deep intelligence mining for ${domain}`);

    const result: IntelResult = {
      extractedEndpoints: [],
      jsFiles: [],
      hiddenPaths: [],
      apiRoutes: [],
      internalLinks: [],
      backupVariants: [],
      configVariants: [],
      discoveredPaths: [],
      adminCandidates: [],
      fileCandidates: [],
      robotsPaths: [],
      sitemapPaths: [],
      securityTxt: null,
      stats: {
        jsFilesParsed: 0,
        endpointsExtracted: 0,
        backupVariantsGenerated: 0,
        apiRoutesFound: 0,
        pagesCrawled: 0,
        discoveredPaths: 0,
      },
    };

    const base = `https://${domain}`;
    // Hard budget: the Vercel wrapper allows 60s. Crawling, sitemaps and JS
    // parsing must finish well before that or the function is killed mid-flight.
    const intelDeadline = Date.now() + 30000;

    // LAYER 0: Machine-readable entry points. robots.txt and sitemap.xml are
    // published by the site owner and routinely reveal real directories that no
    // wordlist would guess. security.txt is recorded as recon context.
    const [robotsTxt, sitemapXml, securityTxt] = await Promise.all([
      fetchText(`${base}/robots.txt`),
      fetchText(`${base}/sitemap.xml`),
      fetchText(`${base}/.well-known/security.txt`).then(t => t || fetchText(`${base}/security.txt`)),
    ]);

    if (robotsTxt) result.robotsPaths = parseRobots(robotsTxt, domain);
    if (securityTxt) result.securityTxt = securityTxt.slice(0, 4000);

    const sitemapPaths = new Set<string>();
    if (sitemapXml) {
      const parsed = parseSitemap(sitemapXml, domain);
      parsed.paths.forEach(p => sitemapPaths.add(p));
      // Follow up to five child sitemaps (sitemap index files).
      for (const child of parsed.sitemaps.slice(0, 5)) {
        const childXml = await fetchText(child);
        if (!childXml) continue;
        parseSitemap(childXml, domain).paths.forEach(p => sitemapPaths.add(p));
      }
    }
    // Alternate sitemap locations used by WordPress, Ghost, Docusaurus, etc.
    if (sitemapPaths.size === 0) {
      for (const alt of ['/sitemap_index.xml', '/sitemap-index.xml', '/wp-sitemap.xml']) {
        const xml = await fetchText(`${base}${alt}`);
        if (!xml) continue;
        const parsed = parseSitemap(xml, domain);
        parsed.paths.forEach(p => sitemapPaths.add(p));
        for (const child of parsed.sitemaps.slice(0, 3)) {
          const childXml = await fetchText(child);
          if (childXml) parseSitemap(childXml, domain).paths.forEach(p => sitemapPaths.add(p));
        }
        if (sitemapPaths.size > 0) break;
      }
    }
    result.sitemapPaths = [...sitemapPaths];

    // LAYER 1: Entry surface enumeration from HTML
    const htmlByPage: string[] = [];
    if (html) {
      result.jsFiles = extractJsFiles(html, domain);
      result.hiddenPaths = extractHtmlComments(html);
      result.internalLinks = extractInternalLinks(html, domain);
      htmlByPage.push(html);
    }

    // LAYER 1b: Shallow same-origin crawl (homepage links → up to 8 pages).
    // A single homepage only exposes the marketing shell; following a handful
    // of real links surfaces documentation, language variants, portals and the
    // actual login routes.
    const crawlQueue = result.internalLinks
      .filter(p => isUsefulPath(p) && !ASSET_EXT.test(p))
      .slice(0, 8);
    const extraLinks: string[] = [];
    const extraJs: string[] = [];

    for (const pagePath of crawlQueue) {
      if (Date.now() > intelDeadline) break;
      const pageHtml = await fetchText(`${base}${pagePath}`, 8000);
      if (!pageHtml) continue;
      htmlByPage.push(pageHtml);
      result.stats.pagesCrawled++;
      for (const link of extractInternalLinks(pageHtml, domain)) {
        if (isUsefulPath(link) && extraLinks.length < 150) extraLinks.push(link);
      }
      extraLinks.push(...extractHtmlComments(pageHtml));
      extraJs.push(...extractJsFiles(pageHtml, domain));
    }

    result.internalLinks = [...new Set([...result.internalLinks, ...extraLinks])];
    result.jsFiles = [...new Set([...result.jsFiles, ...extraJs])];
    result.hiddenPaths = [...new Set([
      ...result.hiddenPaths,
      ...(htmlByPage.length > 1 ? extractHtmlComments(htmlByPage.join('\n')) : []),
    ])];

    console.log(`[AuthHunt-DeepIntel] robots=${result.robotsPaths.length} sitemap=${result.sitemapPaths.length} pages=${result.stats.pagesCrawled} js=${result.jsFiles.length}`);

    // LAYER 2: JavaScript intelligence mining
    const jsEndpoints: string[] = [];

    for (const jsUrl of result.jsFiles.slice(0, 20)) { // Up to 20 bundles
      if (Date.now() > intelDeadline) break;
      try {
        let currentUrl = jsUrl;
        let controller = new AbortController();
        let timeoutId = setTimeout(() => controller.abort(), 10000);

        const response = await fetch(currentUrl, {
          signal: controller.signal,
          headers: {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
          },
        }).catch(async (e: any) => {
          clearTimeout(timeoutId);
          if (e?.name === 'AbortError' || e?.name === 'TimeoutError') throw e;
          if (currentUrl.startsWith('https://')) {
            currentUrl = currentUrl.replace('https://', 'http://');
            controller = new AbortController();
            timeoutId = setTimeout(() => controller.abort(), 10000);
            return fetch(currentUrl, {
              signal: controller.signal,
              headers: {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
              },
            });
          }
          throw e;
        });

        clearTimeout(timeoutId);

        if (response.ok) {
          const jsContent = await response.text();
          const endpoints = mineJsEndpoints(jsContent);
          jsEndpoints.push(...endpoints);
          result.stats.jsFilesParsed++;
        } else {
          try { await response.text(); } catch { } // FIX STUCK/HANG: Consume body early to drop TCP socket
        }
      } catch {
        console.log(`[AuthHunt-DeepIntel] Failed to fetch JS: ${jsUrl}`);
      }
    }

    // Inline script bodies (RSC/Nuxt/Remix payloads) are application data too.
    // Mining them finds routes that never appear in an external bundle, e.g.
    // endpoints embedded in <script id="__NEXT_DATA__">.
    for (const pageHtml of htmlByPage) {
      jsEndpoints.push(...mineJsEndpoints(extractInlineScripts(pageHtml).join('\n')));
    }

    result.extractedEndpoints = [...new Set(jsEndpoints)];
    result.stats.endpointsExtracted = result.extractedEndpoints.length;
    // Filter for API routes
    result.apiRoutes = result.extractedEndpoints.filter(e =>
      e.includes('/api') || e.includes('/v1') || e.includes('/v2') || e.includes('/graphql')
    );
    result.stats.apiRoutesFound = result.apiRoutes.length;

    // ── Consolidate everything into concrete, deduplicated site paths ──
    // This is the payload the admin scanner and file scanner consume: real
    // paths that came from the site itself (links, sitemap, robots, comments,
    // JS), never invented ones.
    const discovered = new Set<string>();
    const discoverySources: string[][] = [
      result.internalLinks,
      result.robotsPaths,
      result.sitemapPaths,
      result.hiddenPaths,
      result.extractedEndpoints,
      result.apiRoutes,
    ];
    for (const source of discoverySources) {
      for (const raw of source) {
        if (typeof raw !== 'string' || !raw.startsWith('/')) continue;
        const clean = raw.split('#')[0].split('?')[0].trim();
        if (!isUsefulPath(clean)) continue;
        discovered.add(clean);
      }
    }
    result.discoveredPaths = [...discovered].slice(0, 400);

    const adminRe = /(?:^|[\/._-])(admin|administrator|dashboard|manage|manager|panel|console|controlpanel|backend|cms|login|signin|sign-in|auth|sso|account|staff|portal|webadmin|siteadmin|moderator|cp)(?:[\/._-]|$)/i;
    const fileRe = /\.(?:env|sql|db|sqlite3?|bak|old|orig|save|swp|swo|tmp|log|zip|tar|tgz|rar|7z|gz|bz2|pem|key|p12|pfx|kdbx|ovpn|mobileconfig|ini|cfg|conf|yml|yaml|xml|json|lock|tfstate|tfvars|dist|sample|example|backup|copy)$/i;
    result.adminCandidates = result.discoveredPaths.filter(p => adminRe.test(p)).slice(0, 200);
    result.fileCandidates = result.discoveredPaths.filter(p => fileRe.test(p)).slice(0, 200);
    result.stats.discoveredPaths = result.discoveredPaths.length;

    // LAYER 3: Generate backup variants for validated paths
    if (validatedPaths && validatedPaths.length > 0) {
      result.backupVariants = generateBackupVariants(validatedPaths);
    }

    // Generate config file variants
    result.configVariants = generateConfigVariants(domain);
    result.stats.backupVariantsGenerated = result.backupVariants.length + result.configVariants.length;

    // LAYER 4: Recursive directory expansion
    const validatedDirs = (validatedPaths || []).filter((p: string) => !p.includes('.'));
    const recursiveExpansions = generateRecursiveExpansion(validatedDirs);

    console.log(`[AuthHunt-DeepIntel] Complete: ${result.stats.endpointsExtracted} endpoints, ${result.stats.backupVariantsGenerated} variants`);

    return new Response(
      JSON.stringify({
        ...result,
        recursiveExpansions,
        totalIntelPaths: result.extractedEndpoints.length +
          result.hiddenPaths.length +
          result.internalLinks.length +
          result.backupVariants.length +
          result.configVariants.length +
          result.discoveredPaths.length +
          recursiveExpansions.length,
      }),
      { headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    );

  } catch (error) {
    console.error('[AuthHunt-DeepIntel] Error:', error);
    return new Response(
      JSON.stringify({ error: error instanceof Error ? error.message : 'Deep intel failed' }),
      { status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    );
  }
}