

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
  stats: {
    jsFilesParsed: number;
    endpointsExtracted: number;
    backupVariantsGenerated: number;
    apiRoutesFound: number;
  };
}

// Extract all JS file URLs from HTML
function extractJsFiles(html: string, domain: string, forceHttp: boolean = false): string[] {
  const jsFiles: string[] = [];
  const protocol = forceHttp ? 'http://' : 'https://';

  // Match <script src="..."> patterns
  const scriptMatches = html.matchAll(/<script[^>]*src\s*=\s*["']([^"']+)["'][^>]*>/gi);
  for (const match of scriptMatches) {
    let src = match[1];
    if (src.startsWith('//')) {
      src = forceHttp ? 'http:' + src : 'https:' + src;
    } else if (src.startsWith('/')) {
      src = `${protocol}${domain}${src}`;
    } else if (!src.startsWith('http')) {
      src = `${protocol}${domain}/${src}`;
    }
    if (src.includes('.js') && !src.includes('cdn.') && !src.includes('analytics') && !src.includes('gtag')) {
      jsFiles.push(src);
    }
  }

  return [...new Set(jsFiles)];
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
    !e.includes('.js') &&
    !e.includes('.css') &&
    !e.includes('.png') &&
    !e.includes('.jpg') &&
    !e.includes('.svg') &&
    e.length > 1 &&
    e.length < 100
  );
}

// Extract hidden paths from HTML comments
function extractHtmlComments(html: string): string[] {
  const paths: string[] = [];

  // Match HTML comments
  const commentMatches = html.matchAll(/<!--([\s\S]*?)-->/g);
  for (const match of commentMatches) {
    const comment = match[1];
    // Look for paths in comments
    const pathMatches = comment.matchAll(/(?:\/[a-zA-Z0-9_-]+)+/g);
    for (const pathMatch of pathMatches) {
      if (pathMatch[0].length > 2 && pathMatch[0].length < 60) {
        paths.push(pathMatch[0]);
      }
    }
  }

  return [...new Set(paths)];
}

// Extract internal links from HTML
function extractInternalLinks(html: string, domain: string): string[] {
  const links: string[] = [];

  // Match href attributes
  const hrefMatches = html.matchAll(/href\s*=\s*["']([^"']+)["']/gi);
  for (const match of hrefMatches) {
    let href = match[1];
    if (href.startsWith('/') && !href.includes('.css') && !href.includes('.js')) {
      links.push(href.split('?')[0].split('#')[0]);
    } else if (href.includes(domain) && !href.includes('.css') && !href.includes('.js')) {
      try {
        const url = new URL(href);
        links.push(url.pathname);
      } catch { /* ignore */ }
    }
  }

  // Match action attributes
  const actionMatches = html.matchAll(/action\s*=\s*["']([^"']+)["']/gi);
  for (const match of actionMatches) {
    if (match[1].startsWith('/')) {
      links.push(match[1]);
    }
  }

  return [...new Set(links)].filter(l => l.length > 1 && l.length < 100);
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
      stats: {
        jsFilesParsed: 0,
        endpointsExtracted: 0,
        backupVariantsGenerated: 0,
        apiRoutesFound: 0,
      },
    };

    // LAYER 1: Entry surface enumeration from HTML
    if (html) {
      // Extract JS files
      result.jsFiles = extractJsFiles(html, domain);

      // Extract hidden paths from comments
      result.hiddenPaths = extractHtmlComments(html);

      // Extract internal links
      result.internalLinks = extractInternalLinks(html, domain);

      console.log(`[AuthHunt-DeepIntel] Found ${result.jsFiles.length} JS files, ${result.hiddenPaths.length} hidden paths`);
    }

    // LAYER 2: JavaScript intelligence mining
    const jsEndpoints: string[] = [];

    for (const jsUrl of result.jsFiles.slice(0, 10)) { // Limit to first 10 JS files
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

    result.extractedEndpoints = [...new Set(jsEndpoints)];
    result.stats.endpointsExtracted = result.extractedEndpoints.length;

    // Filter for API routes
    result.apiRoutes = result.extractedEndpoints.filter(e =>
      e.includes('/api') || e.includes('/v1') || e.includes('/v2') || e.includes('/graphql')
    );
    result.stats.apiRoutesFound = result.apiRoutes.length;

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