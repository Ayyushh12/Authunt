
import { callAI, extractJSON } from '../ai-provider.js';
import { sanitizePathCandidate } from '../lib/ai-sanitize.js';
import { RECON_SYSTEM_PROMPT, WORDLIST_SCHEMA } from '../lib/ai-schemas.js';
import {
  ADMIN_PATHS,
  EXTRA_SENSITIVE_PATHS,
  techPathsFor,
} from '../lib/recon-data.js';
import {
  CMS_PATHS,
  MANAGEMENT_PATHS,
  SCM_PATHS,
  SECRET_PATHS,
} from '../lib/payload-corpus.js';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
};

// Technology-specific wordlists for adaptive generation
const techWordlists: Record<string, { high: string[]; medium: string[]; low: string[] }> = {
  wordpress: {
    high: [
      '/wp-admin', '/wp-admin/', '/wp-login.php', '/wp-admin/admin.php',
      '/wp-admin/admin-ajax.php', '/wp-content/', '/wp-includes/',
      '/wp-config.php', '/wp-config.php.bak', '/wp-config.php.old',
      '/xmlrpc.php', '/wp-json/', '/wp-json/wp/v2/users',
    ],
    medium: [
      '/wp-admin/install.php', '/wp-admin/setup-config.php', '/wp-admin/upgrade.php',
      '/wp-admin/maint/', '/wp-admin/network/', '/wp-admin/plugins.php',
      '/readme.html', '/license.txt', '/wp-admin/options-general.php',
      '/wp-admin/users.php', '/wp-admin/themes.php',
    ],
    low: [
      '/wp-content/debug.log', '/wp-content/uploads/', '/wp-content/backup/',
      '/wp-content/cache/', '/wp-content/backups/', '/wp-snapshots/',
      '/.wp-config.php.swp', '/wp-config.php~', '/wp-config.bak',
    ],
  },
  magento: {
    high: [
      '/admin', '/admin/', '/index.php/admin', '/admin/index.php',
      '/backend', '/backend/', '/magento_admin', '/store_admin',
      '/adminhtml/', '/admin_xxxxx', '/panel',
    ],
    medium: [
      '/index.php/admin/dashboard', '/admin/cms', '/admin/catalog',
      '/downloader/', '/var/log/', '/var/report/', '/app/etc/local.xml',
      '/app/etc/env.php', '/magento/admin', '/index.php/rss/',
    ],
    low: [
      '/app/etc/local.xml.bak', '/var/export/', '/media/import/',
      '/staging/', '/dev/', '/errors/', '/lib/',
    ],
  },
  laravel: {
    high: [
      '/admin', '/admin/', '/admin/login', '/login', '/dashboard',
      '/nova', '/nova/', '/nova/login', '/telescope', '/telescope/',
      '/horizon', '/horizon/', '/log-viewer', '/filament', '/filament/',
    ],
    medium: [
      '/api/admin', '/api/dashboard', '/_debugbar', '/storage/',
      '/logs/', '/vendor/', '/.env', '/.env.backup', '/.env.local',
      '/config/', '/bootstrap/cache/', '/artisan',
    ],
    low: [
      '/storage/logs/laravel.log', '/storage/framework/sessions/',
      '/.env.example', '/composer.json', '/composer.lock',
      '/phpunit.xml', '/webpack.mix.js',
    ],
  },
  drupal: {
    high: [
      '/admin', '/admin/', '/user/login', '/user', '/user/',
      '/admin/content', '/admin/structure', '/admin/config',
    ],
    medium: [
      '/admin/modules', '/admin/people', '/admin/reports',
      '/sites/default/settings.php', '/sites/default/files/',
      '/update.php', '/install.php', '/CHANGELOG.txt',
    ],
    low: [
      '/sites/default/settings.php.bak', '/sites/all/modules/',
      '/misc/', '/profiles/', '/scripts/',
    ],
  },
  joomla: {
    high: [
      '/administrator', '/administrator/', '/administrator/index.php',
      '/admin', '/admin/', '/index.php/administrator',
    ],
    medium: [
      '/administrator/manifests/', '/libraries/', '/modules/',
      '/configuration.php', '/configuration.php.bak', '/htaccess.txt',
      '/web.config.txt', '/README.txt',
    ],
    low: [
      '/administrator/logs/', '/cache/', '/tmp/',
      '/logs/', '/images/', '/media/',
    ],
  },
  django: {
    high: [
      '/admin', '/admin/', '/admin/login', '/admin/login/',
      '/accounts/login/', '/api/admin/', '/dashboard/',
    ],
    medium: [
      '/static/admin/', '/media/', '/__debug__/',
      '/settings.py', '/urls.py', '/manage.py',
    ],
    low: [
      '/static/', '/staticfiles/', '/media/uploads/',
      '/.env', '/requirements.txt', '/Pipfile',
    ],
  },
  express: {
    high: [
      '/admin', '/admin/', '/dashboard', '/api/admin',
      '/auth/login', '/login', '/api/auth/',
    ],
    medium: [
      '/api/', '/api/v1/', '/api/users', '/api/config',
      '/swagger', '/swagger-ui/', '/api-docs/',
    ],
    low: [
      '/debug/', '/logs/', '/status/', '/health/',
      '/package.json', '/node_modules/', '/.env',
    ],
  },
  php: {
    high: [
      '/admin', '/admin/', '/admin.php', '/login.php', '/administrator/',
      '/phpmyadmin/', '/pma/', '/myadmin/', '/mysql/', '/dbadmin/',
    ],
    medium: [
      '/adminer.php', '/adminer/', '/phpinfo.php', '/info.php',
      '/test.php', '/config.php', '/config/', '/includes/',
      '/inc/', '/class/', '/classes/',
    ],
    low: [
      '/config.php.bak', '/config.old', '/backup/', '/bak/',
      '/old/', '/test/', '/dev/', '/debug/',
    ],
  },
  aspnet: {
    high: [
      '/admin', '/admin/', '/administrator', '/login.aspx',
      '/default.aspx', '/admin.aspx', '/admincp/',
    ],
    medium: [
      '/web.config', '/applicationhost.config', '/elmah.axd',
      '/trace.axd', '/App_Data/', '/bin/',
    ],
    low: [
      '/web.config.bak', '/web.config.old', '/backup/',
      '/logs/', '/temp/', '/scripts/',
    ],
  },
  nginx: {
    high: [
      '/nginx_status', '/status', '/server-status',
    ],
    medium: [
      '/.well-known/', '/healthz', '/ready',
    ],
    low: [
      '/stub_status',
    ],
  },
  apache: {
    high: [
      '/server-status', '/server-info', '/.htaccess',
    ],
    medium: [
      '/.htpasswd', '/cgi-bin/', '/icons/',
    ],
    low: [
      '/manual/', '/doc/',
    ],
  },
  nextjs: {
    high: [
      '/admin', '/api/admin', '/_next/', '/api/auth/signin', '/api/auth/session',
    ],
    medium: [
      '/api/auth/providers', '/api/auth/csrf', '/_next/static/', '/api/graphql', '/dashboard',
    ],
    low: [
      '/.next/BUILD_ID', '/next.config.js', '/.env.local',
    ],
  },
  shopify: {
    high: [
      '/admin', '/admin/login', '/account/login',
    ],
    medium: [
      '/admin/api/', '/cart', '/collections/all', '/products.json',
    ],
    low: [
      '/admin/oauth/authorize', '/.well-known/shopify/monorail',
    ],
  },
  spring: {
    high: [
      '/actuator', '/actuator/health', '/actuator/env', '/swagger-ui.html', '/v3/api-docs',
    ],
    medium: [
      '/actuator/heapdump', '/actuator/mappings', '/actuator/configprops', '/h2-console', '/api-docs', '/v2/api-docs',
    ],
    low: [
      '/actuator/jolokia', '/actuator/gateway/routes', '/actuator/threaddump', '/actuator/loggers',
    ],
  },
  rails: {
    high: [
      '/admin', '/rails/info', '/rails/info/properties', '/sidekiq',
    ],
    medium: [
      '/users/sign_in', '/assets/', '/cable',
    ],
    low: [
      '/rails/info/routes', '/sidekiq/', '/active_storage/',
    ],
  },
  react: {
    high: [
      '/admin', '/dashboard', '/api/admin',
    ],
    medium: [
      '/static/js/main.js.map', '/asset-manifest.json', '/manifest.json',
    ],
    low: [
      '/.env', '/build/asset-manifest.json',
    ],
  },
  angular: {
    high: [
      '/admin', '/dashboard',
    ],
    medium: [
      '/assets/config.json', '/main.js.map', '/runtime.js.map',
    ],
    low: [
      '/assets/environment.json', '/3rdpartylicenses.txt',
    ],
  },
  vue: {
    high: [
      '/admin', '/dashboard',
    ],
    medium: [
      '/js/app.js.map', '/js/chunk-vendors.js.map', '/config.js',
    ],
    low: [
      '/.env', '/static/js/app.js.map',
    ],
  },
  nuxt: {
    high: [
      '/admin', '/api/', '/_nuxt/',
    ],
    medium: [
      '/_nuxt/manifest.json', '/api/auth/', '/dashboard',
    ],
    low: [
      '/.nuxt/', '/static/',
    ],
  },
  gatsby: {
    high: [
      '/admin',
    ],
    medium: [
      '/page-data/app-data.json', '/page-data/index/page-data.json',
    ],
    low: [
      '/.cache/', '/static/',
    ],
  },
  strapi: {
    high: [
      '/admin', '/admin/auth/login', '/api',
    ],
    medium: [
      '/api/users', '/api/upload', '/admin/init',
    ],
    low: [
      '/api/auth/local', '/uploads/',
    ],
  },
  ghost: {
    high: [
      '/ghost', '/ghost/#/signin',
    ],
    medium: [
      '/ghost/api/v3/', '/ghost/api/admin/', '/ghost/api/content/',
    ],
    low: [
      '/ghost/api/v2/', '/members/api/',
    ],
  },
  prestashop: {
    high: [
      '/admin-dev', '/backoffice', '/admin123',
    ],
    medium: [
      '/admin-dev/index.php', '/modules/', '/install/',
    ],
    low: [
      '/config/settings.inc.php', '/app/config/parameters.php',
    ],
  },
  tomcat: {
    high: [
      '/manager/html', '/host-manager/html',
    ],
    medium: [
      '/manager/status', '/WEB-INF/web.xml', '/examples/',
    ],
    low: [
      '/docs/', '/status',
    ],
  },
  iis: {
    high: [
      '/admin/login.aspx', '/Administration',
    ],
    medium: [
      '/web.config.bak', '/Global.asax', '/bin/',
    ],
    low: [
      '/App_Data/', '/trace.axd', '/elmah.axd',
    ],
  },
  vercel: {
    high: [
      '/api/admin',
    ],
    medium: [
      '/.vercel/project.json', '/api/',
    ],
    low: [
      '/_next/',
    ],
  },
  netlify: {
    high: [
      '/api/admin',
    ],
    medium: [
      '/.netlify/functions/', '/api/',
    ],
    low: [
      '/admin',
    ],
  },
};

// Comprehensive static wordlist - Tier 1 (High confidence)
const staticTier1 = [
  '/admin', '/admin/', '/administrator', '/administrator/', '/admin/login',
  '/admin/login.php', '/admin/login.html', '/admin/index.php', '/admin/index.html',
  '/login', '/login.php', '/login.html', '/dashboard', '/dashboard/',
  '/wp-admin', '/wp-admin/', '/wp-login.php', '/admin.php', '/admin.html',
  '/adminpanel', '/adminpanel/', '/panel', '/panel/', '/cpanel', '/cpanel/',
  '/controlpanel', '/controlpanel/', '/phpmyadmin', '/phpmyadmin/',
  '/myadmin', '/myadmin/', '/manager', '/manager/', '/user/login',
  '/auth/login', '/signin', '/sign-in', '/siteadmin', '/webadmin',
  '/cms/admin', '/cms/login', '/portal/admin', '/secure/admin',
];

// Static Tier 2 (Medium confidence)
const staticTier2 = [
  '/backend', '/backend/', '/admin-panel', '/admin_panel', '/adminarea',
  '/admin_area', '/admin-area', '/site-admin', '/site_admin', '/web-admin',
  '/moderator', '/moderator/', '/modcp', '/admincp', '/admin_cp', '/admin-cp',
  '/cms', '/cms/', '/cms/login', '/portal', '/portal/', '/staff', '/staff/',
  '/console', '/console/', '/manage', '/manage/', '/secure', '/secure/',
  '/directadmin', '/directadmin/', '/control', '/control/', '/adm', '/adm/',
  '/administer', '/administer/', '/sysadmin', '/sysadmin/', '/system-admin',
  '/administration', '/administration/', '/bb-admin', '/bb-admin/',
  '/member-admin', '/member_admin', '/fileadmin', '/fileadmin/',
  '/typo3', '/nova', '/telescope', '/horizon', '/log-viewer',
  '/api/admin', '/api/dashboard', '/api/auth', '/api/login',
];

// Static Tier 3 (Lower confidence + Infrastructure/Zero-day discovery)
const staticTier3 = [
  '/internal', '/internal/', '/private', '/private/', '/auth', '/auth/',
  '/root', '/root/', '/maintenance', '/maintenance/', '/config', '/config/',
  '/configuration', '/setup', '/setup/', '/install', '/install/',
  '/tools', '/tools/', '/system', '/system/', '/master', '/master/',
  '/super-admin', '/super_admin', '/superadmin', '/power-user', '/power_user',
  '/account', '/account/', '/accounts', '/user-admin', '/user_admin',
  '/useradmin', '/users', '/users/', '/members', '/members/',
  '/support', '/support/', '/helpdesk', '/database', '/database/',
  '/db', '/db/', '/sql', '/files', '/uploads', '/upload',
  '/ccms/', '/ccms/login.php', '/webmaster/', '/websvn/',
  // Infrastructure discovery (zero-day / misconfiguration)
  '/actuator', '/actuator/env', '/actuator/health', '/actuator/mappings',
  '/actuator/configprops', '/actuator/beans', '/actuator/heapdump',
  '/graphql', '/graphiql', '/playground', '/altair',
  '/swagger-ui.html', '/swagger-ui/', '/swagger.json', '/api-docs',
  '/v2/api-docs', '/v3/api-docs', '/openapi.json', '/redoc',
  '/server-status', '/server-info', '/nginx_status',
  // CI/CD & DevOps exposure
  '/jenkins', '/jenkins/', '/ci', '/ci/', '/bamboo', '/travis',
  '/gitlab', '/gitlab/', '/.gitlab-ci.yml',
  // Container/Orchestration
  '/portainer', '/portainer/', '/kubernetes', '/k8s', '/rancher',
  '/grafana', '/grafana/', '/kibana', '/kibana/', '/prometheus',
  // Database admin tools
  '/phpmyadmin', '/phpmyadmin/', '/pma/', '/adminer.php', '/adminer/',
  '/pgadmin/', '/mongo-express/', '/redis-commander/',
  // Monitoring & Debug
  '/health', '/healthz', '/ready', '/metrics', '/debug', '/debug/',
  '/_debugbar', '/__debug__/', '/_profiler/', '/trace',
  '/elmah.axd', '/trace.axd', '/phpinfo.php', '/info.php',
  // API versioning
  '/api/', '/api/v1/', '/api/v2/', '/api/v3/',
  '/api/v1/admin', '/api/v2/admin', '/api/internal/',
];

// Sensitive files for backup/config discovery - Tier 3
const sensitiveFilePaths = [
  '/.env', '/.env.local', '/.env.production', '/.env.backup',
  '/.git/config', '/.git/HEAD', '/.gitignore',
  '/config.php', '/config.php.bak', '/config.php.old', '/config.php~',
  '/settings.php', '/settings.php.bak', '/wp-config.php', '/wp-config.php.bak',
  '/configuration.php', '/configuration.php.bak',
  '/web.config', '/web.config.bak', '/applicationhost.config',
  '/database.yml', '/database.yml.bak', '/secrets.yml',
  '/composer.json', '/composer.lock', '/package.json', '/package-lock.json',
  '/.htaccess', '/.htpasswd', '/htpasswd.bak',
  '/backup.sql', '/backup.zip', '/backup.tar.gz', '/backup.sql.gz',
  '/dump.sql', '/database.sql', '/db.sql', '/mysql.sql',
  '/debug.log', '/error.log', '/access.log', '/app.log',
  '/.DS_Store', '/Thumbs.db', '/desktop.ini',
  '/.vscode/settings.json', '/.idea/workspace.xml',
  '/phpinfo.php', '/info.php', '/test.php', '/debug.php',
  '/readme.md', '/README.md', '/CHANGELOG.md', '/INSTALL.md',
  '/robots.txt', '/sitemap.xml', '/crossdomain.xml',
];

// Domain-based path generator
function generateDomainSpecificPaths(domain: string): { high: string[]; medium: string[]; low: string[] } {
  const parts = domain.split('.');
  const name = parts[0].replace(/[^a-z0-9]/gi, '');

  const high: string[] = [];
  const medium: string[] = [];
  const low: string[] = [];

  // Generate based on domain name
  if (name && name.length > 2) {
    high.push(`/${name}-admin`, `/${name}_admin`, `/${name}/admin`);
    medium.push(`/${name}-panel`, `/${name}_panel`, `/${name}-login`);
    low.push(
      `/${name}-backend`, `/${name}_dashboard`, `/${name}-control`,
      `/${name}admin`, `/${name}panel`, `/${name}cp`,
      `/${name}_old`, `/${name}_bak`, `/${name}_backup`,
    );

    // Year-based variations (common pattern)
    const currentYear = new Date().getFullYear();
    for (let year = currentYear; year >= currentYear - 3; year--) {
      low.push(`/${name}${year}`, `/${name}_${year}`, `/admin_${year}`);
    }
  }

  return { high, medium, low };
}

// Normalise a path for duplicate comparison without discarding meaningful
// characters. Backup qualifiers (`.bak`, `.old`, `~`, `.swp`, `.save`) and
// version/branch names (`main` vs `master`) must stay distinguishable: dropping
// or collapsing them silently removes real discovery candidates.
function normalizeForDedupe(path: string): string {
  const withoutQuery = path.split('?')[0].trim().toLowerCase();
  return withoutQuery.replace(/\/+/g, '/').replace(/\/+$/, '') || '/';
}

// The trailing filename qualifier (extension or editor/backup suffix).
function pathQualifier(normalized: string): string {
  const base = normalized.split('/').pop() || '';
  const dot = base.lastIndexOf('.');
  const tilde = base.lastIndexOf('~');
  const index = Math.max(dot, tilde);
  return index <= 0 ? '' : base.slice(index);
}

function levenshtein(a: string, b: string): number {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;

  let previous = new Array<number>(b.length + 1);
  let current = new Array<number>(b.length + 1);
  for (let j = 0; j <= b.length; j++) previous[j] = j;

  for (let i = 1; i <= a.length; i++) {
    current[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      current[j] = Math.min(
        previous[j] + 1,
        current[j - 1] + 1,
        previous[j - 1] + cost,
      );
    }
    const swap = previous;
    previous = current;
    current = swap;
  }

  return previous[b.length];
}

// Normalised edit similarity. Two paths whose trailing qualifier differs are
// never considered duplicates, and near-identical paths need a very high score
// (>= 0.95) before one is dropped. Erring on the side of a redundant probe is
// safe; dropping `/wp-config.php.swp` or `/.git/refs/heads/master` is not.
function calculateSimilarity(path1: string, path2: string): number {
  const p1 = normalizeForDedupe(path1);
  const p2 = normalizeForDedupe(path2);

  if (p1 === p2) return 1;
  if (pathQualifier(p1) !== pathQualifier(p2)) return 0;

  const longest = Math.max(p1.length, p2.length, 1);
  const shortest = Math.min(p1.length, p2.length);
  // A length difference alone caps the achievable similarity at 0.95.
  if ((longest - shortest) / longest >= 0.05) return 0;

  return 1 - levenshtein(p1, p2) / longest;
}

// Remove only genuinely redundant paths (case/separator/trailing-slash
// variants). Similarity filtering is deliberately conservative.
function deduplicateWithEntropy(paths: string[], threshold: number = 0.95): string[] {
  const result: string[] = [];

  for (const path of paths) {
    let isDuplicate = false;
    for (const existing of result) {
      if (calculateSimilarity(path, existing) >= threshold) {
        isDuplicate = true;
        break;
      }
    }
    if (!isDuplicate) {
      result.push(path);
    }
  }

  return result;
}

export const handler = async (req: Request): Promise<Response> => {
  if (req.method === 'OPTIONS') {
    return new Response(null, { headers: corsHeaders });
  }

  try {
    const { domain, techFingerprint, apiKeys } = await req.json();

    if (!domain) {
      return new Response(
        JSON.stringify({ error: 'Domain is required' }),
        { status: 400, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
      );
    }

    console.log(`[AuthHunt] Generating unlimited adaptive wordlist for: ${domain}`);

    // PHASE 1: Static baseline paths (always included)
    // The curated recon set (built from SecLists, nuclei-templates and CMS
    // default layouts) is merged in so the scanner always covers the paths that
    // actually answer in the wild, even when the AI provider is unavailable.
    const corpusCms = Object.values(CMS_PATHS).flat();
    const corpusCmsHigh = corpusCms
      .filter(p => p.severity === 'critical' || p.severity === 'high')
      .map(p => p.path);
    const corpusCmsLow = corpusCms
      .filter(p => p.severity === 'medium' || p.severity === 'low')
      .map(p => p.path);
    const corpusManagementHigh = MANAGEMENT_PATHS
      .filter(p => p.severity === 'critical' || p.severity === 'high')
      .map(p => p.path);
    const corpusManagementLow = MANAGEMENT_PATHS
      .filter(p => p.severity === 'medium' || p.severity === 'low')
      .map(p => p.path);

    let tier1Paths = [...staticTier1, ...ADMIN_PATHS.high];
    let tier2Paths = [...staticTier2, ...ADMIN_PATHS.medium, ...corpusCmsHigh, ...corpusManagementHigh];
    let tier3Paths = [...staticTier3, ...ADMIN_PATHS.low, ...corpusCmsLow, ...corpusManagementLow];
    let tier4Paths = [
      ...sensitiveFilePaths,
      ...EXTRA_SENSITIVE_PATHS.map(p => p.path),
      ...SCM_PATHS.map(p => p.path),
      ...SECRET_PATHS.map(p => p.path),
    ];

    // PHASE 2: Technology-driven expansion (MANDATORY)
    const detectedTechs: string[] = [];

    if (techFingerprint) {
      const techKeys = Object.keys(techWordlists);
      // Normalise names so "Next.js" matches "nextjs", "Spring Boot" matches
      // "spring", "Ruby on Rails" matches "rails", "Microsoft IIS" matches
      // "iis", "ASP.NET" matches "aspnet", etc.
      const normalizeTech = (value: string) => value.toLowerCase().replace(/[^a-z0-9]/g, '');
      const techSignals = [
        techFingerprint.cms?.toLowerCase(),
        techFingerprint.backend?.toLowerCase(),
        techFingerprint.framework?.toLowerCase(),
        ...(techFingerprint.technologies || []).map((t: string) => t.toLowerCase()),
      ].filter(Boolean).map((s: string) => normalizeTech(s));

      for (const tech of techKeys) {
        if (techSignals.some((s: string) => s && s.includes(tech))) {
          detectedTechs.push(tech);
          const techPaths = techWordlists[tech];
          tier1Paths.push(...techPaths.high);
          tier2Paths.push(...techPaths.medium);
          tier3Paths.push(...techPaths.low);
        }
      }

      // Long-tail expansion: every detected technology (including the signature
      // layer's stack) gets its curated admin/config/backup path set.
      const stackNames = new Set<string>();
      for (const tech of (techFingerprint.detectedStack || [])) {
        if (tech && typeof tech.name === 'string') stackNames.add(tech.name);
      }
      for (const tech of (techFingerprint.technologies || [])) {
        if (typeof tech === 'string') stackNames.add(tech);
      }
      for (const primary of [techFingerprint.cms, techFingerprint.framework, techFingerprint.server, techFingerprint.backend]) {
        if (typeof primary === 'string' && primary) stackNames.add(primary);
      }

      for (const name of stackNames) {
        const paths = techPathsFor(name);
        if (!paths) continue;
        const norm = normalizeTech(name);
        if (norm && !detectedTechs.includes(norm)) detectedTechs.push(norm);
        tier1Paths.push(...paths.high);
        tier2Paths.push(...paths.medium);
        tier3Paths.push(...paths.low);
      }

      console.log(`[AuthHunt] Tech-based expansion: ${detectedTechs.join(', ') || 'none detected'}`);
    }

    // PHASE 3: Domain-specific generation
    const domainPaths = generateDomainSpecificPaths(domain);
    tier1Paths.push(...domainPaths.high);
    tier2Paths.push(...domainPaths.medium);
    tier4Paths.push(...domainPaths.low);

    // PHASE 4: AI-powered contextual synthesis (UNLIMITED)
    const techContext = detectedTechs.length > 0
      ? `Detected technologies: ${detectedTechs.join(', ')}. Server: ${techFingerprint?.server || 'unknown'}. Backend: ${techFingerprint?.backend || 'unknown'}. CMS: ${techFingerprint?.cms || 'none'}. Framework: ${techFingerprint?.framework || 'none'}. Generate technology-specific admin panel paths, known CVE endpoints, and misconfigurations for these EXACT technologies.`
      : 'No specific technology detected. Generate broad reconnaissance paths covering top 20 CMS/frameworks.';

    const prompt = `You are an elite reconnaissance operator building a discovery wordlist for an authorized test of "${domain}".
Your job is to propose paths that are LIKELY TO EXIST on this exact stack, not to dump a generic directory list.

CONTEXT:
${techContext}

METHOD:
1. Read the technology evidence above. Prefer paths that only make sense for those products.
2. Derive brand/tenant paths from the domain label "${domain.split('.')[0]}" (for example /<label>-admin, /<label>/admin, /<label>-portal, /api/<label>).
3. Think in terms of the 2026 delivery stack: edge/CDN, serverless functions, API gateways, identity providers, feature-flag consoles, observability tools, headless CMS, Kubernetes dashboards, AI/LLM proxies, and SaaS control planes.
4. Favour misconfiguration and information-leak surfaces over generic marketing pages.
5. Do not propose a path that needs a query string, a specific host, or a concrete CVE identifier. A CVE-based path is only useful when the exact affected version is already in evidence.

CATEGORIES TO COVER (aim for breadth, then rank by likelihood):

TIER 1 — HIGH PROBABILITY:
- Standard and product-specific admin/back-office consoles (admin, administrator, backend, control panel, cpanel, webmaster, staff, ops)
- CMS/framework login and setup paths for the detected stack
- Authentication surfaces (login, signin, auth, oauth, oidc, sso, saml, cas, mfa)
- Password reset / account recovery / registration
- Vendor-specific consoles (for example /_strapi/admin, /ghost, /wp-admin, /umbraco, /sitecore/admin, /manager/html) only when the stack suggests them

TIER 2 — MEDIUM PROBABILITY:
- Versioned APIs and schema surfaces (/api/v1, /api/v2, /graphql, /graphiql, /swagger, /swagger-ui, /redoc, /openapi.json, /api-docs)
- Identity and gateway surfaces (/realms, /auth/realms, /.well-known/openid-configuration, /oauth2, /connect)
- Debug/profiler surfaces (debug, _debugbar, profiler, phpinfo, _profiler, __debug__, actuator)
- Environment and preview paths (staging, dev, test, sandbox, canary, uat, qa, preprod, preview)
- CI/CD and source control (jenkins, gitlab, github, bitbucket, bamboo, drone, argo, tekton)
- Observability (metrics, prometheus, grafana, kibana, jaeger, tempo, sentry, health, status, readiness, liveness)
- Edge/serverless metadata and build artifacts (netlify, vercel, cloudflare, amplify, firebase, serverless, .netlify, .vercel)
- AI/LLM surfaces (chat, copilot, assistant, inference, v1/chat/completions, mcp, model, embeddings) when the product plausibly exposes them

TIER 3 — LOW PROBABILITY (DEEP RECON):
- Backup/archive discovery (*.bak, *.old, *.backup, *.orig, *.swp, *.save, ~)
- Hidden/dot paths (.admin, .secret, .internal, .hidden, .config, .well-known)
- Infrastructure endpoints (actuator, jolokia, server-status, server-info, env, heapdump, threaddump)
- Container/orchestration (portainer, rancher, kubernetes, k8s, helm, openshift, argo)
- Database/admin tools (phpmyadmin, adminer, pgadmin, mongo-express, redis-commander, sequelize, prisma-studio)
- Source/version exposure (.git/HEAD, .svn/entries, .hg/dirstate, .bzr, source maps, SBOM, composer.lock, package-lock.json)
- Domain-derived custom paths for "${domain}" and its label

OUTPUT RULES:
- Return relative paths with a leading "/". No scheme, no host, no query string, no fragment, no whitespace, no traversal, no angle brackets.
- Do not repeat the same path across tiers. Order each tier by how likely it is on this stack.
- Keep every entry a plausible HTTP path. Do not include explanations inside the arrays.
- If the stack evidence is weak, say so in "reasoning" and keep the list conservative.

Return ONLY the JSON object required by the schema.`;

    let aiWordlist: { highProbability: string[]; mediumProbability: string[]; lowProbability: string[]; reasoning: string } = {
      highProbability: [],
      mediumProbability: [],
      lowProbability: [],
      reasoning: 'Static wordlist only — AI not available'
    };

    // PHASE 4: AI-powered contextual synthesis via callAI (multi-provider fallback)
    const aiResult = await callAI({
      purpose: 'Wordlist Generation',
      maxTokens: 4096,
      temperature: 0.5,
      apiKeys,
      json: true,
      jsonSchema: WORDLIST_SCHEMA,
      reasoning: 'low',
      overallMs: 30000,
      messages: [
        { role: 'system', content: RECON_SYSTEM_PROMPT },
        { role: 'user', content: prompt }
      ],
    });

    // Sanitise and validate AI output. The model is untrusted: it must never be
    // able to inject absolute URLs, traversal, query strings, or non-strings
    // into the scan list, and a malformed response must not abort the scan.
    const MAX_AI_PATHS_PER_TIER = 400;
    const toPathList = (value: unknown): string[] => {
      if (!Array.isArray(value)) return [];
      const seen = new Set<string>();
      const out: string[] = [];
      for (const item of value) {
        const clean = sanitizePathCandidate(item, 200);
        if (!clean) continue;
        const key = clean.toLowerCase();
        if (seen.has(key)) continue;
        seen.add(key);
        out.push(clean);
        if (out.length >= MAX_AI_PATHS_PER_TIER) break;
      }
      return out;
    };

    if (aiResult.success) {
      try {
        const cleaned = extractJSON(aiResult.content);
        const parsed = cleaned ? JSON.parse(cleaned) : null;
        if (parsed && typeof parsed === 'object') {
          aiWordlist = {
            highProbability: toPathList((parsed as any).highProbability),
            mediumProbability: toPathList((parsed as any).mediumProbability),
            lowProbability: toPathList((parsed as any).lowProbability),
            reasoning: typeof (parsed as any).reasoning === 'string'
              ? (parsed as any).reasoning.slice(0, 1000)
              : '',
          };
          console.log(`[AuthHunt] AI generated via ${aiResult.provider}/${aiResult.model}: high=${aiWordlist.highProbability.length}, med=${aiWordlist.mediumProbability.length}, low=${aiWordlist.lowProbability.length}`);
        }
      } catch (parseError) {
        console.error('[AuthHunt] Failed to parse AI response:', String(aiResult.content).slice(0, 200));
      }
    } else {
      console.log('[AuthHunt] AI unavailable, using static wordlist only');
    }

    // Merge AI paths with static paths (already sanitised above).
    const cleanPath = (p: string) => {
      const cleaned = p.startsWith('/') ? p : `/${p}`;
      return cleaned.replace(/\/+$/, '').replace(/\/+/g, '/');
    };

    tier1Paths.push(...aiWordlist.highProbability.map(cleanPath));
    tier2Paths.push(...aiWordlist.mediumProbability.map(cleanPath));
    tier3Paths.push(...aiWordlist.lowProbability.map(cleanPath));

    // PHASE 5: Deduplicate only exact/near-identical variants. Distinct backup
    // suffixes, branch names and extension variants are preserved.
    tier1Paths = deduplicateWithEntropy([...new Set(tier1Paths)], 0.95);
    tier2Paths = deduplicateWithEntropy([...new Set(tier2Paths)], 0.95);
    tier3Paths = deduplicateWithEntropy([...new Set(tier3Paths)], 0.95);
    tier4Paths = deduplicateWithEntropy([...new Set(tier4Paths)], 0.95);

    // Remove tier 2/3/4 duplicates from tier 1
    const tier1Set = new Set(tier1Paths.map(p => p.toLowerCase()));
    tier2Paths = tier2Paths.filter(p => !tier1Set.has(p.toLowerCase()));

    const tier2Set = new Set(tier2Paths.map(p => p.toLowerCase()));
    tier3Paths = tier3Paths.filter(p => !tier1Set.has(p.toLowerCase()) && !tier2Set.has(p.toLowerCase()));

    const tier3Set = new Set(tier3Paths.map(p => p.toLowerCase()));
    tier4Paths = tier4Paths.filter(p =>
      !tier1Set.has(p.toLowerCase()) &&
      !tier2Set.has(p.toLowerCase()) &&
      !tier3Set.has(p.toLowerCase())
    );

    const totalPaths = tier1Paths.length + tier2Paths.length + tier3Paths.length + tier4Paths.length;

    console.log(`[AuthHunt] Wordlist generated: Tier1=${tier1Paths.length}, Tier2=${tier2Paths.length}, Tier3=${tier3Paths.length}, Tier4=${tier4Paths.length}, Total=${totalPaths}`);

    const aiPathCount = aiWordlist.highProbability.length + aiWordlist.mediumProbability.length + aiWordlist.lowProbability.length;
    const result = {
      highProbability: tier1Paths,
      mediumProbability: tier2Paths,
      lowProbability: tier3Paths,
      experimentalProbability: tier4Paths,
      totalPaths,
      tiers: {
        tier1: tier1Paths.length,
        tier2: tier2Paths.length,
        tier3: tier3Paths.length,
        tier4: tier4Paths.length,
      },
      detectedTechnologies: detectedTechs,
      reasoning: aiWordlist.reasoning || `Adaptive wordlist: ${detectedTechs.length} technologies detected, domain-specific paths generated, entropy-filtered for uniqueness.`,
      generationMethod: aiPathCount > 0 ? 'ai-assisted-adaptive' : 'adaptive-static',
      stopCondition: 'entropy-exhaustion',
      ai: {
        assisted: aiPathCount > 0,
        provider: aiResult.provider,
        model: aiResult.model,
        latencyMs: aiResult.latencyMs,
        cached: !!aiResult.cached,
        suggestedPaths: aiPathCount,
        degraded: aiPathCount === 0,
      },
    };

    return new Response(
      JSON.stringify(result),
      { headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    );

  } catch (error) {
    console.error('[AuthHunt] Error generating wordlist:', error);
    return new Response(
      JSON.stringify({ error: error instanceof Error ? error.message : 'Failed to generate wordlist' }),
      { status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    );
  }
}