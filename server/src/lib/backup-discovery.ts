// Backup / sensitive-file discovery corpus.
//
// This module is the single source of truth for "what file names do real
// servers leak". It is data + pure string generation only — no network access
// — so both the sensitive-file scan and the deep-intel crawler can use it
// without importing each other.
//
// Prior art distilled from:
//   • PayloadsAllTheThings — Insecure Source Code Management / Insecure
//     Management Interface / Directory Traversal
//   • SecLists — Common-DB-Backups.txt, versioning_metafiles.txt,
//     raft-medium-files.txt, quickhits.txt
//   • nuclei-templates — exposed-config / backup / vcs templates
//   • Acunetix / Burp backup-finder behaviour (suffix swaps, extension swaps,
//     editor swap files, directory archives, CMS-specific names)
//
// The scanner still has to prove every hit with content validation; this file
// only decides *where to look*. Accuracy is enforced downstream.

export type BackupCategory =
  | 'backup'
  | 'database'
  | 'credentials'
  | 'config'
  | 'source'
  | 'log'
  | 'leak'
  | 'git';

export type BackupSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface BackupPathDef {
  path: string;
  category: BackupCategory;
  severity: BackupSeverity;
  keywords?: string[];
  minSize?: number;
  /** Lower is prioritised first when the scan budget is tight. */
  priority: number;
}

export interface BackupDiscoveryInput {
  domain?: string;
  /** Paths already discovered by crawling / fingerprinting / wordlists. */
  discoveredPaths?: string[];
  /** Extra literal names (e.g. `wp-config`) to build variants from. */
  extraNames?: string[];
  /** Hard cap on generated entries. Defaults to 900. */
  limit?: number;
}

// ── Admin surfaces ───────────────────────────────────────────────────────
// Admin panels and login screens belong to the admin finder. The sensitive
// scan must not report them as "files", so they are filtered out of every
// generated list and out of the caller's static lists.
const ADMIN_SURFACE_RE = new RegExp(
  '^/(?:' +
    'admin|administrator|adminer|adminer\\.php|phpmyadmin|phpMyAdmin|php-my-admin|pma|myadmin|' +
    'mysqladmin|mysql-admin|adminpanel|admin-panel|admin_panel|administrator-panel|' +
    'wp-admin|wp-login\\.php|wp-login|' +
    'cpanel|controlpanel|control-panel|webadmin|siteadmin|sysadmin|' +
    'manager/html|host-manager/html|jmx-console|web-console|' +
    'login|signin|sign-in|sign_in|auth|sso|portal|dashboard' +
  ')(?:/|$|\\.(?:php|phtml|html?|aspx?|jsp|jspx|do|action)$)',
  'i',
);

/**
 * True when the path is an admin/login/management UI surface rather than a
 * concrete sensitive file. Deliberately narrow: `/adminer.php` and
 * `/administrator/` match, but `/administrator-components.js` does not.
 */
export function isAdminSurface(rawPath: string): boolean {
  const path = normalizePath(rawPath);
  return ADMIN_SURFACE_RE.test(path);
}

// ── Helpers ──────────────────────────────────────────────────────────────

function normalizePath(raw: string): string {
  let path = String(raw || '').trim();
  path = path.split('#')[0].split('?')[0];
  if (!path.startsWith('/')) path = `/${path}`;
  path = path.replace(/\/{2,}/g, '/');
  return path;
}

function safeName(value: string): string {
  return value
    .toLowerCase()
    .replace(/\./g, '_')
    .replace(/[^a-z0-9_-]/g, '')
    .replace(/^_+|_+$/g, '');
}

function splitFilePath(path: string): { dir: string; base: string; ext: string; stem: string } {
  const clean = normalizePath(path);
  const slash = clean.lastIndexOf('/');
  const dir = slash <= 0 ? '/' : clean.slice(0, slash + 1);
  const base = clean.slice(slash + 1);
  const dot = base.lastIndexOf('.');
  const hasExt = dot > 0;
  return {
    dir,
    base,
    ext: hasExt ? base.slice(dot) : '',
    stem: hasExt ? base.slice(0, dot) : base,
  };
}

const TEXT_BACKUP_SUFFIXES = [
  '.bak',
  '.backup',
  '.old',
  '.orig',
  '.original',
  '.save',
  '.saved',
  '.swp',
  '.swo',
  '.tmp',
  '.copy',
  '.bk',
  '.bkp',
  '.disabled',
  '.dist',
  '~',
  '.1',
];

// Suffixes that are appended *before* the extension (file.bak.php).
const EXT_SWAP_SUFFIXES = ['.bak', '.old', '.orig', '.save', '.backup'];

const CODE_OR_CONFIG_EXT =
  /\.(php\d?|phtml|inc|asp|aspx|jsp|jspx|do|action|rb|py|pl|cgi|js|mjs|cjs|ts|jsx|tsx|sh|bash|env|ya?ml|json|xml|conf|config|ini|properties|lock|sql|log|txt|md|html?)$/i;

const SOURCE_MAP_EXT = /\.(?:js|mjs|cjs|css|ts|tsx|jsx)$/i;

const ALREADY_BACKUP_RE =
  /(?:\.(?:bak|backup|old|orig|original|save|saved|swp|swo|tmp|copy|bk|bkp|disabled|dist|zip|tar|tgz|gz|rar|7z|war|sql|sqlite3?|db|dump)|~)$/i;

// Root archive base names that recur across virtually every stack.
const COMMON_ARCHIVE_BASES = [
  'backup',
  'backups',
  'db',
  'database',
  'dump',
  'site',
  'website',
  'www',
  'html',
  'public_html',
  'webroot',
  'src',
  'source',
  'app',
];

// Backup directories worth probing for dumps/archives.
const BACKUP_DIRS = ['/backup/', '/backups/', '/bak/', '/db/', '/dump/', '/dumps/', '/old/', '/sql/'];

// ── Static artifact corpus ───────────────────────────────────────────────
// These are concrete, high-signal paths. Severity reflects the impact of the
// content, not the likelihood of the file existing.

interface StaticArtifact {
  path: string;
  category: BackupCategory;
  severity: BackupSeverity;
  keywords?: string[];
  priority?: number;
}

const STATIC_ARTIFACTS: StaticArtifact[] = [
  // Environment / dotenv backups
  { path: '/.env.bak', category: 'credentials', severity: 'critical', keywords: ['password', 'secret', 'key', 'token', 'database'], priority: 0 },
  { path: '/.env.old', category: 'credentials', severity: 'critical', priority: 0 },
  { path: '/.env.save', category: 'credentials', severity: 'critical', priority: 0 },
  { path: '/.env.swp', category: 'credentials', severity: 'critical', priority: 1 },
  { path: '/.env.swo', category: 'credentials', severity: 'critical', priority: 1 },
  { path: '/.env~', category: 'credentials', severity: 'critical', priority: 0 },
  { path: '/.env.copy', category: 'credentials', severity: 'critical', priority: 1 },
  { path: '/.env.backup', category: 'credentials', severity: 'critical', priority: 0 },
  { path: '/.env.orig', category: 'credentials', severity: 'critical', priority: 1 },
  { path: '/.env.txt', category: 'credentials', severity: 'critical', priority: 1 },
  { path: '/.env.dev', category: 'credentials', severity: 'critical', priority: 1 },
  { path: '/.env.prod', category: 'credentials', severity: 'critical', priority: 1 },
  { path: '/.env.local.bak', category: 'credentials', severity: 'critical', priority: 1 },
  { path: '/.env.production.bak', category: 'credentials', severity: 'critical', priority: 1 },
  { path: '/.env.staging.bak', category: 'credentials', severity: 'critical', priority: 1 },
  { path: '/env.bak', category: 'credentials', severity: 'critical', priority: 2 },
  { path: '/env.txt', category: 'credentials', severity: 'critical', priority: 2 },

  // VCS metadata variants
  { path: '/.git/config', category: 'git', severity: 'critical', keywords: ['[remote', 'url =', 'fetch =', '[core]'], priority: 0 },
  { path: '/.git/HEAD', category: 'git', severity: 'high', keywords: ['ref:', 'refs/heads'], priority: 0 },
  { path: '/.git/index', category: 'git', severity: 'high', priority: 1 },
  { path: '/.git/packed-refs', category: 'git', severity: 'high', priority: 1 },
  { path: '/.git/logs/HEAD', category: 'git', severity: 'high', priority: 1 },
  { path: '/.git/COMMIT_EDITMSG', category: 'git', severity: 'medium', priority: 2 },
  { path: '/.git/description', category: 'git', severity: 'low', priority: 3 },
  { path: '/.git/config.bak', category: 'git', severity: 'critical', priority: 1 },
  { path: '/.git-credentials', category: 'credentials', severity: 'critical', priority: 0 },
  { path: '/.gitconfig', category: 'credentials', severity: 'high', priority: 2 },
  { path: '/.gitmodules', category: 'config', severity: 'medium', priority: 2 },
  { path: '/.gitattributes', category: 'config', severity: 'low', priority: 3 },
  { path: '/.svn/entries', category: 'git', severity: 'critical', priority: 0 },
  { path: '/.svn/wc.db', category: 'git', severity: 'critical', priority: 0 },
  { path: '/.svn/dir-prop-base', category: 'git', severity: 'high', priority: 1 },
  { path: '/.hg/requires', category: 'git', severity: 'medium', priority: 1 },
  { path: '/.hg/hgrc', category: 'git', severity: 'high', priority: 1 },
  { path: '/.hg/store/00manifest.i', category: 'git', severity: 'medium', priority: 2 },
  { path: '/.bzr/README', category: 'git', severity: 'low', priority: 2 },
  { path: '/.bzr/branch/last-revision', category: 'git', severity: 'medium', priority: 2 },
  { path: '/CVS/Entries', category: 'git', severity: 'medium', priority: 2 },
  { path: '/CVS/Root', category: 'git', severity: 'medium', priority: 2 },

  // CI/CD definitions
  { path: '/Jenkinsfile', category: 'config', severity: 'medium', priority: 1 },
  { path: '/Jenkinsfile.bak', category: 'config', severity: 'high', priority: 1 },
  { path: '/.gitlab-ci.yml', category: 'config', severity: 'medium', priority: 1 },
  { path: '/.gitlab-ci.yml.bak', category: 'config', severity: 'high', priority: 1 },
  { path: '/.travis.yml', category: 'config', severity: 'medium', priority: 2 },
  { path: '/azure-pipelines.yml', category: 'config', severity: 'medium', priority: 2 },
  { path: '/bitbucket-pipelines.yml', category: 'config', severity: 'medium', priority: 2 },
  { path: '/cloudbuild.yaml', category: 'config', severity: 'medium', priority: 2 },
  { path: '/appveyor.yml', category: 'config', severity: 'low', priority: 3 },
  { path: '/.circleci/config.yml', category: 'config', severity: 'medium', priority: 2 },
  { path: '/.drone.yml', category: 'config', severity: 'medium', priority: 2 },
  { path: '/buildspec.yml', category: 'config', severity: 'medium', priority: 2 },
  { path: '/.github/workflows/', category: 'config', severity: 'medium', priority: 2 },
  { path: '/.github/dependabot.yml', category: 'config', severity: 'low', priority: 3 },
  { path: '/Makefile', category: 'config', severity: 'low', priority: 3 },
  { path: '/deploy.sh', category: 'source', severity: 'medium', priority: 2 },
  { path: '/deploy.sh.bak', category: 'source', severity: 'high', priority: 1 },

  // Containers / orchestration
  { path: '/Dockerfile', category: 'config', severity: 'low', priority: 2 },
  { path: '/Dockerfile.bak', category: 'config', severity: 'medium', priority: 1 },
  { path: '/docker-compose.yml', category: 'config', severity: 'high', keywords: ['password', 'secret', 'environment:', 'services:'], priority: 0 },
  { path: '/docker-compose.yaml', category: 'config', severity: 'high', keywords: ['password', 'secret', 'environment:', 'services:'], priority: 1 },
  { path: '/docker-compose.override.yml', category: 'config', severity: 'high', priority: 1 },
  { path: '/docker-compose.prod.yml', category: 'config', severity: 'high', priority: 1 },
  { path: '/docker-compose.yml.bak', category: 'config', severity: 'high', priority: 1 },
  { path: '/helm/values.yaml', category: 'config', severity: 'high', priority: 2 },
  { path: '/values.yaml', category: 'config', severity: 'high', priority: 1 },
  { path: '/k8s/deployment.yaml', category: 'config', severity: 'high', priority: 2 },
  { path: '/kubernetes/deployment.yaml', category: 'config', severity: 'high', priority: 2 },
  { path: '/deployment.yaml', category: 'config', severity: 'high', priority: 1 },
  { path: '/Chart.yaml', category: 'config', severity: 'low', priority: 3 },

  // IDE / editor project metadata
  { path: '/.vscode/settings.json', category: 'config', severity: 'medium', priority: 1 },
  { path: '/.vscode/launch.json', category: 'config', severity: 'medium', priority: 2 },
  { path: '/.vscode/tasks.json', category: 'config', severity: 'low', priority: 2 },
  { path: '/.idea/workspace.xml', category: 'config', severity: 'high', priority: 0 },
  { path: '/.idea/dataSources.xml', category: 'credentials', severity: 'critical', priority: 0 },
  { path: '/.idea/dataSources.local.xml', category: 'credentials', severity: 'critical', priority: 0 },
  { path: '/.idea/httpRequests/', category: 'leak', severity: 'medium', priority: 1 },
  { path: '/.idea/modules.xml', category: 'config', severity: 'low', priority: 3 },
  { path: '/.project', category: 'config', severity: 'low', priority: 3 },
  { path: '/.classpath', category: 'config', severity: 'low', priority: 3 },
  { path: '/.settings/org.eclipse.core.resources.prefs', category: 'config', severity: 'low', priority: 3 },
  { path: '/nbproject/project.properties', category: 'config', severity: 'medium', priority: 2 },
  { path: '/nbproject/private/private.properties', category: 'credentials', severity: 'high', priority: 1 },
  { path: '/Thumbs.db', category: 'leak', severity: 'low', priority: 2 },
  { path: '/.DS_Store', category: 'leak', severity: 'low', priority: 2 },
  { path: '/desktop.ini', category: 'leak', severity: 'low', priority: 3 },

  // Framework config + backups
  { path: '/config/database.php', category: 'credentials', severity: 'critical', priority: 0 },
  { path: '/config/database.php.bak', category: 'credentials', severity: 'critical', priority: 0 },
  { path: '/config/database.yml', category: 'credentials', severity: 'critical', priority: 0 },
  { path: '/config/database.yml.bak', category: 'credentials', severity: 'critical', priority: 0 },
  { path: '/config/secrets.yml', category: 'credentials', severity: 'critical', priority: 0 },
  { path: '/config/secrets.yml.bak', category: 'credentials', severity: 'critical', priority: 1 },
  { path: '/config/credentials.yml.enc', category: 'credentials', severity: 'medium', priority: 1 },
  { path: '/config/master.key', category: 'credentials', severity: 'critical', priority: 0 },
  { path: '/config/application.yml', category: 'config', severity: 'high', priority: 1 },
  { path: '/config/settings.yml', category: 'config', severity: 'high', priority: 1 },
  { path: '/database.yml', category: 'credentials', severity: 'critical', priority: 0 },
  { path: '/database.yml.bak', category: 'credentials', severity: 'critical', priority: 1 },
  { path: '/database.json', category: 'credentials', severity: 'high', priority: 1 },
  { path: '/wp-config.php', category: 'credentials', severity: 'critical', keywords: ['DB_PASSWORD', 'DB_USER', 'DB_NAME'], priority: 0 },
  { path: '/wp-config.php.bak', category: 'credentials', severity: 'critical', keywords: ['DB_PASSWORD', 'DB_USER'], priority: 0 },
  { path: '/wp-config.php.old', category: 'credentials', severity: 'critical', priority: 0 },
  { path: '/wp-config.php.save', category: 'credentials', severity: 'critical', priority: 0 },
  { path: '/wp-config.php~', category: 'credentials', severity: 'critical', priority: 1 },
  { path: '/wp-config.php.swp', category: 'credentials', severity: 'critical', priority: 1 },
  { path: '/wp-config.bak.php', category: 'credentials', severity: 'critical', priority: 1 },
  { path: '/wp-config.txt', category: 'credentials', severity: 'critical', priority: 1 },
  { path: '/wp-config.php.disabled', category: 'credentials', severity: 'critical', priority: 1 },
  { path: '/.wp-config.php.swp', category: 'credentials', severity: 'critical', priority: 1 },
  { path: '/configuration.php', category: 'credentials', severity: 'critical', priority: 0 },
  { path: '/configuration.php.bak', category: 'credentials', severity: 'critical', priority: 1 },
  { path: '/settings.py', category: 'config', severity: 'high', keywords: ['SECRET_KEY', 'DATABASES', 'PASSWORD', 'DATABASE'], priority: 0 },
  { path: '/settings.py.bak', category: 'config', severity: 'high', priority: 1 },
  { path: '/local_settings.py', category: 'credentials', severity: 'critical', priority: 1 },
  { path: '/local_settings.py.bak', category: 'credentials', severity: 'critical', priority: 1 },
  { path: '/appsettings.json', category: 'config', severity: 'high', keywords: ['ConnectionStrings', 'Password', 'Secret'], priority: 1 },
  { path: '/appsettings.Development.json', category: 'config', severity: 'high', priority: 1 },
  { path: '/appsettings.json.bak', category: 'config', severity: 'high', priority: 2 },
  { path: '/web.config', category: 'config', severity: 'medium', priority: 1 },
  { path: '/web.config.bak', category: 'config', severity: 'high', priority: 1 },
  { path: '/app.config', category: 'config', severity: 'medium', priority: 2 },
  { path: '/app.config.bak', category: 'config', severity: 'high', priority: 2 },
  { path: '/applicationHost.config', category: 'config', severity: 'high', priority: 1 },
  { path: '/applicationhost.config', category: 'config', severity: 'high', priority: 1 },
  { path: '/global.asax', category: 'source', severity: 'medium', priority: 2 },
  { path: '/global.asax.bak', category: 'source', severity: 'high', priority: 2 },
  { path: '/php.ini', category: 'config', severity: 'medium', priority: 1 },
  { path: '/php.ini.bak', category: 'config', severity: 'high', priority: 1 },
  { path: '/.htaccess', category: 'config', severity: 'low', priority: 2 },
  { path: '/.htaccess.bak', category: 'config', severity: 'medium', priority: 2 },
  { path: '/.htpasswd', category: 'credentials', severity: 'critical', priority: 0 },
  { path: '/.user.ini', category: 'config', severity: 'medium', priority: 2 },
  { path: '/nginx.conf', category: 'config', severity: 'high', priority: 1 },
  { path: '/nginx.conf.bak', category: 'config', severity: 'high', priority: 1 },
  { path: '/httpd.conf', category: 'config', severity: 'high', priority: 1 },
  { path: '/httpd.conf.bak', category: 'config', severity: 'high', priority: 1 },
  { path: '/apache2.conf', category: 'config', severity: 'high', priority: 1 },

  // Logs
  { path: '/debug.log', category: 'log', severity: 'medium', priority: 1 },
  { path: '/error.log', category: 'log', severity: 'medium', priority: 1 },
  { path: '/error_log', category: 'log', severity: 'medium', priority: 1 },
  { path: '/access.log', category: 'log', severity: 'medium', priority: 1 },
  { path: '/access_log', category: 'log', severity: 'medium', priority: 1 },
  { path: '/php_errors.log', category: 'log', severity: 'medium', priority: 1 },
  { path: '/php-error.log', category: 'log', severity: 'medium', priority: 1 },
  { path: '/logs/error.log', category: 'log', severity: 'medium', priority: 1 },
  { path: '/logs/access.log', category: 'log', severity: 'medium', priority: 1 },
  { path: '/log/error.log', category: 'log', severity: 'medium', priority: 2 },
  { path: '/storage/logs/laravel.log', category: 'log', severity: 'high', priority: 0 },
  { path: '/wp-content/debug.log', category: 'log', severity: 'high', priority: 1 },
  { path: '/server.log', category: 'log', severity: 'medium', priority: 2 },
  { path: '/app.log', category: 'log', severity: 'medium', priority: 2 },
  { path: '/application.log', category: 'log', severity: 'medium', priority: 2 },
  { path: '/database.log', category: 'log', severity: 'medium', priority: 3 },
  { path: '/logs/', category: 'log', severity: 'medium', priority: 2 },

  // Source maps
  { path: '/main.js.map', category: 'source', severity: 'high', priority: 1 },
  { path: '/app.js.map', category: 'source', severity: 'high', priority: 1 },
  { path: '/bundle.js.map', category: 'source', severity: 'high', priority: 1 },
  { path: '/index.js.map', category: 'source', severity: 'high', priority: 1 },
  { path: '/static/js/main.js.map', category: 'source', severity: 'high', priority: 1 },
  { path: '/static/js/app.js.map', category: 'source', severity: 'high', priority: 1 },
  { path: '/static/js/bundle.js.map', category: 'source', severity: 'high', priority: 1 },
  { path: '/assets/index.js.map', category: 'source', severity: 'high', priority: 1 },
  { path: '/assets/app.js.map', category: 'source', severity: 'high', priority: 1 },
  { path: '/js/app.js.map', category: 'source', severity: 'high', priority: 2 },
  { path: '/js/main.js.map', category: 'source', severity: 'high', priority: 2 },
  { path: '/dist/app.js.map', category: 'source', severity: 'high', priority: 2 },
  { path: '/dist/main.js.map', category: 'source', severity: 'high', priority: 2 },

  // Cloud / IaC credentials
  { path: '/.aws/credentials', category: 'credentials', severity: 'critical', keywords: ['aws_access_key_id', 'aws_secret_access_key'], priority: 0 },
  { path: '/.aws/config', category: 'config', severity: 'high', priority: 1 },
  { path: '/.azure/azureProfile.json', category: 'credentials', severity: 'high', priority: 1 },
  { path: '/.azure/accessTokens.json', category: 'credentials', severity: 'critical', priority: 0 },
  { path: '/.config/gcloud/credentials.db', category: 'credentials', severity: 'critical', priority: 0 },
  { path: '/.config/gcloud/application_default_credentials.json', category: 'credentials', severity: 'critical', priority: 0 },
  { path: '/.kube/config', category: 'credentials', severity: 'critical', priority: 0 },
  { path: '/.kube/config.bak', category: 'credentials', severity: 'critical', priority: 1 },
  { path: '/terraform.tfstate', category: 'credentials', severity: 'critical', keywords: ['aws_access_key', 'password', 'secret'], priority: 0 },
  { path: '/terraform.tfstate.backup', category: 'credentials', severity: 'critical', priority: 0 },
  { path: '/terraform.tfstate.d/', category: 'credentials', severity: 'critical', priority: 1 },
  { path: '/terraform.tfvars', category: 'credentials', severity: 'high', priority: 1 },
  { path: '/terraform.tfvars.json', category: 'credentials', severity: 'high', priority: 1 },
  { path: '/prod.tfvars', category: 'credentials', severity: 'high', priority: 2 },
  { path: '/secrets.tfvars', category: 'credentials', severity: 'critical', priority: 1 },
  { path: '/pulumi.prod.yaml', category: 'credentials', severity: 'high', priority: 1 },
  { path: '/serverless.yml', category: 'config', severity: 'medium', priority: 2 },
  { path: '/cdk.json', category: 'config', severity: 'low', priority: 3 },
  { path: '/samconfig.toml', category: 'config', severity: 'medium', priority: 2 },
  { path: '/.serverless/', category: 'config', severity: 'medium', priority: 2 },
];

// ── Generator ────────────────────────────────────────────────────────────

/**
 * Build the backup/sensitive candidate list for a target.
 *
 * Ordering rule: static high-signal artifacts first, then variants derived
 * from discovered assets, then broad root archives. The caller still sorts by
 * severity, but `priority` keeps the list useful when the scan budget clips it.
 */
export function generateBackupPaths(input: BackupDiscoveryInput): BackupPathDef[] {
  const limit = Math.max(50, Math.min(input.limit ?? 900, 2000));
  const domain = (input.domain || '').toLowerCase().replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
  const out: BackupPathDef[] = [];
  const seen = new Set<string>();

  const add = (
    rawPath: string,
    category: BackupCategory,
    severity: BackupSeverity,
    priority = 2,
    extra?: { keywords?: string[]; minSize?: number },
  ) => {
    const path = normalizePath(rawPath);
    if (!path || path === '/') return;
    if (seen.has(path)) return;
    if (isAdminSurface(path)) return;
    // Never generate obvious noise like `/.git/.git`.
    if (/\/\.(?:git|svn|hg|bzr)\/\.(?:git|svn|hg|bzr)\//i.test(path)) return;
    seen.add(path);
    out.push({ path, category, severity, priority, ...extra });
  };

  // 1. Curated artifacts.
  for (const artifact of STATIC_ARTIFACTS) {
    add(artifact.path, artifact.category, artifact.severity, artifact.priority ?? 2, {
      keywords: artifact.keywords,
    });
  }

  // 2. Domain-derived names.
  const names = new Set<string>();
  if (domain) {
    const first = domain.split('.')[0];
    if (first && first.length >= 2) names.add(safeName(first));
    names.add(safeName(domain));
  }
  for (const raw of input.extraNames || []) {
    const name = safeName(raw);
    if (name.length >= 2) names.add(name);
  }

  for (const name of names) {
    add(`/${name}.sql`, 'database', 'critical', 0);
    add(`/${name}.sql.gz`, 'database', 'critical', 1);
    add(`/${name}.sql.zip`, 'database', 'critical', 1);
    add(`/${name}_dump.sql`, 'database', 'critical', 1);
    add(`/${name}-dump.sql`, 'database', 'critical', 1);
    add(`/${name}_backup.sql`, 'database', 'critical', 1);
    add(`/${name}-backup.sql`, 'database', 'critical', 1);
    add(`/${name}_db.sql`, 'database', 'critical', 1);
    add(`/${name}.dump`, 'database', 'critical', 2);
    add(`/${name}.sqlite`, 'database', 'critical', 1);
    add(`/${name}.sqlite3`, 'database', 'critical', 1);
    add(`/${name}.db`, 'database', 'critical', 1);
    add(`/${name}.zip`, 'backup', 'high', 1, { minSize: 1000 });
    add(`/${name}.tar.gz`, 'backup', 'high', 1, { minSize: 1000 });
    add(`/${name}.tar`, 'backup', 'high', 1, { minSize: 1000 });
    add(`/${name}.rar`, 'backup', 'high', 2, { minSize: 1000 });
    add(`/${name}.7z`, 'backup', 'high', 2, { minSize: 1000 });
    add(`/${name}.tar.bz2`, 'backup', 'high', 2, { minSize: 1000 });
    add(`/${name}_backup.zip`, 'backup', 'high', 1, { minSize: 1000 });
    add(`/${name}-backup.zip`, 'backup', 'high', 1, { minSize: 1000 });
    add(`/${name}_backup.tar.gz`, 'backup', 'high', 2, { minSize: 1000 });
    add(`/${name}.bak`, 'backup', 'high', 2);
    add(`/${name}.backup`, 'backup', 'high', 2);
  }

  // Common root archive names (site/db/dump/etc).
  for (const base of COMMON_ARCHIVE_BASES) {
    add(`/${base}.sql`, 'database', 'critical', 1);
    add(`/${base}.sql.gz`, 'database', 'critical', 2);
    add(`/${base}.zip`, 'backup', 'high', 2, { minSize: 1000 });
    add(`/${base}.tar.gz`, 'backup', 'high', 2, { minSize: 1000 });
    add(`/${base}.7z`, 'backup', 'high', 3, { minSize: 1000 });
    add(`/${base}.rar`, 'backup', 'high', 3, { minSize: 1000 });
  }

  // Backup directories: dumps and archives.
  for (const dir of BACKUP_DIRS) {
    add(`${dir}${domain ? safeName(domain.split('.')[0]) : 'backup'}.sql`, 'database', 'critical', 1);
    add(`${dir}${domain ? safeName(domain.split('.')[0]) : 'backup'}.zip`, 'backup', 'high', 2, { minSize: 1000 });
    add(`${dir}database.sql`, 'database', 'critical', 2);
    add(`${dir}db.sql`, 'database', 'critical', 2);
    add(`${dir}dump.sql`, 'database', 'critical', 2);
    add(`${dir}backup.sql`, 'database', 'critical', 1);
    add(`${dir}backup.zip`, 'backup', 'high', 2, { minSize: 1000 });
    add(`${dir}site.zip`, 'backup', 'high', 2, { minSize: 1000 });
    add(`${dir}.env`, 'credentials', 'critical', 2);
    add(`${dir}backup.tar.gz`, 'backup', 'high', 2, { minSize: 1000 });
  }

  // 3. Variants derived from discovered paths (the "real" backup finder).
  const discovered = dedupeDiscovered(input.discoveredPaths || []).slice(0, 60);
  for (const candidate of discovered) {
    if (isAdminSurface(candidate)) continue;
    if (ALREADY_BACKUP_RE.test(candidate)) {
      // Still worth trying extension swaps on code files that are not backups.
      continue;
    }

    const { dir, base, ext, stem } = splitFilePath(candidate);
    if (!base) continue;

    if (candidate.endsWith('/')) {
      const dirName = base || splitFilePath(candidate.slice(0, -1)).base;
      const cleanDir = candidate;
      // Whole-directory archives.
      const dirBase = (dirName || 'backup').replace(/\/+$/, '');
      const parent = dir === '/' ? '/' : dir;
      add(`${parent}${dirBase}.zip`, 'backup', 'high', 2, { minSize: 1000 });
      add(`${parent}${dirBase}.tar.gz`, 'backup', 'high', 2, { minSize: 1000 });
      add(`${parent}${dirBase}.rar`, 'backup', 'high', 3, { minSize: 1000 });
      add(`${parent}${dirBase}.7z`, 'backup', 'high', 3, { minSize: 1000 });
      add(`/backup/${dirBase}.zip`, 'backup', 'high', 2, { minSize: 1000 });
      add(`/backups/${dirBase}.zip`, 'backup', 'high', 2, { minSize: 1000 });
      add(`/old/${dirBase}.zip`, 'backup', 'high', 3, { minSize: 1000 });
      // Common files inside a discovered directory.
      add(`${cleanDir}backup.zip`, 'backup', 'high', 3, { minSize: 1000 });
      add(`${cleanDir}backup.sql`, 'database', 'critical', 3);
      add(`${cleanDir}db.sql`, 'database', 'critical', 3);
      add(`${cleanDir}dump.sql`, 'database', 'critical', 3);
      add(`${cleanDir}database.sql`, 'database', 'critical', 3);
      add(`${cleanDir}.env`, 'credentials', 'critical', 3);
      add(`${cleanDir}.env.bak`, 'credentials', 'critical', 3);
      add(`${cleanDir}settings.py`, 'config', 'high', 4);
      add(`${cleanDir}config.php`, 'credentials', 'critical', 4);
      add(`${cleanDir}docker-compose.yml`, 'config', 'high', 4);
      continue;
    }

    // Skip obvious static assets where a text backup is meaningless but a
    // source map is still interesting.
    const isSourceMap = SOURCE_MAP_EXT.test(base);
    if (isSourceMap) {
      add(`${dir}${base}.map`, 'source', 'high', 3);
    }

    // Editor swap files use a dot-prefixed name: `.file.php.swp`.
    if (ext || base.startsWith('.')) {
      add(`${dir}.${base}.swp`, 'backup', 'high', 3);
      add(`${dir}.${base}.swo`, 'backup', 'medium', 4);
    }

    // Suffix appends: file.php.bak / .env.bak / config.json.old
    for (const suffix of TEXT_BACKUP_SUFFIXES) {
      const category = categoryForBackupOf(candidate);
      const severity = severityForBackupOf(candidate);
      add(`${candidate}${suffix}`, category, severity, suffix === '.bak' || suffix === '~' ? 1 : 2);
    }

    // Extension swaps: file.bak.php, file.old.php
    if (ext && CODE_OR_CONFIG_EXT.test(base)) {
      for (const suffix of EXT_SWAP_SUFFIXES) {
        add(`${dir}${stem}${suffix}${ext}`, categoryForBackupOf(candidate), severityForBackupOf(candidate), 2);
      }
      // Plain-text copies of config/code files.
      add(`${dir}${base}.txt`, 'leak', 'medium', 3);
      add(`${dir}${stem}.txt`, 'leak', 'medium', 3);
    }

    // Directory-level archive derived from the file's parent directory.
    const parentBase = dir === '/' ? '' : splitFilePath(dir.slice(0, -1)).base;
    if (parentBase && parentBase !== base) {
      add(`${dir}${parentBase}.zip`, 'backup', 'high', 3, { minSize: 1000 });
      add(`/backup/${parentBase}.zip`, 'backup', 'high', 3, { minSize: 1000 });
    }
  }

  out.sort((a, b) => a.priority - b.priority);
  return out.slice(0, limit);
}

/**
 * String-only convenience wrapper used by the deep-intel crawler.
 */
export function generateBackupVariantsForPaths(
  discoveredPaths: string[],
  domain?: string,
  limit = 400,
): string[] {
  return generateBackupPaths({ domain, discoveredPaths, limit })
    .filter(entry => entry.category === 'backup' || entry.category === 'database' || entry.category === 'credentials')
    .map(entry => entry.path)
    .slice(0, limit);
}

// ── Internal helpers ─────────────────────────────────────────────────────

function dedupeDiscovered(paths: string[]): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const raw of paths) {
    if (typeof raw !== 'string') continue;
    const path = normalizePath(raw);
    if (!path || path === '/' || path.length > 300) continue;
    if (/[<>"'{}|\\^`\s]/.test(path)) continue;
    if (seen.has(path)) continue;
    seen.add(path);
    out.push(path);
  }
  return out;
}

function categoryForBackupOf(sourcePath: string): BackupCategory {
  const lower = sourcePath.toLowerCase();
  if (/\.(?:sql|sqlite3?|db)$/.test(lower) || /(?:dump|database)/.test(lower)) return 'database';
  if (/\.env(?:\.|$)/.test(lower) || /(?:credential|secret|password|htpasswd|id_rsa|\.npmrc|\.pypirc|master\.key|wp-config)/.test(lower)) {
    return 'credentials';
  }
  if (/\.(?:ya?ml|ini|conf|config|toml|properties|xml)$/.test(lower) || /(?:dockerfile|docker-compose|web\.config|appsettings)/.test(lower)) {
    return 'config';
  }
  if (/\.log$/.test(lower)) return 'log';
  if (/\.(?:php\d?|phtml|asp|aspx|jsp|rb|py|pl|cgi|js|mjs|ts|sh|map)$/.test(lower)) return 'source';
  return 'backup';
}

function severityForBackupOf(sourcePath: string): BackupSeverity {
  const lower = sourcePath.toLowerCase();
  if (/\.env(?:\.|$)/.test(lower) || /(?:credential|secret|password|htpasswd|id_rsa|master\.key|wp-config|\.aws\/|\.kube\/)/.test(lower)) {
    return 'critical';
  }
  if (/\.(?:sql|sqlite3?|db)$/.test(lower) || /(?:dump|database)/.test(lower)) return 'critical';
  if (/\.(?:ya?ml|ini|conf|config|toml|properties|xml|json)$/.test(lower) || /(?:dockerfile|docker-compose|web\.config|appsettings)/.test(lower)) {
    return 'high';
  }
  if (/\.log$/.test(lower)) return 'medium';
  return 'high';
}
