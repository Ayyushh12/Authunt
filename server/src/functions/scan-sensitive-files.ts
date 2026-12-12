

import { EXTRA_SENSITIVE_PATHS } from '../lib/recon-data.js';
import { CORPUS_DISCOVERY_PATHS } from '../lib/payload-corpus.js';
import { generateBackupPaths, isAdminSurface } from '../lib/backup-discovery.js';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, content-type',
};

interface SensitiveFileResult {
  url: string;
  path: string;
  statusCode: number;
  contentLength: number;
  mimeType: string;
  category: 'config' | 'backup' | 'git' | 'log' | 'database' | 'credentials' | 'source' | 'cgi' | 'leak';
  severity: 'critical' | 'high' | 'medium' | 'low';
  isValid: boolean;
  validationReason: string;
  validationSteps: string[];
  entropy?: number;
  preview?: string;
  fullContent?: string;
  confidenceScore?: number;
  validationMethod?: string;
  finalUrl?: string;
}

// Entropy calculation for credential detection
function calculateEntropy(str: string): number {
  if (!str || str.length === 0) return 0;

  const freq: Record<string, number> = {};
  for (const char of str) {
    freq[char] = (freq[char] || 0) + 1;
  }

  let entropy = 0;
  const len = str.length;
  for (const count of Object.values(freq)) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }

  return Math.round(entropy * 100) / 100;
}

// Load wordlist from public folder
async function loadWordlist(domain: string, wordlistPath: string): Promise<string[]> {
  try {
    // In edge functions, we'll use a static list since we can't access public folder
    // The frontend will pass additional paths from loaded wordlists
    return [];
  } catch {
    return [];
  }
}

// Core sensitive file definitions with validation rules — DEDUPLICATED + EXPANDED v4.1
const sensitiveFilePaths: Array<{
  path: string;
  category: SensitiveFileResult['category'];
  severity: SensitiveFileResult['severity'];
  expectedMime?: string[];
  minEntropy?: number;
  keywords?: string[];
  minSize?: number;
  maxSize?: number;
}> = [
    // ══════════════════════════════════════════════════════════════
    // ═══ CREDENTIALS & SECRETS — CRITICAL ═══
    // ══════════════════════════════════════════════════════════════
    { path: '/.env', category: 'credentials', severity: 'critical', minEntropy: 3.5, keywords: ['password', 'secret', 'key', 'token', 'database', 'db_'] },
    { path: '/.env.local', category: 'credentials', severity: 'critical', minEntropy: 3.5 },
    { path: '/.env.production', category: 'credentials', severity: 'critical', minEntropy: 3.5 },
    { path: '/.env.backup', category: 'credentials', severity: 'critical', minEntropy: 3.5 },
    { path: '/.env.dev.local', category: 'credentials', severity: 'critical', minEntropy: 3.5 },
    { path: '/.env.development.local', category: 'credentials', severity: 'critical', minEntropy: 3.5 },
    { path: '/.env.prod.local', category: 'credentials', severity: 'critical', minEntropy: 3.5 },
    { path: '/.env.production.local', category: 'credentials', severity: 'critical', minEntropy: 3.5 },
    { path: '/.env.staging', category: 'credentials', severity: 'critical', minEntropy: 3.5 },
    { path: '/.env.test', category: 'credentials', severity: 'critical', minEntropy: 3.5 },
    { path: '/.env.old', category: 'credentials', severity: 'critical', minEntropy: 3.5 },
    { path: '/.env.bak', category: 'credentials', severity: 'critical', minEntropy: 3.5 },
    { path: '/.env.save', category: 'credentials', severity: 'critical', minEntropy: 3.5 },
    { path: '/storage/.env', category: 'credentials', severity: 'critical', minEntropy: 3.5 },
    { path: '/app/.env', category: 'credentials', severity: 'critical', minEntropy: 3.5 },
    { path: '/config/.env', category: 'credentials', severity: 'critical', minEntropy: 3.5 },
    { path: '/.htpasswd', category: 'credentials', severity: 'critical', minEntropy: 4.0 },
    { path: '/.aws/credentials', category: 'credentials', severity: 'critical', keywords: ['aws_access_key_id', 'aws_secret_access_key'] },
    { path: '/aws.yml', category: 'credentials', severity: 'critical' },
    { path: '/.npmrc', category: 'credentials', severity: 'high', keywords: ['//registry', '_authToken'] },
    { path: '/.dockercfg', category: 'credentials', severity: 'high' },
    { path: '/.docker/config.json', category: 'credentials', severity: 'critical', keywords: ['auth', 'registry'] },
    { path: '/sftp-config.json', category: 'credentials', severity: 'high', keywords: ['host', 'password', 'username', 'privateKey'] },
    { path: '/.pgpass', category: 'credentials', severity: 'critical', minEntropy: 3.0 },
    { path: '/.netrc', category: 'credentials', severity: 'critical', keywords: ['machine', 'login', 'password'] },
    { path: '/.pypirc', category: 'credentials', severity: 'high', keywords: ['username', 'password'] },
    { path: '/secrets.json', category: 'credentials', severity: 'critical', keywords: ['key', 'secret', 'password'] },
    { path: '/credentials.json', category: 'credentials', severity: 'critical' },
    { path: '/.aws/config', category: 'config', severity: 'high' },

    // JWT / Auth secrets
    { path: '/jwt.key', category: 'credentials', severity: 'critical', minEntropy: 4.5 },
    { path: '/jwt-secret', category: 'credentials', severity: 'critical' },
    { path: '/private.key', category: 'credentials', severity: 'critical' },
    { path: '/private.pem', category: 'credentials', severity: 'critical' },
    { path: '/public.key', category: 'config', severity: 'medium' },
    { path: '/id_rsa', category: 'credentials', severity: 'critical', keywords: ['RSA PRIVATE KEY', 'OPENSSH'] },
    { path: '/.ssh/id_rsa', category: 'credentials', severity: 'critical' },
    { path: '/.ssh/authorized_keys', category: 'credentials', severity: 'high' },
    { path: '/.ssh/id_ed25519', category: 'credentials', severity: 'critical' },

    // Google / Firebase / Cloud credentials
    { path: '/google-services.json', category: 'credentials', severity: 'critical' },
    { path: '/service-account.json', category: 'credentials', severity: 'critical', keywords: ['private_key', 'client_email'] },
    { path: '/gcloud-service-key.json', category: 'credentials', severity: 'critical' },
    { path: '/firebase.json', category: 'config', severity: 'high', keywords: ['apiKey', 'authDomain', 'projectId'] },
    { path: '/firebaserc', category: 'config', severity: 'medium' },
    { path: '/__/firebase/init.json', category: 'config', severity: 'high' },

    // ══════════════════════════════════════════════════════════════
    // ═══ GIT / VCS EXPOSURE ═══
    // ══════════════════════════════════════════════════════════════
    { path: '/.git/config', category: 'git', severity: 'critical', keywords: ['[remote', 'url =', 'fetch =', '[core]'] },
    { path: '/.git/HEAD', category: 'git', severity: 'high', keywords: ['ref:', 'refs/heads'] },
    { path: '/.git/logs/HEAD', category: 'git', severity: 'high' },
    { path: '/.git/index', category: 'git', severity: 'high' },
    { path: '/.git/packed-refs', category: 'git', severity: 'high' },
    { path: '/.git/refs/heads/main', category: 'git', severity: 'high' },
    { path: '/.git/refs/heads/master', category: 'git', severity: 'high' },
    { path: '/.git/COMMIT_EDITMSG', category: 'git', severity: 'medium' },
    { path: '/.gitignore', category: 'git', severity: 'low' },
    { path: '/.svn/entries', category: 'git', severity: 'high' },
    { path: '/.svn/wc.db', category: 'git', severity: 'critical' },
    { path: '/.hg/hgrc', category: 'git', severity: 'critical' },
    { path: '/.bzr/README', category: 'git', severity: 'medium' },

    // ══════════════════════════════════════════════════════════════
    // ═══ DATABASE FILES — CRITICAL ═══
    // ══════════════════════════════════════════════════════════════
    { path: '/db.sql', category: 'database', severity: 'critical', keywords: ['INSERT INTO', 'CREATE TABLE', 'DROP TABLE', 'mysqldump'] },
    { path: '/database.sql', category: 'database', severity: 'critical' },
    { path: '/backup.sql', category: 'database', severity: 'critical' },
    { path: '/dump.sql', category: 'database', severity: 'critical' },
    { path: '/db_backup.sql', category: 'database', severity: 'critical' },
    { path: '/mysql.sql', category: 'database', severity: 'critical' },
    { path: '/data.sql', category: 'database', severity: 'critical' },
    { path: '/site.sql', category: 'database', severity: 'critical' },
    { path: '/users.sql', category: 'database', severity: 'critical' },
    { path: '/export.sql', category: 'database', severity: 'critical' },
    { path: '/production.sql', category: 'database', severity: 'critical' },
    { path: '/schema.sql', category: 'database', severity: 'high' },
    { path: '/database.sqlite', category: 'database', severity: 'critical', expectedMime: ['application/octet-stream', 'application/x-sqlite3'] },
    { path: '/data.db', category: 'database', severity: 'critical' },
    { path: '/app.db', category: 'database', severity: 'critical' },
    { path: '/users.db', category: 'database', severity: 'critical' },
    { path: '/redis.conf', category: 'database', severity: 'critical', keywords: ['bind', 'requirepass', 'port'] },
    { path: '/mongod.conf', category: 'database', severity: 'critical' },
    { path: '/pg_hba.conf', category: 'database', severity: 'critical' },
    { path: '/my.cnf', category: 'database', severity: 'critical', keywords: ['password', 'user', 'socket'] },

    // ══════════════════════════════════════════════════════════════
    // ═══ BACKUP FILES ═══
    // ══════════════════════════════════════════════════════════════
    { path: '/wp-config.php.bak', category: 'backup', severity: 'critical', keywords: ['DB_PASSWORD', 'DB_USER', 'define'] },
    { path: '/wp-config.php.old', category: 'backup', severity: 'critical' },
    { path: '/wp-config.php~', category: 'backup', severity: 'critical' },
    { path: '/.wp-config.php.swp', category: 'backup', severity: 'critical' },
    { path: '/configuration.php.bak', category: 'backup', severity: 'critical' },
    { path: '/configuration.php~', category: 'backup', severity: 'critical' },
    { path: '/config.php.bak', category: 'backup', severity: 'critical' },
    { path: '/config.inc.php.bak', category: 'backup', severity: 'critical' },
    { path: '/web.config.bak', category: 'backup', severity: 'critical' },
    { path: '/settings.py.bak', category: 'backup', severity: 'critical' },
    { path: '/.htaccess.bak', category: 'backup', severity: 'high' },
    { path: '/config.yml.bak', category: 'backup', severity: 'high' },
    { path: '/database.yml.bak', category: 'backup', severity: 'critical' },

    // Archive backups
    { path: '/backup.zip', category: 'backup', severity: 'high', expectedMime: ['application/zip', 'application/x-zip-compressed', 'application/octet-stream'], minSize: 1000 },
    { path: '/backup.tar.gz', category: 'backup', severity: 'high', minSize: 1000 },
    { path: '/www.zip', category: 'backup', severity: 'high', minSize: 1000 },
    { path: '/site.zip', category: 'backup', severity: 'high', minSize: 1000 },
    { path: '/public_html.zip', category: 'backup', severity: 'high', minSize: 1000 },
    { path: '/htdocs.zip', category: 'backup', severity: 'high', minSize: 1000 },
    { path: '/www-data.zip', category: 'backup', severity: 'high', minSize: 1000 },
    { path: '/site-backup.zip', category: 'backup', severity: 'high', minSize: 1000 },
    { path: '/full-backup.zip', category: 'backup', severity: 'high', minSize: 1000 },
    { path: '/db-backup.zip', category: 'backup', severity: 'critical', minSize: 1000 },
    { path: '/backup.rar', category: 'backup', severity: 'high', minSize: 1000 },
    { path: '/backup.7z', category: 'backup', severity: 'high', minSize: 1000 },
    { path: '/files.zip', category: 'backup', severity: 'high', minSize: 1000 },
    { path: '/archive.zip', category: 'backup', severity: 'high', minSize: 1000 },
    { path: '/old/', category: 'backup', severity: 'medium' },
    { path: '/bak/', category: 'backup', severity: 'medium' },

    // ══════════════════════════════════════════════════════════════
    // ═══ LOG FILES ═══
    // ══════════════════════════════════════════════════════════════
    { path: '/error.log', category: 'log', severity: 'medium', keywords: ['error', 'warning', 'fatal', 'exception'] },
    { path: '/debug.log', category: 'log', severity: 'medium' },
    { path: '/access.log', category: 'log', severity: 'medium' },
    { path: '/app.log', category: 'log', severity: 'medium' },
    { path: '/laravel.log', category: 'log', severity: 'medium' },
    { path: '/storage/logs/laravel.log', category: 'log', severity: 'medium' },
    { path: '/wp-content/debug.log', category: 'log', severity: 'medium' },
    { path: '/logs/error.log', category: 'log', severity: 'medium' },
    { path: '/npm-debug.log', category: 'log', severity: 'low' },
    { path: '/yarn-error.log', category: 'log', severity: 'low' },

    // ══════════════════════════════════════════════════════════════
    // ═══ SOURCE CODE / ADMIN TOOLS ═══
    // ══════════════════════════════════════════════════════════════
    { path: '/phpinfo.php', category: 'source', severity: 'high', keywords: ['PHP Version', 'Configuration', 'php_info'] },
    { path: '/info.php', category: 'source', severity: 'high' },
    { path: '/test.php', category: 'source', severity: 'low' },
    { path: '/debug.php', category: 'source', severity: 'medium' },
    // Admin panels / database GUIs (/admin/, /phpmyadmin/, /pma/, /adminer/)
    // are handled by the admin finder, not the sensitive-file scan.

    // Source maps (full source code exposure)
    { path: '/main.js.map', category: 'source', severity: 'high' },
    { path: '/app.js.map', category: 'source', severity: 'high' },
    { path: '/bundle.js.map', category: 'source', severity: 'high' },
    { path: '/static/js/main.js.map', category: 'source', severity: 'high' },

    // ══════════════════════════════════════════════════════════════
    // ═══ SPRING BOOT ACTUATOR (CVE-2025-22235) ═══
    // ══════════════════════════════════════════════════════════════
    { path: '/actuator', category: 'leak', severity: 'critical', keywords: ['_links', 'self', 'href'] },
    { path: '/actuator/env', category: 'credentials', severity: 'critical', keywords: ['spring', 'datasource', 'password'] },
    { path: '/actuator/configprops', category: 'credentials', severity: 'critical' },
    { path: '/actuator/heapdump', category: 'leak', severity: 'critical' },
    { path: '/actuator/mappings', category: 'leak', severity: 'high' },
    { path: '/actuator/beans', category: 'leak', severity: 'high' },
    { path: '/actuator/health', category: 'leak', severity: 'medium' },
    { path: '/actuator/info', category: 'leak', severity: 'medium' },
    { path: '/actuator/loggers', category: 'leak', severity: 'high' },
    { path: '/actuator/threaddump', category: 'leak', severity: 'high' },
    { path: '/actuator/metrics', category: 'leak', severity: 'medium' },
    // Zero-day: CVE-2025-22235 gateway/jolokia endpoints
    { path: '/actuator/gateway/routes', category: 'leak', severity: 'critical', keywords: ['route_id', 'predicates'] },
    { path: '/actuator/jolokia', category: 'leak', severity: 'critical' },
    { path: '/actuator/caches', category: 'leak', severity: 'high' },
    { path: '/actuator/scheduledtasks', category: 'leak', severity: 'high' },
    { path: '/actuator/httptrace', category: 'leak', severity: 'critical', keywords: ['request', 'response', 'headers'] },
    { path: '/actuator/flyway', category: 'leak', severity: 'high' },
    { path: '/actuator/liquibase', category: 'leak', severity: 'high' },
    { path: '/env', category: 'credentials', severity: 'high', keywords: ['spring', 'database', 'password'] },
    { path: '/manage/health', category: 'leak', severity: 'medium' },

    // ══════════════════════════════════════════════════════════════
    // ═══ GRAPHQL / API INTROSPECTION ═══
    // ══════════════════════════════════════════════════════════════
    { path: '/graphql', category: 'leak', severity: 'high', keywords: ['__schema', 'query', 'mutation'] },
    { path: '/graphiql', category: 'leak', severity: 'high' },
    { path: '/altair', category: 'leak', severity: 'medium' },
    { path: '/playground', category: 'leak', severity: 'medium' },
    { path: '/api/graphql', category: 'leak', severity: 'high' },
    { path: '/v1/graphql', category: 'leak', severity: 'high' },

    // API documentation exposure
    { path: '/swagger.json', category: 'leak', severity: 'high', keywords: ['swagger', 'paths', 'definitions'] },
    { path: '/swagger.yaml', category: 'config', severity: 'high' },
    { path: '/openapi.json', category: 'leak', severity: 'high' },
    { path: '/swagger-ui.html', category: 'leak', severity: 'high' },
    { path: '/swagger-ui/', category: 'leak', severity: 'high' },
    { path: '/api-docs', category: 'leak', severity: 'high' },
    { path: '/api/swagger.json', category: 'leak', severity: 'high' },
    { path: '/v2/api-docs', category: 'leak', severity: 'high' },
    { path: '/v3/api-docs', category: 'leak', severity: 'high' },
    { path: '/redoc', category: 'leak', severity: 'medium' },
    { path: '/.well-known/openid-configuration', category: 'config', severity: 'medium' },

    // ══════════════════════════════════════════════════════════════
    // ═══ LARAVEL / PHP FRAMEWORK (CVE-2024-29291, CVE-2024-52301) ═══
    // ══════════════════════════════════════════════════════════════
    { path: '/_ignition/health-check', category: 'leak', severity: 'critical', keywords: ['can_execute'] },
    { path: '/_ignition/execute-solution', category: 'leak', severity: 'critical' },
    { path: '/telescope', category: 'leak', severity: 'critical' },
    { path: '/telescope/requests', category: 'leak', severity: 'critical' },
    { path: '/horizon', category: 'leak', severity: 'high' },
    { path: '/horizon/api/stats', category: 'leak', severity: 'high' },
    { path: '/nova-api/', category: 'leak', severity: 'high' },
    { path: '/storage/framework/sessions/', category: 'leak', severity: 'critical' },
    { path: '/storage/framework/cache/', category: 'leak', severity: 'high' },
    { path: '/storage/app/', category: 'leak', severity: 'high' },

    // ══════════════════════════════════════════════════════════════
    // ═══ NEXT.JS / VERCEL / REACT ═══
    // ══════════════════════════════════════════════════════════════
    { path: '/_next/data/', category: 'leak', severity: 'medium' },
    { path: '/api/auth/session', category: 'leak', severity: 'high', keywords: ['user', 'email', 'expires'] },
    { path: '/api/auth/providers', category: 'leak', severity: 'medium' },
    { path: '/.vercel/project.json', category: 'config', severity: 'high', keywords: ['projectId', 'orgId'] },
    { path: '/.next/BUILD_ID', category: 'leak', severity: 'low' },
    { path: '/_next/static/chunks/', category: 'source', severity: 'medium' },
    { path: '/build/asset-manifest.json', category: 'config', severity: 'low' },
    { path: '/asset-manifest.json', category: 'config', severity: 'low' },

    // ══════════════════════════════════════════════════════════════
    // ═══ STRAPI / HEADLESS CMS ═══
    // ══════════════════════════════════════════════════════════════
    { path: '/_strapi/', category: 'leak', severity: 'high' },
    { path: '/content-manager/', category: 'leak', severity: 'high' },
    { path: '/api/users', category: 'leak', severity: 'critical', keywords: ['username', 'email'] },

    // ══════════════════════════════════════════════════════════════
    // ═══ SUPABASE / FIREBASE ═══
    // ══════════════════════════════════════════════════════════════
    { path: '/.supabase/config.toml', category: 'credentials', severity: 'critical' },
    { path: '/rest/v1/', category: 'leak', severity: 'high' },

    // ══════════════════════════════════════════════════════════════
    // ═══ TERRAFORM / IaC ═══
    // ══════════════════════════════════════════════════════════════
    { path: '/terraform.tfstate', category: 'credentials', severity: 'critical', keywords: ['aws_access_key', 'password', 'secret'] },
    { path: '/terraform.tfstate.backup', category: 'credentials', severity: 'critical' },
    { path: '/.terraform/', category: 'config', severity: 'high' },
    { path: '/pulumi.yaml', category: 'config', severity: 'high' },
    { path: '/ansible.cfg', category: 'config', severity: 'high' },
    { path: '/vault.yaml', category: 'credentials', severity: 'critical' },

    // ══════════════════════════════════════════════════════════════
    // ═══ CLOUD METADATA (SSRF) ═══
    // ══════════════════════════════════════════════════════════════
    { path: '/latest/meta-data/', category: 'credentials', severity: 'critical' },
    { path: '/latest/meta-data/iam/security-credentials/', category: 'credentials', severity: 'critical' },
    { path: '/computeMetadata/v1/', category: 'credentials', severity: 'critical' },

    // ══════════════════════════════════════════════════════════════
    // ═══ MONITORING / DEBUG ENDPOINTS ═══
    // ══════════════════════════════════════════════════════════════
    { path: '/metrics', category: 'leak', severity: 'high', keywords: ['process_', 'http_', 'go_'] },
    { path: '/prometheus', category: 'leak', severity: 'high' },
    { path: '/debug/pprof/', category: 'leak', severity: 'critical' },
    { path: '/debug/vars', category: 'leak', severity: 'high' },
    { path: '/_debug/vars', category: 'leak', severity: 'high' },
    { path: '/debug/default/view', category: 'leak', severity: 'high' },
    { path: '/_debugbar', category: 'leak', severity: 'high' },
    { path: '/__debug__/', category: 'leak', severity: 'high' },
    { path: '/_profiler/', category: 'leak', severity: 'high' },
    { path: '/errors/', category: 'log', severity: 'medium' },
    { path: '/elmah.axd', category: 'log', severity: 'high' },
    { path: '/trace.axd', category: 'log', severity: 'high' },

    // ══════════════════════════════════════════════════════════════
    // ═══ SERVER CONFIG ═══
    // ══════════════════════════════════════════════════════════════
    { path: '/server-status', category: 'leak', severity: 'high', keywords: ['Apache Server Status', 'Server Version'] },
    { path: '/server-info', category: 'leak', severity: 'high' },
    { path: '/nginx_status', category: 'leak', severity: 'medium' },
    { path: '/nginx.conf', category: 'config', severity: 'high', keywords: ['server', 'location', 'proxy_pass'] },
    { path: '/httpd.conf', category: 'config', severity: 'high' },
    { path: '/apache2.conf', category: 'config', severity: 'high' },
    { path: '/conf/server.xml', category: 'config', severity: 'high' },
    { path: '/manager/html', category: 'source', severity: 'high' },
    { path: '/WEB-INF/web.xml', category: 'config', severity: 'critical' },
    { path: '/META-INF/MANIFEST.MF', category: 'config', severity: 'medium' },
    { path: '/_cat/health', category: 'config', severity: 'high' },
    { path: '/_cat/indices', category: 'config', severity: 'high' },
    { path: '/_cluster/health', category: 'config', severity: 'high' },

    // ══════════════════════════════════════════════════════════════
    // ═══ CI/CD PIPELINE FILES ═══
    // ══════════════════════════════════════════════════════════════
    { path: '/.gitlab-ci.yml', category: 'config', severity: 'high', keywords: ['stage', 'script', 'deploy'] },
    { path: '/Jenkinsfile', category: 'config', severity: 'high', keywords: ['pipeline', 'agent', 'stage'] },
    { path: '/.circleci/config.yml', category: 'config', severity: 'high' },
    { path: '/.github/workflows/', category: 'config', severity: 'medium' },
    { path: '/.travis.yml', category: 'config', severity: 'medium' },
    { path: '/bitbucket-pipelines.yml', category: 'config', severity: 'medium' },
    { path: '/Procfile', category: 'config', severity: 'low' },

    // ══════════════════════════════════════════════════════════════
    // ═══ KUBERNETES / CONTAINER ═══
    // ══════════════════════════════════════════════════════════════
    { path: '/kubernetes.yml', category: 'config', severity: 'high' },
    { path: '/k8s/', category: 'config', severity: 'high' },
    { path: '/helm/values.yaml', category: 'config', severity: 'high' },
    { path: '/docker-compose.yml', category: 'config', severity: 'medium' },
    { path: '/docker-compose.override.yml', category: 'config', severity: 'medium' },
    { path: '/docker-compose.prod.yml', category: 'config', severity: 'high' },
    { path: '/Dockerfile', category: 'config', severity: 'low' },
    { path: '/api/v1/namespaces', category: 'leak', severity: 'critical', keywords: ['items', 'metadata'] },

    // ══════════════════════════════════════════════════════════════
    // ═══ CMS-SPECIFIC ═══
    // ══════════════════════════════════════════════════════════════
    { path: '/wp-content/uploads/', category: 'leak', severity: 'medium' },
    { path: '/wp-content/plugins/', category: 'leak', severity: 'low' },
    { path: '/wp-snapshots/', category: 'backup', severity: 'high' },
    { path: '/wp-admin/install.php', category: 'source', severity: 'high' },
    { path: '/wp-admin/setup-config.php', category: 'source', severity: 'critical' },
    { path: '/sites/default/files/.htaccess', category: 'config', severity: 'medium' },
    { path: '/app/etc/local.xml', category: 'config', severity: 'critical', keywords: ['password', 'host', 'dbname'] },
    { path: '/app/etc/env.php', category: 'config', severity: 'critical' },

    // ══════════════════════════════════════════════════════════════
    // ═══ IDE / EDITOR FILES ═══
    // ══════════════════════════════════════════════════════════════
    { path: '/.idea/workspace.xml', category: 'config', severity: 'low' },
    { path: '/.vscode/settings.json', category: 'config', severity: 'low' },
    { path: '/.vscode/launch.json', category: 'config', severity: 'medium' },

    // ══════════════════════════════════════════════════════════════
    // ═══ PACKAGE MANAGERS ═══
    // ══════════════════════════════════════════════════════════════
    { path: '/package.json', category: 'config', severity: 'low', keywords: ['dependencies', 'scripts'] },
    { path: '/package-lock.json', category: 'config', severity: 'low' },
    { path: '/yarn.lock', category: 'config', severity: 'low' },
    { path: '/composer.json', category: 'config', severity: 'low' },
    { path: '/requirements.txt', category: 'config', severity: 'low' },
    { path: '/Gemfile', category: 'config', severity: 'low' },
    { path: '/go.mod', category: 'config', severity: 'low' },

    // ══════════════════════════════════════════════════════════════
    // ═══ CGI / LEGACY ═══
    // ══════════════════════════════════════════════════════════════
    { path: '/cgi-bin/', category: 'cgi', severity: 'medium' },
    { path: '/cgi-bin/test-cgi', category: 'cgi', severity: 'medium' },
    { path: '/cgi-bin/printenv', category: 'cgi', severity: 'high' },
    { path: '/cgi-bin/php', category: 'cgi', severity: 'high' },
    { path: '/_vti_bin/', category: 'cgi', severity: 'medium' },
    { path: '/_vti_pvt/', category: 'cgi', severity: 'medium' },

    // ══════════════════════════════════════════════════════════════
    // ═══ COMMON LEAKS ═══
    // ══════════════════════════════════════════════════════════════
    { path: '/.DS_Store', category: 'leak', severity: 'low' },
    { path: '/Thumbs.db', category: 'leak', severity: 'low' },
    { path: '/crossdomain.xml', category: 'config', severity: 'low' },
    { path: '/clientaccesspolicy.xml', category: 'config', severity: 'low' },
    { path: '/sitemap.xml', category: 'config', severity: 'low' },
    { path: '/robots.txt', category: 'config', severity: 'low' },

    // ══════════════════════════════════════════════════════════════
    // ═══ PYTHON / DJANGO / FLASK ═══
    // ══════════════════════════════════════════════════════════════
    { path: '/settings.py', category: 'config', severity: 'critical', keywords: ['SECRET_KEY', 'DATABASES', 'PASSWORD'] },
    { path: '/local_settings.py', category: 'credentials', severity: 'critical' },
    { path: '/config.py', category: 'config', severity: 'high' },
    { path: '/__pycache__/', category: 'source', severity: 'medium' },
    { path: '/manage.py', category: 'source', severity: 'medium' },
    { path: '/instance/config.py', category: 'credentials', severity: 'critical' },

    // ══════════════════════════════════════════════════════════════
    // ═══ MODERN / HIGH-VALUE EXPOSURES (2025-2026) ═══
    // ══════════════════════════════════════════════════════════════
    { path: '/.bash_history', category: 'credentials', severity: 'critical' },
    { path: '/.zsh_history', category: 'credentials', severity: 'critical' },
    { path: '/.bash_profile', category: 'config', severity: 'medium' },
    { path: '/.bashrc', category: 'config', severity: 'medium' },
    { path: '/wp-config.php', category: 'config', severity: 'critical', keywords: ['DB_NAME', 'DB_PASSWORD', 'table_prefix'] },
    { path: '/php.ini', category: 'config', severity: 'high', keywords: ['display_errors', 'extension=', 'memory_limit'] },
    { path: '/.kube/config', category: 'credentials', severity: 'critical' },
    { path: '/kubeconfig', category: 'credentials', severity: 'critical' },
    { path: '/.vscode/sftp.json', category: 'credentials', severity: 'critical' },
    { path: '/.ftpconfig', category: 'credentials', severity: 'critical' },
    { path: '/.remote-sync.json', category: 'credentials', severity: 'critical' },
    { path: '/.claude.json', category: 'credentials', severity: 'high' },
    { path: '/.claude/settings.json', category: 'credentials', severity: 'high' },
    { path: '/.env.vault', category: 'credentials', severity: 'critical', minEntropy: 3.5 },
    { path: '/composer.lock', category: 'config', severity: 'low', keywords: ['packages', 'name', 'version'] },
  ];

// Simple hash for baseline comparison
function quickHash(s: string): string {
  let hash = 0;
  const str = s.replace(/[0-9a-zA-Z]{32,}/g, ''); // Strip tokens
  for (let i = 0; i < Math.min(str.length, 3000); i++) {
    const chr = str.charCodeAt(i);
    hash = ((hash << 5) - hash) + chr;
    hash |= 0;
  }
  return hash.toString(36);
}

interface BaselineInfo {
  bodyHash: string;
  contentLength: number;
  title: string;
  statusCode: number;
  // v5 fields
  finalStatusCode?: number;
  isSoft404?: boolean;
  isCatchAllRedirect?: boolean;
  catchAllAuthRedirect?: boolean;
  redirectLocation?: string | null;
  body?: string;
}

// ── Binary / archive helpers ──
function hasBinaryBytes(bytes: Uint8Array): boolean {
  const limit = Math.min(bytes.length, 4096);
  for (let i = 0; i < limit; i++) {
    if (bytes[i] === 0) return true;
  }
  return false;
}

function asciiAt(bytes: Uint8Array, offset: number, length: number): string {
  let out = '';
  for (let i = offset; i < Math.min(bytes.length, offset + length); i++) {
    out += String.fromCharCode(bytes[i]);
  }
  return out;
}

function detectArchiveMagic(bytes: Uint8Array): string | null {
  if (bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b &&
    (bytes[2] === 0x03 || bytes[2] === 0x05 || bytes[2] === 0x07)) return 'zip';
  if (bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b) return 'gzip';
  if (bytes.length >= 4 && asciiAt(bytes, 0, 4) === 'Rar!') return 'rar';
  if (bytes.length >= 6 && bytes[0] === 0x37 && bytes[1] === 0x7a && bytes[2] === 0xbc && bytes[3] === 0xaf && bytes[4] === 0x27 && bytes[5] === 0x1c) return '7z';
  if (bytes.length >= 16 && asciiAt(bytes, 0, 15) === 'SQLite format 3') return 'sqlite';
  if (bytes.length >= 4 && asciiAt(bytes, 0, 4) === 'DIRC') return 'git-index';
  // macOS .DS_Store: 00 00 00 01 "Bud1"
  if (bytes.length >= 8 && bytes[0] === 0x00 && bytes[1] === 0x00 && bytes[2] === 0x00 && bytes[3] === 0x01 && asciiAt(bytes, 4, 4) === 'Bud1') return 'ds-store';
  // OLE compound file (Thumbs.db, legacy Office)
  if (bytes.length >= 8 && bytes[0] === 0xd0 && bytes[1] === 0xcf && bytes[2] === 0x11 && bytes[3] === 0xe0 &&
    bytes[4] === 0xa1 && bytes[5] === 0xb1 && bytes[6] === 0x1a && bytes[7] === 0xe1) return 'ole';
  return null;
}

function looksLikeHtml(body: string): boolean {
  const head = body.slice(0, 3000).toLowerCase();
  return head.includes('<!doctype html') || head.includes('<html') || head.includes('<head>');
}

// A generic "not found" / error page served with 200. Not a real file.
function isGenericErrorPage(body: string): boolean {
  const lower = body.toLowerCase();
  if (lower.length > 4000) return false; // real content can mention these words
  const strong = [
    'page not found', 'the page you requested could not be found',
    'does not exist', 'no such file', 'cannot be found',
    'access denied', 'you are not authorized', 'request blocked',
    'checking your browser', 'attention required',
    'this page could not be found',
  ];
  return strong.some(token => lower.includes(token));
}

function isAuthLocation(location: string): boolean {
  return /(?:^|[\/._?-])(login|log-in|signin|sign-in|signon|auth|sso|saml|oauth|session)(?:[\/._?=-]|$)/i.test(location);
}

function isHomeLocation(location: string): boolean {
  try {
    const parsed = new URL(location, 'https://placeholder.local');
    const clean = parsed.pathname.replace(/\/+$/, '');
    return clean === '' || clean === '/index' || clean === '/home' || clean === '/index.html' || clean === '/index.php';
  } catch {
    return false;
  }
}

const SCAN_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

function hostKey(hostname: string): string {
  return hostname.toLowerCase().replace(/^www\./i, '');
}

/**
 * Return the origin of a redirect target when it stays on the scanned site
 * (www-insensitive), otherwise null. Off-site hops (SSO, CDNs) are never
 * followed: a redirect to a third party is not proof about the target itself.
 */
function sameSiteOrigin(candidate: string, domain: string): string | null {
  try {
    const url = new URL(candidate);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    const base = new URL(`https://${domain}`);
    if (hostKey(url.hostname) !== hostKey(base.hostname)) return null;
    return url.origin;
  } catch {
    return null;
  }
}

/**
 * Resolve the site's canonical origin before scanning.
 *
 * Almost every production site canonicalises `example.com` → `https://www.example.com`
 * (or http → https). If the file scan keeps requesting the non-canonical host
 * with `redirect: 'manual'`, every probe returns a 301 and is (correctly but
 * uselessly) discarded — the scan then reports zero files on a target that is
 * actually reachable. Following the same-site redirect once and scanning the
 * canonical origin is what makes the file scan work against real sites.
 */
async function discoverCanonicalOrigin(domain: string): Promise<string> {
  for (const scheme of ['https', 'http'] as const) {
    let current = `${scheme}://${domain}/authunt-origin-${Date.now()}-${Math.random().toString(36).slice(2)}`;
    let origin = `${scheme}://${domain}`;

    try {
      for (let hop = 0; hop < 4; hop++) {
        const response = await fetch(current, {
          method: 'GET',
          redirect: 'manual',
          signal: AbortSignal.timeout(6000),
          headers: { 'User-Agent': SCAN_UA, 'Cache-Control': 'no-cache' },
        });
        const location = response.headers.get('location');
        try { await response.text(); } catch { /* consume */ }

        if (response.status >= 300 && response.status < 400 && location) {
          let absolute: string;
          try {
            absolute = new URL(location, current).toString();
          } catch {
            return origin;
          }
          const nextOrigin = sameSiteOrigin(absolute, domain);
          // Off-site canonicalisation (IdP/CDN) — keep probing the target.
          if (!nextOrigin) return origin;
          current = absolute;
          origin = nextOrigin;
          continue;
        }

        return origin;
      }

      return origin;
    } catch {
      // Connection failed on this scheme (e.g. https-only host while trying
      // http, or vice versa) — try the other one.
      continue;
    }
  }

  // No scheme answered; keep the historical default. The per-request fallback
  // still retries the other scheme before giving up.
  return `https://${domain}`;
}

/** Normalise a user/crawler supplied path or URL into a same-origin path. */
function normalizeCandidatePath(raw: unknown): string | null {
  let value = typeof raw === 'string' ? raw.trim() : '';
  if (!value) return null;

  value = value.split('#')[0].split('?')[0];
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) {
    try {
      value = new URL(value).pathname;
    } catch {
      return null;
    }
  } else {
    // Wordlists also contain scheme-less host-prefixed paths
    // (`example.com/.env`, `www.example.com:8443/app/.env`). Drop the host so
    // the path is probed on the target instead of becoming `/example.com/.env`.
    const hostPrefixed = /^(?:[a-z0-9-]+\.)+[a-z0-9-]+(?::\d+)?(\/.*)$/i.exec(value);
    if (hostPrefixed) value = hostPrefixed[1];
  }

  if (!value.startsWith('/')) value = `/${value}`;
  value = value.replace(/\/{2,}/g, '/');
  if (value.length > 400) return null;
  if (/[<>"'{}|\\^`\s]/.test(value)) return null;
  return value;
}

/** Category + severity for an arbitrary path supplied by a user or crawler. */
function classifyCandidate(rawPath: string): {
  category: SensitiveFileResult['category'];
  severity: SensitiveFileResult['severity'];
} {
  const category = inferSensitiveCategory(rawPath);
  const severity: SensitiveFileResult['severity'] =
    category === 'database' || category === 'credentials' ? 'critical'
      : category === 'git' || category === 'config' || category === 'backup' || category === 'source' ? 'high'
        : 'medium';
  return { category, severity };
}

interface ContentVerdict {
  valid: boolean;
  score: number;
  reason: string;
  steps: string[];
  method: string;
}

/** Mutable per-batch signals used to adapt concurrency to a real target. */
interface ScanSignals {
  throttled: number;
  /** Called once per probed path, as soon as its verdict is known. */
  onProbe?: (probe: ProbeObservation) => void;
}

/**
 * Per-path outcome. This is deliberately separate from a finding: the terminal
 * shows every request the scanner made (including misses and rejections) so a
 * user can see what actually happened, while only `found` entries become
 * validated sensitive-file results.
 */
export interface ProbeObservation {
  path: string;
  status: number;
  contentType: string;
  bytes: number;
  verdict: 'found' | 'missing' | 'blocked' | 'redirect' | 'rejected' | 'throttled' | 'error';
  reason?: string;
  category?: SensitiveFileResult['category'];
  severity?: SensitiveFileResult['severity'];
  confidence?: number;
}

export interface SensitivePayloadVerdict extends ContentVerdict {
  category: SensitiveFileResult['category'];
  entropy: number;
  archive: string | null;
}

// Shared by the advanced "Modular Scan Loader" module so both engines apply
// exactly the same content-proof rules instead of drifting apart.
function inferSensitiveCategory(path: string): SensitiveFileResult['category'] {
  const p = path.toLowerCase();
  if (/(^|\/)\.(git|svn|hg|bzr)\//.test(p) || /(^|\/)cvs\//.test(p)) return 'git';
  if (/\.(sql|sqlite3?|db|mdb|bson|rdb)$/.test(p) || /(dump|mysqldump|pg_dump)/.test(p)) return 'database';
  if (/\.(bak|backup|old|orig|save|swp|zip|tar|tgz|gz|rar|7z|war)$/.test(p) || p.endsWith('~')) return 'backup';
  if (/(^|\/)logs?\//.test(p) || /\.log$/.test(p) || /\/(access|error|debug)\.log/.test(p)) return 'log';
  if (/\.env(\.|$)/.test(p) || /(credential|secret|password|htpasswd|id_rsa|\.npmrc|\.pypirc|\.aws\/|\.kube\/config)/.test(p)) return 'credentials';
  if (/\.(ya?ml|ini|conf|config|toml|properties|xml)$/.test(p) || /(^|\/)(dockerfile|docker-compose|web\.config|appsettings)/.test(p)) return 'config';
  if (/(^|\/)cgi(-bin)?\//.test(p)) return 'cgi';
  if (/\.(php|phtml|asp|aspx|jsp|map|js)$/.test(p) || /(phpinfo|server-status|server-info)/.test(p)) return 'source';
  return 'leak';
}

/**
 * Validate an arbitrary path response with the sensitive-file content rules.
 * Returns the full audit trail, so callers can show why a 200 was accepted or
 * rejected instead of treating every 200 as an exposure.
 */
export function validateSensitivePayload(
  path: string,
  body: string,
  bytes: Uint8Array,
  contentType: string,
  entropy?: number,
): SensitivePayloadVerdict {
  const category = inferSensitiveCategory(path);
  const archive = detectArchiveMagic(bytes);
  const actualEntropy = typeof entropy === 'number' ? entropy : calculateEntropy(body.slice(0, 2000));
  const verdict = validateContent(
    { path, category, severity: 'high' } as typeof sensitiveFilePaths[0],
    body,
    bytes,
    archive,
    contentType,
    actualEntropy,
  );
  return { ...verdict, category, entropy: actualEntropy, archive };
}

// Category-specific content validation. This is the core of false-positive
// reduction: a URL that merely returns 200 is not a finding unless the body
// actually looks like the file it claims to be.
function validateContent(
  fileInfo: typeof sensitiveFilePaths[0],
  body: string,
  bytes: Uint8Array,
  archive: string | null,
  contentType: string,
  entropy: number
): ContentVerdict {
  const steps: string[] = [];
  const lower = body.toLowerCase();
  const pathLower = fileInfo.path.toLowerCase();
  const html = looksLikeHtml(body);
  const category = fileInfo.category;

  let score = 0;
  let reason = '';
  let method = 'none';
  let signatureHit = false;

  const hit = (points: number, label: string, m: string) => {
    score += points;
    signatureHit = true;
    if (!reason) reason = label;
    if (!method || method === 'none') method = m;
    steps.push(`✓ ${label}`);
  };

  // Directory listings are genuine information disclosure: they expose file
  // names (and often backups/dumps) even though the body is HTML. Only accept
  // them for paths that are explicitly directories.
  const isDirectoryListing =
    /<title[^>]*>\s*index of\s*\/?/i.test(body) ||
    /<h1[^>]*>\s*index of\s*\/?/i.test(body) ||
    /directory listing for/i.test(body);
  if (isDirectoryListing && fileInfo.path.endsWith('/')) {
    return {
      valid: true,
      score: 70,
      reason: 'Directory listing exposed (file names readable)',
      steps: [...steps, '✓ "Index of /" directory listing detected'],
      method: 'directory-listing',
    };
  }

  // Hard reject: HTML pages for file types that must never be HTML.
  const htmlAllowed = /(phpinfo|server-status|server-info|actuator|graphiql|graphql|swagger|api-docs|redoc|elmah|trace\.axd|_debugbar|_profiler|debug\/pprof|phpmyadmin|\/pma\/|adminer|manager\/html|_cat\/|_cluster\/)/i.test(fileInfo.path);
  if (html && !htmlAllowed) {
    return {
      valid: false, score: 0,
      reason: 'HTML document returned for a non-HTML file (custom/soft-404 page)',
      steps: [...steps, '✗ Rejected: HTML response'], method: 'html-reject',
    };
  }

  if (isGenericErrorPage(body)) {
    return {
      valid: false, score: 0,
      reason: 'Generic error/404 page served with a success status',
      steps: [...steps, '✗ Rejected: generic error page'], method: 'error-page-reject',
    };
  }

  // ── Archive / binary payloads ──
  if (archive) {
    if (category === 'database' && archive === 'sqlite') {
      hit(60, 'SQLite database magic bytes verified', 'magic-bytes');
    } else if (archive === 'ds-store') {
      hit(55, '.DS_Store binary magic verified', 'magic-bytes');
    } else if (archive === 'ole') {
      hit(50, 'OLE/Thumbs.db binary structure verified', 'magic-bytes');
    } else if (category === 'backup' || category === 'database') {
      hit(60, `Valid ${archive.toUpperCase()} archive header`, 'magic-bytes');
    } else {
      hit(45, `${archive.toUpperCase()} binary content detected`, 'magic-bytes');
    }
  }

  // ── Git ──
  if (category === 'git') {
    if (pathLower.endsWith('.git/config') && /\[(core|remote)\b/i.test(body)) {
      hit(60, 'Git config structure ([core]/[remote])', 'git-structure');
    } else if (pathLower.endsWith('.git/head') && (/^ref:\s+refs\//im.test(body) || /^[0-9a-f]{40}$/im.test(body))) {
      hit(60, 'Git HEAD reference verified', 'git-structure');
    } else if (pathLower.includes('.git/logs') || pathLower.includes('.git/refs')) {
      if (/[0-9a-f]{40}/i.test(body)) hit(55, 'Git ref/hash structure verified', 'git-structure');
    } else if (archive === 'git-index') {
      hit(60, 'Git index (DIRC) binary verified', 'magic-bytes');
    } else if (/\[(core|remote)\b/i.test(body) || /gitdir:\s*\//i.test(body)) {
      hit(50, 'Git metadata structure detected', 'git-structure');
    }
  }

  // ── Databases ──
  if (category === 'database') {
    if (/\b(create\s+table|insert\s+into|drop\s+table|alter\s+table)\b/i.test(body)) {
      hit(60, 'SQL statements present', 'sql-structure');
    } else if (/(mysqldump|pg_dump|-- MySQL dump|-- PostgreSQL database dump|COPY\s+\w+\s+FROM\s+stdin)/i.test(body)) {
      hit(60, 'Database dump header present', 'sql-structure');
    } else if (category === 'database' && /(requirepass|bind|port)\s+/i.test(body) && pathLower.includes('.conf')) {
      hit(50, 'Database service configuration verified', 'config-tokens');
    } else if (pathLower.includes('my.cnf') && /\[(mysqld|client)\]/i.test(body)) {
      hit(50, 'MySQL option file verified', 'config-tokens');
    }
  }

  // ── Credentials / secrets ──
  if (category === 'credentials') {
    if (/-----BEGIN (?:RSA |OPENSSH |EC |DSA |PGP )?PRIVATE KEY-----/.test(body)) {
      hit(70, 'Private key block verified', 'key-block');
    } else if (/aws_access_key_id\s*=\s*\S+/i.test(body) && /aws_secret_access_key\s*=\s*\S+/i.test(body)) {
      hit(70, 'AWS credential pair verified', 'aws-creds');
    } else if (pathLower.endsWith('.htpasswd') && /^[^:\r\n]+:\$[a-z0-9]{2}\$/im.test(body)) {
      hit(65, 'htpasswd hash entry verified', 'htpasswd');
    } else if (/"private_key"\s*:\s*"-----BEGIN/.test(body)) {
      hit(70, 'Service-account private key verified', 'service-account');
    } else if (pathLower.includes('history') && (() => {
      const commandLines = body.split(/\r?\n/).filter(l => /^\s*(?:sudo\s+)?(?:ls|cd|cat|ssh|scp|rsync|git|npm|yarn|pnpm|docker|kubectl|helm|mysql|psql|redis-cli|curl|wget|nano|vim|vi|export|chmod|chown|systemctl|service|apt|apt-get|yum|dnf|brew|python|pip|node|php|composer)\b/.test(l));
      return commandLines.length >= 3;
    })()) {
      hit(60, 'Shell command history verified', 'shell-history');
    } else if (/apiVersion:\s*v1/.test(body) && /clusters:/.test(body) && /(users:|token:|client-certificate-data:|client-key-data:)/.test(body)) {
      hit(65, 'Kubernetes kubeconfig verified', 'kubeconfig');
    } else if (/"host"\s*:/.test(body) && /("password"|"privateKeyPath"|"privateKey"|"username")/.test(body) && /\.(json)$/.test(pathLower)) {
      hit(60, 'SFTP/editor config credentials verified', 'sftp-config');
    } else if (/DOTENV_PUBLIC_KEY|DOTENV_VAULT_/.test(body)) {
      hit(65, 'Encrypted dotenv vault verified', 'env-vault');
    } else if (/^\s*[{[]/.test(body) && (() => {
      try {
        const flat = JSON.stringify(JSON.parse(body)).toLowerCase();
        return /(api[_-]?key|secret|token|password|private[_-]?key|access[_-]?key|client[_-]?secret)/.test(flat);
      } catch { return false; }
    })()) {
      hit(60, 'JSON document containing secret fields', 'json-secrets');
    } else {
      const assignments = body.match(/(?:^|\n)\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.-]{1,64}\s*[:=]\s*\S+/g) || [];
      const keywordMatches = (fileInfo.keywords || []).filter(kw => lower.includes(kw.toLowerCase()));
      if (assignments.length >= 2) {
        hit(45, `${assignments.length} KEY=VALUE assignments detected`, 'assignments');
      }
      if (keywordMatches.length >= 2) {
        hit(20, `Keywords: ${keywordMatches.slice(0, 4).join(', ')}`, 'keywords');
      } else if (keywordMatches.length === 1) {
        hit(10, `Keyword: ${keywordMatches[0]}`, 'keywords');
      }
      if (fileInfo.minEntropy && entropy >= fileInfo.minEntropy) {
        hit(15, `Entropy ${entropy} ≥ ${fileInfo.minEntropy}`, 'entropy');
      }
      if (score === 0 && !html && entropy >= 3.8 && body.length > 40) {
        hit(30, 'High-entropy text body', 'entropy');
      }
    }
  }

  // ── Configuration files ──
  if (category === 'config') {
    const configTokens = [
      '[core]', '[remote', '<configuration', '<system.web', 'server {', 'server_name', 'proxy_pass',
      'location /', 'apiVersion:', 'kind:', 'services:', 'pipeline {', 'agent any', 'stages:',
      '"dependencies"', '"scripts"', 'FROM ', 'SECRET_KEY', 'DATABASES', 'listen ', 'root ',
      'image:', 'environment:', 'volumes:', 'script:', 'db_name', 'db_password', 'table_prefix',
      '[php]', 'display_errors', 'extension=', 'memory_limit',
    ];
    const matched = configTokens.filter(t => lower.includes(t.toLowerCase()));
    if (matched.length >= 2) {
      hit(55, `Config tokens: ${matched.slice(0, 4).join(', ')}`, 'config-tokens');
    } else if (matched.length === 1) {
      hit(40, `Config token: ${matched[0]}`, 'config-tokens');
    }
    if (/"apiKey"\s*:|"authDomain"\s*:|"projectId"\s*:/.test(body)) {
      hit(25, 'Firebase configuration keys', 'firebase');
    }
  }

  // ── Backups (text-based .bak/.old/~) ──
  if (category === 'backup' && !archive) {
    if (/define\s*\(\s*['"]DB_(PASSWORD|USER|NAME)['"]/i.test(body)) {
      hit(65, 'WordPress config backup verified (DB_PASSWORD)', 'wp-config');
    } else if (/<\?php/i.test(body) && /(password|db_|mysql_connect|mysqli_connect)/i.test(lower)) {
      hit(55, 'PHP source/config backup verified', 'php-source');
    } else if (/\[(core|remote)\b/i.test(body)) {
      hit(50, 'Git config backup verified', 'git-structure');
    } else if (/(server\s*\{|listen\s+\d+|proxy_pass)/i.test(body)) {
      hit(50, 'Server configuration backup verified', 'config-tokens');
    } else if (fileInfo.keywords && fileInfo.keywords.some(kw => lower.includes(kw.toLowerCase()))) {
      hit(40, 'Expected backup keyword present', 'keywords');
    }
  }

  // ── Logs ──
  if (category === 'log') {
    const lines = body.split(/\r?\n/).filter(l => l.trim().length > 0);
    const hasTimestamps = /\[\d{2}[-/]\w{3}[-/]\d{4}[ :]\d{2}:\d{2}:\d{2}|\[\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(body);
    const hasLevels = /\b(ERROR|WARN(?:ING)?|INFO|DEBUG|FATAL|TRACE|CRITICAL)\b/.test(body);
    if (lines.length >= 3 && hasTimestamps) {
      hit(60, `Log excerpt: ${lines.length} lines with timestamps`, 'log-format');
    } else if (lines.length >= 2 && hasLevels) {
      hit(45, 'Log levels detected', 'log-format');
    } else if (lines.length >= 8) {
      hit(30, `${lines.length} structured lines`, 'line-count');
    }
  }

  // ── Source code / tools ──
  if (category === 'source') {
    if (/<title>\s*phpinfo\(\)/i.test(body) || /PHP Version\s*=>/i.test(body) || /PHP Version\s*<\/|PHP Version\s+\d/i.test(body)) {
      hit(70, 'phpinfo() output verified', 'phpinfo');
    } else if (/"version"\s*:\s*3\s*,/.test(body) && /"sources"\s*:/.test(body)) {
      hit(60, 'JavaScript source map verified', 'sourcemap');
    } else if (/(bin\/|cgi-bin\/).*(printenv|php)/i.test(pathLower) && /(SERVER_SOFTWARE|GATEWAY_INTERFACE|CONTENT_TYPE=)/.test(body)) {
      hit(60, 'CGI environment output verified', 'cgi-env');
    } else if (/phpMyAdmin/i.test(body) && /(pma_username|login|username)/i.test(lower)) {
      hit(55, 'phpMyAdmin login page verified', 'cms-tool');
    } else if (/<title>\s*Adminer/i.test(body) || /adminer\.(css|js)/i.test(body)) {
      hit(55, 'Adminer login page verified', 'cms-tool');
    } else if (/(tomcat|manager app)/i.test(body) && /manager\/html/i.test(pathLower)) {
      hit(55, 'Tomcat Manager verified', 'cms-tool');
    } else if (/(function\s+\w+\s*\(|=>|require\(|export\s+(default|const|function))/.test(body) && body.length > 100) {
      hit(45, 'Source code structure detected', 'code-structure');
    }
  }

  // ── Leaks / APIs / actuator ──
  if (category === 'leak' || htmlAllowed) {
    const trimmed = body.trim();
    let parsedJson: any = null;
    if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
      try { parsedJson = JSON.parse(trimmed); } catch { /* not json */ }
    }

    if (/Apache Server Status/i.test(body)) {
      hit(70, 'Apache server-status output verified', 'server-status');
    } else if (/"swagger"\s*:\s*"?\d|"openapi"\s*:\s*"?\d|"paths"\s*:\s*\{/.test(body)) {
      hit(65, 'OpenAPI/Swagger specification verified', 'openapi');
    } else if (/__schema|"data"\s*:\s*\{|"errors"\s*:\s*\[/.test(body)) {
      hit(60, 'GraphQL response verified', 'graphql');
    } else if (/^# (HELP|TYPE)\s|process_cpu_seconds_total|go_goroutines/m.test(body)) {
      hit(65, 'Prometheus metrics verified', 'metrics');
    } else if (pathLower.includes('actuator') && (parsedJson || /_links|"status"\s*:/.test(body))) {
      hit(60, 'Spring Boot Actuator JSON verified', 'actuator');
    } else if (/phpinfo|PHP Version|Configuration File/i.test(body) && pathLower.includes('phpinfo')) {
      hit(65, 'phpinfo() output verified', 'phpinfo');
    } else if (parsedJson) {
      const flat = JSON.stringify(parsedJson).toLowerCase();
      if (/(password|secret|token|api[_-]?key|private[_-]?key)/.test(flat)) {
        hit(60, 'JSON document containing secret fields', 'json-secrets');
      } else if (/(user|email|username|role|account)/.test(flat)) {
        hit(50, 'JSON document containing user records', 'json-users');
      } else {
        hit(30, 'Valid JSON document', 'json');
      }
    } else if (/_links|"status"\s*:|"metrics"\s*:/.test(body)) {
      hit(45, 'Actuator/API JSON structure', 'json-structure');
    }
  }

  // ── CGI ──
  if (category === 'cgi') {
    if (/(SERVER_SOFTWARE|GATEWAY_INTERFACE|CONTENT_TYPE=|QUERY_STRING=)/.test(body)) {
      hit(65, 'CGI environment variables verified', 'cgi-env');
    }
  }

  // ── Generic text fallback for config/credentials-like files ──
  if (score === 0) {
    const textual = !html && !archive;
    if (textual && entropy >= 3.5 && body.length >= 40 && /[=:{}]/.test(body)) {
      hit(35, `High-entropy structured text (entropy ${entropy})`, 'text-fallback');
    }
  }

  steps.push(`ℹ Signature score: ${score}`);

  // Require evidence. A lone weak fallback (score < 45) is not enough.
  const valid = signatureHit && score >= 45;

  return {
    valid,
    score: Math.min(100, score),
    reason: valid ? (reason || 'Content validated') : 'No matching content signature — discarded as false positive',
    steps,
    method,
  };
}

// Validate a sensitive file result
async function scanSensitiveFile(
  origin: string,
  fileInfo: typeof sensitiveFilePaths[0],
  baseline?: BaselineInfo,
  signals?: ScanSignals
): Promise<SensitiveFileResult | null> {
  const validationSteps: string[] = [];

  // Per-path telemetry. Every exit below reports exactly one outcome so the
  // live terminal can show the real request/verdict stream instead of only
  // the handful of paths that survived validation.
  const probe: ProbeObservation = {
    path: fileInfo.path,
    status: 0,
    contentType: '',
    bytes: 0,
    verdict: 'error',
  };
  const emitProbe = (patch: Partial<ProbeObservation> & Pick<ProbeObservation, 'verdict'>) => {
    Object.assign(probe, patch);
    try { signals?.onProbe?.(probe); } catch { /* stream may be closed */ }
    return null;
  };

  // The canonical origin is resolved once by the handler. Keep the opposite
  // scheme as a fallback for hosts that only answer on http (or only https):
  // some targets answer a redirect on one scheme but refuse the connection on
  // the other, and a single failure must not abort the whole file.
  let originUrl: URL;
  try {
    originUrl = new URL(origin);
  } catch {
    return emitProbe({ verdict: 'error', reason: 'invalid scan origin' });
  }
  const alternateOrigin = `${originUrl.protocol === 'https:' ? 'http:' : 'https:'}//${originUrl.host}`;
  const candidateOrigins = [origin, alternateOrigin];

  try {
    // ── Step 1: request with manual redirects, retrying the other scheme only
    // when the connection itself fails ──
    let response: Response | null = null;
    let activeOrigin = origin;

    for (const candidateOrigin of candidateOrigins) {
      try {
        response = await fetch(`${candidateOrigin}${fileInfo.path}`, {
          method: 'GET',
          redirect: 'manual',
          signal: AbortSignal.timeout(10000),
          headers: { 'User-Agent': SCAN_UA, 'Accept': '*/*' },
        });
        activeOrigin = candidateOrigin;
        break;
      } catch {
        response = null;
      }
    }

    if (!response) {
      validationSteps.push('Request failed (network error / timeout)');
      return emitProbe({ verdict: 'error', reason: 'network error / timeout' });
    }

    let url = `${activeOrigin}${fileInfo.path}`;
    let statusCode = response.status;
    let redirectLocation = response.headers.get('location') || '';

    validationSteps.push(`Request: GET ${fileInfo.path} → HTTP ${statusCode}`);

    // Rate limiting is a scanning signal, not a finding. Record it so the
    // handler can lower concurrency instead of hammering the target.
    if (signals && (statusCode === 429 || statusCode === 503)) {
      signals.throttled++;
    }

    // Directory tools (phpmyadmin, adminer, manager) legitimately redirect to
    // their index page. Follow at most two same-host redirects, but never to a
    // login wall or the homepage.
    let followCount = 0;
    while (
      statusCode >= 300 && statusCode < 400 &&
      redirectLocation && fileInfo.path.endsWith('/') && followCount < 2
    ) {
      let next: string;
      try {
        next = new URL(redirectLocation, url).toString();
      } catch {
        break;
      }
      if (isAuthLocation(next)) break;

      try { await response.text(); } catch { /* consume */ }
      try {
        const followed = await fetch(next, {
          method: 'GET',
          redirect: 'manual',
          signal: AbortSignal.timeout(10000),
          headers: { 'User-Agent': SCAN_UA, 'Accept': '*/*' },
        });
        response = followed;
        statusCode = followed.status;
        redirectLocation = followed.headers.get('location') || '';
        url = next;
        followCount++;
        validationSteps.push(`Followed directory redirect → HTTP ${statusCode}`);
      } catch {
        break;
      }
    }

    // Record the final response shape for the live terminal.
    probe.status = statusCode;
    probe.contentType = response.headers.get('content-type') || '';
    probe.bytes = parseInt(response.headers.get('content-length') || '0', 10) || 0;

    // Unfollowed redirects are not exposures. In particular, a redirect to the
    // login page proves the file is protected — it does NOT mean it is exposed.
    if (statusCode >= 300 && statusCode < 400) {
      const location = redirectLocation || '(no location)';
      try { await response.text(); } catch { /* consume */ }
      if (isAuthLocation(location)) {
        validationSteps.push(`Skip: redirects to authentication (${location}) — protected, not exposed`);
        return emitProbe({ verdict: 'redirect', reason: `redirects to authentication (${location})` });
      } else if (isHomeLocation(location)) {
        validationSteps.push(`Skip: redirects to homepage (${location})`);
        return emitProbe({ verdict: 'redirect', reason: `redirects to homepage (${location})` });
      } else {
        validationSteps.push(`Skip: redirect to ${location}`);
        return emitProbe({ verdict: 'redirect', reason: `redirect to ${location}` });
      }
    }

    if (statusCode === 429 || statusCode === 503) {
      try { await response.text(); } catch { /* consume */ }
      validationSteps.push(`Skip: HTTP ${statusCode} (rate limited)`);
      return emitProbe({ verdict: 'throttled', reason: `HTTP ${statusCode} (rate limited)` });
    }

    if (statusCode === 404 || statusCode === 410) {
      try { await response.text(); } catch { /* consume */ }
      validationSteps.push(`Skip: HTTP ${statusCode}`);
      return emitProbe({ verdict: 'missing', reason: `HTTP ${statusCode}` });
    }

    if (statusCode >= 500) {
      try { await response.text(); } catch { /* consume */ }
      validationSteps.push(`Skip: HTTP ${statusCode}`);
      return emitProbe({ verdict: 'error', reason: `HTTP ${statusCode}` });
    }

    // 401/403 = the resource exists but is protected. That is not an exposed
    // file. Only treat it as meaningful when the baseline proves the status is
    // path-specific (rare); even then it is not a public exposure.
    if (statusCode === 401 || statusCode === 403) {
      try { await response.text(); } catch { /* consume */ }
      const baselineStatus = baseline?.statusCode;
      if (baselineStatus === statusCode) {
        validationSteps.push(`Skip: HTTP ${statusCode} matches baseline (generic protection, not path-specific)`);
      } else {
        validationSteps.push(`Skip: HTTP ${statusCode} — exists but is protected (not an exposure)`);
      }
      return emitProbe({ verdict: 'blocked', reason: `HTTP ${statusCode} — protected` });
    }

    if (statusCode !== 200 && statusCode !== 206) {
      try { await response.text(); } catch { /* consume */ }
      validationSteps.push(`Skip: unexpected HTTP ${statusCode}`);
      return emitProbe({ verdict: 'rejected', reason: `unexpected HTTP ${statusCode}` });
    }

    // Refuse to buffer unexpectedly large payloads (memory / timeout safety).
    const declaredLength = parseInt(response.headers.get('content-length') || '0', 10);
    if (declaredLength > 8_000_000) {
      try { await response.text(); } catch { /* consume */ }
      validationSteps.push(`Skip: payload too large (${declaredLength} bytes)`);
      return emitProbe({ verdict: 'rejected', reason: `payload too large (${declaredLength} bytes)` });
    }

    // ── Step 2: read bytes so archives/binaries are not corrupted ──
    const buffer = await response.arrayBuffer();
    const bytes = new Uint8Array(buffer);
    const contentLength = bytes.length;
    const contentType = (response.headers.get('content-type') || '').toLowerCase();
    const binary = hasBinaryBytes(bytes);
    const archive = detectArchiveMagic(bytes);
    const body = binary ? '' : new TextDecoder('utf-8').decode(bytes);

    probe.bytes = contentLength;
    probe.contentType = contentType;

    validationSteps.push(`Content-Type: ${contentType || 'none'}`);
    validationSteps.push(`Content-Length: ${contentLength} bytes${binary ? ' (binary)' : ''}`);

    if (contentLength < 10) {
      validationSteps.push('Skip: empty response');
      return emitProbe({ verdict: 'rejected', reason: 'empty response' });
    }
    if (fileInfo.minSize && contentLength < fileInfo.minSize) {
      validationSteps.push(`Skip: below minimum size (${fileInfo.minSize})`);
      return emitProbe({ verdict: 'rejected', reason: `below minimum size (${fileInfo.minSize})` });
    }
    if (fileInfo.maxSize && contentLength > fileInfo.maxSize) {
      validationSteps.push(`Skip: above maximum size (${fileInfo.maxSize})`);
      return emitProbe({ verdict: 'rejected', reason: `above maximum size (${fileInfo.maxSize})` });
    }

    // ── Step 3: soft-404 baseline filter ──
    if (baseline && !binary) {
      const baseLen = baseline.contentLength || 0;
      const lenDiff = Math.abs(contentLength - baseLen);
      const lenPct = baseLen > 0 ? (lenDiff / baseLen) * 100 : 100;
      const responseHash = quickHash(body.slice(0, 3000));
      const meaningfulBaseline = baseLen >= 50;
      const hashMatch = meaningfulBaseline && responseHash === baseline.bodyHash;
      const sameLengthHtml = meaningfulBaseline && lenPct < 5 && looksLikeHtml(body);

      if (hashMatch) {
        validationSteps.push('Skip: body matches baseline soft-404 page');
        return emitProbe({ verdict: 'rejected', reason: 'body matches baseline soft-404 page' });
      }
      if (sameLengthHtml) {
        validationSteps.push(`Skip: length ≈ baseline soft-404 (${lenPct.toFixed(1)}% diff) and body is HTML`);
        return emitProbe({ verdict: 'rejected', reason: `soft-404 page (${lenPct.toFixed(1)}% length diff, HTML)` });
      }

      validationSteps.push(`Baseline diff: ${lenPct.toFixed(1)}% (${lenDiff}b)`);
    }

    // If the whole site redirects unknown paths to a login page, a login-looking
    // page here is not a leaked file.
    if (baseline?.catchAllAuthRedirect && looksLikeHtml(body) &&
      /(type=["']?password|name=["']?password|sign in|log in|login)/i.test(body)) {
      validationSteps.push('Skip: body is the site-wide catch-all login page');
      return emitProbe({ verdict: 'rejected', reason: 'site-wide catch-all login page' });
    }

    const entropy = calculateEntropy(body.slice(0, 2000));
    validationSteps.push(`Entropy: ${entropy}${archive ? ` | archive: ${archive}` : ''}`);

    if (fileInfo.expectedMime && fileInfo.expectedMime.length > 0) {
      const mimeMatches = fileInfo.expectedMime.some(mime => contentType.includes(mime.toLowerCase()));
      validationSteps.push(mimeMatches
        ? '✓ MIME type matches expectation'
        : `ℹ MIME differs (expected ${fileInfo.expectedMime.join(', ')})`);
    }

    // ── Step 4: category-specific content proof ──
    const verdict = validateContent(fileInfo, body, bytes, archive, contentType, entropy);
    validationSteps.push(...verdict.steps);

    if (!verdict.valid) {
      validationSteps.push(`Skip: ${verdict.reason}`);
      return emitProbe({
        verdict: 'rejected',
        reason: `${verdict.reason} (score ${verdict.score}/45)`,
        confidence: verdict.score,
      });
    }

    // ── Step 5: build a redacted preview / optional full content ──
    let preview = '';
    let extractedFullContent: string | undefined = undefined;

    if (body.length > 0 && fileInfo.category !== 'backup') {
      if (fileInfo.category === 'database') {
        const tables = (body.match(/CREATE TABLE `?([a-zA-Z0-9_]+)`?/gi) || []).slice(0, 5).join(' | ');
        const inserts = (body.match(/INSERT INTO `?([a-zA-Z0-9_]+)`?/gi) || []).slice(0, 3).join(' | ');
        preview = `[DB STRUCTURE]\nTables: ${tables || 'n/a'}\nData: ${inserts || 'n/a'}\n--- excerpt ---\n${body.slice(0, 150)}`;
      } else if (fileInfo.category === 'source' || fileInfo.category === 'config' || fileInfo.category === 'credentials') {
        const vars = (body.match(/(?:define|const|let|var|\$)[a-zA-Z0-9_]+[^;]*=[^;]*/gi) || []).slice(0, 4);
        const redactedVars = vars.map(v => v.replace(/['"][^'"]+['"]/g, '"***REDACTED***"')).join('\n');
        preview = redactedVars ? `[SOURCE SECRETS]\n${redactedVars}\n...` : body.slice(0, 200);
      } else {
        preview = body.slice(0, 200)
          .replace(/password\s*[:=]\s*['"]?[^'"\s\n]+['"]?/gi, 'password=***REDACTED***')
          .replace(/secret\s*[:=]\s*['"]?[^'"\s\n]+['"]?/gi, 'secret=***REDACTED***')
          .replace(/key\s*[:=]\s*['"]?[^'"\s\n]+['"]?/gi, 'key=***REDACTED***')
          .replace(/token\s*[:=]\s*['"]?[^'"\s\n]+['"]?/gi, 'token=***REDACTED***')
          .replace(/api_?key\s*[:=]\s*['"]?[^'"\s\n]+['"]?/gi, 'api_key=***REDACTED***')
          .replace(/aws_\w+\s*[:=]\s*['"]?[^'"\s\n]+['"]?/gi, 'aws_***=***REDACTED***');
      }

      if ((fileInfo.severity === 'critical' || fileInfo.severity === 'high') &&
        contentLength < 50000 && !archive &&
        !fileInfo.path.endsWith('.zip') && !fileInfo.path.endsWith('.gz') && !fileInfo.path.endsWith('.rar') && !fileInfo.path.endsWith('.7z')) {
        extractedFullContent = body;
        validationSteps.push('✓ Full content captured for manual review');
      }
    }

    validationSteps.push(`✓ ACCEPTED — ${verdict.reason} (confidence ${verdict.score})`);

    emitProbe({
      verdict: 'found',
      reason: verdict.reason,
      category: fileInfo.category,
      severity: fileInfo.severity,
      confidence: verdict.score,
    });

    return {
      url,
      path: fileInfo.path,
      statusCode,
      contentLength,
      mimeType: contentType,
      category: fileInfo.category,
      severity: fileInfo.severity,
      isValid: true,
      validationReason: verdict.reason,
      validationSteps,
      entropy,
      preview,
      fullContent: extractedFullContent,
      confidenceScore: verdict.score,
      validationMethod: verdict.method,
      finalUrl: url,
    };

  } catch (error) {
    validationSteps.push(`Error: ${error instanceof Error ? error.message : 'Unknown error'}`);
    console.error(`[AuthHunt] Sensitive file scan error for ${fileInfo.path}:`, error);
    return emitProbe({
      verdict: 'error',
      reason: error instanceof Error ? error.message : 'unknown error',
    });
  }
}

export const handler = async (req: Request): Promise<Response> => {
  if (req.method === 'OPTIONS') {
    return new Response(null, { headers: corsHeaders });
  }

  try {
    const { domain, customPaths, additionalPaths, discoveredPaths } = await req.json();

    if (!domain) {
      return new Response(
        JSON.stringify({ error: 'Domain is required' }),
        { status: 400, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
      );
    }

    console.log(`[AuthHunt] Scanning sensitive files for ${domain}`);

    const encoder = new TextEncoder();
    const stream = new ReadableStream({
      async start(controller) {
        const send = (event: string, data: any) => {
          try {
            controller.enqueue(encoder.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`));
          } catch { /* stream may be closed */ }
        };

        try {
          // ── STEP 0: Resolve the canonical origin ──
          // A site that canonicalises example.com → https://www.example.com
          // (or http → https) would otherwise answer every file probe with a
          // 301, and the scan would report zero findings on a reachable target.
          send('progress', { phase: 'baseline', message: 'Resolving canonical host and baseline...' });

          let scanOrigin = `https://${domain}`;
          try {
            scanOrigin = await discoverCanonicalOrigin(domain);
            console.log(`[AuthHunt] Sensitive scan canonical origin: ${scanOrigin}`);
            send('progress', { phase: 'baseline_done', message: `Canonical origin: ${scanOrigin}` });
          } catch {
            send('progress', { phase: 'baseline_done', message: 'Canonical origin fallback: https' });
          }

          const originUrl = new URL(scanOrigin);
          const alternateOrigin = `${originUrl.protocol === 'https:' ? 'http:' : 'https:'}//${originUrl.host}`;

          // ── STEP 1: Establish baseline for soft-404 detection ──
          let baseline: BaselineInfo | undefined;
          try {
            // Probe several random paths with MANUAL redirects so the first-hop
            // status is preserved. This is what lets us distinguish a real 404
            // from a catch-all redirect to login or an SPA fallback.
            const probes: Array<{ status: number; body: string; location: string | null }> = [];
            const randomPaths = [
              `/authunt-missing-${Date.now()}.txt`,
              `/.authunt-missing-${Math.random().toString(36).slice(2)}`,
              `/authunt-missing-${Math.random().toString(36).slice(2)}/probe.json`,
            ];
            const baselineDeadline = Date.now() + 12000;

            baselineProbe: for (const rp of randomPaths) {
              if (Date.now() > baselineDeadline) break;
              for (const probeOrigin of [scanOrigin, alternateOrigin]) {
                if (Date.now() > baselineDeadline) break baselineProbe;
                try {
                  const resp = await fetch(`${probeOrigin}${rp}`, {
                    method: 'GET',
                    redirect: 'manual',
                    signal: AbortSignal.timeout(5000),
                    headers: { 'User-Agent': SCAN_UA, 'Cache-Control': 'no-cache' },
                  });
                  const location = resp.headers.get('location');
                  let body = '';
                  if (resp.status >= 300 && resp.status < 400) {
                    try { await resp.text(); } catch { /* consume */ }
                  } else {
                    try { body = await resp.text(); } catch { body = ''; }
                  }
                  probes.push({ status: resp.status, body, location });
                  break;
                } catch {
                  continue;
                }
              }
            }

            if (probes.length > 0) {
              const nonRedirect = probes.find(p => p.status < 300 || p.status >= 400);
              const chosen = nonRedirect || probes[0];
              const titleMatch = chosen.body.match(/<title[^>]*>(.*?)<\/title>/i);
              const isCatchAllRedirect = probes.every(p => p.status >= 300 && p.status < 400);
              const catchAllAuthRedirect = isCatchAllRedirect &&
                probes.every(p => isAuthLocation(p.location || ''));

              baseline = {
                bodyHash: quickHash(chosen.body.slice(0, 3000)),
                contentLength: chosen.body.length,
                title: titleMatch?.[1]?.trim() || '',
                statusCode: chosen.status,
                finalStatusCode: chosen.status,
                isSoft404: chosen.status === 200,
                isCatchAllRedirect,
                catchAllAuthRedirect,
                redirectLocation: chosen.location,
                body: chosen.body.slice(0, 3000),
              };
              console.log(`[AuthHunt] Sensitive scan baseline: first=${baseline.statusCode} len=${baseline.contentLength} soft404=${baseline.isSoft404} catchAllAuth=${baseline.catchAllAuthRedirect}`);
              send('progress', { phase: 'baseline_done', message: `Baseline: HTTP ${baseline.statusCode}, ${baseline.contentLength} bytes${catchAllAuthRedirect ? ' (catch-all auth)' : ''}` });
            }
          } catch (e) {
            console.log(`[AuthHunt] Baseline failed for sensitive scan, continuing without`);
            send('progress', { phase: 'baseline_done', message: 'Baseline skipped — using content-signature validation only' });
          }

          // ── STEP 2: Build path list ──
          const domainName = domain.split('.')[0];
          const domainFull = domain.replace(/\./g, '_');

          const dynamicPaths: typeof sensitiveFilePaths = [
            { path: `/${domainName}.sql`, category: 'database', severity: 'critical' },
            { path: `/${domainName}.sql.gz`, category: 'database', severity: 'critical' },
            { path: `/${domainName}.sql.bak`, category: 'database', severity: 'critical' },
            { path: `/${domainFull}.sql`, category: 'database', severity: 'critical' },
            { path: `/${domainName}.zip`, category: 'backup', severity: 'high', minSize: 1000 },
            { path: `/${domainName}.tar.gz`, category: 'backup', severity: 'high', minSize: 1000 },
            { path: `/${domainName}.tar`, category: 'backup', severity: 'high', minSize: 1000 },
            { path: `/${domainName}.rar`, category: 'backup', severity: 'high', minSize: 1000 },
            { path: `/${domainName}.7z`, category: 'backup', severity: 'high', minSize: 1000 },
            { path: `/${domainFull}.zip`, category: 'backup', severity: 'high', minSize: 1000 },
            { path: `/${domainName}-backup.zip`, category: 'backup', severity: 'high', minSize: 1000 },
            { path: `/${domainName}-backup.sql`, category: 'database', severity: 'critical' },
            { path: `/${domainName}_backup.zip`, category: 'backup', severity: 'high', minSize: 1000 },
            { path: `/${domainName}_backup.sql`, category: 'database', severity: 'critical' },
            { path: `/${domainName}_db.sql`, category: 'database', severity: 'critical' },
            { path: `/${domainName}.bak`, category: 'backup', severity: 'high' },
            { path: `/backup/${domainName}.sql`, category: 'database', severity: 'critical' },
            { path: `/backups/${domainName}.sql`, category: 'database', severity: 'critical' },
            { path: `/backup/${domainName}.zip`, category: 'backup', severity: 'high', minSize: 1000 },
            { path: `/old/${domainName}.zip`, category: 'backup', severity: 'high', minSize: 1000 },
          ];

          let pathsToScan: typeof sensitiveFilePaths = [
            ...sensitiveFilePaths,
            ...EXTRA_SENSITIVE_PATHS.map(p => ({
              path: p.path,
              category: p.category,
              severity: p.severity,
              expectedMime: p.expectedMime,
              minEntropy: p.minEntropy,
              keywords: p.keywords,
              minSize: p.minSize,
              maxSize: p.maxSize,
            })),
            ...CORPUS_DISCOVERY_PATHS.map(p => ({
              path: p.path,
              category: inferSensitiveCategory(p.path),
              severity: p.severity,
            })),
            ...dynamicPaths,
          ];

          // ── Backup-finder expansion ──
          // Real backup discovery is name-aware: every concrete asset the crawl
          // already proved exists gets its own suffix/extension/editor-swap
          // variants, plus whole-directory archives. This is what separates a
          // backup finder from a static "top 100 backup names" list.
          // Only feed real paths into the generator: a user wordlist may contain
          // full URLs or comments, and those would otherwise produce junk
          // variants (`/https:/host/x.bak`) that crowd out the 900 slots.
          const seedPaths = [
            ...(Array.isArray(discoveredPaths) ? discoveredPaths : []),
            ...(Array.isArray(customPaths) ? customPaths : []),
          ]
            .map(p => normalizeCandidatePath(p))
            .filter((p): p is string => !!p);

          const derivedBackups = generateBackupPaths({
            domain,
            discoveredPaths: seedPaths,
            extraNames: [domainName, domainFull],
            limit: 900,
          });
          for (const generated of derivedBackups) {
            pathsToScan.push({
              path: generated.path,
              category: generated.category,
              severity: generated.severity,
              keywords: generated.keywords,
              minSize: generated.minSize,
            });
          }

          const seenPaths = new Set<string>();
          pathsToScan = pathsToScan.filter(p => {
            // Admin/login surfaces are the admin finder's job.
            if (isAdminSurface(p.path)) return false;
            if (seenPaths.has(p.path)) return false;
            seenPaths.add(p.path);
            return true;
          });

          // Paths the caller explicitly asked for (user wordlist or crawl
          // output) are scanned before the generated corpus if the wall-clock
          // budget runs out. They are also classified properly — a custom
          // `/.env` must be validated as a credential file, not as a generic
          // backup, or its content proof would never be accepted.
          // Rank 0 = user/crawl path, 1 = bundled wordlist, 2 = generated.
          const explicitRank = new Map<string, number>();

          const addCandidate = (raw: unknown, rank: number) => {
            const path = normalizeCandidatePath(raw);
            if (!path || isAdminSurface(path) || seenPaths.has(path)) return;
            seenPaths.add(path);
            const { category, severity } = classifyCandidate(path);
            pathsToScan.push({ path, category, severity });
            explicitRank.set(path, Math.min(explicitRank.get(path) ?? 2, rank));
          };

          if (customPaths && Array.isArray(customPaths)) {
            customPaths.forEach(p => addCandidate(p, 0));
          }

          if (additionalPaths && Array.isArray(additionalPaths)) {
            additionalPaths.forEach(p => addCandidate(p, 1));
          }

          // The crawler's own paths are real, observed URLs. Probe them
          // directly in addition to the backup variants generated from them.
          if (discoveredPaths && Array.isArray(discoveredPaths)) {
            discoveredPaths.forEach(p => addCandidate(p, 0));
          }

          // User-supplied and crawl-observed paths are scanned first, so the
          // wall-clock budget can never silently skip the exact files the user
          // asked for. Within a rank, critical/high paths still win.
          const severityRank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
          pathsToScan.sort((a, b) =>
            (explicitRank.get(a.path) ?? 2) - (explicitRank.get(b.path) ?? 2) ||
            (severityRank[a.severity] ?? 3) - (severityRank[b.severity] ?? 3)
          );

          send('progress', { phase: 'scanning', tested: 0, total: pathsToScan.length, found: 0, message: `Scanning ${pathsToScan.length} file paths on ${scanOrigin}...` });

          // ── STEP 3: Scan in batches with live streaming ──
          const results: SensitiveFileResult[] = [];
          // Every probed path is streamed as a `probe` event the moment its
          // verdict is known. The terminal can then show the real request
          // stream (found/missing/blocked/rejected) instead of only the few
          // paths that survived validation.
          const probeSummary: Record<ProbeObservation['verdict'], number> = {
            found: 0, missing: 0, blocked: 0, redirect: 0, rejected: 0, throttled: 0, error: 0,
          };
          const onProbe = (obs: ProbeObservation) => {
            probeSummary[obs.verdict] = (probeSummary[obs.verdict] || 0) + 1;
            send('probe', obs);
          };
          // Real hosts rate-limit. Start moderately concurrent and back off when
          // the target answers 429/503, instead of treating the resulting empty
          // scan as "no files found".
          let concurrency = 24;
          let scannedCount = 0;
          // Hard wall-clock budget so the SSE stream always reaches `complete`
          // before the serverless function is killed.
          const scanDeadline = Date.now() + 42000;

          let cursor = 0;
          while (cursor < pathsToScan.length) {
            if (Date.now() > scanDeadline) {
              console.warn(`[AuthHunt] Sensitive scan time budget reached after ${scannedCount}/${pathsToScan.length} paths`);
              send('progress', { phase: 'scanning', tested: scannedCount, total: pathsToScan.length, found: results.length, message: `Time budget reached — scanned ${scannedCount}/${pathsToScan.length}` });
              break;
            }
            const batch = pathsToScan.slice(cursor, cursor + concurrency);
            const signals: ScanSignals = { throttled: 0, onProbe };
            const batchResults = await Promise.all(
              batch.map(fileInfo => scanSensitiveFile(scanOrigin, fileInfo, baseline, signals))
            );
            cursor += batch.length;

            if (signals.throttled > 0) {
              const nextConcurrency = Math.max(6, Math.floor(concurrency / 2));
              if (nextConcurrency < concurrency) {
                console.warn(`[AuthHunt] Sensitive scan throttled (${signals.throttled}/${batch.length}) — concurrency ${concurrency}→${nextConcurrency}`);
                concurrency = nextConcurrency;
              }
              await new Promise(resolve => setTimeout(resolve, 350));
            }

            scannedCount += batch.length;

            for (const result of batchResults) {
              if (result && result.isValid) {
                results.push(result);
                // Stream each found result immediately
                send('result', result);

                // Recursive discovery for directories
                if (result.path.endsWith('/')) {
                  const subPaths = ['.env', 'database.sql', 'config.php.bak', 'settings.py', 'docker-compose.yml', 'backup.zip'];
                  subPaths.forEach(sub => {
                    const newPath = result.path + sub;
                    if (!seenPaths.has(newPath)) {
                      seenPaths.add(newPath);
                      pathsToScan.push({
                        path: newPath,
                        category: newPath.includes('.sql') ? 'database' : newPath.includes('.zip') ? 'backup' : 'credentials',
                        severity: 'critical'
                      });
                      console.log(`[AuthHunt] Recursive fuzzing added: ${newPath}`);
                    }
                  });
                }
              }
            }

            // Send progress update
            send('progress', {
              phase: 'scanning',
              tested: scannedCount,
              total: pathsToScan.length,
              found: results.length,
              message: `Scanned ${scannedCount}/${pathsToScan.length} paths (${results.length} found)`,
            });
          }

          // De-duplicate by path, keeping the highest-confidence finding.
          const byPath = new Map<string, SensitiveFileResult>();
          for (const result of results) {
            const key = result.path.replace(/\/+$/, '').toLowerCase() || '/';
            const existing = byPath.get(key);
            if (!existing || (result.confidenceScore || 0) > (existing.confidenceScore || 0)) {
              byPath.set(key, result);
            }
          }
          const deduped = [...byPath.values()];

          // Sort by severity, then confidence.
          const severityOrder: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
          deduped.sort((a, b) =>
            (severityOrder[a.severity] || 3) - (severityOrder[b.severity] || 3) ||
            (b.confidenceScore || 0) - (a.confidenceScore || 0)
          );

          console.log(`[AuthHunt] Found ${deduped.length} sensitive files (${results.length} raw)`);

          // Send final complete event with all results
          send('complete', {
            results: deduped,
            origin: scanOrigin,
            scannedCount,
            totalPaths: pathsToScan.length,
            foundCount: deduped.length,
            summary: probeSummary,
            criticalCount: deduped.filter(r => r.severity === 'critical').length,
            highCount: deduped.filter(r => r.severity === 'high').length,
          });

        } catch (error) {
          console.error('[AuthHunt] Sensitive file scan error:', error);
          send('error', { error: error instanceof Error ? error.message : 'Scan failed' });
        } finally {
          controller.close();
        }
      }
    });

    return new Response(stream, {
      headers: {
        ...corsHeaders,
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        'Connection': 'keep-alive',
        'X-Accel-Buffering': 'no',
      },
    });

  } catch (error) {
    console.error('[AuthHunt] Sensitive file scan error:', error);
    return new Response(
      JSON.stringify({ error: error instanceof Error ? error.message : 'Scan failed' }),
      { status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    );
  }
}