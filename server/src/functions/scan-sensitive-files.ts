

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
    { path: '/adminer.php', category: 'source', severity: 'critical' },
    { path: '/phpmyadmin/', category: 'source', severity: 'critical' },
    { path: '/pma/', category: 'source', severity: 'critical' },
    { path: '/adminer/', category: 'source', severity: 'critical' },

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
    { path: '/admin/', category: 'leak', severity: 'high' },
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
}

// Validate a sensitive file result
async function scanSensitiveFile(
  domain: string,
  fileInfo: typeof sensitiveFilePaths[0],
  baseline?: BaselineInfo
): Promise<SensitiveFileResult | null> {
  let url = `https://${domain}${fileInfo.path}`;
  const validationSteps: string[] = [];

  try {
    let controller = new AbortController();
    let timeoutId = setTimeout(() => controller.abort(), 10000);

    validationSteps.push(`Request: GET ${fileInfo.path}`);

    const headersConf = {
      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
      'Accept': '*/*',
    };

    const response = await fetch(url, {
      method: 'GET',
      redirect: 'manual', // Don't follow redirects — detect them!
      signal: controller.signal,
      headers: headersConf,
    }).catch(async (e: any) => {
      clearTimeout(timeoutId);
      if (e?.name === 'AbortError' || e?.name === 'TimeoutError') throw e;
      url = `http://${domain}${fileInfo.path}`;
      controller = new AbortController();
      timeoutId = setTimeout(() => controller.abort(), 10000);
      return fetch(url, {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: headersConf,
      });
    });

    clearTimeout(timeoutId);

    validationSteps.push(`Response: HTTP ${response.status}`);

    // Skip 404s and server errors
    if (response.status === 404 || response.status >= 500) {
      try { await response.text(); } catch { }
      return null;
    }

    // Redirect handling: redirects to login/error pages = file doesn't exist
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location') || '';
      try { await response.text(); } catch { }
      const lowerLoc = location.toLowerCase();
      // If redirecting to login, it might mean the file IS protected
      if (lowerLoc.includes('login') || lowerLoc.includes('signin') || lowerLoc.includes('auth')) {
        if (fileInfo.severity === 'critical' || fileInfo.severity === 'high') {
          validationSteps.push(`✓ Redirected to auth: ${location} — protected resource`);
          return {
            url, path: fileInfo.path, statusCode: response.status, contentLength: 0,
            mimeType: '', category: fileInfo.category, severity: fileInfo.severity,
            isValid: true, validationReason: `Protected resource — redirects to auth: ${location}`,
            validationSteps, entropy: 0,
          };
        }
      }
      // Generic redirect to homepage or error = not a real file
      validationSteps.push(`Skip: Redirected to ${location}`);
      return null;
    }

    const contentType = response.headers.get('content-type') || '';
    const body = await response.text();
    const contentLength = body.length;

    validationSteps.push(`Content-Type: ${contentType || 'none'}`);
    validationSteps.push(`Content-Length: ${contentLength} bytes`);

    // Skip empty responses
    if (contentLength < 10) {
      validationSteps.push('Skip: Empty response');
      return null;
    }

    // Size validation
    if (fileInfo.minSize && contentLength < fileInfo.minSize) {
      validationSteps.push(`Skip: Below minimum size (${fileInfo.minSize})`);
      return null;
    }
    if (fileInfo.maxSize && contentLength > fileInfo.maxSize) {
      validationSteps.push(`Skip: Above maximum size (${fileInfo.maxSize})`);
      return null;
    }

    let isValid = false;
    let validationReason = '';
    const entropy = calculateEntropy(body.slice(0, 1000));

    validationSteps.push(`Entropy: ${entropy}`);

    // ── BASELINE COMPARISON (soft-404 filter) ──
    if (baseline && response.status === 200) {
      const responseHash = quickHash(body.slice(0, 3000));
      const lenDiff = Math.abs(contentLength - baseline.contentLength);
      const lenPct = baseline.contentLength > 0 ? (lenDiff / baseline.contentLength) * 100 : 100;

      // If the response body hash matches the baseline (known-404 page), it's a soft-404
      if (responseHash === baseline.bodyHash) {
        validationSteps.push('Skip: Body matches baseline (soft-404)');
        return null;
      }

      // If content length is within 5% of baseline and it's an HTML page, it's likely a soft-404
      if (lenPct < 5 && (contentType.includes('text/html') || body.includes('<html'))) {
        validationSteps.push(`Skip: Content length ~same as baseline (${lenPct.toFixed(1)}% diff) — likely soft-404`);
        return null;
      }

      validationSteps.push(`Baseline diff: ${lenPct.toFixed(1)}% | Hash match: no`);
    }

    // Check for HTML error pages disguised as 200
    const lowerBody = body.toLowerCase();
    const isHtmlPage = lowerBody.includes('<!doctype html') || lowerBody.includes('<html');
    const hasErrorIndicators = lowerBody.includes('404') ||
      lowerBody.includes('not found') ||
      lowerBody.includes('page not found') ||
      lowerBody.includes('access denied') ||
      lowerBody.includes('forbidden');

    // Exception: phpinfo and server-status produce HTML
    const allowsHtml = fileInfo.path.includes('phpinfo') ||
      fileInfo.path.includes('server-status') ||
      fileInfo.path.includes('actuator') ||
      fileInfo.path.includes('graphi') ||
      fileInfo.path.includes('swagger') ||
      fileInfo.path.includes('elmah') ||
      fileInfo.path.includes('debug');

    if (isHtmlPage && hasErrorIndicators && !allowsHtml) {
      validationSteps.push('Skip: HTML error page disguised as 200');
      return null;
    }

    // For non-binary files that return HTML when they shouldn't, filter them out
    // E.g. /.env returning an HTML homepage is a false positive
    if (isHtmlPage && !allowsHtml) {
      const expectsNonHtml = ['credentials', 'database', 'git', 'backup'].includes(fileInfo.category);
      if (expectsNonHtml && !contentType.includes('text/plain') && !contentType.includes('application/')) {
        validationSteps.push('Skip: HTML response for non-HTML file type — likely custom error page');
        return null;
      }
    }

    // MIME type validation
    if (fileInfo.expectedMime && fileInfo.expectedMime.length > 0) {
      const mimeMatches = fileInfo.expectedMime.some(mime => contentType.toLowerCase().includes(mime.toLowerCase()));
      if (!mimeMatches) {
        validationSteps.push(`Warning: MIME mismatch (expected: ${fileInfo.expectedMime.join(', ')})`);
        // Don't reject yet, continue with other checks
      } else {
        isValid = true;
        validationReason = 'Valid MIME type';
        validationSteps.push('✓ MIME type matches');
      }
    }

    // Entropy validation for credential files
    if (fileInfo.minEntropy && fileInfo.minEntropy > 0) {
      if (entropy >= fileInfo.minEntropy) {
        isValid = true;
        validationReason = `High entropy (${entropy}) - likely contains secrets`;
        validationSteps.push(`✓ Entropy threshold met (>= ${fileInfo.minEntropy})`);
      } else if (entropy < 2.0) {
        validationSteps.push(`Warning: Low entropy (${entropy}) - may not contain real credentials`);
      }
    }

    // Keyword validation
    if (fileInfo.keywords && fileInfo.keywords.length > 0) {
      const matchedKeywords = fileInfo.keywords.filter(kw =>
        lowerBody.includes(kw.toLowerCase())
      );
      if (matchedKeywords.length >= 2) {
        isValid = true;
        validationReason = `Contains expected keywords: ${matchedKeywords.join(', ')}`;
        validationSteps.push(`✓ Multiple keywords matched: ${matchedKeywords.join(', ')}`);
      } else if (matchedKeywords.length === 1) {
        isValid = true;
        validationReason = `Contains keyword: ${matchedKeywords[0]}`;
        validationSteps.push(`✓ Keyword matched: ${matchedKeywords[0]}`);
      }
    }

    // Git config specific validation
    if (fileInfo.path.includes('.git/config')) {
      if (body.includes('[remote') || body.includes('[core]')) {
        isValid = true;
        validationReason = 'Valid Git config structure detected';
        validationSteps.push('✓ Git config structure validated');
      }
    }

    // SQL file validation
    if (fileInfo.category === 'database') {
      const sqlIndicators = ['CREATE TABLE', 'INSERT INTO', 'DROP TABLE', 'mysqldump', 'pg_dump', 'COPY '];
      const foundIndicators = sqlIndicators.filter(ind => body.toUpperCase().includes(ind));
      if (foundIndicators.length > 0) {
        isValid = true;
        validationReason = 'Valid SQL structure detected';
        validationSteps.push(`✓ SQL indicators found: ${foundIndicators.join(', ')}`);
      }
    }

    // Actuator validation
    if (fileInfo.path.includes('actuator')) {
      if (body.includes('"status"') || body.includes('"beans"') || body.includes('"mappings"') || body.includes('_links')) {
        isValid = true;
        validationReason = 'Spring Boot Actuator endpoint exposed';
        validationSteps.push('✓ Actuator JSON structure detected');
      }
    }

    // Default validation for 200 with non-HTML content (real files)
    if (!isValid && response.status === 200 && contentLength > 50) {
      if (!isHtmlPage) {
        // Non-HTML 200 response is a strong signal for config/credential files
        isValid = true;
        validationReason = 'HTTP 200 with non-HTML content';
        validationSteps.push('✓ HTTP 200 with non-HTML content — real file detected');
      } else if (fileInfo.severity === 'critical' || fileInfo.severity === 'high') {
        // HTML response for critical file — suspicious, needs manual review
        validationReason = 'Requires manual verification';
        validationSteps.push('⚠ High severity HTML response — needs manual review');
        isValid = false;
      } else {
        isValid = true;
        validationReason = 'HTTP 200 with content';
        validationSteps.push('✓ HTTP 200 with content');
      }
    }

    // 403 indicates protected file exists
    if (response.status === 403) {
      isValid = true;
      validationReason = 'Protected file exists (403 Forbidden)';
      validationSteps.push('✓ HTTP 403 - file exists but protected');
    }

    // 401 indicates resource requires authentication  
    if (response.status === 401) {
      isValid = true;
      validationReason = 'Resource requires authentication (401 Unauthorized)';
      validationSteps.push('✓ HTTP 401 - resource exists, auth required');
    }

    if (!isValid) return null;

    // Create deep intelligent preview extraction
    let preview = '';
    let extractedFullContent: string | undefined = undefined;
    if (isValid && body.length > 0 && fileInfo.category !== 'backup') {

      // SQL Database Structure Parsing
      if (fileInfo.category === 'database') {
        const tables = (body.match(/CREATE TABLE `?([a-zA-Z0-9_]+)`?/gi) || []).slice(0, 5).join(' | ');
        const inserts = (body.match(/INSERT INTO `?([a-zA-Z0-9_]+)`?/gi) || []).slice(0, 3).join(' | ');
        preview = `[DB STRUCTURE LEAK]\nTables: ${tables}\nData: ${inserts}\n--- excerpt ---\n${body.slice(0, 150)}`;
      }

      // Raw Source Code Variable Extraction
      else if (fileInfo.category === 'source' || fileInfo.category === 'config' || fileInfo.category === 'credentials') {
        const vars = (body.match(/(?:define|const|let|var|\$)[a-zA-Z0-9_]+[^;]*=[^;]*/gi) || []).slice(0, 4);
        const redactedVars = vars.map(v => v.replace(/['"][^'"]+['"]/g, '"***REDACTED***"')).join('\n');
        preview = redactedVars ? `[SOURCE SECRETS]\n${redactedVars}\n...` : body.slice(0, 200);
      }

      // Fallback standard redaction
      else {
        preview = body.slice(0, 200)
          .replace(/password\s*[:=]\s*['"]?[^'"\s\n]+['"]?/gi, 'password=***REDACTED***')
          .replace(/secret\s*[:=]\s*['"]?[^'"\s\n]+['"]?/gi, 'secret=***REDACTED***')
          .replace(/key\s*[:=]\s*['"]?[^'"\s\n]+['"]?/gi, 'key=***REDACTED***')
          .replace(/token\s*[:=]\s*['"]?[^'"\s\n]+['"]?/gi, 'token=***REDACTED***')
          .replace(/api_?key\s*[:=]\s*['"]?[^'"\s\n]+['"]?/gi, 'api_key=***REDACTED***')
          .replace(/aws_\w+\s*[:=]\s*['"]?[^'"\s\n]+['"]?/gi, 'aws_***=***REDACTED***');
      }
      // Full Content Auto-Download Extraction for Critical/High Files (Limit 50KB)
      if ((fileInfo.severity === 'critical' || fileInfo.severity === 'high') && contentLength < 50000 && !fileInfo.path.endsWith('.zip') && !fileInfo.path.endsWith('.gz')) {
         extractedFullContent = body;
         validationSteps.push('✓ Downloaded full content (Auto-Download ready)');
      }
    }

    return {
      url,
      path: fileInfo.path,
      statusCode: response.status,
      contentLength,
      mimeType: contentType,
      category: fileInfo.category,
      severity: fileInfo.severity,
      isValid,
      validationReason,
      validationSteps,
      entropy,
      preview,
      fullContent: extractedFullContent,
    };

  } catch (error) {
    validationSteps.push(`Error: ${error instanceof Error ? error.message : 'Unknown error'}`);
    console.error(`[AuthHunt] Sensitive file scan error for ${fileInfo.path}:`, error);
    return null;
  }
}

export const handler = async (req: Request): Promise<Response> => {
  if (req.method === 'OPTIONS') {
    return new Response(null, { headers: corsHeaders });
  }

  try {
    const { domain, customPaths, additionalPaths } = await req.json();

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
          // ── STEP 1: Establish baseline for soft-404 detection ──
          send('progress', { phase: 'baseline', message: 'Establishing baseline for soft-404 detection...' });

          let baseline: BaselineInfo | undefined;
          try {
            const randomPath = `/this-file-does-not-exist-${Date.now()}.txt`;
            let baseUrl = `https://${domain}${randomPath}`;
            const baseCtrl = new AbortController();
            const baseTimeout = setTimeout(() => baseCtrl.abort(), 10000);
            const baseResp = await fetch(baseUrl, {
              method: 'GET',
              redirect: 'follow',
              signal: baseCtrl.signal,
              headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36' },
            }).catch(async (e: any) => {
              clearTimeout(baseTimeout);
              if (e?.name === 'AbortError' || e?.name === 'TimeoutError') throw e;
              baseUrl = `http://${domain}${randomPath}`;
              return fetch(baseUrl, {
                method: 'GET',
                redirect: 'follow',
                signal: AbortSignal.timeout(10000),
                headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36' },
              });
            });
            clearTimeout(baseTimeout);
            const baseBody = await baseResp.text();
            const titleMatch = baseBody.match(/<title[^>]*>(.*?)<\/title>/i);
            baseline = {
              bodyHash: quickHash(baseBody.slice(0, 3000)),
              contentLength: baseBody.length,
              title: titleMatch?.[1]?.trim() || '',
              statusCode: baseResp.status,
            };
            console.log(`[AuthHunt] Sensitive scan baseline: status=${baseline.statusCode} len=${baseline.contentLength} hash=${baseline.bodyHash}`);
            send('progress', { phase: 'baseline_done', message: `Baseline: HTTP ${baseline.statusCode}, ${baseline.contentLength} bytes` });
          } catch (e) {
            console.log(`[AuthHunt] Baseline failed for sensitive scan, continuing without`);
            send('progress', { phase: 'baseline_done', message: 'Baseline skipped — scanning with reduced accuracy' });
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

          let pathsToScan = [...sensitiveFilePaths, ...dynamicPaths];

          const seenPaths = new Set<string>();
          pathsToScan = pathsToScan.filter(p => {
            if (seenPaths.has(p.path)) return false;
            seenPaths.add(p.path);
            return true;
          });

          if (customPaths && Array.isArray(customPaths)) {
            customPaths.forEach((path: string) => {
              if (!seenPaths.has(path)) {
                seenPaths.add(path);
                pathsToScan.push({ path, category: 'backup', severity: 'medium' });
              }
            });
          }

          if (additionalPaths && Array.isArray(additionalPaths)) {
            additionalPaths.forEach((path: string) => {
              if (!seenPaths.has(path)) {
                seenPaths.add(path);
                let category: SensitiveFileResult['category'] = 'leak';
                let severity: SensitiveFileResult['severity'] = 'medium';

                const lowerPath = path.toLowerCase();
                if (lowerPath.includes('.sql') || lowerPath.includes('.db') || lowerPath.includes('.sqlite')) {
                  category = 'database'; severity = 'critical';
                } else if (lowerPath.includes('.log')) {
                  category = 'log'; severity = 'medium';
                } else if (lowerPath.includes('.bak') || lowerPath.includes('.old') || lowerPath.includes('.zip') || lowerPath.includes('.tar')) {
                  category = 'backup'; severity = 'high';
                } else if (lowerPath.includes('.env') || lowerPath.includes('config') || lowerPath.includes('credential')) {
                  category = 'credentials'; severity = 'critical';
                } else if (lowerPath.includes('.git')) {
                  category = 'git'; severity = 'high';
                } else if (lowerPath.includes('cgi') || lowerPath.includes('.cgi')) {
                  category = 'cgi'; severity = 'medium';
                }

                pathsToScan.push({ path, category, severity });
              }
            });
          }

          send('progress', { phase: 'scanning', tested: 0, total: pathsToScan.length, found: 0, message: `Scanning ${pathsToScan.length} file paths...` });

          // ── STEP 3: Scan in batches with live streaming ──
          const results: SensitiveFileResult[] = [];
          const batchSize = 20; // Reduced from 60 for reliability
          let scannedCount = 0;

          for (let i = 0; i < pathsToScan.length; i += batchSize) {
            const batch = pathsToScan.slice(i, i + batchSize);
            const batchResults = await Promise.all(
              batch.map(fileInfo => scanSensitiveFile(domain, fileInfo, baseline))
            );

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

          // Sort by severity
          const severityOrder: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
          results.sort((a, b) => (severityOrder[a.severity] || 3) - (severityOrder[b.severity] || 3));

          console.log(`[AuthHunt] Found ${results.length} sensitive files`);

          // Send final complete event with all results
          send('complete', {
            results,
            scannedCount: pathsToScan.length,
            foundCount: results.length,
            criticalCount: results.filter(r => r.severity === 'critical').length,
            highCount: results.filter(r => r.severity === 'high').length,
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