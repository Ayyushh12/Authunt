import { serve } from "https://deno.land/std@0.168.0/http/server.ts";

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version',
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

// Core sensitive file definitions with validation rules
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
    // Environment files - CRITICAL
    { path: '/.env', category: 'credentials', severity: 'critical', minEntropy: 3.5, keywords: ['password', 'secret', 'key', 'token', 'database', 'db_'] },
    { path: '/.env.local', category: 'credentials', severity: 'critical', minEntropy: 3.5 },
    { path: '/.env.production', category: 'credentials', severity: 'critical', minEntropy: 3.5 },
    { path: '/.env.backup', category: 'credentials', severity: 'critical', minEntropy: 3.5 },
    { path: '/.env.dev.local', category: 'credentials', severity: 'critical', minEntropy: 3.5 },
    { path: '/.env.development.local', category: 'credentials', severity: 'critical', minEntropy: 3.5 },
    { path: '/.env.prod.local', category: 'credentials', severity: 'critical', minEntropy: 3.5 },
    { path: '/.env.production.local', category: 'credentials', severity: 'critical', minEntropy: 3.5 },
    { path: '/storage/.env', category: 'credentials', severity: 'critical', minEntropy: 3.5 },
    { path: '/app/.env', category: 'credentials', severity: 'critical', minEntropy: 3.5 },

    // Git exposure - CRITICAL
    { path: '/.git/config', category: 'git', severity: 'critical', keywords: ['[remote', 'url =', 'fetch =', '[core]'] },
    { path: '/.git/HEAD', category: 'git', severity: 'high', keywords: ['ref:', 'refs/heads'] },
    { path: '/.git/logs/HEAD', category: 'git', severity: 'high' },
    { path: '/.git/index', category: 'git', severity: 'high' },
    { path: '/.gitignore', category: 'git', severity: 'low' },
    { path: '/.svn/entries', category: 'git', severity: 'high' },
    { path: '/.svn/wc.db', category: 'git', severity: 'critical' },

    // Config backups - CRITICAL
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

    // Database files - CRITICAL
    { path: '/db.sql', category: 'database', severity: 'critical', keywords: ['INSERT INTO', 'CREATE TABLE', 'DROP TABLE', 'mysqldump'] },
    { path: '/database.sql', category: 'database', severity: 'critical' },
    { path: '/backup.sql', category: 'database', severity: 'critical' },
    { path: '/dump.sql', category: 'database', severity: 'critical' },
    { path: '/db_backup.sql', category: 'database', severity: 'critical' },
    { path: '/mysql.sql', category: 'database', severity: 'critical' },
    { path: '/data.sql', category: 'database', severity: 'critical' },
    { path: '/site.sql', category: 'database', severity: 'critical' },
    { path: '/users.sql', category: 'database', severity: 'critical' },

    // Archive backups
    { path: '/backup.zip', category: 'backup', severity: 'high', expectedMime: ['application/zip', 'application/x-zip-compressed', 'application/octet-stream'], minSize: 1000 },
    { path: '/backup.tar.gz', category: 'backup', severity: 'high', minSize: 1000 },
    { path: '/www.zip', category: 'backup', severity: 'high', minSize: 1000 },
    { path: '/site.zip', category: 'backup', severity: 'high', minSize: 1000 },
    { path: '/public_html.zip', category: 'backup', severity: 'high', minSize: 1000 },
    { path: '/htdocs.zip', category: 'backup', severity: 'high', minSize: 1000 },
    { path: '/www-data.zip', category: 'backup', severity: 'high', minSize: 1000 },

    // Log files
    { path: '/error.log', category: 'log', severity: 'medium', keywords: ['error', 'warning', 'fatal', 'exception'] },
    { path: '/debug.log', category: 'log', severity: 'medium' },
    { path: '/access.log', category: 'log', severity: 'medium' },
    { path: '/app.log', category: 'log', severity: 'medium' },
    { path: '/laravel.log', category: 'log', severity: 'medium' },
    { path: '/storage/logs/laravel.log', category: 'log', severity: 'medium' },
    { path: '/wp-content/debug.log', category: 'log', severity: 'medium' },
    { path: '/logs/error.log', category: 'log', severity: 'medium' },
    { path: '/var/log/apache2/error.log', category: 'log', severity: 'medium' },
    { path: '/npm-debug.log', category: 'log', severity: 'low' },
    { path: '/yarn-error.log', category: 'log', severity: 'low' },

    // Source code exposure
    { path: '/phpinfo.php', category: 'source', severity: 'high', keywords: ['PHP Version', 'Configuration', 'php_info'] },
    { path: '/info.php', category: 'source', severity: 'high' },
    { path: '/test.php', category: 'source', severity: 'low' },
    { path: '/debug.php', category: 'source', severity: 'medium' },
    { path: '/adminer.php', category: 'source', severity: 'critical' },
    { path: '/phpmyadmin', category: 'source', severity: 'critical' },

    // Server config
    { path: '/.htpasswd', category: 'credentials', severity: 'critical', minEntropy: 4.0 },
    { path: '/server-status', category: 'config', severity: 'medium', keywords: ['Apache Server Status', 'Server Version'] },
    { path: '/server-info', category: 'config', severity: 'medium' },
    { path: '/_cat/health', category: 'config', severity: 'high' },
    { path: '/_cat/indices', category: 'config', severity: 'high' },
    { path: '/_cluster/health', category: 'config', severity: 'high' },

    // IDE/Editor files
    { path: '/.idea/workspace.xml', category: 'config', severity: 'low' },
    { path: '/.vscode/settings.json', category: 'config', severity: 'low' },
    { path: '/sftp-config.json', category: 'credentials', severity: 'high', keywords: ['host', 'password', 'username', 'privateKey'] },
    { path: '/.composer/composer.json', category: 'config', severity: 'low' },

    // Cloud credentials
    { path: '/.aws/credentials', category: 'credentials', severity: 'critical', keywords: ['aws_access_key_id', 'aws_secret_access_key'] },
    { path: '/aws.yml', category: 'credentials', severity: 'critical' },
    { path: '/.npmrc', category: 'credentials', severity: 'high' },
    { path: '/.dockercfg', category: 'credentials', severity: 'high' },

    // Docker
    { path: '/docker-compose.yml', category: 'config', severity: 'medium' },
    { path: '/docker-compose.override.yml', category: 'config', severity: 'medium' },
    { path: '/Dockerfile', category: 'config', severity: 'low' },

    // Actuator endpoints (Spring Boot)
    { path: '/actuator', category: 'leak', severity: 'high' },
    { path: '/actuator/env', category: 'leak', severity: 'critical' },
    { path: '/actuator/heapdump', category: 'leak', severity: 'critical' },
    { path: '/actuator/configprops', category: 'leak', severity: 'high' },
    { path: '/actuator/mappings', category: 'leak', severity: 'medium' },
    { path: '/actuator/beans', category: 'leak', severity: 'medium' },
    { path: '/actuator/health', category: 'leak', severity: 'low' },

    // Common leaks
    { path: '/.DS_Store', category: 'leak', severity: 'low' },
    { path: '/Thumbs.db', category: 'leak', severity: 'low' },
    { path: '/.redmine', category: 'leak', severity: 'medium' },
    { path: '/crossdomain.xml', category: 'config', severity: 'low' },
    { path: '/clientaccesspolicy.xml', category: 'config', severity: 'low' },

    // ═══ EXTENDED DISCOVERY v4.1 ═══

    // GraphQL / API Introspection
    { path: '/graphql', category: 'leak', severity: 'high', keywords: ['__schema', 'query', 'mutation'] },
    { path: '/graphiql', category: 'leak', severity: 'high' },
    { path: '/playground', category: 'leak', severity: 'high' },
    { path: '/api/graphql', category: 'leak', severity: 'high' },
    { path: '/v1/graphql', category: 'leak', severity: 'high' },
    { path: '/swagger.json', category: 'config', severity: 'high', keywords: ['swagger', 'openapi', 'paths'] },
    { path: '/swagger.yaml', category: 'config', severity: 'high' },
    { path: '/openapi.json', category: 'config', severity: 'high' },
    { path: '/api-docs', category: 'config', severity: 'medium' },
    { path: '/swagger-ui/', category: 'config', severity: 'medium' },
    { path: '/swagger-ui.html', category: 'config', severity: 'medium' },
    { path: '/redoc', category: 'config', severity: 'medium' },

    // Database exposure
    { path: '/redis.conf', category: 'database', severity: 'critical', keywords: ['bind', 'requirepass', 'port'] },
    { path: '/mongod.conf', category: 'database', severity: 'critical' },
    { path: '/pg_hba.conf', category: 'database', severity: 'critical' },
    { path: '/my.cnf', category: 'database', severity: 'critical', keywords: ['password', 'user', 'socket'] },
    { path: '/database.sqlite', category: 'database', severity: 'critical', expectedMime: ['application/octet-stream', 'application/x-sqlite3'] },
    { path: '/data.db', category: 'database', severity: 'critical' },
    { path: '/app.db', category: 'database', severity: 'critical' },
    { path: '/users.db', category: 'database', severity: 'critical' },
    { path: '/export.sql', category: 'database', severity: 'critical' },
    { path: '/production.sql', category: 'database', severity: 'critical' },
    { path: '/schema.sql', category: 'database', severity: 'high' },

    // Firebase / Cloud config
    { path: '/firebase.json', category: 'config', severity: 'high', keywords: ['apiKey', 'authDomain', 'projectId'] },
    { path: '/firebaserc', category: 'config', severity: 'medium' },
    { path: '/__/firebase/init.json', category: 'config', severity: 'high' },
    { path: '/google-services.json', category: 'credentials', severity: 'critical' },
    { path: '/service-account.json', category: 'credentials', severity: 'critical', keywords: ['private_key', 'client_email'] },
    { path: '/gcloud-service-key.json', category: 'credentials', severity: 'critical' },

    // JWT / Auth secrets
    { path: '/jwt.key', category: 'credentials', severity: 'critical', minEntropy: 4.5 },
    { path: '/jwt-secret', category: 'credentials', severity: 'critical' },
    { path: '/private.key', category: 'credentials', severity: 'critical' },
    { path: '/private.pem', category: 'credentials', severity: 'critical' },
    { path: '/public.key', category: 'config', severity: 'medium' },
    { path: '/id_rsa', category: 'credentials', severity: 'critical', keywords: ['RSA PRIVATE KEY', 'OPENSSH'] },
    { path: '/.ssh/id_rsa', category: 'credentials', severity: 'critical' },
    { path: '/.ssh/authorized_keys', category: 'credentials', severity: 'high' },

    // CI/CD Pipeline files
    { path: '/.gitlab-ci.yml', category: 'config', severity: 'high', keywords: ['stage', 'script', 'deploy'] },
    { path: '/Jenkinsfile', category: 'config', severity: 'high', keywords: ['pipeline', 'agent', 'stage'] },
    { path: '/.circleci/config.yml', category: 'config', severity: 'high' },
    { path: '/.github/workflows', category: 'config', severity: 'medium' },
    { path: '/.travis.yml', category: 'config', severity: 'medium' },
    { path: '/bitbucket-pipelines.yml', category: 'config', severity: 'medium' },
    { path: '/Procfile', category: 'config', severity: 'low' },

    // Kubernetes / Container
    { path: '/kubernetes.yml', category: 'config', severity: 'high' },
    { path: '/k8s/', category: 'config', severity: 'high' },
    { path: '/helm/values.yaml', category: 'config', severity: 'high' },
    { path: '/docker-compose.prod.yml', category: 'config', severity: 'high' },
    { path: '/.docker/config.json', category: 'credentials', severity: 'critical' },

    // CMS-specific extended
    { path: '/wp-content/uploads', category: 'leak', severity: 'medium' },
    { path: '/wp-content/plugins', category: 'leak', severity: 'low' },
    { path: '/wp-snapshots/', category: 'backup', severity: 'high' },
    { path: '/wp-admin/install.php', category: 'source', severity: 'high' },
    { path: '/wp-admin/setup-config.php', category: 'source', severity: 'critical' },
    { path: '/sites/default/files/.htaccess', category: 'config', severity: 'medium' },
    { path: '/app/etc/local.xml', category: 'config', severity: 'critical', keywords: ['password', 'host', 'dbname'] },
    { path: '/app/etc/env.php', category: 'config', severity: 'critical' },

    // Server config extended
    { path: '/nginx.conf', category: 'config', severity: 'high', keywords: ['server', 'location', 'proxy_pass'] },
    { path: '/httpd.conf', category: 'config', severity: 'high' },
    { path: '/apache2.conf', category: 'config', severity: 'high' },
    { path: '/conf/server.xml', category: 'config', severity: 'high' },
    { path: '/manager/html', category: 'source', severity: 'high' },
    { path: '/WEB-INF/web.xml', category: 'config', severity: 'critical' },
    { path: '/META-INF/MANIFEST.MF', category: 'config', severity: 'medium' },

    // Package manager
    { path: '/package.json', category: 'config', severity: 'low', keywords: ['dependencies', 'scripts'] },
    { path: '/package-lock.json', category: 'config', severity: 'low' },
    { path: '/yarn.lock', category: 'config', severity: 'low' },
    { path: '/Gemfile', category: 'config', severity: 'low' },
    { path: '/Gemfile.lock', category: 'config', severity: 'low' },
    { path: '/requirements.txt', category: 'config', severity: 'low' },
    { path: '/Pipfile', category: 'config', severity: 'low' },
    { path: '/go.mod', category: 'config', severity: 'low' },
    { path: '/composer.json', category: 'config', severity: 'low' },

    // CGI / Legacy
    { path: '/cgi-bin/', category: 'cgi', severity: 'medium' },
    { path: '/cgi-bin/test-cgi', category: 'cgi', severity: 'medium' },
    { path: '/cgi-bin/printenv', category: 'cgi', severity: 'high' },
    { path: '/cgi-bin/php', category: 'cgi', severity: 'high' },
    { path: '/_vti_bin/', category: 'cgi', severity: 'medium' },
    { path: '/_vti_pvt/', category: 'cgi', severity: 'medium' },

    // More backup patterns
    { path: '/site-backup.zip', category: 'backup', severity: 'high', minSize: 1000 },
    { path: '/full-backup.zip', category: 'backup', severity: 'high', minSize: 1000 },
    { path: '/db-backup.zip', category: 'backup', severity: 'critical', minSize: 1000 },
    { path: '/backup.rar', category: 'backup', severity: 'high', minSize: 1000 },
    { path: '/backup.7z', category: 'backup', severity: 'high', minSize: 1000 },
    { path: '/files.zip', category: 'backup', severity: 'high', minSize: 1000 },
    { path: '/archive.zip', category: 'backup', severity: 'high', minSize: 1000 },
    { path: '/old/', category: 'backup', severity: 'medium' },
    { path: '/bak/', category: 'backup', severity: 'medium' },

    // Error pages / debug
    { path: '/elmah.axd', category: 'log', severity: 'high' },
    { path: '/trace.axd', category: 'log', severity: 'high' },
    { path: '/_debugbar', category: 'leak', severity: 'high' },
    { path: '/__debug__/', category: 'leak', severity: 'high' },
    { path: '/debug/default/view', category: 'leak', severity: 'high' },
    { path: '/_profiler/', category: 'leak', severity: 'high' },
    { path: '/errors/', category: 'log', severity: 'medium' },
  ];

// Validate a sensitive file result
async function scanSensitiveFile(
  domain: string,
  fileInfo: typeof sensitiveFilePaths[0]
): Promise<SensitiveFileResult | null> {
  const url = `https://${domain}${fileInfo.path}`;
  const validationSteps: string[] = [];

  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 10000);

    validationSteps.push(`Request: GET ${fileInfo.path}`);

    const response = await fetch(url, {
      method: 'GET',
      redirect: 'follow',
      signal: controller.signal,
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        'Accept': '*/*',
      },
    });

    clearTimeout(timeoutId);

    validationSteps.push(`Response: HTTP ${response.status}`);

    // Skip 404s and server errors
    if (response.status === 404 || response.status >= 500) {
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
      fileInfo.path.includes('actuator');

    if (isHtmlPage && hasErrorIndicators && !allowsHtml) {
      validationSteps.push('Skip: HTML error page disguised as 200');
      return null;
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

    // Default validation for 200 with content
    if (!isValid && response.status === 200 && contentLength > 50) {
      if (fileInfo.severity === 'critical' || fileInfo.severity === 'high') {
        validationReason = 'Requires manual verification';
        validationSteps.push('⚠ High severity - requires manual verification');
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

    if (!isValid) return null;

    // Create sanitized preview
    let preview = '';
    if (isValid && body.length > 0 && fileInfo.category !== 'backup') {
      preview = body.slice(0, 200)
        .replace(/password\s*[:=]\s*['"]?[^'"\s\n]+['"]?/gi, 'password=***REDACTED***')
        .replace(/secret\s*[:=]\s*['"]?[^'"\s\n]+['"]?/gi, 'secret=***REDACTED***')
        .replace(/key\s*[:=]\s*['"]?[^'"\s\n]+['"]?/gi, 'key=***REDACTED***')
        .replace(/token\s*[:=]\s*['"]?[^'"\s\n]+['"]?/gi, 'token=***REDACTED***')
        .replace(/api_?key\s*[:=]\s*['"]?[^'"\s\n]+['"]?/gi, 'api_key=***REDACTED***')
        .replace(/aws_\w+\s*[:=]\s*['"]?[^'"\s\n]+['"]?/gi, 'aws_***=***REDACTED***');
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
    };

  } catch (error) {
    validationSteps.push(`Error: ${error instanceof Error ? error.message : 'Unknown error'}`);
    console.error(`[AuthHunt] Sensitive file scan error for ${fileInfo.path}:`, error);
    return null;
  }
}

serve(async (req) => {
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

    // Combine default paths with custom paths
    let pathsToScan = [...sensitiveFilePaths];

    // Add custom paths from user
    if (customPaths && Array.isArray(customPaths)) {
      customPaths.forEach((path: string) => {
        if (!pathsToScan.some(p => p.path === path)) {
          pathsToScan.push({
            path,
            category: 'backup',
            severity: 'medium',
          });
        }
      });
    }

    // Add additional paths from loaded wordlists
    if (additionalPaths && Array.isArray(additionalPaths)) {
      additionalPaths.forEach((path: string) => {
        if (!pathsToScan.some(p => p.path === path)) {
          // Determine category based on extension
          let category: SensitiveFileResult['category'] = 'leak';
          let severity: SensitiveFileResult['severity'] = 'medium';

          const lowerPath = path.toLowerCase();
          if (lowerPath.includes('.sql') || lowerPath.includes('.db') || lowerPath.includes('.sqlite')) {
            category = 'database';
            severity = 'critical';
          } else if (lowerPath.includes('.log')) {
            category = 'log';
            severity = 'medium';
          } else if (lowerPath.includes('.bak') || lowerPath.includes('.old') || lowerPath.includes('.zip') || lowerPath.includes('.tar')) {
            category = 'backup';
            severity = 'high';
          } else if (lowerPath.includes('.env') || lowerPath.includes('config') || lowerPath.includes('credential')) {
            category = 'credentials';
            severity = 'critical';
          } else if (lowerPath.includes('.git')) {
            category = 'git';
            severity = 'high';
          } else if (lowerPath.includes('cgi') || lowerPath.includes('.cgi')) {
            category = 'cgi';
            severity = 'medium';
          }

          pathsToScan.push({ path, category, severity });
        }
      });
    }

    const results: SensitiveFileResult[] = [];
    const batchSize = 5;

    for (let i = 0; i < pathsToScan.length; i += batchSize) {
      const batch = pathsToScan.slice(i, i + batchSize);
      const batchResults = await Promise.all(
        batch.map(fileInfo => scanSensitiveFile(domain, fileInfo))
      );

      for (const result of batchResults) {
        if (result && result.isValid) {
          results.push(result);
        }
      }
    }

    // Sort by severity
    const severityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
    results.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity]);

    console.log(`[AuthHunt] Found ${results.length} sensitive files`);

    return new Response(
      JSON.stringify({
        results,
        scannedCount: pathsToScan.length,
        foundCount: results.length,
        criticalCount: results.filter(r => r.severity === 'critical').length,
        highCount: results.filter(r => r.severity === 'high').length,
      }),
      { headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    );

  } catch (error) {
    console.error('[AuthHunt] Sensitive file scan error:', error);
    return new Response(
      JSON.stringify({ error: error instanceof Error ? error.message : 'Scan failed' }),
      { status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    );
  }
});
