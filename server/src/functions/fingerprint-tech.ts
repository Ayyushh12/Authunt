

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, content-type',
};

interface TechEvidence {
  signal: string;
  source: 'header' | 'html' | 'cookie' | 'js' | 'directory' | 'behavior';
  detail: string;
}

interface DetectedTechnology {
  name: string;
  confidence: number;
  evidence: TechEvidence[];
  category: 'cms' | 'framework' | 'server' | 'language' | 'hosting' | 'waf' | 'panel';
}

interface TechFingerprint {
  server: string | null;
  backend: string | null;
  cms: string | null;
  framework: string | null;
  adminFramework: string | null;
  confidence: number;
  headers: Record<string, string>;
  technologies: string[];
  recommendedPaths: string[];
  // v4: Per-technology evidence
  detectedStack: DetectedTechnology[];
}

// ============================================================
// MULTI-SIGNAL TECHNOLOGY DETECTION — v4
// Each detection must have evidence trail and confidence %
// ============================================================
function detectTechnologies(html: string, headers: Record<string, string>, cookies: string): TechFingerprint {
  const lowerHtml = html.toLowerCase();
  const detectedStack: DetectedTechnology[] = [];
  let server: string | null = null;
  let backend: string | null = null;
  let cms: string | null = null;
  let framework: string | null = null;
  let adminFramework: string | null = null;
  const recommendedPaths: string[] = [];

  // ── SERVER DETECTION ──
  const serverHeader = headers['server']?.toLowerCase() || '';
  if (serverHeader.includes('nginx')) {
    server = 'Nginx';
    detectedStack.push({
      name: 'Nginx', confidence: 95, category: 'server',
      evidence: [{ signal: 'Server header', source: 'header', detail: `Server: ${headers['server']}` }],
    });
  } else if (serverHeader.includes('apache')) {
    server = 'Apache';
    detectedStack.push({
      name: 'Apache', confidence: 95, category: 'server',
      evidence: [{ signal: 'Server header', source: 'header', detail: `Server: ${headers['server']}` }],
    });
  } else if (serverHeader.includes('iis') || serverHeader.includes('microsoft')) {
    server = 'IIS';
    detectedStack.push({
      name: 'Microsoft IIS', confidence: 95, category: 'server',
      evidence: [{ signal: 'Server header', source: 'header', detail: `Server: ${headers['server']}` }],
    });
    recommendedPaths.push('/admin/login.aspx', '/web.config.bak', '/Administration');
  } else if (serverHeader.includes('litespeed')) {
    server = 'LiteSpeed';
    detectedStack.push({
      name: 'LiteSpeed', confidence: 90, category: 'server',
      evidence: [{ signal: 'Server header', source: 'header', detail: `Server: ${headers['server']}` }],
    });
  } else if (serverHeader.includes('cloudflare')) {
    detectedStack.push({
      name: 'Cloudflare', confidence: 95, category: 'hosting',
      evidence: [{ signal: 'Server header', source: 'header', detail: 'Cloudflare proxy detected' }],
    });
  }

  // Additional Cloudflare signals
  if (headers['cf-ray'] || headers['cf-cache-status']) {
    const existing = detectedStack.find(t => t.name === 'Cloudflare');
    if (existing) {
      existing.evidence.push({ signal: 'CF-Ray header', source: 'header', detail: `CF-Ray: ${headers['cf-ray'] || 'present'}` });
      existing.confidence = Math.min(100, existing.confidence + 5);
    } else {
      detectedStack.push({
        name: 'Cloudflare', confidence: 85, category: 'hosting',
        evidence: [{ signal: 'CF-Ray header', source: 'header', detail: 'Cloudflare CDN/WAF headers detected' }],
      });
    }
  }

  // ── BACKEND LANGUAGE ──
  const poweredBy = headers['x-powered-by']?.toLowerCase() || '';
  if (poweredBy.includes('php')) {
    backend = 'PHP';
    const ev: TechEvidence[] = [{ signal: 'X-Powered-By header', source: 'header', detail: `X-Powered-By: ${headers['x-powered-by']}` }];
    if (headers['set-cookie']?.includes('PHPSESSID')) {
      ev.push({ signal: 'PHPSESSID cookie', source: 'cookie', detail: 'PHP session cookie found' });
    }
    detectedStack.push({ name: 'PHP', confidence: 90, category: 'language', evidence: ev });
    recommendedPaths.push('/admin.php', '/login.php', '/config.php.bak');
  } else if (poweredBy.includes('asp.net')) {
    backend = 'ASP.NET';
    detectedStack.push({
      name: 'ASP.NET', confidence: 90, category: 'language',
      evidence: [{ signal: 'X-Powered-By header', source: 'header', detail: `X-Powered-By: ${headers['x-powered-by']}` }],
    });
    recommendedPaths.push('/admin/login.aspx', '/web.config.bak', '/bin/');
  } else if (poweredBy.includes('express')) {
    backend = 'Node.js';
    detectedStack.push({
      name: 'Express.js', confidence: 85, category: 'framework',
      evidence: [{ signal: 'X-Powered-By header', source: 'header', detail: 'Express.js backend' }],
    });
    recommendedPaths.push('/admin', '/api/admin', '/.env');
  }

  // PHP from PHPSESSID without X-Powered-By
  if (!backend && headers['set-cookie']?.includes('PHPSESSID')) {
    backend = 'PHP';
    detectedStack.push({
      name: 'PHP', confidence: 75, category: 'language',
      evidence: [{ signal: 'PHPSESSID cookie', source: 'cookie', detail: 'PHP session cookie detected' }],
    });
  }

  // ── CMS DETECTION — MULTI-SIGNAL ──

  // WordPress
  const wpSignals: TechEvidence[] = [];
  if (lowerHtml.includes('wp-content')) wpSignals.push({ signal: 'wp-content directory', source: 'html', detail: 'References to /wp-content/ in HTML' });
  if (lowerHtml.includes('wp-includes')) wpSignals.push({ signal: 'wp-includes directory', source: 'html', detail: 'References to /wp-includes/ in HTML' });
  if (lowerHtml.includes('wordpress')) wpSignals.push({ signal: 'WordPress keyword', source: 'html', detail: 'WordPress mentioned in HTML' });
  if (cookies.includes('wordpress')) wpSignals.push({ signal: 'WordPress cookie', source: 'cookie', detail: 'WordPress session cookie' });
  if (headers['x-pingback']) wpSignals.push({ signal: 'X-Pingback header', source: 'header', detail: 'WordPress pingback endpoint' });
  if (lowerHtml.includes('wp-json')) wpSignals.push({ signal: 'WP-JSON API', source: 'html', detail: 'WordPress REST API endpoint' });
  if (html.includes('name="generator" content="WordPress')) wpSignals.push({ signal: 'Meta generator', source: 'html', detail: 'WordPress generator meta tag' });

  if (wpSignals.length >= 2) {
    cms = 'WordPress';
    detectedStack.push({
      name: 'WordPress', confidence: Math.min(98, 50 + wpSignals.length * 12), category: 'cms', evidence: wpSignals,
    });
    recommendedPaths.push('/wp-admin', '/wp-login.php', '/wp-config.php.bak', '/wp-config.php.old', '/wp-content/debug.log', '/.wp-config.php.swp', '/xmlrpc.php');
  }

  // Joomla
  const joomlaSignals: TechEvidence[] = [];
  if (lowerHtml.includes('/media/jui/')) joomlaSignals.push({ signal: 'JUI media path', source: 'html', detail: '/media/jui/ directory reference' });
  if (lowerHtml.includes('joomla')) joomlaSignals.push({ signal: 'Joomla keyword', source: 'html', detail: 'Joomla mentioned in HTML' });
  if (html.includes('Joomla!')) joomlaSignals.push({ signal: 'Joomla! brand', source: 'html', detail: 'Joomla! brand name in source' });
  if (lowerHtml.includes('/administrator/')) joomlaSignals.push({ signal: 'Administrator path', source: 'html', detail: 'Joomla /administrator/ path' });
  if (html.includes('name="generator" content="Joomla')) joomlaSignals.push({ signal: 'Meta generator', source: 'html', detail: 'Joomla generator meta tag' });

  if (joomlaSignals.length >= 2) {
    cms = cms || 'Joomla';
    detectedStack.push({
      name: 'Joomla', confidence: Math.min(95, 50 + joomlaSignals.length * 12), category: 'cms', evidence: joomlaSignals,
    });
    recommendedPaths.push('/administrator', '/administrator/index.php', '/configuration.php.bak', '/htaccess.txt');
  }

  // Drupal
  const drupalSignals: TechEvidence[] = [];
  if (lowerHtml.includes('drupal')) drupalSignals.push({ signal: 'Drupal keyword', source: 'html', detail: 'Drupal mentioned in HTML' });
  if (lowerHtml.includes('/sites/default/')) drupalSignals.push({ signal: 'Sites/default path', source: 'html', detail: 'Drupal /sites/default/ directory' });
  if (lowerHtml.includes('/misc/drupal.js')) drupalSignals.push({ signal: 'Drupal.js', source: 'html', detail: 'Drupal core JavaScript file' });
  if (headers['x-drupal-cache']) drupalSignals.push({ signal: 'X-Drupal-Cache header', source: 'header', detail: 'Drupal cache header' });
  if (headers['x-generator']?.includes('Drupal')) drupalSignals.push({ signal: 'X-Generator header', source: 'header', detail: 'Drupal generator header' });

  if (drupalSignals.length >= 2) {
    cms = cms || 'Drupal';
    detectedStack.push({
      name: 'Drupal', confidence: Math.min(95, 50 + drupalSignals.length * 12), category: 'cms', evidence: drupalSignals,
    });
    recommendedPaths.push('/admin', '/user/login', '/sites/default/settings.php.bak', '/CHANGELOG.txt');
  }

  // Magento
  const magentoSignals: TechEvidence[] = [];
  if (lowerHtml.includes('magento')) magentoSignals.push({ signal: 'Magento keyword', source: 'html', detail: 'Magento mentioned in HTML' });
  if (lowerHtml.includes('mage/')) magentoSignals.push({ signal: 'Mage directory', source: 'html', detail: 'Magento /mage/ path' });
  if (cookies.includes('magento')) magentoSignals.push({ signal: 'Magento cookie', source: 'cookie', detail: 'Magento session cookie' });
  if (headers['x-magento-vary']) magentoSignals.push({ signal: 'X-Magento-Vary header', source: 'header', detail: 'Magento vary header' });

  if (magentoSignals.length >= 1) {
    cms = cms || 'Magento';
    detectedStack.push({
      name: 'Magento', confidence: Math.min(92, 40 + magentoSignals.length * 18), category: 'cms', evidence: magentoSignals,
    });
    recommendedPaths.push('/admin', '/downloader', '/app/etc/local.xml.bak', '/var/log/system.log', '/storage/logs', '/artisan');
  }

  // Shopify
  const shopifySignals: TechEvidence[] = [];
  if (lowerHtml.includes('shopify')) shopifySignals.push({ signal: 'Shopify keyword', source: 'html', detail: 'Shopify in HTML' });
  if (lowerHtml.includes('cdn.shopify.com')) shopifySignals.push({ signal: 'Shopify CDN', source: 'html', detail: 'cdn.shopify.com resources' });
  if (headers['x-shopify-stage']) shopifySignals.push({ signal: 'X-Shopify-Stage header', source: 'header', detail: 'Shopify stage header' });

  if (shopifySignals.length >= 1) {
    cms = cms || 'Shopify';
    detectedStack.push({
      name: 'Shopify', confidence: Math.min(90, 45 + shopifySignals.length * 15), category: 'cms', evidence: shopifySignals,
    });
    recommendedPaths.push('/admin');
  }

  // ── FRAMEWORK DETECTION — MULTI-SIGNAL ──

  // Laravel
  const laravelSignals: TechEvidence[] = [];
  if (cookies.includes('laravel_session')) laravelSignals.push({ signal: 'Laravel session cookie', source: 'cookie', detail: 'laravel_session cookie detected' });
  if (lowerHtml.includes('laravel')) laravelSignals.push({ signal: 'Laravel keyword', source: 'html', detail: 'Laravel mentioned in HTML' });
  if (html.includes('csrf-token')) laravelSignals.push({ signal: 'CSRF token meta', source: 'html', detail: 'CSRF token meta tag (common in Laravel)' });
  if (cookies.includes('XSRF-TOKEN')) laravelSignals.push({ signal: 'XSRF-TOKEN cookie', source: 'cookie', detail: 'Laravel XSRF protection cookie' });

  if (laravelSignals.length >= 1) {
    framework = framework || 'Laravel';
    detectedStack.push({
      name: 'Laravel', confidence: Math.min(92, 40 + laravelSignals.length * 18), category: 'framework', evidence: laravelSignals,
    });
    recommendedPaths.push('/admin', '/nova', '/horizon', '/telescope', '/log-viewer', '/storage/.env', '/.env', '/storage/logs/laravel.log');
  }

  // Django
  const djangoSignals: TechEvidence[] = [];
  if (cookies.includes('csrftoken')) djangoSignals.push({ signal: 'Django CSRF cookie', source: 'cookie', detail: 'csrftoken cookie (Django default)' });
  if (lowerHtml.includes('django')) djangoSignals.push({ signal: 'Django keyword', source: 'html', detail: 'Django mentioned in HTML' });
  if (lowerHtml.includes('__admin_media_prefix__')) djangoSignals.push({ signal: 'Admin media prefix', source: 'html', detail: 'Django admin media prefix JS global' });

  if (djangoSignals.length >= 1) {
    framework = framework || 'Django';
    detectedStack.push({
      name: 'Django', confidence: Math.min(90, 45 + djangoSignals.length * 15), category: 'framework', evidence: djangoSignals,
    });
    recommendedPaths.push('/admin', '/admin/login', '/settings.py.bak', '/static/admin/');
  }

  // Spring Boot
  const springSignals: TechEvidence[] = [];
  if (headers['x-application-context']) springSignals.push({ signal: 'X-Application-Context header', source: 'header', detail: 'Spring Boot application context header' });
  if (lowerHtml.includes('spring')) springSignals.push({ signal: 'Spring keyword', source: 'html', detail: 'Spring mentioned in HTML' });
  if (html.includes('whitelabel error page')) springSignals.push({ signal: 'Whitelabel error', source: 'html', detail: 'Spring Boot default error page' });

  if (springSignals.length >= 1) {
    framework = framework || 'Spring Boot';
    detectedStack.push({
      name: 'Spring Boot', confidence: Math.min(90, 40 + springSignals.length * 18), category: 'framework', evidence: springSignals,
    });
    recommendedPaths.push('/actuator', '/actuator/health', '/actuator/env', '/admin', '/swagger-ui.html', '/api-docs');
  }

  // Ruby on Rails
  const railsSignals: TechEvidence[] = [];
  if (html.includes('csrf-param')) railsSignals.push({ signal: 'CSRF param meta', source: 'html', detail: 'Rails CSRF param meta tag' });
  if (cookies.includes('_session') && lowerHtml.includes('rails')) railsSignals.push({ signal: 'Rails session cookie', source: 'cookie', detail: 'Rails session cookie pattern' });

  if (railsSignals.length >= 1) {
    framework = framework || 'Ruby on Rails';
    detectedStack.push({
      name: 'Ruby on Rails', confidence: Math.min(85, 45 + railsSignals.length * 18), category: 'framework', evidence: railsSignals,
    });
    recommendedPaths.push('/admin', '/rails/info', '/sidekiq');
  }

  // Next.js
  const nextSignals: TechEvidence[] = [];
  if (lowerHtml.includes('__next')) nextSignals.push({ signal: '__NEXT_DATA__', source: 'html', detail: 'Next.js data payload in HTML' });
  if (lowerHtml.includes('_next/static')) nextSignals.push({ signal: '_next/static path', source: 'html', detail: 'Next.js static assets path' });

  if (nextSignals.length >= 1) {
    framework = framework || 'Next.js';
    detectedStack.push({
      name: 'Next.js', confidence: Math.min(92, 50 + nextSignals.length * 20), category: 'framework', evidence: nextSignals,
    });
    recommendedPaths.push('/admin', '/api/admin', '/_next/');
  }

  // ── ADMIN PANELS ──
  if (html.includes('cPanel') || html.includes('cpanel')) {
    adminFramework = 'cPanel';
    detectedStack.push({
      name: 'cPanel', confidence: 90, category: 'panel',
      evidence: [{ signal: 'cPanel keyword', source: 'html', detail: 'cPanel control panel detected' }],
    });
    recommendedPaths.push('/cpanel', '/whm', ':2083', ':2082');
  }

  if (html.includes('Plesk') || html.includes('plesk')) {
    adminFramework = adminFramework || 'Plesk';
    detectedStack.push({
      name: 'Plesk', confidence: 85, category: 'panel',
      evidence: [{ signal: 'Plesk keyword', source: 'html', detail: 'Plesk control panel detected' }],
    });
    recommendedPaths.push(':8443', '/plesk');
  }

  // ── EXTENDED TECHNOLOGY DETECTION v4.1 ──

  // Wix
  if (lowerHtml.includes('wix.com') || lowerHtml.includes('wixstatic.com') || lowerHtml.includes('_wix_browser_sess')) {
    const wixEv: TechEvidence[] = [];
    if (lowerHtml.includes('wix.com')) wixEv.push({ signal: 'Wix.com reference', source: 'html', detail: 'Wix platform reference in HTML' });
    if (lowerHtml.includes('wixstatic.com')) wixEv.push({ signal: 'Wix static CDN', source: 'html', detail: 'Wix static asset CDN' });
    cms = cms || 'Wix';
    detectedStack.push({ name: 'Wix', confidence: Math.min(95, 50 + wixEv.length * 20), category: 'cms', evidence: wixEv });
  }

  // Squarespace
  if (lowerHtml.includes('squarespace') || lowerHtml.includes('static.squarespace.com')) {
    const sqEv: TechEvidence[] = [];
    if (lowerHtml.includes('squarespace')) sqEv.push({ signal: 'Squarespace keyword', source: 'html', detail: 'Squarespace in HTML' });
    if (lowerHtml.includes('static.squarespace.com')) sqEv.push({ signal: 'Squarespace CDN', source: 'html', detail: 'Squarespace static CDN' });
    cms = cms || 'Squarespace';
    detectedStack.push({ name: 'Squarespace', confidence: Math.min(92, 55 + sqEv.length * 18), category: 'cms', evidence: sqEv });
  }

  // Ghost CMS
  const ghostSignals: TechEvidence[] = [];
  if (lowerHtml.includes('ghost-url')) ghostSignals.push({ signal: 'ghost-url meta', source: 'html', detail: 'Ghost CMS URL meta tag' });
  if (lowerHtml.includes('ghost.org')) ghostSignals.push({ signal: 'ghost.org reference', source: 'html', detail: 'Ghost.org in HTML' });
  if (lowerHtml.includes('content/images/')) ghostSignals.push({ signal: 'Ghost images path', source: 'html', detail: 'Ghost default image path' });
  if (ghostSignals.length >= 1) {
    cms = cms || 'Ghost';
    detectedStack.push({ name: 'Ghost', confidence: Math.min(90, 45 + ghostSignals.length * 15), category: 'cms', evidence: ghostSignals });
    recommendedPaths.push('/ghost', '/ghost/api/v3/', '/ghost/api/admin/');
  }

  // PrestaShop
  const prestaSignals: TechEvidence[] = [];
  if (lowerHtml.includes('prestashop')) prestaSignals.push({ signal: 'PrestaShop keyword', source: 'html', detail: 'PrestaShop in HTML' });
  if (lowerHtml.includes('/modules/prestashop')) prestaSignals.push({ signal: 'PrestaShop modules', source: 'html', detail: 'PrestaShop modules directory' });
  if (cookies.includes('PrestaShop')) prestaSignals.push({ signal: 'PrestaShop cookie', source: 'cookie', detail: 'PrestaShop session cookie' });
  if (prestaSignals.length >= 1) {
    cms = cms || 'PrestaShop';
    detectedStack.push({ name: 'PrestaShop', confidence: Math.min(90, 45 + prestaSignals.length * 15), category: 'cms', evidence: prestaSignals });
    recommendedPaths.push('/admin-dev', '/admin123', '/backoffice');
  }

  // Strapi
  const strapiSignals: TechEvidence[] = [];
  if (lowerHtml.includes('strapi')) strapiSignals.push({ signal: 'Strapi keyword', source: 'html', detail: 'Strapi in HTML' });
  if (headers['x-powered-by']?.toLowerCase().includes('strapi')) strapiSignals.push({ signal: 'Strapi header', source: 'header', detail: 'Strapi X-Powered-By' });
  if (strapiSignals.length >= 1) {
    framework = framework || 'Strapi';
    detectedStack.push({ name: 'Strapi', confidence: Math.min(88, 50 + strapiSignals.length * 18), category: 'framework', evidence: strapiSignals });
    recommendedPaths.push('/admin', '/strapi', '/api');
  }

  // Gatsby
  if (lowerHtml.includes('gatsby') || lowerHtml.includes('__gatsby')) {
    const ev: TechEvidence[] = [{ signal: 'Gatsby data', source: 'html', detail: 'Gatsby static site generator detected' }];
    framework = framework || 'Gatsby';
    detectedStack.push({ name: 'Gatsby', confidence: 82, category: 'framework', evidence: ev });
  }

  // Nuxt.js
  const nuxtSignals: TechEvidence[] = [];
  if (lowerHtml.includes('__nuxt')) nuxtSignals.push({ signal: '__nuxt payload', source: 'html', detail: 'Nuxt.js data payload' });
  if (lowerHtml.includes('_nuxt/')) nuxtSignals.push({ signal: '_nuxt/ assets', source: 'html', detail: 'Nuxt.js asset path' });
  if (nuxtSignals.length >= 1) {
    framework = framework || 'Nuxt.js';
    detectedStack.push({ name: 'Nuxt.js', confidence: Math.min(90, 50 + nuxtSignals.length * 20), category: 'framework', evidence: nuxtSignals });
    recommendedPaths.push('/admin', '/api/', '/_nuxt/');
  }

  // Angular
  if (lowerHtml.includes('ng-app') || lowerHtml.includes('ng-version') || lowerHtml.includes('angular')) {
    const ev: TechEvidence[] = [];
    if (lowerHtml.includes('ng-version')) ev.push({ signal: 'ng-version attribute', source: 'html', detail: 'Angular version attribute' });
    if (lowerHtml.includes('ng-app')) ev.push({ signal: 'ng-app directive', source: 'html', detail: 'AngularJS ng-app directive' });
    if (lowerHtml.includes('angular')) ev.push({ signal: 'Angular keyword', source: 'html', detail: 'Angular in HTML' });
    framework = framework || 'Angular';
    detectedStack.push({ name: 'Angular', confidence: Math.min(88, 45 + ev.length * 15), category: 'framework', evidence: ev });
  }

  // Vue.js
  if (lowerHtml.includes('vue') && (lowerHtml.includes('v-app') || lowerHtml.includes('data-v-') || lowerHtml.includes('vue.js'))) {
    const ev: TechEvidence[] = [];
    if (lowerHtml.includes('data-v-')) ev.push({ signal: 'data-v- attributes', source: 'html', detail: 'Vue.js scoped CSS attributes' });
    if (lowerHtml.includes('vue.js') || lowerHtml.includes('vue.min.js')) ev.push({ signal: 'Vue.js script', source: 'html', detail: 'Vue.js script inclusion' });
    framework = framework || 'Vue.js';
    detectedStack.push({ name: 'Vue.js', confidence: Math.min(85, 50 + ev.length * 15), category: 'framework', evidence: ev });
  }

  // React (standalone, not Next.js)
  if (!detectedStack.find(t => t.name === 'Next.js') && (lowerHtml.includes('react') || lowerHtml.includes('__react'))) {
    if (lowerHtml.includes('data-reactroot') || lowerHtml.includes('_reactroot') || lowerHtml.includes('react-app')) {
      const ev: TechEvidence[] = [{ signal: 'React root element', source: 'html', detail: 'React application root detected' }];
      framework = framework || 'React';
      detectedStack.push({ name: 'React', confidence: 75, category: 'framework', evidence: ev });
    }
  }

  // Tomcat
  if (serverHeader.includes('tomcat') || serverHeader.includes('coyote') || lowerHtml.includes('apache tomcat')) {
    const ev: TechEvidence[] = [{ signal: 'Tomcat server', source: 'header', detail: 'Apache Tomcat detected' }];
    server = server || 'Tomcat';
    detectedStack.push({ name: 'Tomcat', confidence: 90, category: 'server', evidence: ev });
    recommendedPaths.push('/manager/html', '/host-manager/html', '/WEB-INF/web.xml', '/status');
  }

  // Caddy
  if (serverHeader.includes('caddy')) {
    server = server || 'Caddy';
    detectedStack.push({
      name: 'Caddy', confidence: 90, category: 'server',
      evidence: [{ signal: 'Caddy server header', source: 'header', detail: 'Caddy web server' }],
    });
  }

  // WAF Detection — Akamai, AWS WAF, Sucuri
  if (headers['x-akamai-transformed'] || headers['akamai-origin-hop']) {
    detectedStack.push({
      name: 'Akamai', confidence: 90, category: 'waf',
      evidence: [{ signal: 'Akamai headers', source: 'header', detail: 'Akamai CDN/WAF headers present' }],
    });
  }
  if (headers['x-amzn-requestid'] || headers['x-amz-cf-id'] || headers['x-amz-apigw-id']) {
    detectedStack.push({
      name: 'AWS', confidence: 85, category: 'hosting',
      evidence: [{ signal: 'AWS headers', source: 'header', detail: 'AWS infrastructure headers' }],
    });
  }
  if (headers['x-sucuri-id'] || (serverHeader.includes('sucuri') || lowerHtml.includes('sucuri'))) {
    detectedStack.push({
      name: 'Sucuri WAF', confidence: 90, category: 'waf',
      evidence: [{ signal: 'Sucuri detection', source: 'header', detail: 'Sucuri WAF/CDN detected' }],
    });
  }

  // Calculate overall confidence
  const allNames = detectedStack.map(t => t.name);
  const overallConfidence = detectedStack.length > 0
    ? Math.round(detectedStack.reduce((sum, t) => sum + t.confidence, 0) / detectedStack.length)
    : 10;

  return {
    server,
    backend,
    cms,
    framework,
    adminFramework,
    confidence: overallConfidence,
    headers,
    technologies: [...new Set(allNames)],
    recommendedPaths: [...new Set(recommendedPaths)],
    detectedStack,
  };
}

// Generate adaptive wordlist
function generateAdaptiveWordlist(fingerprint: TechFingerprint): {
  high: string[];
  medium: string[];
  low: string[];
} {
  const high: string[] = [];
  const medium: string[] = [];
  const low: string[] = [];

  high.push('/admin', '/login', '/admin/login', '/dashboard');

  if (fingerprint.cms === 'WordPress') {
    high.push('/wp-admin', '/wp-login.php', '/wp-admin/admin-ajax.php');
    medium.push('/wp-config.php.bak', '/wp-config.php.old', '/wp-content/debug.log');
    low.push('/xmlrpc.php', '/wp-json/', '/wp-includes/');
  }

  if (fingerprint.cms === 'Joomla') {
    high.push('/administrator', '/administrator/index.php');
    medium.push('/configuration.php.bak', '/libraries/');
  }

  if (fingerprint.cms === 'Drupal') {
    high.push('/user/login', '/admin');
    medium.push('/sites/default/settings.php', '/CHANGELOG.txt');
  }

  if (fingerprint.framework === 'Laravel') {
    high.push('/nova', '/horizon', '/telescope');
    medium.push('/.env', '/storage/logs/laravel.log', '/log-viewer');
    low.push('/storage/.env', '/vendor/');
  }

  if (fingerprint.framework === 'Django') {
    high.push('/admin/', '/admin/login/');
    medium.push('/static/admin/', '/media/');
  }

  if (fingerprint.framework === 'Spring Boot') {
    high.push('/actuator', '/actuator/health', '/swagger-ui.html');
    medium.push('/actuator/env', '/api-docs', '/h2-console');
  }

  if (fingerprint.backend === 'ASP.NET') {
    high.push('/admin/login.aspx', '/Admin/');
    medium.push('/web.config.bak', '/Global.asax');
    low.push('/bin/', '/App_Data/');
  }

  if (fingerprint.backend === 'PHP') {
    medium.push('/config.php.bak', '/phpinfo.php', '/info.php');
    low.push('/phpmyadmin/', '/pma/', '/mysql/');
  }

  if (fingerprint.adminFramework === 'cPanel') {
    high.push('/cpanel', '/webmail');
  }

  fingerprint.recommendedPaths.forEach(path => {
    if (!high.includes(path) && !medium.includes(path)) {
      medium.push(path);
    }
  });

  return {
    high: [...new Set(high)],
    medium: [...new Set(medium)],
    low: [...new Set(low)],
  };
}

export const handler = async (req: Request): Promise<Response> => {
  if (req.method === 'OPTIONS') {
    return new Response(null, { headers: corsHeaders });
  }

  try {
    const { domain } = await req.json();

    if (!domain) {
      return new Response(
        JSON.stringify({ error: 'Domain is required' }),
        { status: 400, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
      );
    }

    console.log(`[AuthHunt] Fingerprinting technology stack for ${domain}`);

    let url = `https://${domain}`;
    let controller = new AbortController();
    let timeoutId = setTimeout(() => controller.abort(), 15000);

    let html = '';
    const headers: Record<string, string> = {};
    let cookies = '';

    const defaultHeaders = {
      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
      'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
      'Accept-Language': 'en-US,en;q=0.5',
    };

    try {
      const response = await fetch(url, {
        method: 'GET',
        redirect: 'follow',
        signal: controller.signal,
        headers: defaultHeaders,
      }).catch(async (e: any) => {
        clearTimeout(timeoutId);
        if (e?.name === 'AbortError' || e?.name === 'TimeoutError') throw e;
        url = `http://${domain}`;
        controller = new AbortController();
        timeoutId = setTimeout(() => controller.abort(), 15000);
        return fetch(url, {
          method: 'GET',
          redirect: 'follow',
          signal: controller.signal,
          headers: defaultHeaders,
        });
      });

      response.headers.forEach((value, key) => {
        headers[key.toLowerCase()] = value;
      });
      cookies = headers['set-cookie'] || '';

      html = await response.text();
      clearTimeout(timeoutId);
    } catch (error) {
      clearTimeout(timeoutId);
      console.error('[AuthHunt] Failed to fetch homepage:', error);
    }

    // Check robots.txt
    let robotsHints: string[] = [];
    try {
      const robotsRes = await fetch(`https://${domain}/robots.txt`, {
        signal: AbortSignal.timeout(10000),
      });
      if (robotsRes.ok) {
        const robotsTxt = await robotsRes.text();
        const matches = robotsTxt.match(/Disallow:\s*([^\s]+)/gi);
        if (matches) {
          robotsHints = matches
            .map(m => m.replace(/Disallow:\s*/i, '').trim())
            .filter(p => p.includes('admin') || p.includes('login') || p.includes('dashboard') || p.includes('panel'));
        }
      } else {
        try { await robotsRes.text(); } catch { } // FIX STUCK/HANG: Consume body early to drop TCP socket
      }
    } catch {
      // Ignore robots.txt errors
    }

    const fingerprint = detectTechnologies(html, headers, cookies);
    const adaptiveWordlist = generateAdaptiveWordlist(fingerprint);

    robotsHints.forEach(hint => {
      if (!adaptiveWordlist.high.includes(hint) && !adaptiveWordlist.medium.includes(hint)) {
        adaptiveWordlist.medium.push(hint);
      }
    });

    console.log(`[AuthHunt] Detected: ${fingerprint.technologies.join(', ') || 'No specific tech'}`);
    console.log(`[AuthHunt] CMS: ${fingerprint.cms || 'None'}, Framework: ${fingerprint.framework || 'None'}`);
    console.log(`[AuthHunt] Evidence signals: ${fingerprint.detectedStack.reduce((sum, t) => sum + t.evidence.length, 0)}`);

    return new Response(
      JSON.stringify({
        fingerprint,
        adaptiveWordlist,
        robotsHints,
        html,
      }),
      { headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    );

  } catch (error) {
    console.error('[AuthHunt] Fingerprint error:', error);
    return new Response(
      JSON.stringify({ error: error instanceof Error ? error.message : 'Fingerprinting failed' }),
      { status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    );
  }
}