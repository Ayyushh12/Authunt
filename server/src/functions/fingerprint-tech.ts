

import { TECH_SIGNATURES } from '../lib/tech-signatures.js';
import { techPathsFor } from '../lib/recon-data.js';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, content-type',
};

export interface TechEvidence {
  signal: string;
  source: 'header' | 'html' | 'cookie' | 'js' | 'directory' | 'behavior';
  detail: string;
}

export interface DetectedTechnology {
  name: string;
  confidence: number;
  evidence: TechEvidence[];
  category: 'cms' | 'framework' | 'server' | 'language' | 'hosting' | 'waf' | 'panel';
}

export interface TechFingerprint {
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
// SIGNATURE LAYER — Wappalyzer-derived fingerprints
// ============================================================
// The hand-written rules below only cover the most common stacks. This layer
// adds the long tail using real fingerprints (headers, cookies, generator meta
// tags, script paths, markup structure) from the Wappalyzer dataset.
//
// False-positive control is the whole point: a bare keyword in marketing copy
// must never produce a detection. A signature is accepted only when it has
//   • at least one *strong* signal (HTTP header, cookie name, generator meta), or
//   • two independent *weak* signals (markup + script path) for CMS/frameworks.
// Header and cookie evidence cannot be faked by page content, which is why a
// single strong signal is enough.
function applySignatureLayer(
  html: string,
  headers: Record<string, string>,
  cookies: string,
  detectedStack: DetectedTechnology[]
): void {
  if (!html && Object.keys(headers).length === 0) return;

  const headerValues: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) headerValues[k.toLowerCase()] = String(v);

  // Cookie names (Wappalyzer cookie patterns are regexes, not literal names).
  const cookieNames: string[] = [];
  const rawCookie = `${cookies || ''}; ${headerValues['set-cookie'] || ''}`;
  for (const part of rawCookie.split(/[;,]/)) {
    const name = part.split('=')[0]?.trim();
    if (name && name.length < 80) cookieNames.push(name);
  }

  // Meta tags: <meta name="generator" content="WordPress 6.4">.
  const metaTags: Array<{ name: string; content: string }> = [];
  const metaRe = /<meta\b[^>]*>/gi;
  let metaMatch: RegExpExecArray | null;
  while ((metaMatch = metaRe.exec(html))) {
    const tag = metaMatch[0];
    const nameM = tag.match(/\b(?:name|property)\s*=\s*["']([^"']+)["']/i);
    const contentM = tag.match(/\bcontent\s*=\s*["']([^"']*)["']/i);
    if (nameM) metaTags.push({ name: nameM[1].toLowerCase(), content: contentM?.[1] || '' });
  }

  const safeTest = (pattern: string, value: string): boolean => {
    try { return new RegExp(pattern, 'i').test(value); } catch { return false; }
  };
  const normalize = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, '');

  const seenNames: string[] = detectedStack.map(t => normalize(t.name));

  for (const sig of TECH_SIGNATURES) {
    const sigNorm = normalize(sig.name);
    // Avoid near-duplicate labels ("Apache" vs "Apache HTTP Server").
    const duplicate = seenNames.some(existing =>
      existing === sigNorm ||
      (sigNorm.length >= 5 && existing.length >= 5 && (existing.includes(sigNorm) || sigNorm.includes(existing)))
    );
    if (duplicate) continue;

    const evidence: TechEvidence[] = [];
    let strong = 0;
    let weak = 0;

    for (const [hname, pattern] of sig.headers || []) {
      const value = headerValues[hname.toLowerCase()];
      if (value && safeTest(pattern, value)) {
        strong++;
        evidence.push({ signal: `${hname} header`, source: 'header', detail: `${hname}: ${value.slice(0, 90)}` });
      }
    }

    for (const pattern of sig.cookies || []) {
      const found = cookieNames.find(name => safeTest(pattern, name));
      if (found) {
        strong++;
        evidence.push({ signal: 'Cookie', source: 'cookie', detail: `Cookie "${found}" matches /${pattern}/` });
      }
    }

    for (const [mname, mpattern] of sig.meta || []) {
      const tag = metaTags.find(t => t.name === mname);
      if (!tag) continue;
      if (!mpattern || safeTest(mpattern, tag.content)) {
        strong++;
        evidence.push({ signal: `<meta name="${mname}">`, source: 'html', detail: `content="${tag.content.slice(0, 90)}"` });
      }
    }

    for (const pattern of sig.html || []) {
      if (safeTest(pattern, html)) {
        weak++;
        evidence.push({ signal: 'HTML structure', source: 'html', detail: `matched /${pattern.slice(0, 90)}/` });
      }
    }

    for (const pattern of sig.scripts || []) {
      if (safeTest(pattern, html)) {
        weak++;
        evidence.push({ signal: 'Script reference', source: 'js', detail: `matched /${pattern.slice(0, 90)}/` });
      }
    }

    let confidence = 0;
    if (strong >= 1) {
      confidence = Math.min(98, 78 + strong * 5 + Math.min(weak, 3) * 2);
    } else if (weak >= 2 && (sig.category === 'cms' || sig.category === 'framework')) {
      // Pure markup matches are weaker, so require two independent ones.
      confidence = Math.min(75, 52 + weak * 4);
    } else {
      continue;
    }

    detectedStack.push({
      name: sig.name,
      confidence,
      category: sig.category,
      evidence: evidence.slice(0, 6),
    });
    seenNames.push(sigNorm);
  }
}

// ============================================================
// MULTI-SIGNAL TECHNOLOGY DETECTION — v4
// Each detection must have evidence trail and confidence %
// ============================================================
export function detectTechnologies(html: string, headers: Record<string, string>, cookies: string): TechFingerprint {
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

  // MAGENTO — a bare "magento" mention (marketing copy, docs, blog) is a
  // classic false positive, so the brand word alone never qualifies. Require a
  // Magento-specific structural signal.
  const magentoStrong: TechEvidence[] = [];
  const magentoWeak: TechEvidence[] = [];
  if (/\/mage\//.test(lowerHtml) || lowerHtml.includes('/skin/frontend/') || lowerHtml.includes('magento_')) {
    magentoStrong.push({ signal: 'Magento asset paths', source: 'html', detail: 'Magento /mage/ or /skin/frontend/ asset paths' });
  }
  if (cookies.includes('magento')) {
    magentoStrong.push({ signal: 'Magento cookie', source: 'cookie', detail: 'Magento session cookie' });
  }
  if (headers['x-magento-vary']) magentoStrong.push({ signal: 'X-Magento-Vary header', source: 'header', detail: 'Magento vary header' });
  if (lowerHtml.includes('magento')) magentoWeak.push({ signal: 'Magento keyword', source: 'html', detail: 'Magento mentioned in HTML' });

  if (magentoStrong.length >= 1 || magentoWeak.length >= 2) {
    cms = cms || 'Magento';
    const magentoSignals = [...magentoStrong, ...magentoWeak];
    detectedStack.push({
      name: 'Magento', confidence: Math.min(92, (magentoStrong.length ? 70 : 40) + magentoSignals.length * 8), category: 'cms', evidence: magentoSignals,
    });
    recommendedPaths.push('/admin', '/downloader', '/app/etc/local.xml.bak', '/var/log/system.log', '/storage/logs', '/artisan');
  }

  // SHOPIFY — same rule: an article that mentions "Shopify" is not a Shopify
  // store. Require the storefront CDN, stage header, or theme markup.
  const shopifyStrong: TechEvidence[] = [];
  const shopifyWeak: TechEvidence[] = [];
  if (lowerHtml.includes('cdn.shopify.com') || lowerHtml.includes('myshopify.com') || lowerHtml.includes('shopify-section') || lowerHtml.includes('shopify-payment')) {
    shopifyStrong.push({ signal: 'Shopify storefront assets', source: 'html', detail: 'cdn.shopify.com / Shopify theme markup' });
  }
  if (headers['x-shopify-stage'] || headers['x-shopid']) {
    shopifyStrong.push({ signal: 'Shopify headers', source: 'header', detail: 'X-Shopify-Stage / X-ShopId header' });
  }
  if (lowerHtml.includes('shopify')) shopifyWeak.push({ signal: 'Shopify keyword', source: 'html', detail: 'Shopify mentioned in HTML' });

  if (shopifyStrong.length >= 1 || shopifyWeak.length >= 2) {
    cms = cms || 'Shopify';
    const shopifySignals = [...shopifyStrong, ...shopifyWeak];
    detectedStack.push({
      name: 'Shopify', confidence: Math.min(90, (shopifyStrong.length ? 75 : 45) + shopifySignals.length * 8), category: 'cms', evidence: shopifySignals,
    });
    recommendedPaths.push('/admin');
  }

  // ── FRAMEWORK DETECTION — MULTI-SIGNAL ──

  // LARAVEL — the word "laravel" appears on countless agency sites. Only
  // session/CSRF cookies or the framework's own meta tag corroborate it.
  const laravelStrong: TechEvidence[] = [];
  const laravelWeak: TechEvidence[] = [];
  if (cookies.includes('laravel_session')) laravelStrong.push({ signal: 'Laravel session cookie', source: 'cookie', detail: 'laravel_session cookie detected' });
  if (cookies.includes('XSRF-TOKEN')) laravelStrong.push({ signal: 'XSRF-TOKEN cookie', source: 'cookie', detail: 'Laravel XSRF protection cookie' });
  if (html.includes('name="csrf-token"') || html.includes("name='csrf-token'")) laravelStrong.push({ signal: 'CSRF token meta', source: 'html', detail: 'Laravel csrf-token meta tag' });
  if (lowerHtml.includes('laravel')) laravelWeak.push({ signal: 'Laravel keyword', source: 'html', detail: 'Laravel mentioned in HTML' });

  if (laravelStrong.length >= 1 && (laravelWeak.length >= 1 || laravelStrong.length >= 2 || cookies.includes('laravel_session'))) {
    framework = framework || 'Laravel';
    detectedStack.push({
      name: 'Laravel', confidence: Math.min(92, 60 + laravelStrong.length * 10), category: 'framework', evidence: [...laravelStrong, ...laravelWeak],
    });
    recommendedPaths.push('/admin', '/nova', '/horizon', '/telescope', '/log-viewer', '/storage/.env', '/.env', '/storage/logs/laravel.log');
  }

  // DJANGO — csrftoken is the Django default cookie name; the brand word alone
  // is not enough.
  const djangoStrong: TechEvidence[] = [];
  const djangoWeak: TechEvidence[] = [];
  if (cookies.includes('csrftoken')) djangoStrong.push({ signal: 'Django CSRF cookie', source: 'cookie', detail: 'csrftoken cookie (Django default)' });
  if (lowerHtml.includes('__admin_media_prefix__')) djangoStrong.push({ signal: 'Admin media prefix', source: 'html', detail: 'Django admin media prefix JS global' });
  if (lowerHtml.includes('csrfmiddlewaretoken')) djangoStrong.push({ signal: 'CSRF middleware token', source: 'html', detail: 'csrfmiddlewaretoken form field' });
  if (lowerHtml.includes('django')) djangoWeak.push({ signal: 'Django keyword', source: 'html', detail: 'Django mentioned in HTML' });

  if (djangoStrong.length >= 1 || djangoWeak.length >= 2) {
    framework = framework || 'Django';
    detectedStack.push({
      name: 'Django', confidence: Math.min(90, (djangoStrong.length ? 65 : 45) + (djangoStrong.length + djangoWeak.length) * 8), category: 'framework', evidence: [...djangoStrong, ...djangoWeak],
    });
    recommendedPaths.push('/admin', '/admin/login', '/settings.py.bak', '/static/admin/');
  }

  // SPRING BOOT — the English word "spring" is far too common. Require the
  // application-context header, the Whitelabel error page, or a Spring class.
  const springStrong: TechEvidence[] = [];
  if (headers['x-application-context']) springStrong.push({ signal: 'X-Application-Context header', source: 'header', detail: 'Spring Boot application context header' });
  if (lowerHtml.includes('whitelabel error page') || lowerHtml.includes('org.springframework')) {
    springStrong.push({ signal: 'Spring Boot error page', source: 'html', detail: 'Whitelabel error page / Spring class reference' });
  }
  if (springStrong.length >= 1) {
    framework = framework || 'Spring Boot';
    detectedStack.push({
      name: 'Spring Boot', confidence: Math.min(90, 65 + springStrong.length * 10), category: 'framework', evidence: springStrong,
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

  // Wix — platform CDN markers only; the word "wix" is not enough.
  const wixStrong: TechEvidence[] = [];
  if (lowerHtml.includes('wixstatic.com')) wixStrong.push({ signal: 'Wix static CDN', source: 'html', detail: 'Wix static asset CDN' });
  if (lowerHtml.includes('_wix_browser_sess') || cookies.includes('_wix_browser_sess')) wixStrong.push({ signal: 'Wix session cookie', source: 'cookie', detail: 'Wix browser session cookie' });
  if (wixStrong.length >= 1) {
    cms = cms || 'Wix';
    detectedStack.push({ name: 'Wix', confidence: Math.min(95, 70 + wixStrong.length * 10), category: 'cms', evidence: wixStrong });
  }

  // Squarespace — require the platform CDN or its asset host.
  const sqStrong: TechEvidence[] = [];
  if (lowerHtml.includes('static.squarespace.com') || lowerHtml.includes('squarespace-cdn.com')) {
    sqStrong.push({ signal: 'Squarespace CDN', source: 'html', detail: 'Squarespace static/CDN host' });
  }
  if (sqStrong.length >= 1) {
    cms = cms || 'Squarespace';
    detectedStack.push({ name: 'Squarespace', confidence: Math.min(92, 72 + sqStrong.length * 8), category: 'cms', evidence: sqStrong });
  }

  // Ghost CMS — ghost-url meta or the default content/images path plus brand.
  const ghostStrong: TechEvidence[] = [];
  if (lowerHtml.includes('ghost-url') || lowerHtml.includes('data-ghost')) ghostStrong.push({ signal: 'ghost-url meta', source: 'html', detail: 'Ghost CMS URL/data meta tag' });
  if (lowerHtml.includes('/ghost/') && lowerHtml.includes('ghost')) ghostStrong.push({ signal: 'Ghost asset path', source: 'html', detail: 'Ghost /ghost/ asset path' });
  if (ghostStrong.length >= 1) {
    cms = cms || 'Ghost';
    detectedStack.push({ name: 'Ghost', confidence: Math.min(90, 70 + ghostStrong.length * 8), category: 'cms', evidence: ghostStrong });
    recommendedPaths.push('/ghost', '/ghost/api/v3/', '/ghost/api/admin/');
  }

  // PrestaShop — require the module path or the PrestaShop JS global.
  const prestaStrong: TechEvidence[] = [];
  if (lowerHtml.includes('/modules/prestashop') || lowerHtml.includes('var prestashop')) {
    prestaStrong.push({ signal: 'PrestaShop modules/JS', source: 'html', detail: 'PrestaShop module path or prestashop JS global' });
  }
  if (cookies.includes('PrestaShop')) prestaStrong.push({ signal: 'PrestaShop cookie', source: 'cookie', detail: 'PrestaShop session cookie' });
  if (prestaStrong.length >= 1) {
    cms = cms || 'PrestaShop';
    detectedStack.push({ name: 'PrestaShop', confidence: Math.min(90, 70 + prestaStrong.length * 8), category: 'cms', evidence: prestaStrong });
    recommendedPaths.push('/admin-dev', '/admin123', '/backoffice');
  }

  // Strapi — header, or the admin asset bundle signature.
  const strapiStrong: TechEvidence[] = [];
  if (headers['x-powered-by']?.toLowerCase().includes('strapi')) strapiStrong.push({ signal: 'Strapi header', source: 'header', detail: 'Strapi X-Powered-By' });
  if (lowerHtml.includes('strapi') && (lowerHtml.includes('/admin/') || lowerHtml.includes('strapi.io'))) {
    strapiStrong.push({ signal: 'Strapi admin assets', source: 'html', detail: 'Strapi admin bundle/API reference' });
  }
  if (strapiStrong.length >= 1) {
    framework = framework || 'Strapi';
    detectedStack.push({ name: 'Strapi', confidence: Math.min(88, 70 + strapiStrong.length * 8), category: 'framework', evidence: strapiStrong });
    recommendedPaths.push('/admin', '/strapi', '/api');
  }

  // Gatsby — the __gatsby runtime marker, not a blog post about Gatsby.
  if (lowerHtml.includes('__gatsby') || lowerHtml.includes('___gatsby')) {
    const ev: TechEvidence[] = [{ signal: 'Gatsby runtime', source: 'html', detail: 'Gatsby __gatsby runtime markup' }];
    framework = framework || 'Gatsby';
    detectedStack.push({ name: 'Gatsby', confidence: 85, category: 'framework', evidence: ev });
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

  // Angular — require an Angular-specific directive/attribute; the word
  // "angular" alone is common prose.
  const angularStrong: TechEvidence[] = [];
  if (lowerHtml.includes('ng-version')) angularStrong.push({ signal: 'ng-version attribute', source: 'html', detail: 'Angular version attribute' });
  if (lowerHtml.includes('ng-app') || lowerHtml.includes('ng-controller') || lowerHtml.includes('ng-model')) {
    angularStrong.push({ signal: 'Angular directives', source: 'html', detail: 'AngularJS ng-* directives' });
  }
  if (lowerHtml.includes('angular.min.js') || lowerHtml.includes('angular.js')) {
    angularStrong.push({ signal: 'Angular script', source: 'html', detail: 'AngularJS script inclusion' });
  }
  if (angularStrong.length >= 1) {
    framework = framework || 'Angular';
    detectedStack.push({ name: 'Angular', confidence: Math.min(88, 65 + angularStrong.length * 8), category: 'framework', evidence: angularStrong });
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

  // ── HOSTING / EDGE PLATFORMS (header-based, high confidence) ──
  if (headers['x-vercel-id'] || serverHeader === 'vercel') {
    detectedStack.push({ name: 'Vercel', confidence: 95, category: 'hosting', evidence: [{ signal: 'Vercel headers', source: 'header', detail: 'x-vercel-id / Server: Vercel' }] });
  }
  if (headers['x-nf-request-id'] || serverHeader.includes('netlify')) {
    detectedStack.push({ name: 'Netlify', confidence: 95, category: 'hosting', evidence: [{ signal: 'Netlify headers', source: 'header', detail: 'x-nf-request-id' }] });
  }
  if (headers['x-fastly-request-id'] || headers['fastly-debug-digest']) {
    detectedStack.push({ name: 'Fastly', confidence: 92, category: 'hosting', evidence: [{ signal: 'Fastly headers', source: 'header', detail: 'x-fastly-request-id' }] });
  }
  if (headers['x-azure-ref'] || headers['x-msedge-ref']) {
    detectedStack.push({ name: 'Azure', confidence: 90, category: 'hosting', evidence: [{ signal: 'Azure headers', source: 'header', detail: 'x-azure-ref / x-msedge-ref' }] });
  }
  if (headers['x-github-request-id']) {
    detectedStack.push({ name: 'GitHub', confidence: 90, category: 'hosting', evidence: [{ signal: 'GitHub infrastructure', source: 'header', detail: 'x-github-request-id' }] });
  }
  if (headers['x-shopify-stage'] || headers['x-shopid']) {
    // already detected as CMS above; keep hosting evidence too
    if (!detectedStack.find(t => t.name === 'Shopify')) {
      detectedStack.push({ name: 'Shopify', confidence: 90, category: 'cms', evidence: [{ signal: 'Shopify headers', source: 'header', detail: 'X-Shopify-Stage / X-ShopId' }] });
    }
  }

  // ── SIGNATURE LAYER (long-tail technologies) ──
  applySignatureLayer(html, headers, cookies, detectedStack);

  // Fill in primary labels from the signature layer when the hand-written
  // rules found nothing. This keeps the UI's Server/Backend/CMS fields honest
  // while the full detectedStack carries the detail.
  if (!server) {
    const serverTech = detectedStack
      .filter(t => t.category === 'server')
      .sort((a, b) => b.confidence - a.confidence)[0];
    if (serverTech) server = serverTech.name;
  }
  if (!backend) {
    const languageAliases: Record<string, string> = {
      php: 'PHP', 'ruby': 'Ruby', 'python': 'Python', 'java': 'Java',
      'node.js': 'Node.js', 'nodejs': 'Node.js', 'asp.net': 'ASP.NET',
      'c#': 'ASP.NET', 'go': 'Go', 'golang': 'Go', 'perl': 'Perl',
    };
    const langTech = detectedStack
      .filter(t => t.category === 'language')
      .sort((a, b) => b.confidence - a.confidence)[0];
    if (langTech) backend = languageAliases[langTech.name.toLowerCase()] || langTech.name;
  }

  // ── RESOLVE PRIMARY CMS / FRAMEWORK BY STRONGEST EVIDENCE ──
  // A weak keyword match must never outrank a strong structural match (e.g.
  // "Magento" mentioned on vercel.com must not beat a confirmed Next.js).
  const cmsCandidates = detectedStack.filter(t => t.category === 'cms');
  if (cmsCandidates.length > 0) {
    cms = [...cmsCandidates].sort((a, b) => b.confidence - a.confidence)[0].name;
  }
  const frameworkCandidates = detectedStack.filter(t => t.category === 'framework');
  if (frameworkCandidates.length > 0) {
    framework = [...frameworkCandidates].sort((a, b) => b.confidence - a.confidence)[0].name;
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

  // Long-tail technology coverage: pull the researched path set for every
  // detected technology (including the signature layer), not just the four
  // primary labels. This is what makes e.g. Strapi, Umbraco, Sitecore, TYPO3,
  // Grafana or Keycloak actually discoverable.
  const stackNames = new Set<string>();
  for (const tech of fingerprint.detectedStack || []) stackNames.add(tech.name);
  for (const tech of fingerprint.technologies || []) stackNames.add(tech);
  if (fingerprint.cms) stackNames.add(fingerprint.cms);
  if (fingerprint.framework) stackNames.add(fingerprint.framework);
  if (fingerprint.server) stackNames.add(fingerprint.server);
  if (fingerprint.backend) stackNames.add(fingerprint.backend);

  for (const name of stackNames) {
    const paths = techPathsFor(name);
    if (!paths) continue;
    high.push(...paths.high);
    medium.push(...paths.medium);
    low.push(...paths.low);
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
    let usedProtocol: 'https' | 'http' = 'https';
    let finalUrl = url;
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
        usedProtocol = 'http';
        controller = new AbortController();
        timeoutId = setTimeout(() => controller.abort(), 15000);
        return fetch(url, {
          method: 'GET',
          redirect: 'follow',
          signal: controller.signal,
          headers: defaultHeaders,
        });
      });

      finalUrl = response.url || url;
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

    // Check robots.txt (use the protocol that actually answered)
    let robotsHints: string[] = [];
    try {
      const robotsRes = await fetch(`${usedProtocol}://${domain}/robots.txt`, {
        signal: AbortSignal.timeout(10000),
      });
      if (robotsRes.ok) {
        const robotsTxt = await robotsRes.text();
        const matches = robotsTxt.match(/Disallow:\s*([^\s#]+)/gi);
        if (matches) {
          robotsHints = matches
            .map(m => m.replace(/Disallow:\s*/i, '').trim())
            .filter(p => p.startsWith('/') && p.length > 1 && p.length < 120)
            // Ignore wildcard/extension/query rules that are not real paths.
            .filter(p => !p.includes('*') && !p.includes('$') && !p.includes('?') && !p.includes('#'))
            // Prefer paths that look administrative or sensitive, but keep a
            // couple of other concrete paths as low-priority hints.
            .filter((p, i, arr) => arr.findIndex(x => x.toLowerCase() === p.toLowerCase()) === i)
            .slice(0, 40);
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
        protocol: usedProtocol,
        finalUrl,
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