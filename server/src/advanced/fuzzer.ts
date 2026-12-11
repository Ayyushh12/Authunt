import { callAI, parseAIJson } from '../ai-provider.js';
import { sanitizePathCandidate } from '../lib/ai-sanitize.js';
import { FUZZER_SCHEMA, RECON_SYSTEM_PROMPT } from '../lib/ai-schemas.js';
import { CORPUS_DISCOVERY_PATHS, HIDDEN_PARAMETERS } from '../lib/payload-corpus.js';
import {
  type LogFn,
  type Target,
  type Calibration,
  type HttpResponse,
  request,
  calibrate,
  isSoft404,
  similarity,
  describeResponse,
  classifyLive,
  mapPool,
  appendQuery,
  normalizePath,
  sameOriginPath,
  sleep,
} from './shared.js';

const STATIC_SEEDS = [
  'admin', 'api', 'dashboard', 'login', 'config', 'backup', 'internal',
  'staging', 'dev', 'test', 'v1', 'v2', 'v3', 'metrics', 'actuator',
  'server-status', '.git/HEAD', '.git/config', 'graphql', 'swagger-ui.html',
  'system', 'vendor', '.env', '.env.local', '.DS_Store', 'wp-admin', 'phpmyadmin',
  'users', 'uploads', 'files', 'assets', 'public', '.aws/credentials',
  '.well-known/security.txt', 'robots.txt', 'sitemap.xml', 'health', 'status',
  'debug', 'console', 'portal', 'manage', 'backoffice', 'private', 'auth',
  'oauth', 'sso', 'register', 'signup', 'reset-password', 'user', 'account',
];

function extensionsFor(mode: string | undefined): string[] {
  if (mode === 'none') return [''];
  if (mode === 'all') {
    return ['', '/', '.php', '.bak', '.old', '.zip', '.tar.gz', '.sql', '.json', '.env', '.log', '.yml', '.yaml', '.txt', '.csv', '.xml', '.js'];
  }
  return ['', '/', '.php', '.bak', '.json', '.env'];
}

function parseRobots(text: string): string[] {
  const paths: string[] = [];
  for (const line of text.split(/\r?\n/)) {
    const match = line.match(/^\s*(?:Allow|Disallow)\s*:\s*(\S+)/i);
    if (!match) continue;
    const value = match[1].trim();
    if (!value || value === '/' || value === '*') continue;
    const normalized = normalizePath(value);
    if (normalized) paths.push(normalized);
  }
  return paths;
}

function parseSitemapLocs(text: string): { pages: string[]; sitemaps: string[] } {
  const pages: string[] = [];
  const sitemaps: string[] = [];
  const locRe = /<loc>\s*([^<\s]+)\s*<\/loc>/gi;
  let match: RegExpExecArray | null;
  while ((match = locRe.exec(text))) {
    const loc = match[1].replace(/&amp;/g, '&');
    if (/\.xml(?:\?|$)/i.test(loc)) sitemaps.push(loc);
    else pages.push(loc);
  }
  return { pages, sitemaps };
}

function extractLinks(html: string, origin: string): string[] {
  const paths: string[] = [];
  const hrefRe = /(?:href|src|action)\s*=\s*["']([^"'#]+)["']/gi;
  let match: RegExpExecArray | null;
  while ((match = hrefRe.exec(html))) {
    const path = sameOriginPath(match[1], origin);
    if (!path) continue;
    if (/\.(?:png|jpe?g|gif|webp|svg|ico|woff2?|ttf|eot|mp4|webm|pdf)$/i.test(path)) continue;
    if (path.length > 220) continue;
    paths.push(path);
  }
  return paths;
}

// Parameters that are part of every normal URL. Seeing them change the page is
// not a discovery, so they are only reported when they disclose a marker.
const COMMON_PARAMETER = /^(?:id|ids|q|query|search|page|limit|offset|sort|order|filter|type|kind|format|lang|language|ref|source|from|to|callback|jsonp|url|uri|redirect|return|next|dest|destination|continue|file|filename|path|folder|dir|document|template|theme|view|module|action|method|user|username|uid|account|email|role|roles|token|auth|key|api_key|apikey|nonce|sig|signature|expires|exp|page_size|per_page|state|status|active|enabled|disabled)$/i;

const PARAMETER_MARKERS: Array<{ pattern: RegExp; severity: 'high' | 'medium'; label: string }> = [
  { pattern: /SQL syntax|mysql_|mysqli|PostgreSQL.*ERROR|ORA-\d{4,5}|SQLite3?::|unclosed quotation mark/i, severity: 'high', label: 'SQL error output' },
  { pattern: /Traceback \(most recent call last\)|DEBUG\s*=\s*True|stack trace|at [\w.$]+\([^)]*\.java:\d+\)/i, severity: 'medium', label: 'debug/stack-trace output' },
  { pattern: /root:x:0:0:/i, severity: 'high', label: 'local file content' },
  { pattern: /(?:AWS_ACCESS_KEY_ID|SECRET_KEY|DATABASE_URL|DB_PASSWORD)\s*=/i, severity: 'high', label: 'environment variable disclosure' },
];

function parameterValue(name: string): string {
  if (/^(?:url|uri|redirect|return|next|dest|destination|continue|target|callback|jsonp)$/i.test(name)) {
    return 'https://authunt-param.example/';
  }
  if (/^(?:file|filename|path|folder|dir|document|template|include|load|import)$/i.test(name)) {
    return 'authunt-probe.txt';
  }
  if (/^(?:host|domain|ip)$/i.test(name)) return '127.0.0.1';
  if (/^(?:cmd|command|exec|execute|shell|ping|query|q|search)$/i.test(name)) return 'authunt-probe';
  if (/^(?:format|output|type|kind)$/i.test(name)) return 'json';
  return '1';
}

/**
 * Query-parameter discovery with a paired control. A parameter only counts
 * when the response differs from both the untouched page and a random
 * parameter of the same shape, which filters cache-busters and pages that echo
 * every query key.
 */
async function discoverParameters(target: Target, log: LogFn, cal: Calibration, deadline: number, depth: string): Promise<number> {
  if (Date.now() >= deadline - 2000) return 0;
  const baseline = cal.target || cal.root;
  if (!baseline) return 0;

  const nonce = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
  const controlUrl = (suffix: string) => appendQuery(target.url.toString(), `authunt_ctrl_${nonce}_${suffix}`, '1');
  const [controlA, controlB] = await Promise.all([
    request(controlUrl('a'), { timeoutMs: 4000 }),
    request(controlUrl('b'), { timeoutMs: 4000 }),
  ]);
  if (!controlA || !controlB) return 0;
  // Two controls let us subtract the page's own query-echo behaviour. A page
  // that reflects every parameter name will differ between A and B by exactly
  // as much as it differs from the probe, so it is not a discovery.
  const controlDelta = 1 - similarity(controlA, controlB);

  // A marker that already appears on the untouched page or the controls is
  // static text, not evidence that the parameter exposed anything.
  const staticMarkerLabels = new Set(
    PARAMETER_MARKERS
      .filter(marker => [baseline, controlA, controlB].some(res => marker.pattern.test(res.text || '')))
      .map(marker => marker.label),
  );
  const markerFor = (res: HttpResponse) => PARAMETER_MARKERS.find(
    marker => !staticMarkerLabels.has(marker.label) && marker.pattern.test(res.text || ''),
  );

  const params = HIDDEN_PARAMETERS
    .filter(name => !new RegExp(`[?&]${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}=`, 'i').test(target.path))
    .slice(0, depth === '3' ? 56 : 28);

  log(`[ACTIVE] Parameter discovery: ${params.length} candidates against ${target.path} (paired random-parameter controls)`);
  const limit = Math.min(deadline, Date.now() + 9000);
  const hits = await mapPool(params, 5, limit, async name => {
    const value = parameterValue(name);
    const res = await request(appendQuery(target.url.toString(), name, value), { timeoutMs: 4000 });
    if (!res || res.status < 200 || res.status >= 300) return null;
    if (isSoft404(res, cal)) return null;
    if (similarity(res, baseline) >= 0.97) return null;
    const probeDelta = Math.min(
      1 - similarity(res, controlA),
      1 - similarity(res, controlB),
    );
    if (probeDelta < 0.06) return null;
    if (probeDelta <= controlDelta + 0.03) return null;
    return { name, value, res };
  });

  const ordered = hits.sort((a, b) => {
    const rank = (entry: typeof a) => {
      const marker = markerFor(entry.res);
      return marker ? (marker.severity === 'high' ? 0 : 1) : 2;
    };
    return rank(a) - rank(b);
  });

  let reported = 0;
  for (const hit of ordered) {
    if (reported >= 12) break;
    const marker = markerFor(hit.res);
    if (marker) {
      reported++;
      log(`[${marker.severity.toUpperCase()}] Hidden parameter "${hit.name}" triggered ${marker.label} | ?${hit.name}=${encodeURIComponent(hit.value)} | ${describeResponse(hit.res)}`);
      continue;
    }
    if (COMMON_PARAMETER.test(hit.name)) continue;
    reported++;
    log(`[SUCCESS] Hidden parameter "${hit.name}" changed the response compared with the random-parameter control | ?${hit.name}=${encodeURIComponent(hit.value)} | ${describeResponse(hit.res)}`);
  }
  if (reported === 0) log(`[INFO] No query parameter produced a response distinct from both the baseline and the random control.`);
  return reported;
}

export async function runFuzzer(target: Target, log: LogFn, opt: Record<string, any>): Promise<void> {
  const depth = String(opt.depth || '2');
  const budget = depth === '1' ? 12_000 : depth === '3' ? 48_000 : 30_000;
  const deadline = Date.now() + budget;
  const startedAt = Date.now();

  log(`[INFO] Deep URL Fuzzer — calibrated, soft-404 aware (depth ${depth}, budget ${Math.round(budget / 1000)}s)`);
  log(`[TARGET] ${target.origin}`);

  const cal: Calibration = await calibrate(target.origin, target.path, 6000);
  if (!cal.root && !cal.target) {
    log(`[ERROR] Target unreachable.`);
    return;
  }
  log(`[DEBUG] Baseline: root ${cal.root ? `HTTP ${cal.root.status} ${cal.root.bytes.length}B` : 'unreachable'}, target ${cal.target ? `HTTP ${cal.target.status}` : 'unreachable'}${cal.catchAll ? ', catch-all 200 shell detected' : ''}`);

  const bases = new Set<string>(STATIC_SEEDS);
  // Exact curated paths are probed before crawl results and before extension
  // mutations, so the per-depth cap can never silently drop a corpus path.
  // Each candidate is still gated by the same calibration/content proof as
  // every other fuzzer path.
  const paths = new Set<string>();
  const targetPath = target.path.split('?')[0];
  if (targetPath && targetPath.startsWith('/')) paths.add(targetPath);
  for (const entry of CORPUS_DISCOVERY_PATHS) {
    const exact = normalizePath(entry.path);
    if (exact) paths.add(exact);
  }

  // ── robots.txt ──
  const robots = await request(`${target.origin}/robots.txt`, { timeoutMs: 4000 });
  if (robots && robots.status === 200 && !robots.binary) {
    const discovered = parseRobots(robots.body);
    discovered.forEach(path => paths.add(path));
    const sitemapLine = robots.body.match(/^\s*Sitemap\s*:\s*(\S+)/im);
    if (sitemapLine) {
      const sitemapPath = sameOriginPath(sitemapLine[1], target.origin);
      if (sitemapPath) paths.add(sitemapPath);
    }
    log(`[INFO] robots.txt parsed: ${discovered.length} disallowed/allowed paths`);
  }

  // ── sitemap.xml (+ sitemap index children) ──
  const sitemap = await request(`${target.origin}/sitemap.xml`, { timeoutMs: 5000 });
  if (sitemap && sitemap.status === 200 && !sitemap.binary) {
    const { pages, sitemaps } = parseSitemapLocs(sitemap.body);
    pages.slice(0, 120).forEach(loc => {
      const path = sameOriginPath(loc, target.origin);
      if (path) paths.add(path);
    });
    for (const child of sitemaps.slice(0, 3)) {
      if (Date.now() >= deadline) break;
      const childRes = await request(child, { timeoutMs: 4000 });
      if (childRes && childRes.status === 200) {
        const childPages = parseSitemapLocs(childRes.body).pages;
        childPages.slice(0, 100).forEach(loc => {
          const path = sameOriginPath(loc, target.origin);
          if (path) paths.add(path);
        });
      }
    }
    log(`[INFO] sitemap.xml parsed: ${pages.length} URLs across ${sitemaps.length} child sitemaps`);
  }

  // ── same-origin links from the homepage ──
  if (cal.root && depth !== '1') {
    extractLinks(cal.root.body, target.origin).slice(0, 80).forEach(path => paths.add(path));
  }

  // ── domain-aware mutations ──
  const label = target.host.split('.')[0] || target.host;
  if (depth !== '1') {
    [label, `${label}-backup`, `backup-${label}`, `${label}-api`, `api-${label}`, `${label}-staging`, `${label}_db`]
      .forEach(value => bases.add(value));
  }

  // ── AI contextual wordlist (optional, bounded) ──
  if (depth === '3' && Date.now() < deadline - 12_000) {
    log(`[ACTIVE] Asking the AI provider for context-aware path mutations (advisory only)...`);
    const aiPrompt = String(opt.aiPrompt || `Hidden admin panels, backups and API endpoints for ${target.host}.`);
    // Show the model what the crawler already proved exists so it proposes
    // novel mutations instead of repeating the obvious static seeds.
    const knownPaths = [...paths].slice(0, 30);
    const ai = await callAI({
      purpose: 'advanced-fuzzer-wordlist',
      json: true,
      jsonSchema: FUZZER_SCHEMA,
      reasoning: 'low',
      overallMs: 7000,
      maxTokens: 900,
      messages: [{
        role: 'system',
        content: RECON_SYSTEM_PROMPT,
      }, {
        role: 'user',
        content: `Target host: ${target.host}
Operator context: "${aiPrompt}"
Already discovered paths (do not repeat these): ${knownPaths.length > 0 ? knownPaths.join(', ') : 'none'}

Return up to 25 NEW path mutations that are plausible for this host. Use only relative paths with no scheme, host, query string or leading slash. Prefer adjacent naming conventions, version bumps, environment prefixes/suffixes, backup/editor variants of known paths, and product-specific consoles. Return only the JSON object.`,
      }],
    });
    if (ai.success && ai.content) {
      const parsed = parseAIJson<{ paths?: unknown }>(ai.content);
      const candidates = Array.isArray(parsed?.paths)
        ? parsed.paths
        : ai.content.split(/\r?\n/);
      let added = 0;
      for (const candidate of candidates) {
        const clean = sanitizePathCandidate(candidate, 110);
        if (!clean) continue;
        const base = clean.replace(/^\/+/, '');
        if (!base) continue;
        bases.add(base);
        added++;
        if (added >= 25) break;
      }
      log(`[INFO] AI returned ${added} sanitised path candidates (static rules still apply).`);
    } else {
      log(`[INFO] AI provider unavailable — static and crawl-derived seeds are used.`);
    }
  }

  if (depth === '3') {
    const expansions = ['old_site', 'new_site', 'jwt', 'auth', 'debug', 'swagger', 'Dockerfile', 'docker-compose.yml', 'jenkins', 'gitlab', 'jira', 'confluence', 'kubernetes', 'kibana', 'grafana', '.ssh/id_rsa'];
    expansions.forEach(value => bases.add(value));
    const snapshot = Array.from(bases).slice(0, 18);
    for (const base of snapshot) {
      bases.add(`${label}-${base}`);
      bases.add(`${base}-${label}`);
    }
  }

  const extensions = extensionsFor(opt.ext);
  // Exact paths (curated corpus, target, robots/sitemap/links) come first,
  // then generated extension mutations.
  const payloadPaths: string[] = [...paths];
  for (const base of bases) {
    if (!base) continue;
    for (const ext of extensions) {
      // Do not build nonsense like `.env.php`.
      if (base.includes('.') && ext !== '' && !base.endsWith(ext)) continue;
      const path = normalizePath(`/${base}${ext}`);
      if (path) payloadPaths.push(path);
    }
  }

  const uniquePaths = [...new Set(payloadPaths)].filter(path => path.length <= 260);
  const cap = depth === '1' ? 220 : depth === '3' ? 900 : 500;
  const planned = uniquePaths.slice(0, cap);
  log(`[ACTIVE] Testing ${planned.length} paths with ${Math.max(1, Math.min(Number(opt.threads) || 20, 50))} workers...`);
  // Reserve the tail of the budget for parameter discovery at depth 2+.
  const pathDeadline = depth === '1' ? deadline : Math.max(Date.now() + 5000, deadline - 7000);

  let tested = 0;
  let live = 0;
  let protectedCount = 0;
  let filtered = 0;
  let redirects = 0;
  let rateLimited = 0;
  const seen = new Set<string>();

  const results = await mapPool(planned, Math.max(1, Math.min(Number(opt.threads) || 20, 50)), pathDeadline, async path => {
    const res = await request(`${target.origin}${path}`, { timeoutMs: 4500, maxBytes: 1_500_000 });
    tested++;
    if (!res) return null;
    if (tested % 75 === 0) log(`[DEBUG] ${tested}/${planned.length} tested, ${live} live, ${filtered} soft-404 filtered`);

    if (res.status === 429) {
      rateLimited++;
      await sleep(120);
      return null;
    }

    const proof = classifyLive(path, res, cal);
    if (proof.kind === 'skip') {
      filtered++;
      return null;
    }
    if (proof.kind === 'protected') {
      protectedCount++;
      return null;
    }
    if (proof.kind === 'redirect') {
      redirects++;
      try {
        const location = new URL(res.location, target.origin);
        if (location.origin !== target.origin && /^https?:$/.test(location.protocol)) {
          // The fuzzer did not inject a redirect URL, so this is a normal
          // external redirect (SSO, CDN, docs), not an open redirect.
          log(`[INFO] ${path} redirects off-origin to ${location.origin}${location.pathname} (no attacker-controlled parameter was injected).`);
        }
      } catch { /* invalid location */ }
      return null;
    }

    const key = `${res.status}|${res.hash}|${Math.round(res.bytes.length / 64)}|${res.location}`;
    if (seen.has(key)) return null;
    seen.add(key);
    live++;

    const severity = proof.severity ? `[${proof.severity.toUpperCase()}] ` : '';
    log(`[SUCCESS] ${severity}${proof.kind.toUpperCase()} → ${path} | ${describeResponse(res)} | ${proof.reason}`);
    if (proof.preview) log(`  └─ ${proof.preview}`);
    return { path, proof, res };
  });

  // Detect a catch-all site explicitly so the summary explains the filtering.
  let parameterHits = 0;
  if (depth !== '1') {
    parameterHits = await discoverParameters(target, log, cal, deadline, depth);
  }
  const elapsed = ((Date.now() - startedAt) / 1000).toFixed(1);
  log(`[DONE] Fuzzer complete in ${elapsed}s: ${tested} tested, ${live} live, ${protectedCount} protected, ${redirects} redirects, ${filtered} soft-404/shell filtered${parameterHits ? `, ${parameterHits} parameter observation(s)` : ''}${rateLimited ? `, ${rateLimited} rate-limited` : ''}.`);
  if (results.length === 0) log(`[INFO] No non-shell endpoints were confirmed. This is a valid result, not an engine failure.`);
}
