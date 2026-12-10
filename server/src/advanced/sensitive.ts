import { EXTRA_SENSITIVE_PATHS } from '../lib/recon-data.js';
import { CMS_PATHS, MANAGEMENT_PATHS, SCM_PATHS, SECRET_PATHS } from '../lib/payload-corpus.js';
import { validateSensitivePayload } from '../functions/scan-sensitive-files.js';
import {
  type LogFn,
  type Target,
  request,
  calibrate,
  isSoft404,
  mapPool,
  sanitizePreview,
  looksLikeHtml,
} from './shared.js';

interface Probe {
  path: string;
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
}

const SEVERITY_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };

function probesFor(scope: string | undefined): Probe[] {
  const all: Probe[] = EXTRA_SENSITIVE_PATHS.map(item => ({
    path: item.path,
    category: item.category,
    severity: item.severity,
  }));

  // High-value extras that are easy to forget but are not always in the
  // curated list as a standalone path.
  all.push(
    { path: '/.git/HEAD', category: 'git', severity: 'critical' },
    { path: '/.git/config', category: 'git', severity: 'critical' },
    { path: '/.svn/entries', category: 'git', severity: 'critical' },
    { path: '/.env', category: 'credentials', severity: 'critical' },
    { path: '/.env.local', category: 'credentials', severity: 'critical' },
    { path: '/wp-config.php.bak', category: 'backup', severity: 'critical' },
    { path: '/config/database.php', category: 'credentials', severity: 'critical' },
    { path: '/terraform.tfstate', category: 'credentials', severity: 'critical' },
    { path: '/.kube/config', category: 'credentials', severity: 'critical' },
  );

  // Curated corpus additions (source-control metadata, cloud/CI secrets and
  // management interfaces). The same content validator decides whether any of
  // these is real, so a bare 200 is still never a finding.
  for (const item of SCM_PATHS) {
    all.push({ path: item.path, category: 'git', severity: item.severity });
  }
  for (const item of SECRET_PATHS) {
    all.push({ path: item.path, category: 'credentials', severity: item.severity });
  }
  for (const item of MANAGEMENT_PATHS) {
    all.push({ path: item.path, category: 'config', severity: item.severity });
  }
  for (const entries of Object.values(CMS_PATHS)) {
    for (const item of entries) {
      const category = /wp-config|settings\.php|configuration\.php/.test(item.path) ? 'backup' : 'leak';
      all.push({ path: item.path, category, severity: item.severity });
    }
  }

  // Keep the strongest classification for a duplicated path. Replacing the
  // last occurrence blindly would let a generic corpus entry downgrade a
  // richer recon definition (or the reverse), skewing scope filters and score.
  const unique = new Map<string, Probe>();
  for (const probe of all) {
    const existing = unique.get(probe.path);
    if (!existing) {
      unique.set(probe.path, probe);
      continue;
    }
    if (SEVERITY_ORDER[probe.severity] < SEVERITY_ORDER[existing.severity]) {
      // Take the higher severity but preserve the more specific category.
      unique.set(probe.path, { ...probe, category: existing.category || probe.category });
    }
  }
  let list = [...unique.values()];

  if (scope === 'configs') {
    list = list.filter(probe => ['credentials', 'config', 'leak', 'backup'].includes(probe.category));
  } else if (scope === 'repo') {
    list = list.filter(probe => probe.category === 'git');
  }

  return list.sort((a, b) => {
    const bySeverity = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    return bySeverity !== 0 ? bySeverity : a.path.length - b.path.length;
  });
}

function sourceMapLooksValid(body: string): boolean {
  if (!body || body.length < 40) return false;
  try {
    const parsed = JSON.parse(body);
    return parsed && typeof parsed === 'object' && parsed.version === 3 &&
      Array.isArray(parsed.sources) && typeof parsed.mappings === 'string';
  } catch {
    return false;
  }
}

export async function runNessusLoader(target: Target, log: LogFn, opt: Record<string, any>): Promise<void> {
  const scope = String(opt.scope || 'all');
  const budget = 40_000;
  const deadline = Date.now() + budget;
  const startedAt = Date.now();
  const probes = probesFor(scope);
  const cap = scope === 'repo' ? 80 : scope === 'configs' ? 180 : 260;
  const planned = probes.slice(0, cap);

  log(`[INFO] Modular Sensitive Scan Loader — ${planned.length} curated probes (scope: ${scope}), validated by content proof`);
  const cal = await calibrate(target.origin, target.path, 5000);
  if (!cal.root && !cal.target) {
    log(`[ERROR] Target unreachable.`);
    return;
  }

  let exposed = 0;
  let sourceMaps = 0;
  let protectedCount = 0;
  let rejected = 0;
  let tested = 0;

  const results = await mapPool(planned, 14, deadline, async probe => {
    const res = await request(`${target.origin}${probe.path}`, { timeoutMs: 4000, maxBytes: 2_000_000 });
    tested++;
    if (tested % 40 === 0) log(`[DEBUG] ${tested}/${planned.length} probes, ${exposed} exposed, ${rejected} rejected`);

    if (!res) return null;
    if (res.status === 401 || res.status === 403) {
      protectedCount++;
      return null;
    }
    if (res.status < 200 || res.status >= 300) return null;
    if (isSoft404(res, cal)) {
      rejected++;
      return null;
    }

    const verdict = validateSensitivePayload(probe.path, res.body, res.bytes, res.contentType);
    if (!verdict.valid) {
      rejected++;
      return null;
    }

    exposed++;
    const severity = probe.severity.toUpperCase();
    const preview = verdict.category === 'backup' && res.binary
      ? `${res.bytes.length} byte binary archive`
      : sanitizePreview(res.body || `${res.bytes.length} byte binary file`, 240);
    log(`[SUCCESS] [${severity}] ${probe.path} exposed | ${verdict.reason} (score ${verdict.score}) | ${res.bytes.length}B ${res.contentType.split(';')[0] || 'unknown'}`);
    if (preview) log(`  └─ ${preview}`);
    return { probe, res, verdict };
  });

  // Source maps are a common high-value leak and need their own JSON proof.
  if (Date.now() < deadline - 5000 && (cal.root || cal.target)) {
    log(`[ACTIVE] Checking same-origin JavaScript source maps...`);
    const scripts = new Set<string>();
    const re = /(?:src|href)\s*=\s*["']([^"']+\.m?js(?:\?[^"']*)?)["']/gi;
    for (const page of [cal.root, cal.target]) {
      if (!page || scripts.size >= 12) continue;
      let match: RegExpExecArray | null;
      while ((match = re.exec(page.body))) {
        try {
          const url = new URL(match[1], target.origin);
          if (url.origin === target.origin) scripts.add(url.pathname);
        } catch { /* ignore invalid URL */ }
        if (scripts.size >= 12) break;
      }
    }
    const testedMaps = new Set<string>();
    for (const script of [...scripts].slice(0, 12)) {
      if (Date.now() >= deadline) break;
      if (testedMaps.has(script)) continue;
      testedMaps.add(script);
      const mapRes = await request(`${target.origin}${script}.map`, { timeoutMs: 4000, maxBytes: 3_000_000 });
      if (mapRes && mapRes.status === 200 && sourceMapLooksValid(mapRes.body) && !looksLikeHtml(mapRes.body, mapRes.contentType)) {
        exposed++;
        sourceMaps++;
        log(`[SUCCESS] [MEDIUM] JavaScript source map exposed: ${script}.map | ${mapRes.bytes.length}B (source code can be reconstructed)`);
      }
    }
  }

  const elapsed = ((Date.now() - startedAt) / 1000).toFixed(1);
  log(`[DONE] Sensitive scan complete in ${elapsed}s: ${tested} tested, ${exposed} validated exposure(s)${sourceMaps ? ` (${sourceMaps} source map${sourceMaps === 1 ? '' : 's'})` : ''}, ${protectedCount} protected, ${rejected} rejected as soft-404/no proof.`);
  if (results.length === 0 && sourceMaps === 0) log(`[INFO] No sensitive file passed content validation. A 200 status alone is never counted.`);
}
