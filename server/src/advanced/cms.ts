import { detectTechnologies } from '../functions/fingerprint-tech.js';
import { validateSensitivePayload } from '../functions/scan-sensitive-files.js';
import { CMS_PATHS, MANAGEMENT_PATHS } from '../lib/payload-corpus.js';
import {
  type LogFn,
  type Target,
  type Calibration,
  request,
  calibrate,
  isSoft404,
  isAuthPage,
  sanitizePreview,
} from './shared.js';

function looksDrupalSettings(body: string): boolean {
  return /\$databases\s*=\s*(?:\[|array\s*\()/i.test(body) ||
    /['"]hash_salt['"]\s*=>/i.test(body) ||
    (/\$databases\s*\[/i.test(body) && /['"]default['"]/i.test(body) && /['"]database['"]/i.test(body));
}

function looksJoomlaConfig(body: string): boolean {
  return /class\s+JConfig/i.test(body) ||
    (/\$password\s*=\s*['"]/.test(body) && /\$db\s*=\s*['"]/.test(body)) ||
    (/\$host\s*=\s*['"]/.test(body) && /\$user\s*=\s*['"]/.test(body));
}

async function checkWordPress(target: Target, log: LogFn, aggressive: boolean, cal: Calibration, deadline: number): Promise<number> {
  let findings = 0;

  const users = await request(`${target.origin}/wp-json/wp/v2/users`, { timeoutMs: 5000 });
  if (
    users && users.status === 200 && !isSoft404(users, cal) &&
    /\[\s*\{/.test(users.body) && /"id"\s*:/.test(users.body) &&
    /"slug"\s*:/.test(users.body) && /"name"\s*:/.test(users.body)
  ) {
    findings++;
    log(`[HIGH] WordPress REST API exposes user accounts at /wp-json/wp/v2/users (${users.body.length}B).`);
  }

  if (aggressive) {
    const xmlrpc = await request(`${target.origin}/xmlrpc.php`, {
      method: 'POST',
      timeoutMs: 5000,
      headers: { 'Content-Type': 'text/xml' },
      body: `<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>`,
    });
    if (xmlrpc && xmlrpc.status === 200 && /methodResponse/i.test(xmlrpc.body) && /system\.multicall/i.test(xmlrpc.body)) {
      findings++;
      log(`[MEDIUM] WordPress XML-RPC is enabled with system.multicall. It can amplify password brute-force attempts.`);
    }

    const plugins = ['litespeed-cache', 'woocommerce', 'elementor', 'contact-form-7', 'really-simple-ssl'];
    for (const plugin of plugins) {
      if (Date.now() >= deadline) break;
      const res = await request(`${target.origin}/wp-content/plugins/${plugin}/readme.txt`, { timeoutMs: 4000 });
      if (!res || res.status !== 200) continue;
      if (isSoft404(res, cal)) continue;
      if (/===\s*[^=]+===/i.test(res.body) || /Stable tag\s*:/i.test(res.body)) {
        const version = res.body.match(/Stable tag\s*:\s*([0-9.]+)/i)?.[1];
        log(`[INFO] WordPress plugin detected: ${plugin}${version ? ` ${version}` : ''} (installation fact, not a vulnerability by itself).`);
      }
    }

    const backups = CMS_PATHS.wordpress
      .filter(entry => /wp-config\.php/.test(entry.path))
      .map(entry => entry.path);
    for (const path of backups) {
      if (Date.now() >= deadline) break;
      const res = await request(`${target.origin}${path}`, { timeoutMs: 4000 });
      if (!res || res.status !== 200 || isSoft404(res, cal)) continue;
      const verdict = validateSensitivePayload(path, res.body, res.bytes, res.contentType);
      if (verdict.valid) {
        findings++;
        log(`[CRITICAL] WordPress config backup exposed: ${path} | ${verdict.reason} | ${sanitizePreview(res.body, 200)}`);
      }
    }

    // The debug log and backups directory are curated high-value paths that
    // are not wp-config files; validate them with the same content rules.
    const extraPaths = CMS_PATHS.wordpress
      .filter(entry => /wp-content\/(?:debug\.log|backups\/)/.test(entry.path))
      .map(entry => entry.path);
    for (const path of extraPaths) {
      if (Date.now() >= deadline) break;
      const res = await request(`${target.origin}${path}`, { timeoutMs: 4000 });
      if (!res || res.status !== 200 || isSoft404(res, cal)) continue;
      const verdict = validateSensitivePayload(path, res.body, res.bytes, res.contentType);
      if (!verdict.valid) continue;
      findings++;
      log(`[HIGH] WordPress path exposed: ${path} | ${verdict.reason} | ${sanitizePreview(res.body, 200)}`);
    }
  }

  return findings;
}

async function checkDrupal(target: Target, log: LogFn, cal: Calibration, deadline: number): Promise<number> {
  let findings = 0;
  for (const path of ['/CHANGELOG.txt', '/core/CHANGELOG.txt']) {
    const res = await request(`${target.origin}${path}`, { timeoutMs: 4000 });
    if (res && res.status === 200 && /^Drupal\s/i.test(res.body)) {
      findings++;
      const version = res.body.match(/^Drupal\s+([0-9.]+)/im)?.[1];
      log(`[MEDIUM] Drupal CHANGELOG exposed at ${path}${version ? ` (version ${version})` : ''}. Exact-version disclosure helps targeted CVE selection.`);
      break;
    }
  }

  // settings.php is only exposed when PHP source is served instead of being
  // executed; require the Drupal configuration structure before counting it.
  for (const entry of CMS_PATHS.drupal.filter(item => /settings\.php/.test(item.path))) {
    if (Date.now() >= deadline) break;
    const res = await request(`${target.origin}${entry.path}`, { timeoutMs: 4000 });
    if (!res || res.status !== 200 || isSoft404(res, cal)) continue;
    const verdict = validateSensitivePayload(entry.path, res.body, res.bytes, res.contentType);
    if (verdict.valid || looksDrupalSettings(res.body)) {
      findings++;
      log(`[CRITICAL] Drupal settings file exposed: ${entry.path} | ${verdict.valid ? verdict.reason : 'Drupal $databases/hash_salt structure'} | ${sanitizePreview(res.body, 200)}`);
    }
  }

  const login = await request(`${target.origin}/user/login`, { timeoutMs: 4000 });
  if (login && login.status === 200 && isAuthPage(login.body, login.url)) {
    log(`[INFO] Drupal login page confirmed at /user/login.`);
  }
  return findings;
}

async function checkJoomla(target: Target, log: LogFn, cal: Calibration, deadline: number): Promise<number> {
  let findings = 0;
  const admin = await request(`${target.origin}/administrator/`, { timeoutMs: 4000 });
  if (admin && admin.status === 200 && isAuthPage(admin.body, admin.url)) {
    log(`[INFO] Joomla administrator login confirmed at /administrator/.`);
  }
  const readme = await request(`${target.origin}/README.txt`, { timeoutMs: 4000 });
  if (readme && readme.status === 200 && /Joomla!/i.test(readme.body) && readme.body.length < 20_000) {
    findings++;
    log(`[LOW] Joomla README exposed at /README.txt.`);
  }

  // configuration.php is normally executed by PHP; only a source/bak copy that
  // still contains the JConfig/Db credentials is an exposure.
  for (const entry of CMS_PATHS.joomla.filter(item => /configuration\.php/.test(item.path))) {
    if (Date.now() >= deadline) break;
    const res = await request(`${target.origin}${entry.path}`, { timeoutMs: 4000 });
    if (!res || res.status !== 200 || isSoft404(res, cal)) continue;
    const verdict = validateSensitivePayload(entry.path, res.body, res.bytes, res.contentType);
    if (verdict.valid || looksJoomlaConfig(res.body)) {
      findings++;
      log(`[CRITICAL] Joomla configuration exposed: ${entry.path} | ${verdict.valid ? verdict.reason : 'JConfig credential structure'} | ${sanitizePreview(res.body, 200)}`);
    }
  }
  return findings;
}

async function checkGenericExposures(target: Target, log: LogFn, cal: Calibration, deadline: number): Promise<number> {
  let findings = 0;
  const severityRank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
  const seen = new Set<string>();
  const checks = [
    ...MANAGEMENT_PATHS,
    { path: '/actuator/health', severity: 'low' as const },
  ]
    .filter(entry => {
      if (seen.has(entry.path)) return false;
      seen.add(entry.path);
      return true;
    })
    .sort((a, b) => severityRank[a.severity] - severityRank[b.severity])
    .slice(0, 18);

  for (const check of checks) {
    if (Date.now() >= deadline) break;
    const res = await request(`${target.origin}${check.path}`, { timeoutMs: 4000 });
    if (!res || res.status !== 200) continue;
    if (isSoft404(res, cal)) continue;
    const verdict = validateSensitivePayload(check.path, res.body, res.bytes, res.contentType);
    if (verdict.valid) {
      findings++;
      log(`[${check.severity.toUpperCase()}] ${check.path} exposed | ${verdict.reason} | ${sanitizePreview(res.body, 180)}`);
    }
  }

  const graphql = await request(`${target.origin}/graphql`, {
    method: 'POST',
    timeoutMs: 5000,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ query: '{__schema{queryType{name}}}' }),
  });
  if (
    graphql && graphql.status === 200 && !isSoft404(graphql, cal) &&
    /"data"\s*:/.test(graphql.body) && /__schema/.test(graphql.body) && /"queryType"\s*:/.test(graphql.body)
  ) {
    findings++;
    log(`[MEDIUM] GraphQL introspection is enabled at /graphql. The schema can be mapped without authentication.`);
  }

  return findings;
}

export async function runCMSScanner(target: Target, log: LogFn, opt: Record<string, any>): Promise<void> {
  log(`[INFO] CMS & Framework Deep Scanner — evidence-based fingerprinting`);
  const cal = await calibrate(target.origin, target.path, 5000);
  const page = cal.target || cal.root;
  if (!page) {
    log(`[ERROR] Target unreachable.`);
    return;
  }

  const fingerprint = detectTechnologies(page.body, page.headers, page.setCookies.join('; '));
  const stack = fingerprint.detectedStack || [];
  if (stack.length === 0) {
    log(`[INFO] No technology passed the strong-signal threshold. Marketing copy alone is not accepted.`);
  } else {
    for (const tech of stack) {
      const evidence = tech.evidence?.[0]?.detail || tech.evidence?.[0]?.signal || 'evidence recorded';
      if (tech.confidence >= 70) {
        log(`[INFO] Detected ${tech.name}${tech.version ? ` ${tech.version}` : ''} (${tech.confidence}% confidence, ${tech.category}) via ${evidence}`);
      } else {
        log(`[INFO] Possible ${tech.name}${tech.version ? ` ${tech.version}` : ''} (${tech.confidence}% confidence) via ${evidence}`);
      }
    }
  }

  const names = stack.map(tech => tech.name.toLowerCase());
  const forced = String(opt.framework || 'auto').toLowerCase();
  const isWordPress = forced === 'wordpress' || names.some(name => name.includes('wordpress'));
  const isDrupal = forced === 'drupal' || names.some(name => name.includes('drupal'));
  const isJoomla = forced === 'joomla' || names.some(name => name.includes('joomla'));
  const aggressive = opt.aggressiveness !== 'low';
  const deadline = Date.now() + 45_000;

  if (forced !== 'auto') log(`[INFO] Operator forced ${forced} checks; passive detection is not required.`);

  let findings = 0;
  if (isWordPress) {
    log(`[ACTIVE] WordPress-specific checks`);
    findings += await checkWordPress(target, log, aggressive, cal, deadline);
  }
  if (isDrupal) {
    log(`[ACTIVE] Drupal-specific checks`);
    findings += await checkDrupal(target, log, cal, deadline);
  }
  if (isJoomla) {
    log(`[ACTIVE] Joomla-specific checks`);
    findings += await checkJoomla(target, log, cal, deadline);
  }
  if (aggressive) {
    log(`[ACTIVE] Framework exposure checks`);
    findings += await checkGenericExposures(target, log, cal, deadline);
  }

  log(`[DONE] CMS scan complete: ${stack.length} technology fingerprint(s), ${findings} verified exposure(s).`);
  if (findings === 0) log(`[INFO] No CMS/framework exposure passed content validation.`);
}
