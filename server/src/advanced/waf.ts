import { WAF_ENCODERS, WAF_PAYLOADS } from '../lib/payload-corpus.js';
import {
  type LogFn,
  type Target,
  type HttpResponse,
  request,
  calibrate,
  isSoft404,
  isBlockPage,
  similarity,
  appendQuery,
  describeResponse,
} from './shared.js';

interface WafSignature {
  name: string;
  headers?: string[];
  cookies?: string[];
  body?: string[];
}

const SIGNATURES: WafSignature[] = [
  { name: 'Cloudflare', headers: ['cf-ray', 'cf-request-id', 'cf-cache-status', 'cf-mitigated'], cookies: ['__cfduid', 'cf_clearance', '__cf_bm'], body: ['Attention Required! | Cloudflare', 'Ray ID', 'cloudflare-nginx'] },
  { name: 'AWS WAF / ALB', headers: ['x-amzn-requestid', 'x-amzn-trace-id', 'x-amz-cf-id', 'x-amzn-waf-action'], cookies: ['awselb', 'awsalb'], body: ['Request blocked', 'AWS WAF'] },
  { name: 'Akamai', headers: ['x-akamai-request-id', 'x-akamai-transformed', 'akamai-grn'], cookies: ['ak_bmsc', 'bm_sv', 'AKA_A2'], body: ['Access Denied', 'akamai'] },
  { name: 'Imperva / Incapsula', headers: ['x-iinfo', 'x-cdn'], cookies: ['incap_ses', 'visid_incap'], body: ['Incapsula incident ID', 'Request unsuccessful'] },
  { name: 'F5 BIG-IP ASM', headers: ['x-wa-info', 'x-cnection'], cookies: ['TS0', 'f5_cspm', 'BIGipServer'], body: ['The requested URL was rejected', 'support ID'] },
  { name: 'ModSecurity', headers: ['x-mod-security'], cookies: [], body: ['ModSecurity', 'Not Acceptable', 'Request rejected'] },
  { name: 'Sucuri', headers: ['x-sucuri-id', 'x-sucuri-cache'], cookies: ['sucuri_cloudproxy_uuid'], body: ['Sucuri WebSite Firewall', 'Access Denied'] },
  { name: 'Barracuda', headers: [], cookies: ['barra_counter_session'], body: ['Barracuda', 'You have been blocked'] },
  { name: 'Fortinet FortiWeb', headers: [], cookies: ['FORTIWAFSID'], body: ['FortiWeb', 'The URL you requested has been blocked'] },
  { name: 'Azure Front Door', headers: ['x-azure-ref', 'x-fd-int-roxy-purgeid'], cookies: ['ARRAffinity', 'ARRAffinitySameSite'], body: ['Azure Front Door', 'Request blocked'] },
  // Bot-management / anti-automation providers are used as a front door in
  // place of a classic WAF. Their cookies/headers are the reliable signal.
  { name: 'DataDome', headers: ['x-datadome', 'x-datadome-cid', 'x-dd-b'], cookies: ['datadome'], body: ['datadome', 'captcha-delivery.com'] },
  { name: 'HUMAN / PerimeterX', headers: ['x-px'], cookies: ['_px'], body: ['px-captcha', 'Please verify you are a human'] },
  { name: 'Kasada', headers: ['x-kpsdk-ct', 'x-kpsdk-cd', 'x-kpsdk-v'], cookies: [], body: ['kpsdk', 'kasada'] },
  { name: 'Wallarm', headers: ['x-wallarm-waf-check'], cookies: [], body: ['wallarm'] },
  { name: 'Radware / AppWall', headers: ['x-rdwr'], cookies: [], body: ['radware'] },
];

// Evidence markers for the payload families. A variant only becomes a HIGH
// finding when the application (not the block page) shows the marker.
const TRAVERSAL_EVIDENCE = /root:x:0:0:|\[(?:extensions|fonts|mci)\]/i;
const XSS_EVIDENCE = /AUTHUNTXSS/i;
const COMMAND_EVIDENCE = /AUTHUNTCMD/i;

function detectPassive(res: HttpResponse | null): string[] {
  if (!res) return [];
  const found: string[] = [];
  const cookies = res.setCookies.join('; ').toLowerCase();
  for (const sig of SIGNATURES) {
    const headerHit = (sig.headers || []).some(name => !!res.headers[name]);
    const cookieHit = (sig.cookies || []).some(name => cookies.includes(name.toLowerCase()));
    // Body markers alone are ambiguous (many products share "Access Denied"),
    // so provider attribution requires a header or cookie signature.
    if (headerHit || cookieHit) found.push(sig.name);
  }
  return found;
}

function looksLikeSqlError(body: string): boolean {
  return /SQL syntax|mysql_fetch|mysqli|PostgreSQL.*ERROR|ORA-\d{4,5}|SQLite3?::|unclosed quotation mark|Microsoft OLE DB|ODBC SQL Server|SequelizeDatabaseError|PrismaClientKnownRequestError/i.test(body);
}

function normalPage(res: HttpResponse, baseline: HttpResponse | null): boolean {
  if (!res || res.status < 200 || res.status >= 300) return false;
  if (isBlockPage(res)) return false;
  if (!baseline) return res.bytes.length > 100;
  return similarity(res, baseline) >= 0.72;
}

export async function runWafDetection(target: Target, log: LogFn, opt: Record<string, any>): Promise<void> {
  log(`[INFO] WAF Detection & Bypass Engine — signature + calibrated block analysis`);
  log(`[TARGET] ${target.host}`);

  const cal = await calibrate(target.origin, target.path, 6000);
  const baseline = cal.target || cal.root;
  if (!baseline) {
    log(`[ERROR] Target unreachable.`);
    return;
  }

  const found = new Set<string>(detectPassive(baseline));
  log(`[ACTIVE] Phase 1: passive header/cookie signatures`);
  if (found.size) log(`[INFO] WAF/CDN signatures: ${[...found].join(', ')}`);
  else log(`[INFO] No passive WAF signature in headers or cookies.`);

  if (opt.level === 'passive') {
    log(`[DONE] Passive WAF assessment complete.`);
    return;
  }

  log(`[ACTIVE] Phase 2: active block detection (payload is only reported when the target actually blocks it)`);
  const deadline = Date.now() + 45_000;
  let blockedCount = 0;
  let bypassCandidates = 0;

  // Every request is bounded by the module deadline. Checking only between
  // payloads (after up to four sequential 5s requests) could overrun the
  // 60s function limit and lose the result summary.
  const budgetedRequest = async (url: string, options: Parameters<typeof request>[1] = {}) => {
    const remaining = deadline - Date.now();
    if (remaining <= 300) return null;
    return request(url, { ...options, timeoutMs: Math.min(options?.timeoutMs ?? 5000, remaining) });
  };

  for (const payload of WAF_PAYLOADS) {
    if (Date.now() >= deadline) {
      log(`[INFO] Time budget reached; remaining WAF payloads were skipped.`);
      break;
    }
    const standardUrl = appendQuery(target.url.toString(), 'waf_test', payload.value);
    const standard = await budgetedRequest(standardUrl);
    if (!standard) {
      log(`[DEBUG] ${payload.name}: no response`);
      continue;
    }

    const blocked = isBlockPage(standard);
    if (!blocked) {
      log(`[INFO] ${payload.name}: no WAF block observed (HTTP ${standard.status}); this is not evidence of a bypass.`);
      continue;
    }

    blockedCount++;
    const activeSignatures = detectPassive(standard);
    activeSignatures.forEach(name => found.add(name));
    if (activeSignatures.length) {
      log(`[WARN] ${payload.name} blocked (HTTP ${standard.status}) by ${activeSignatures.join(', ')}.`);
    } else {
      log(`[WARN] ${payload.name} blocked (HTTP ${standard.status}) by a generic security page; the provider is not identifiable from headers or cookies.`);
    }

    // Only test evasions against a rule that actually blocked us. The operator
    // picks the primary evasion; we always add a second, different mutation so
    // a single generic rule is not mistaken for a bypass.
    const encoding = String(opt.encoding || 'double');
    const variants: Array<{ name: string; res: HttpResponse | null }> = [];
    const queryUrl = (value: string) => `${target.origin}${target.path}${target.path.includes('?') ? '&' : '?'}waf_test=${value}`;
    const encoderFor = (id: string) => WAF_ENCODERS.find(entry => entry.name.toLowerCase().includes(id));

    const primary = encoding === 'json'
      ? null
      : encoderFor(encoding === 'double' ? 'double URL' : encoding === 'unicode' ? 'unicode' : encoding === 'null' ? 'null-byte' : 'double URL')
        || WAF_ENCODERS[0];

    if (!primary) {
      variants.push({
        name: 'JSON body encapsulation',
        res: await budgetedRequest(target.url.toString(), {
          method: 'POST',
          timeoutMs: 5000,
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ waf_test: payload.value, nested: { value: payload.value } }),
        }),
      });
    } else {
      variants.push({ name: primary.name, res: await budgetedRequest(queryUrl(primary.encode(payload.value, payload.kind)), { timeoutMs: 5000 }) });
    }

    // Always include a second, independent mutation. Parameter pollution and
    // multipart encapsulation exercise different parser layers.
    const secondary = WAF_ENCODERS.find(entry => entry !== primary && entry.name !== primary?.name);
    if (secondary) {
      variants.push({ name: secondary.name, res: await budgetedRequest(queryUrl(secondary.encode(payload.value, payload.kind)), { timeoutMs: 5000 }) });
    }
    variants.push({ name: 'parameter pollution', res: await budgetedRequest(appendQuery(appendQuery(target.url.toString(), 'waf_test', '1'), 'waf_test', payload.value), { timeoutMs: 5000 }) });
    variants.push({
      name: 'multipart body encapsulation',
      res: await budgetedRequest(target.url.toString(), {
        method: 'POST',
        timeoutMs: 5000,
        headers: { 'Content-Type': 'multipart/form-data; boundary=authuntboundary' },
        body: `--authuntboundary\r\nContent-Disposition: form-data; name="waf_test"\r\n\r\n${payload.value}\r\n--authuntboundary--\r\n`,
      }),
    });

    for (const variant of variants) {
      if (Date.now() >= deadline) break;
      if (!variant.res) continue;
      if (!normalPage(variant.res, baseline)) {
        log(`[DEBUG] ${payload.name} / ${variant.name}: still blocked (HTTP ${variant.res.status}).`);
        continue;
      }
      if (isSoft404(variant.res, cal)) {
        log(`[DEBUG] ${payload.name} / ${variant.name}: reached a soft-404 page, not the application.`);
        continue;
      }

      bypassCandidates++;
      const body = variant.res.body || '';
      if (payload.kind === 'sql' && looksLikeSqlError(body)) {
        log(`[HIGH] WAF rule bypassed and SQL error disclosed via ${variant.name} (${payload.name}) | ${describeResponse(variant.res)}`);
      } else if (payload.kind === 'xss' && XSS_EVIDENCE.test(body)) {
        log(`[HIGH] WAF rule bypassed and the XSS canary was reflected via ${variant.name} (${payload.name}) | ${describeResponse(variant.res)}`);
      } else if (payload.kind === 'traversal' && TRAVERSAL_EVIDENCE.test(body)) {
        log(`[HIGH] WAF rule bypassed and file content was returned via ${variant.name} (${payload.name}) | ${describeResponse(variant.res)}`);
      } else if (payload.kind === 'command' && COMMAND_EVIDENCE.test(body)) {
        log(`[HIGH] WAF rule bypassed and command output was returned via ${variant.name} (${payload.name}) | ${describeResponse(variant.res)}`);
      } else {
        log(`[MEDIUM] WAF rule bypass candidate via ${variant.name}: the request reached the application instead of the block page (${payload.name}) | ${describeResponse(variant.res)}`);
      }
    }
  }

  if (blockedCount === 0) {
    log(`[INFO] No payload was blocked. The target may have no WAF, may be in monitor-only mode, or may only inspect specific parameters.`);
  }

  log(`[DONE] WAF engine complete: ${found.size} signature(s), ${blockedCount} blocked payload(s), ${bypassCandidates} bypass candidate(s).`);
}
