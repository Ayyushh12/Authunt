import { RATE_LIMIT_HEADERS } from '../lib/payload-corpus.js';
import {
  type LogFn,
  type Target,
  type HttpResponse,
  request,
  calibrate,
  similarity,
  isRateLimitPage,
  appendQuery,
  clamp,
  mapPool,
  sleep,
} from './shared.js';

export async function runRateLimit(target: Target, log: LogFn, opt: Record<string, any>): Promise<void> {
  const burst = clamp(parseInt(String(opt.burst || '30'), 10) || 30, 10, 50);
  log(`[INFO] Adaptive Rate-Limit Analysis — burst ${burst} requests, calibrated against the normal page`);
  const cal = await calibrate(target.origin, target.path, 5000);
  const baseline = cal.target || cal.root;
  if (!baseline) {
    log(`[ERROR] Target unreachable.`);
    return;
  }

  const nonce = Date.now().toString(36);
  log(`[ACTIVE] Phase 1: sending ${burst} concurrent, cache-busted requests`);
  const startedAt = Date.now();
  const responses = await mapPool(
    Array.from({ length: burst }, (_, index) => index),
    10,
    Date.now() + 25_000,
    async index => {
      const url = appendQuery(target.url.toString(), 'authunt_rl', `${nonce}-${index}`);
      const res = await request(url, { timeoutMs: 5000 });
      if (index > 0 && index % 10 === 0) await sleep(40);
      return res ? { index, res } : null;
    },
  );

  const limitedResponse = (res: HttpResponse | null): boolean => {
    if (!res) return false;
    if (res.status === 429) return true;
    if (res.status === 403 || res.status === 503) return isRateLimitPage(res);
    return isRateLimitPage(res) && similarity(res, baseline) < 0.9;
  };

  if (responses.length === 0) {
    // Timeouts are not evidence that the endpoint is unlimited.
    log(`[INFO] No response was received for any of the ${burst} burst requests. Rate limiting cannot be assessed, so the result is inconclusive (network/timeout failure, not "no rate limiting").`);
    log(`[DONE] Rate-limit assessment incomplete: no responses.`);
    return;
  }
  if (responses.length < Math.ceil(burst / 2)) {
    log(`[WARN] Only ${responses.length}/${burst} burst requests returned a response. The result is inconclusive and is not reported as "no rate limiting".`);
    log(`[DONE] Rate-limit assessment incomplete: insufficient responses.`);
    return;
  }

  const limited = responses.filter(item => limitedResponse(item.res));
  const statuses: Record<string, number> = {};
  for (const item of responses) statuses[String(item.res.status)] = (statuses[String(item.res.status)] || 0) + 1;
  log(`[DEBUG] Status distribution: ${Object.entries(statuses).map(([code, count]) => `${code}×${count}`).join(', ') || 'no responses'}`);

  if (limited.length === 0) {
    log(`[INFO] No rate limiting was observed across ${responses.length} requests in ${Date.now() - startedAt}ms. This does not prove the endpoint is safe; distributed attacks may still be limited.`);
    log(`[DONE] Rate-limit assessment complete.`);
    return;
  }

  const firstLimited = limited.reduce((min, item) => Math.min(min, item.index), Number.MAX_SAFE_INTEGER);
  log(`[MEDIUM] Rate limiting enforced after roughly ${firstLimited + 1} requests (HTTP ${limited[0].res.status}).`);

  log(`[ACTIVE] Phase 2: testing ${RATE_LIMIT_HEADERS.length} client-IP/routing headers and safe method variants (each paired with a control request)`);
  const headers: Array<Record<string, string>> = RATE_LIMIT_HEADERS.map(probe => ({ [probe.name]: probe.value }));

  const probeUrl = (suffix: string) => appendQuery(target.url.toString(), 'authunt_rl_bypass', `${nonce}-${suffix}`);

  // A header only proves a bypass if the limit is still active for a request
  // without that header at the same moment.
  async function stillLimited(): Promise<boolean> {
    const control = await request(probeUrl(`control-${Math.random().toString(36).slice(2, 7)}`), { timeoutMs: 5000 });
    return limitedResponse(control);
  }

  let bypassed = 0;
  let limitExpired = false;
  for (const header of headers) {
    await sleep(350);
    if (!(await stillLimited())) {
      limitExpired = true;
      log(`[INFO] The rate limit stopped applying during the evasion phase, so later header tests cannot prove a bypass.`);
      break;
    }
    const res = await request(probeUrl(Math.random().toString(36).slice(2, 7)), {
      timeoutMs: 5000,
      headers: header,
    });
    if (res && res.status >= 200 && res.status < 300 && !isRateLimitPage(res) && similarity(res, baseline) >= 0.72) {
      bypassed++;
      log(`[HIGH] Rate-limit bypass confirmed via ${Object.keys(header)[0]}: a control request was still limited, but this request returned the normal page (HTTP ${res.status}).`);
    }
  }

  // HEAD has no body, so similarity cannot be used. Compare the response
  // metadata with the baseline instead; a bare 2xx is not proof that the
  // normal page was served.
  function headLooksNormal(res: HttpResponse | null, baselineRes: HttpResponse | null): boolean {
    if (!res || !baselineRes) return false;
    if (isRateLimitPage(res)) return false;
    const contentType = (res.contentType || '').split(';')[0].trim().toLowerCase();
    const baselineType = (baselineRes.contentType || '').split(';')[0].trim().toLowerCase();
    if (contentType && baselineType && contentType !== baselineType) return false;
    const length = Number(res.headers['content-length']);
    const baselineLength = Number(baselineRes.headers['content-length']);
    if (!Number.isFinite(length) || !Number.isFinite(baselineLength) || baselineLength <= 0) {
      return false;
    }
    return Math.abs(length - baselineLength) / baselineLength <= 0.25;
  }

  if (!limitExpired) {
    await sleep(350);
    if (await stillLimited()) {
      for (const method of ['POST', 'HEAD', 'OPTIONS']) {
        const methodRes = await request(probeUrl(method.toLowerCase()), {
          method,
          timeoutMs: 5000,
          ...(method === 'POST'
            ? {
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ authunt_probe: true }),
              }
            : {}),
        });
        if (!methodRes || methodRes.status < 200 || methodRes.status >= 300 || isRateLimitPage(methodRes)) continue;
        // HEAD has no body; POST/OPTIONS should still look like the normal page.
        const looksNormal = method === 'HEAD'
          ? headLooksNormal(methodRes, baseline)
          : similarity(methodRes, baseline) >= 0.72;
        if (looksNormal) {
          bypassed++;
          log(`[HIGH] Rate-limit bypass confirmed by switching to ${method}: a control GET was still limited, but the ${method} request returned the normal response (HTTP ${methodRes.status}).`);
        }
      }
    }
  }

  if (bypassed === 0) log(`[INFO] No header or method bypass returned the normal page. The rate limit appears to be enforced server-side.`);
  log(`[DONE] Rate-limit assessment complete: ${bypassed} confirmed bypass(es).`);
}
