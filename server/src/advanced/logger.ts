import {
  type LogFn,
  type Target,
  type HttpResponse,
  request,
  calibrate,
  appendQuery,
} from './shared.js';

const METHODS = ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'TRACE', 'PATCH'] as const;

const EXPRESSIONS = [
  { payload: '${31337*3}', result: '94011', label: 'JSP/EL ${...}' },
  { payload: '{{31337*3}}', result: '94011', label: 'Twig/Jinja {{...}}' },
  { payload: '#{31337*3}', result: '94011', label: 'Ruby/Thymeleaf #{...}' },
];

function headerEcho(res: HttpResponse | null, canary: string): boolean {
  if (!res) return false;
  return res.body.includes(canary);
}

function sstiEvaluated(res: HttpResponse | null, baseline: HttpResponse | null, payload: string, expected: string): boolean {
  if (!res || !res.body) return false;
  if (baseline && baseline.body.includes(expected)) return false; // page already contains it
  if (res.body.includes(payload)) return false; // reflected literally, not evaluated
  return new RegExp(`(^|[^0-9])${expected}([^0-9]|$)`).test(res.body);
}

async function testOpenRedirect(target: Target, log: LogFn, deadline: number): Promise<number> {
  let issues = 0;
  const canary = 'https://authunt-redirect.example/landing';
  const params = ['next', 'url', 'return', 'redirect', 'redirect_uri', 'to', 'continue', 'dest'];
  const control = 'authunt-control-value';
  const reported = new Set<string>();

  for (const param of params) {
    if (Date.now() >= deadline) break;
    const controlRes = await request(appendQuery(target.url.toString(), param, control), { timeoutMs: 5000 });
    const probeRes = await request(appendQuery(target.url.toString(), param, canary), { timeoutMs: 5000 });
    if (!probeRes) continue;
    if (![301, 302, 303, 307, 308].includes(probeRes.status)) continue;

    let location = probeRes.location;
    try {
      location = new URL(probeRes.location, target.origin).toString();
    } catch { /* keep raw */ }

    const controlLocation = controlRes?.location || '';
    if (location.startsWith('https://authunt-redirect.example') && !controlLocation.startsWith('https://authunt-redirect.example')) {
      // Several aliases (url/return/redirect) often drive the same sink; report
      // the sink once instead of inflating the finding count.
      if (reported.has(location)) continue;
      reported.add(location);
      issues++;
      log(`[HIGH] Open redirect in ?${param}=: the server sent Location: ${probeRes.location} while a control value did not redirect off-origin.`);
    }
  }
  return issues;
}

async function testCors(target: Target, log: LogFn): Promise<number> {
  let issues = 0;
  const canary = 'https://authunt-cors.example';
  const origins = [canary, 'null'];

  for (const origin of origins) {
    const res = await request(target.url.toString(), { timeoutMs: 5000, headers: { Origin: origin } });
    if (!res) continue;
    const allow = (res.headers['access-control-allow-origin'] || '').trim();
    const credentials = (res.headers['access-control-allow-credentials'] || '').trim().toLowerCase();
    if (allow === origin && credentials === 'true') {
      issues++;
      log(`[HIGH] CORS reflects Origin "${origin}" with credentials=true on ${target.path}. A malicious site can read authenticated responses.`);
    } else if (origin === 'null' && allow === 'null') {
      issues++;
      log(`[HIGH] CORS trusts the "null" Origin on ${target.path}. Sandboxed iframes can read the response.`);
    } else if (allow === origin) {
      issues++;
      log(`[MEDIUM] CORS reflects arbitrary Origin "${origin}" on ${target.path} without credentials. Non-cookie data can be read cross-origin.`);
    } else if (allow === '*' && credentials === 'true') {
      log(`[WARN] CORS is configured with wildcard origin and credentials=true on ${target.path}. Browsers reject the combination, so it is not exploitable as-is; the intent is unsafe.`);
    } else if (allow === '*') {
      log(`[INFO] CORS allows "*" on ${target.path} (normal for a public API; not counted as a vulnerability).`);
    }
  }
  return issues;
}

export async function runLogger(target: Target, log: LogFn, opt: Record<string, any>): Promise<void> {
  const intensity = String(opt.intensity || 'deep');
  const deep = intensity !== 'light';
  log(`[INFO] Telemetry & Event Logger — method matrix, trace reflection, injection evaluation (${intensity})`);
  const cal = await calibrate(target.origin, target.path, 5000);
  const baseline = cal.target || cal.root;
  if (!baseline) {
    log(`[ERROR] Target unreachable.`);
    return;
  }

  let issues = 0;
  const deadline = Date.now() + 45_000;

  log(`[ACTIVE] Phase 1: HTTP method matrix (TRACE is only reported when it echoes a canary header)`);
  const canary = `authunt-trace-${Date.now().toString(36)}`;
  const safeMethods = new Set(['GET', 'HEAD', 'OPTIONS', 'TRACE']);
  const methodProbePath = `/authunt-method-probe-${canary}`;
  for (const method of METHODS) {
    if (Date.now() >= deadline) {
      log(`[INFO] Time budget reached; remaining method probes were skipped.`);
      break;
    }
    // Never send PUT/DELETE/PATCH/POST to the real target path: a method
    // enumeration must not mutate production data. Those methods are sent to a
    // random non-existent path instead.
    const onTarget = safeMethods.has(method);
    const url = onTarget ? target.url.toString() : `${target.origin}${methodProbePath}`;
    const res = await request(url, {
      method,
      timeoutMs: 5000,
      headers: method === 'TRACE' ? { 'X-Authunt-Trace': canary } : undefined,
    });
    if (!res) {
      log(`[DEBUG] ${method.padEnd(7)} → no response`);
      continue;
    }
    log(`[DEBUG] ${method.padEnd(7)} → HTTP ${res.status} (${res.timeMs}ms, ${res.bytes.length}B)${onTarget ? '' : ' [probe path]'}`);

    if (method === 'TRACE') {
      if (res.status === 200 && headerEcho(res, canary)) {
        issues++;
        log(`[HIGH] Cross-Site Tracing (XST) confirmed: TRACE echoed the custom header "${canary}" back in the response body.`);
      } else if (res.status === 200) {
        log(`[INFO] TRACE returned 200 but did not echo the canary header; that is not XST.`);
      }
    }
  }

  if (deep) {
    log(`[ACTIVE] Phase 2: template-injection evaluation (only an evaluated arithmetic result counts)`);
    let evaluated = 0;
    for (const expression of EXPRESSIONS) {
      if (Date.now() >= deadline) break;
      const url = appendQuery(target.url.toString(), 'authunt_ssti', expression.payload);
      const res = await request(url, { timeoutMs: 6000 });
      if (!res) continue;
      if (sstiEvaluated(res, baseline, expression.payload, expression.result)) {
        evaluated++;
        issues++;
        log(`[CRITICAL] Server-Side Template Injection confirmed via ${expression.label}: the payload was evaluated and the response contains ${expression.result}.`);
      } else if (res.body.includes(expression.payload)) {
        log(`[DEBUG] ${expression.label}: payload reflected literally (not evaluated).`);
      }
    }
    if (evaluated === 0) log(`[INFO] No template expression was evaluated. Reflected payloads and incidental "49" strings are not counted.`);

    log(`[ACTIVE] Phase 3: open-redirect parameters (control value must not redirect off-origin)`);
    issues += await testOpenRedirect(target, log, deadline);
  }

  if (String(opt.cors || 'aggressive') !== 'disabled') {
    log(`[ACTIVE] Phase 4: CORS trust analysis`);
    issues += await testCors(target, log);
  } else {
    log(`[INFO] CORS analysis disabled by configuration.`);
  }

  // A simple cache-header/telemetry sanity check: does the endpoint vary its
  // response when an unkeyed header is added? This is informational unless it
  // changes the page in a security-relevant way.
  if (deep) {
    const forwardCanary = 'authunt-log.example';
    const forwarded = await request(target.url.toString(), {
      timeoutMs: 5000,
      headers: { 'X-Forwarded-Host': forwardCanary, 'X-Forwarded-For': '127.0.0.1' },
    });
    // A similarity drop alone is noise (ads, timestamps, personalisation).
    // Only the canary actually appearing in the response proves the origin
    // trusts the forwarding header.
    const reflected = !!forwarded &&
      (forwarded.body.includes(forwardCanary) || forwarded.location.includes(forwardCanary)) &&
      !baseline.body.includes(forwardCanary);
    if (reflected) {
      log(`[WARN] The X-Forwarded-Host canary was reflected by ${target.path}. This can enable host-header injection or cache poisoning; confirm the security impact manually.`);
    }
  }

  log(`[DONE] Telemetry analysis complete: ${issues} confirmed issue(s).`);
  if (issues === 0) log(`[INFO] No method, injection or CORS issue was confirmed.`);
}
