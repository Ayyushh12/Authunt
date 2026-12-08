import {
  CSRF_FOREIGN_ORIGINS,
  CSRF_TOKEN_PLACEHOLDERS,
} from '../lib/payload-corpus.js';
import {
  type LogFn,
  type Target,
  type HttpResponse,
  request,
  calibrate,
  similarity,
  isAuthPage,
  isSoft404,
  isGenericErrorPage,
  appendQuery,
} from './shared.js';

interface FormInput {
  name: string;
  value: string;
  type: string;
}

interface FormInfo {
  action: string;
  method: string;
  inputs: FormInput[];
  hasToken: boolean;
  tokenName: string;
  tokenValue: string;
  hasCaptcha: boolean;
}

const CSRF_NAME = /csrf|xsrf|authenticity|requestverification|__requestverificationtoken|nonce|_token|token/i;
const DESTRUCTIVE_ACTION = /logout|signout|sign-out|delete|remove|destroy|drop|unsubscribe|revoke|terminate|deactivate|suspend/i;
const ERROR_MARKERS = /invalid (?:csrf|token|request)|csrf (?:token )?(?:missing|invalid|expired|mismatch)|token (?:is )?(?:invalid|expired|mismatch)|forbidden|not authorized|unauthori[sz]ed|access denied|session expired|please (?:log|sign) in|required field|validation error/i;

function parseForms(html: string, baseUrl: string): FormInfo[] {
  const forms: FormInfo[] = [];
  const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let formMatch: RegExpExecArray | null;
  while ((formMatch = formRe.exec(html))) {
    const attrs = formMatch[1] || '';
    const inner = formMatch[2] || '';
    const rawAction = attrs.match(/\baction\s*=\s*["']([^"']*)["']/i)?.[1] || '';
    const method = (attrs.match(/\bmethod\s*=\s*["']([^"']+)["']/i)?.[1] || 'GET').toUpperCase();
    if (/^javascript:/i.test(rawAction)) continue;

    let action = baseUrl;
    if (rawAction) {
      try {
        action = new URL(rawAction, baseUrl).toString();
      } catch {
        continue;
      }
    }

    const inputs: FormInput[] = [];
    const inputRe = /<(?:input|textarea|select)\b([^>]*)>/gi;
    let inputMatch: RegExpExecArray | null;
    while ((inputMatch = inputRe.exec(inner))) {
      const inputAttrs = inputMatch[1] || '';
      const name = inputAttrs.match(/\bname\s*=\s*["']([^"']+)["']/i)?.[1];
      if (!name) continue;
      const type = (inputAttrs.match(/\btype\s*=\s*["']([^"']+)["']/i)?.[1] || 'text').toLowerCase();
      const value = inputAttrs.match(/\bvalue\s*=\s*["']([^"']*)["']/i)?.[1] || '';
      inputs.push({ name, value, type });
    }

    const tokenInput = inputs.find(input => input.type === 'hidden' && CSRF_NAME.test(input.name));
    const hasCaptcha = /g-recaptcha|h-captcha|cf-turnstile|data-sitekey|captcha/i.test(inner);
    forms.push({
      action,
      method,
      inputs,
      hasToken: !!tokenInput,
      tokenName: tokenInput?.name || '',
      tokenValue: tokenInput?.value || '',
      hasCaptcha,
    });
  }
  return forms;
}

function formBody(inputs: FormInput[], override?: Record<string, string>): string {
  const params = new URLSearchParams();
  for (const input of inputs) {
    if (['submit', 'button', 'image', 'reset', 'file'].includes(input.type)) continue;
    if (input.type === 'checkbox' || input.type === 'radio') {
      if (input.value) params.append(input.name, input.value);
      continue;
    }
    params.append(input.name, override && input.name in override ? override[input.name] : input.value);
  }
  return params.toString();
}

function formBodyWithoutToken(inputs: FormInput[], tokenName: string): string {
  const params = new URLSearchParams();
  for (const input of inputs) {
    if (input.name === tokenName) continue;
    if (['submit', 'button', 'image', 'reset', 'file'].includes(input.type)) continue;
    if (input.type === 'checkbox' || input.type === 'radio') {
      if (input.value) params.append(input.name, input.value);
      continue;
    }
    params.append(input.name, input.value);
  }
  return params.toString();
}

function formBodyWithDuplicateToken(inputs: FormInput[], tokenName: string, secondValue: string): string {
  const params = new URLSearchParams();
  for (const input of inputs) {
    if (['submit', 'button', 'image', 'reset', 'file'].includes(input.type)) continue;
    if (input.type === 'checkbox' || input.type === 'radio') {
      if (input.value) params.append(input.name, input.value);
      continue;
    }
    params.append(input.name, input.value);
    if (input.name === tokenName) params.append(tokenName, secondValue);
  }
  return params.toString();
}

function sameOutcome(a: HttpResponse | null, b: HttpResponse | null): boolean {
  if (!a || !b) return false;
  if (a.status >= 500 || b.status >= 500) return false;
  if (a.status >= 300 && a.status < 400 && b.status >= 300 && b.status < 400) {
    // Two redirects to the same login page mean both requests were rejected;
    // that is not evidence that the token is unenforced.
    if (/login|signin|sign-in|auth|sso|oauth/i.test(a.location)) return false;
    return a.location === b.location;
  }
  if (a.status !== b.status) return false;
  if (isAuthPage(a.body, a.url) || isAuthPage(b.body, b.url)) return false;
  if (isGenericErrorPage(a.body) || isGenericErrorPage(b.body)) return false;
  return similarity(a, b) >= 0.9;
}

const REDIRECT_REJECT = /(?:^|[/?&=._-])(?:login|signin|sign-in|auth|sso|oauth)(?:[/?&=._-]|$)|(?:[?&](?:error|err|failure|failed|invalid|expired|denied|forbidden|csrf)=)|(?:invalid|expired|denied|forbidden)[-_/]/i;

function isAccepted(res: HttpResponse | null): boolean {
  if (!res) return false;
  if (![200, 201, 202, 204, 301, 302, 303, 307, 308].includes(res.status)) return false;
  if (res.status >= 300 && res.status < 400) {
    // A redirect back to the form or to a login/error route is a rejection
    // carried in the Location header, not an accepted submission. Redirect
    // bodies are usually empty, so ERROR_MARKERS alone cannot see it.
    const location = res.location || '';
    if (REDIRECT_REJECT.test(location)) return false;
  }
  if (isAuthPage(res.body, res.url)) return false;
  if (ERROR_MARKERS.test(res.text || '')) return false;
  return true;
}

async function checkCors(target: Target, log: LogFn): Promise<number> {
  let issues = 0;
  const canary = 'https://authunt-cors.example';
  const tests = [canary, 'null', `https://${target.host}.authunt-cors.example`];

  for (const origin of tests) {
    const res = await request(target.url.toString(), { timeoutMs: 5000, headers: { Origin: origin } });
    if (!res) continue;
    const allow = (res.headers['access-control-allow-origin'] || '').trim();
    const credentials = (res.headers['access-control-allow-credentials'] || '').trim().toLowerCase();
    if (allow === origin && credentials === 'true') {
      issues++;
      log(`[HIGH] CORS reflects "${origin}" with credentials=true on ${target.path}. A malicious site can read authenticated responses.`);
    } else if (allow === origin) {
      issues++;
      log(`[MEDIUM] CORS reflects arbitrary Origin "${origin}" on ${target.path} (without credentials). Cross-origin reads are possible for non-cookie data.`);
    } else if (origin === 'null' && allow === 'null') {
      issues++;
      log(`[HIGH] CORS trusts the "null" Origin on ${target.path}. Sandboxed iframes can read the response.`);
    } else if (allow === '*' && credentials === 'true') {
      log(`[WARN] CORS is misconfigured with wildcard origin and credentials=true on ${target.path}. Browsers reject this, so it is not exploitable as-is; the intent is unsafe.`);
    } else if (allow === '*') {
      log(`[INFO] CORS allows "*" on ${target.path} (normal for a public API; not counted as a vulnerability).`);
    }
  }

  const preflight = await request(target.url.toString(), {
    method: 'OPTIONS',
    timeoutMs: 5000,
    headers: {
      Origin: canary,
      'Access-Control-Request-Method': 'POST',
      'Access-Control-Request-Headers': 'content-type, authorization',
    },
  });
  if (preflight && preflight.headers['access-control-allow-origin'] === canary) {
    const methods = (preflight.headers['access-control-allow-methods'] || '').toUpperCase();
    if (!methods || methods.includes('POST')) {
      const credentialed = (preflight.headers['access-control-allow-credentials'] || '').toLowerCase() === 'true';
      issues++;
      log(`[${credentialed ? 'HIGH' : 'MEDIUM'}] CORS preflight accepts ${canary} for POST${credentialed ? ' with credentials' : ' (without credentials)'}. A cross-origin state-changing request can pass preflight.`);
    }
  }
  return issues;
}

export async function runCSRFTracker(target: Target, log: LogFn, opt: Record<string, any>): Promise<void> {
  log(`[INFO] CSRF Tracker — differential token enforcement and CORS analysis`);
  const cal = await calibrate(target.origin, target.path, 5000);
  const page = cal.target || cal.root;
  if (!page) {
    log(`[ERROR] Target unreachable.`);
    return;
  }

  let issues = 0;
  const deadline = Date.now() + 45_000;
  const forms = parseForms(page.body, page.url);
  log(`[ACTIVE] Parsed ${forms.length} form(s) from ${target.path}`);

  for (let index = 0; index < forms.length; index++) {
    if (Date.now() >= deadline) {
      log(`[INFO] Time budget reached; remaining forms were skipped.`);
      break;
    }
    const form = forms[index];
    const label = `Form ${index + 1} (${form.method} ${form.action})`;

    if (DESTRUCTIVE_ACTION.test(form.action) || DESTRUCTIVE_ACTION.test(formBody(form.inputs))) {
      log(`[INFO] ${label}: skipped because the action looks destructive (logout/delete/revoke).`);
      continue;
    }

    if (form.method === 'GET') {
      if (form.hasToken) log(`[INFO] ${label}: GET form carries a CSRF token; no state-changing POST was sent.`);
      continue;
    }

    if (form.hasToken) {
      const validBody = formBody(form.inputs);
      const validRes = await request(form.action, {
        method: 'POST',
        timeoutMs: 6000,
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: validBody,
      });

      if (!isAccepted(validRes)) {
        log(`[INFO] ${label}: the valid-token request was not accepted (HTTP ${validRes?.status ?? 'n/a'}); an authenticated session is probably required, so enforcement cannot be proven.`);
        continue;
      }

      // Each variant models a real CSRF bypass: the token is randomised,
      // blanked, omitted, duplicated (parameter pollution) or replaced with a
      // value that naive validators treat as "no token". A variant only counts
      // when it produces the same accepted outcome as the real token.
      const variants: Array<{ name: string; body: string }> = [];
      for (const placeholder of CSRF_TOKEN_PLACEHOLDERS) {
        variants.push({
          name: placeholder === '' ? 'empty token' : `token=${JSON.stringify(placeholder)}`,
          body: formBody(form.inputs, { [form.tokenName]: placeholder }),
        });
      }
      variants.push({ name: 'token omitted entirely', body: formBodyWithoutToken(form.inputs, form.tokenName) });
      variants.push({ name: 'duplicate token (valid + invalid)', body: formBodyWithDuplicateToken(form.inputs, form.tokenName, 'authunt-invalid-token') });

      const results = await Promise.all(variants.map(variant => request(form.action, {
        method: 'POST',
        timeoutMs: 6000,
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: variant.body,
      })));

      // Collapse all successful variants for this form into a single finding.
      // Ten bypasses of the same unenforced token are one weakness, not ten.
      const bypasses: Array<{ name: string; status: number }> = [];
      for (let i = 0; i < variants.length; i++) {
        const res = results[i];
        if (isAccepted(res) && !isSoft404(res, cal) && sameOutcome(validRes, res)) {
          bypasses.push({ name: variants[i].name, status: res?.status ?? 0 });
        }
      }
      if (bypasses.length > 0) {
        issues++;
        const names = bypasses.map(entry => entry.name).join(', ');
        log(`[HIGH] CSRF token bypass confirmed on ${form.action}: ${names} produced the same accepted response as the real token (HTTP ${bypasses[0].status}).`);
      } else {
        log(`[INFO] ${label}: every randomised, blank, omitted and duplicated token was rejected or changed the response. Token enforcement looks present.`);
      }
    } else {
      log(`[WARN] ${label}: state-changing form has no anti-CSRF token. This is a potential issue; it is not counted as confirmed without a differential test.`);
      if (!form.hasCaptcha) {
        const probe = formBody(form.inputs);
        const sameOrigin = await request(form.action, {
          method: 'POST',
          timeoutMs: 6000,
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: probe,
        });
        const successMarker = /success|thank|submitted|saved|created|accepted|complete/i;
        if (isAccepted(sameOrigin) && !isSoft404(sameOrigin, cal) && successMarker.test(sameOrigin.text || '')) {
          issues++;
          log(`[HIGH] Form ${form.action} accepted an unsigned POST and returned a success message (HTTP ${sameOrigin.status}). Manual confirmation of the state change is still required.`);

          // Source validation is a separate control. If a foreign Origin and
          // Referer still produce the same success, the browser-side CSRF
          // defence is absent as well.
          for (const origin of CSRF_FOREIGN_ORIGINS) {
            const foreign = await request(form.action, {
              method: 'POST',
              timeoutMs: 6000,
              headers: {
                'Content-Type': 'application/x-www-form-urlencoded',
                Origin: origin,
                Referer: origin === 'null' ? 'null' : `${origin}/csrf-poc`,
              },
              body: probe,
            });
            if (isAccepted(foreign) && !isSoft404(foreign, cal) && successMarker.test(foreign.text || '') && sameOutcome(sameOrigin, foreign)) {
              issues++;
              log(`[HIGH] Form ${form.action} also accepted the unsigned POST with a foreign Origin/Referer (${origin}). Cross-site submission is not blocked by source validation.`);
              break;
            }
          }
        }
      }
    }
  }

  log(`[ACTIVE] Testing CORS and JSON content-type CSRF`);
  issues += await checkCors(target, log);

  const canary = `authunt-${Date.now().toString(36)}@example.com`;
  const jsonRes = await request(target.url.toString(), {
    method: 'POST',
    timeoutMs: 6000,
    headers: { 'Content-Type': 'text/plain' },
    body: JSON.stringify({ email: canary, csrf_bypass_test: true }),
  });
  const jsonAccepted =
    !!jsonRes &&
    [200, 201, 202].includes(jsonRes.status) &&
    !isSoft404(jsonRes, cal) &&
    !ERROR_MARKERS.test(jsonRes.text || '') &&
    !(cal.root && similarity(jsonRes, cal.root) >= 0.97) &&
    (jsonRes.status === 201 || /success|created|accepted|subscribed|registered|saved/i.test(jsonRes.text || ''));
  if (jsonAccepted) {
    issues++;
    log(`[MEDIUM] A state-changing endpoint accepted a cross-origin "simple" POST (text/plain) and returned a success response (HTTP ${jsonRes?.status}). Verify authentication and CSRF requirements manually.`);
  } else if (jsonRes && jsonRes.body.includes(canary)) {
    log(`[DEBUG] text/plain POST was reflected but did not return a success state; reflection alone is not counted.`);
  }

  const finalUrl = appendQuery(target.url.toString(), 'authunt_csrf_probe', Date.now().toString(36));
  const getProbe = await request(finalUrl, { timeoutMs: 5000 });
  if (getProbe && getProbe.status === 200 && !isSoft404(getProbe, cal)) {
    log(`[DEBUG] Baseline GET probe: ${getProbe.status} ${getProbe.bytes.length}B`);
  }

  log(`[DONE] CSRF/CORS analysis complete: ${issues} confirmed issue(s).`);
  if (issues === 0) log(`[INFO] No CSRF or CORS weakness was confirmed. Absence of a token is reported as WARN, not as a vulnerability.`);
}
