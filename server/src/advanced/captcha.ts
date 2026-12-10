import {
  type LogFn,
  type Target,
  request,
  calibrate,
  isSoft404,
  isAuthPage,
  similarity,
} from './shared.js';

interface CaptchaForm {
  action: string;
  method: string;
  inputs: Array<{ name: string; value: string; type: string }>;
  captchaFields: string[];
}

/**
 * Collect only structural markup: element tags plus inline script bodies.
 * Visible text and <pre>/<code>/<textarea> documentation are excluded, so a
 * marketing page that merely mentions "captcha" cannot invent an engine.
 */
function structuralMarkup(html: string): string {
  const tags: string[] = [];
  const tagRe = /<[^>]+>/g;
  let match: RegExpExecArray | null;
  while ((match = tagRe.exec(html))) {
    const raw = match[0];
    if (raw.startsWith('<!--')) continue;
    const name = raw.match(/^<\s*\/?\s*([a-z0-9-]+)/i)?.[1]?.toLowerCase() || '';
    // Metadata and anchors carry prose/URLs, not widget instantiation.
    if (!name || ['meta', 'link', 'a', 'base', 'title', 'pre', 'code', 'textarea'].includes(name)) continue;
    tags.push(raw);
  }
  const inline: string[] = [];
  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  while ((match = scriptRe.exec(html))) {
    if (/\bsrc\s*=/i.test(match[1] || '')) continue;
    inline.push(match[2] || '');
  }
  return `${tags.join('\n')}\n${inline.join('\n')}`;
}

const ENGINES = [
  {
    name: 'Google reCAPTCHA v3',
    test: (markup: string) => /recaptcha\/(?:api|enterprise)\.js[^"'<>]*\brender=|\bgrecaptcha\.execute\s*\(/i.test(markup),
  },
  {
    name: 'Google reCAPTCHA v2',
    test: (markup: string) => /class\s*=\s*["'][^"']*\bg-recaptcha\b|recaptcha\/(?:api|enterprise)\.js/i.test(markup),
  },
  {
    name: 'hCaptcha',
    test: (markup: string) => /hcaptcha\.com\/1\/api\.js|class\s*=\s*["'][^"']*\bh-captcha\b|data-hcaptcha-/i.test(markup),
  },
  {
    name: 'Cloudflare Turnstile',
    test: (markup: string) => /challenges\.cloudflare\.com\/turnstile|class\s*=\s*["'][^"']*\bcf-turnstile\b/i.test(markup),
  },
  {
    name: 'DataDome',
    test: (markup: string) => /js\.datadome\.co|captcha-delivery\.com|ddjskey/i.test(markup),
  },
  {
    name: 'PerimeterX / HUMAN',
    test: (markup: string) => /px-cdn\.net|client\.perimeterx\.net|\bpx-captcha\b|_pxhd/i.test(markup),
  },
  {
    name: 'Arkose Labs',
    test: (markup: string) => /arkoselabs\.com|funcaptcha\.(?:com|net)|\bfc-token\b/i.test(markup),
  },
  {
    name: 'Friendly Captcha',
    test: (markup: string) => /friendlycaptcha\.com|class\s*=\s*["'][^"']*\bfrc-captcha\b/i.test(markup),
  },
  {
    name: 'Altcha',
    test: (markup: string) => /altcha\.org|class\s*=\s*["'][^"']*\baltcha\b/i.test(markup),
  },
  {
    name: 'MTCaptcha',
    test: (markup: string) => /mtcaptcha\.com|class\s*=\s*["'][^"']*\bmtcaptcha\b/i.test(markup),
  },
];

const DESTRUCTIVE = /logout|signout|delete|remove|destroy|drop|revoke|unsubscribe/i;
const CAPTCHA_ERROR = /captcha|recaptcha|hcaptcha|turnstile|human verification|verify you are human|robot check|challenge (?:failed|required)/i;
const SUCCESS = /success|thank you|submitted|sent|received|accepted|created|welcome/i;

function parseCaptchaForms(html: string, baseUrl: string): CaptchaForm[] {
  const forms: CaptchaForm[] = [];
  const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let match: RegExpExecArray | null;
  while ((match = formRe.exec(html))) {
    const attrs = match[1] || '';
    const inner = match[2] || '';
    if (!/class\s*=\s*["'][^"']*(?:g-recaptcha|h-captcha|cf-turnstile|frc-captcha|mtcaptcha|altcha)|data-sitekey\s*=|name\s*=\s*["'][^"']*captcha|turnstile-response/i.test(inner)) continue;
    const rawAction = attrs.match(/\baction\s*=\s*["']([^"']*)["']/i)?.[1] || '';
    if (/^javascript:/i.test(rawAction)) continue;
    let action = baseUrl;
    if (rawAction) {
      try { action = new URL(rawAction, baseUrl).toString(); } catch { continue; }
    }
    const method = (attrs.match(/\bmethod\s*=\s*["']([^"']+)["']/i)?.[1] || 'GET').toUpperCase();
    const inputs: Array<{ name: string; value: string; type: string }> = [];
    const captchaFields: string[] = [];
    const inputRe = /<(?:input|textarea|select)\b([^>]*)>/gi;
    let inputMatch: RegExpExecArray | null;
    while ((inputMatch = inputRe.exec(inner))) {
      const inputAttrs = inputMatch[1] || '';
      const name = inputAttrs.match(/\bname\s*=\s*["']([^"']+)["']/i)?.[1];
      if (!name) continue;
      const type = (inputAttrs.match(/\btype\s*=\s*["']([^"']+)["']/i)?.[1] || 'text').toLowerCase();
      const value = inputAttrs.match(/\bvalue\s*=\s*["']([^"']*)["']/i)?.[1] || '';
      inputs.push({ name, value, type });
      if (/captcha|g-recaptcha-response|h-captcha-response|cf-turnstile-response/i.test(name)) captchaFields.push(name);
    }
    // Match the response field name to the actual widget; sending
    // `g-recaptcha-response` to an hCaptcha/Turnstile form would test the
    // wrong parameter and misreport enforcement.
    const defaultField = /\bh-captcha\b/i.test(inner) ? 'h-captcha-response'
      : /\bcf-turnstile\b/i.test(inner) ? 'cf-turnstile-response'
      : /\bfrc-captcha\b/i.test(inner) ? 'frc-captcha-response'
      : /\baltcha\b/i.test(inner) ? 'altcha'
      : /\bmtcaptcha\b/i.test(inner) ? 'mtcaptcha-verified-token'
      : 'g-recaptcha-response';
    if (captchaFields.length === 0) captchaFields.push(defaultField);
    forms.push({ action, method, inputs, captchaFields });
  }
  return forms;
}

export async function runCaptchaDetector(target: Target, log: LogFn, opt: Record<string, any>): Promise<void> {
  log(`[INFO] CAPTCHA & Bot-Protection Detection — engine discovery plus enforcement test`);
  const cal = await calibrate(target.origin, target.path, 5000);
  const page = cal.target || cal.root;
  if (!page) {
    log(`[ERROR] Target unreachable.`);
    return;
  }

  let found = 0;
  const markup = structuralMarkup(page.body);
  const detected: string[] = [];
  for (const engine of ENGINES) {
    // A v3 deployment also loads recaptcha/api.js; do not label it as v2 too.
    if (engine.name === 'Google reCAPTCHA v2' && detected.includes('Google reCAPTCHA v3')) continue;
    if (engine.test(markup)) detected.push(engine.name);
  }

  const cookieHeader = page.setCookies.join('; ').toLowerCase();
  if (cookieHeader.includes('datadome') && !detected.includes('DataDome')) {
    detected.push('DataDome (cookie)');
  }
  if (cookieHeader.includes('__cf_bm') && !detected.some(name => /Cloudflare/i.test(name))) {
    detected.push('Cloudflare Bot Management (__cf_bm cookie)');
  }
  for (const name of detected) {
    found++;
    log(`[INFO] ${name} detected in the page structure.`);
  }
  if (!found) log(`[INFO] No client-side CAPTCHA or bot-management engine was detected.`);

  const forms = parseCaptchaForms(page.body, page.url);
  log(`[ACTIVE] Found ${forms.length} CAPTCHA-protected form(s)`);

  let enforced = 0;
  const deadline = Date.now() + 45_000;
  for (let index = 0; index < forms.length; index++) {
    if (Date.now() >= deadline) {
      log(`[INFO] Time budget reached; remaining CAPTCHA forms were skipped.`);
      break;
    }
    const form = forms[index];
    if (DESTRUCTIVE.test(form.action)) {
      log(`[INFO] CAPTCHA form ${index + 1}: skipped because the action looks destructive.`);
      continue;
    }
    if (form.method === 'GET') {
      log(`[INFO] CAPTCHA form ${index + 1}: GET form, no state-changing POST sent.`);
      continue;
    }

    const params = new URLSearchParams();
    for (const input of form.inputs) {
      if (['submit', 'button', 'image', 'reset', 'file'].includes(input.type)) continue;
      if (form.captchaFields.includes(input.name)) {
        params.append(input.name, '');
        continue;
      }
      if (input.type === 'checkbox' || input.type === 'radio') {
        if (input.value) params.append(input.name, input.value);
        continue;
      }
      params.append(input.name, input.value);
    }

    // Send the session cookie and normal browser-ish headers: a form guarded
    // by a session or an origin check must be exercised the way a browser
    // would, otherwise a WAF/session rejection is mistaken for CAPTCHA
    // enforcement.
    const cookieHeader = page.setCookies.map(cookie => cookie.split(';')[0]).filter(Boolean).join('; ');
    const res = await request(form.action, {
      method: 'POST',
      timeoutMs: 6000,
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: target.origin,
        Referer: page.url,
        ...(cookieHeader ? { Cookie: cookieHeader } : {}),
      },
      body: params.toString(),
    });
    if (!res) continue;

    if (CAPTCHA_ERROR.test(res.text || '') || [400, 401, 403, 422].includes(res.status)) {
      enforced++;
      log(`[INFO] CAPTCHA form ${index + 1}: submission without a token was rejected (HTTP ${res.status}). Enforcement looks present.`);
    } else if (
      res.status >= 200 && res.status < 400 &&
      SUCCESS.test(res.text || '') &&
      !isAuthPage(res.body, res.url) &&
      !isSoft404(res, cal) &&
      !(page && similarity(res, page) >= 0.97)
    ) {
      log(`[HIGH] CAPTCHA form ${index + 1} accepted a submission with an empty CAPTCHA token and returned a success message (HTTP ${res.status}). Verify server-side validation manually.`);
    } else {
      log(`[INFO] CAPTCHA form ${index + 1}: response was ambiguous (HTTP ${res.status}); enforcement was not disproven.`);
    }
  }

  const honeypot = page.body.match(/<input\b[^>]*(?:type=["']hidden["']|style=["'][^"']*display\s*:\s*none|tabindex=["']-1["'])[^>]*name=["'](email|phone|website|company|address|url)["'][^>]*>/i);
  if (honeypot) {
    log(`[INFO] Honeypot field detected: "${honeypot[1]}". Server-side bot traps may be active.`);
  }

  log(`[DONE] CAPTCHA analysis complete: ${found} engine(s) detected, ${enforced} form(s) showed enforcement.`);
  if (found === 0 && forms.length === 0) log(`[INFO] No CAPTCHA surface was found.`);
}
