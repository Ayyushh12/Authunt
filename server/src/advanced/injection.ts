import {
  type LogFn,
  type Target,
  type HttpResponse,
  request,
  calibrate,
  appendQuery,
  describeResponse,
} from './shared.js';

/**
 * Evidence-gated injection probes.
 *
 * The module deliberately reports only outcomes that cannot be produced by a
 * normal page:
 *   - a database error that is absent from both the untouched baseline and a
 *     random-parameter control,
 *   - the contents of a known operating-system file.
 *
 * Reflected payloads, generic 500 pages, WAF block pages and soft-404 shells are
 * not findings. Time-based blind probes are opt-in and require a paired
 * SLEEP(0) control so network jitter cannot invent a result.
 */

const SQL_ERROR = /SQL syntax|mysql_(?:fetch|query|num_rows)|mysqli|PostgreSQL.*ERROR|ORA-\d{4,5}|SQLite3?::|unclosed quotation mark|Microsoft OLE DB|ODBC SQL Server|SequelizeDatabaseError|PrismaClientKnownRequestError|SQLSTATE\[\d+\]|You have an error in your SQL syntax|quoted string not properly terminated/i;

const LFI_MARKERS: Array<{ pattern: RegExp; label: string }> = [
  { pattern: /root:x:0:0:/, label: '/etc/passwd content' },
  { pattern: /\[(?:extensions|fonts|mci)\]/i, label: 'win.ini content' },
  { pattern: /<web-app[\s>][\s\S]{0,200}<\/web-app>/i, label: 'WEB-INF/web.xml content' },
  { pattern: /; for 16-bit app support/i, label: 'Windows system.ini content' },
];

const SQL_PROBES = [
  { value: "'", label: 'single quote' },
  { value: '"', label: 'double quote' },
  { value: "')", label: 'quoted parenthesis' },
  { value: "1'", label: 'numeric quote' },
];

const LFI_PROBES = [
  { value: '../../../../../../etc/passwd', raw: true, label: 'relative traversal' },
  { value: '....//....//....//....//etc/passwd', raw: true, label: 'filter-bypass traversal' },
  { value: '../../../../../../windows/win.ini', raw: true, label: 'Windows traversal' },
  { value: '..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd', raw: true, label: 'encoded traversal' },
];

const FILE_PARAM = /(?:^|_)(?:file|filename|path|folder|dir|document|doc|download|include|load|import|template|theme|view|page|module|resource|asset|src|source)(?:$|_)/i;

function bodyText(res: HttpResponse | null): string {
  if (!res) return '';
  return res.body || res.text || '';
}

/** Replace an existing parameter, or append one, with exact control over encoding. */
function withParam(base: string, name: string, value: string, raw: boolean): string {
  if (!raw) {
    try {
      const url = new URL(base);
      url.searchParams.set(name, value);
      return url.toString();
    } catch {
      return appendQuery(base, name, value);
    }
  }

  // Raw mode is needed for traversal strings where percent-encoding every
  // slash would hide the payload from the application. Existing parameters are
  // preserved, but the target parameter is replaced, not duplicated.
  const hashIndex = base.indexOf('#');
  const withoutHash = hashIndex >= 0 ? base.slice(0, hashIndex) : base;
  const queryIndex = withoutHash.indexOf('?');
  const pathPart = queryIndex >= 0 ? withoutHash.slice(0, queryIndex) : withoutHash;
  const query = queryIndex >= 0 ? withoutHash.slice(queryIndex + 1) : '';
  const kept = query
    .split('&')
    .filter(part => {
      if (!part) return false;
      let key = part.split('=')[0] || '';
      try { key = decodeURIComponent(key); } catch { /* keep raw */ }
      return key !== name;
    });
  kept.push(`${encodeURIComponent(name)}=${value}`);
  return `${pathPart}?${kept.join('&')}`;
}

function candidateParameters(target: Target): string[] {
  const params = new Set<string>();
  try {
    for (const name of new URL(target.url.toString()).searchParams.keys()) {
      if (name) params.add(name);
    }
  } catch { /* ignore */ }

  const common = [
    'id', 'page', 'file', 'path', 'search', 'q', 'user', 'username', 'category',
    'product', 'item', 'view', 'template', 'lang', 'doc', 'download', 'dir',
    'folder', 'include', 'load', 'url', 'name', 'slug', 'article', 'post',
    'news', 'report', 'export', 'type', 'action',
  ];
  for (const name of common) {
    if (params.size >= 18) break;
    params.add(name);
  }
  return [...params];
}

function collectForms(html: string): Array<{ action: string; method: string; fields: string[] }> {
  const forms: Array<{ action: string; method: string; fields: string[] }> = [];
  const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let match: RegExpExecArray | null;
  while ((match = formRe.exec(html))) {
    const attrs = match[1] || '';
    const inner = match[2] || '';
    const action = attrs.match(/\baction\s*=\s*["']([^"']*)["']/i)?.[1] || '';
    const method = (attrs.match(/\bmethod\s*=\s*["']([^"']+)["']/i)?.[1] || 'GET').toUpperCase();
    if (method !== 'GET') continue;
    const fields: string[] = [];
    const inputRe = /<(?:input|select|textarea)\b([^>]*)>/gi;
    let input: RegExpExecArray | null;
    while ((input = inputRe.exec(inner))) {
      const name = input[1].match(/\bname\s*=\s*["']([^"']+)["']/i)?.[1];
      if (name && !/^(?:submit|button|reset|image)$/i.test(name)) fields.push(name);
    }
    if (action && fields.length > 0) forms.push({ action, method, fields });
  }
  return forms;
}

export async function runInjectionScanner(target: Target, log: LogFn, opt: Record<string, any>): Promise<void> {
  const budget = Math.max(10_000, Math.min(Number(opt.deadlineMs) || 35_000, 45_000));
  const deadline = Date.now() + budget;
  const timeBased = String(opt.timeBased || 'off') === 'on';

  log(`[INFO] Evidence-gated injection analysis — SQL errors and local-file disclosure${timeBased ? ' + opt-in time-based checks' : ''}`);
  const cal = await calibrate(target.origin, target.path, 6000);
  const baseline = cal.target || cal.root;
  if (!baseline) {
    log(`[ERROR] Target unreachable.`);
    return;
  }

  const baselineText = bodyText(baseline);
  const controlName = `authunt_ctrl_${Date.now().toString(36)}`;
  const control = await request(appendQuery(target.url.toString(), controlName, 'authunt-control'), { timeoutMs: 5000 });
  const controlText = bodyText(control);

  const params = candidateParameters(target);
  log(`[ACTIVE] Phase 1: ${params.length} parameter(s) tested with ${SQL_PROBES.length} SQL and ${LFI_PROBES.length} file probes`);

  const finds: Array<{ severity: 'CRITICAL' | 'HIGH'; text: string; param: string }> = [];
  const fileHits = new Set<string>();
  const sqlHits = new Set<string>();

  outer: for (const name of params) {
    if (Date.now() >= deadline) {
      log(`[INFO] Time budget reached; remaining parameters were skipped.`);
      break;
    }

    // ── SQL error disclosure ──
    for (const probe of SQL_PROBES) {
      if (Date.now() >= deadline) break outer;
      const res = await request(withParam(target.url.toString(), name, probe.value, false), { timeoutMs: 6000 });
      if (!res) continue;
      const text = bodyText(res);
      if (SQL_ERROR.test(text) && !SQL_ERROR.test(baselineText) && !SQL_ERROR.test(controlText)) {
        if (sqlHits.has(name)) break;
        sqlHits.add(name);
        finds.push({
          severity: 'HIGH',
          param: name,
          text: `[HIGH] SQL error disclosure via "${name}": the ${probe.label} probe produced a database error that is absent from the baseline and the random-parameter control | ${describeResponse(res)}`,
        });
        break;
      }
    }

    // ── Local file disclosure ──
    if (FILE_PARAM.test(name) || /file|path|doc|template|view|include|load|download/i.test(name) || params.length <= 6) {
      for (const probe of LFI_PROBES) {
        if (Date.now() >= deadline) break outer;
        const res = await request(withParam(target.url.toString(), name, probe.value, probe.raw), { timeoutMs: 6000 });
        if (!res) continue;
        const text = bodyText(res);
        const marker = LFI_MARKERS.find(entry => entry.pattern.test(text) && !entry.pattern.test(baselineText) && !entry.pattern.test(controlText));
        if (marker) {
          if (fileHits.has(name)) break;
          fileHits.add(name);
          finds.push({
            severity: 'CRITICAL',
            param: name,
            text: `[CRITICAL] Local file disclosure via "${name}": the ${probe.label} probe returned ${marker.label} | ${describeResponse(res)}`,
          });
          break;
        }
      }
    }
  }

  // ── GET forms: fields that are not present in the URL ──
  const forms = collectForms(baselineText);
  if (forms.length > 0 && Date.now() < deadline) {
    log(`[ACTIVE] Phase 2: ${forms.length} GET form(s) with injectable fields`);
    for (const form of forms.slice(0, 4)) {
      if (Date.now() >= deadline) break;
      let action = target.url.toString();
      try { action = new URL(form.action, target.url.toString()).toString(); } catch { /* keep */ }
      for (const field of form.fields.slice(0, 6)) {
        if (Date.now() >= deadline) break;
        const probe = SQL_PROBES[0];
        const res = await request(withParam(action, field, probe.value, false), { timeoutMs: 6000 });
        if (!res) continue;
        const text = bodyText(res);
        if (SQL_ERROR.test(text) && !SQL_ERROR.test(baselineText) && !SQL_ERROR.test(controlText)) {
          if (sqlHits.has(field)) continue;
          sqlHits.add(field);
          finds.push({
            severity: 'HIGH',
            param: field,
            text: `[HIGH] SQL error disclosure via GET form field "${field}" on ${action}: a database error appears only with the quote probe | ${describeResponse(res)}`,
          });
        }
      }
    }
  }

  // ── Opt-in time-based blind probe with a SLEEP(0) control ──
  if (timeBased && Date.now() < deadline - 6000) {
    log(`[ACTIVE] Phase 3: opt-in time-based blind probe (paired control required)`);
    const param = params[0];
    const controlTimes: number[] = [];
    const probeTimes: number[] = [];
    const sleepZero = await request(withParam(target.url.toString(), param, "1' AND SLEEP(0)-- -", false), { timeoutMs: 7000 });
    if (sleepZero) controlTimes.push(sleepZero.timeMs);
    const sleepTwoA = await request(withParam(target.url.toString(), param, "1' AND SLEEP(2)-- -", false), { timeoutMs: 9000 });
    const sleepTwoB = await request(withParam(target.url.toString(), param, "1' AND SLEEP(2)-- -", false), { timeoutMs: 9000 });
    if (sleepTwoA) probeTimes.push(sleepTwoA.timeMs);
    if (sleepTwoB) probeTimes.push(sleepTwoB.timeMs);
    const controlMs = controlTimes.length > 0 ? Math.min(...controlTimes) : baseline.timeMs;
    if (probeTimes.length === 2 && probeTimes.every(ms => ms >= controlMs + 1200 && ms >= 1800)) {
      finds.push({
        severity: 'HIGH',
        param,
        text: `[WARN] Time-based blind SQL injection candidate via "${param}": two SLEEP(2) probes took ${probeTimes.join('ms/')}ms while the SLEEP(0) control took ${controlMs}ms. Confirm manually; jitter or a slow dependency can mimic this.`,
      });
    } else {
      log(`[INFO] Time-based probes did not show a reproducible delay (control ${controlMs}ms${probeTimes.length ? `, probes ${probeTimes.join('ms/')}ms` : ''}).`);
    }
  }

  // A confirmed marker is a fact; a page with no marker is not evidence of
  // safety, so keep the negative result short and non-alarming.
  if (finds.length === 0) {
    log(`[INFO] No database error and no known OS-file content appeared outside the baseline. This is not proof of safety; it means these specific probes were not reflected.`);
  } else {
    for (const finding of finds) log(finding.text);
  }

  // If the same parameter produced both classes, keep both lines: SQL errors
  // and file disclosure have different remediation paths.
  const distinct = new Set(finds.map(f => `${f.severity}:${f.text}`));
  log(`[DONE] Injection analysis complete: ${distinct.size} evidence-backed finding(s).`);
}
