import {
  type LogFn,
  type Target,
  request,
  calibrate,
  isSoft404,
} from './shared.js';

interface BypassResult {
  statusCode: number;
  success: boolean;
  kind?: string;
  technique: string;
  url?: string;
  evidence: string;
  confidence: 'high' | 'medium' | 'low';
  alsoVia?: string[];
  title?: string;
  contentLength?: number;
}

function categoriesFor(strategy: string | undefined): string[] | undefined {
  if (strategy === 'headers') {
    return [
      'IP Spoofing', 'Host Override', 'URL Override', 'Header Spoofing', 'Multi-Header Combo',
      'Header Duplication', 'Absolute URI', 'HTTP Method', 'Method Override', 'Protocol',
      'Protocol Override', 'WAF Evasion', 'Content Negotiation', 'Range Abuse', 'Header Smuggling',
    ];
  }
  if (strategy === 'unicode') {
    return [
      'Path Manipulation', 'Unicode Normalization', 'Semicolon Injection', 'Sub-path Fuzzing',
      'Deep Encoding', 'CRLF Injection', 'API Versioning', 'Mid-path Injection', 'Case Flipping',
      'Bug Bounty Tips', 'Cache Busting',
    ];
  }
  return undefined;
}

function parseSse(text: string): Array<{ event: string; data: any }> {
  const events: Array<{ event: string; data: any }> = [];
  for (const block of text.split(/\r?\n\r?\n/)) {
    if (!block.trim()) continue;
    let event = 'message';
    const dataLines: string[] = [];
    for (const line of block.split(/\r?\n/)) {
      if (line.startsWith('event:')) event = line.slice(6).trim();
      else if (line.startsWith('data:')) dataLines.push(line.slice(5).trim());
    }
    if (!dataLines.length) continue;
    try {
      events.push({ event, data: JSON.parse(dataLines.join('\n')) });
    } catch {
      // Ignore malformed frames rather than aborting the whole scan.
    }
  }
  return events;
}

export async function run403Engine(target: Target, log: LogFn, opt: Record<string, any>): Promise<void> {
  log(`[INFO] 403/401 Heuristic Engine — using the calibrated bypass-403 core (baseline + control probes)`);
  const cal = await calibrate(target.origin, target.path, 5000);
  const baseline = cal.target;
  if (!baseline) {
    log(`[ERROR] Target unreachable.`);
    return;
  }

  log(`[DEBUG] Baseline for ${target.path}: HTTP ${baseline.status} (${baseline.bytes.length}B${baseline.title ? `, title="${baseline.title.slice(0, 60)}"` : ''})`);

  if (baseline.status === 200 && !isSoft404(baseline, cal)) {
    log(`[INFO] Target already returns a real HTTP 200 page. No authorization bypass is required.`);
    return;
  }
  if (baseline.status === 404 || baseline.status === 410) {
    log(`[INFO] Target returns HTTP ${baseline.status}; there is no restricted resource to bypass.`);
    return;
  }
  if (![401, 403].includes(baseline.status) && !(baseline.status >= 300 && baseline.status < 400)) {
    log(`[INFO] Target returns HTTP ${baseline.status}; the bypass engine targets 401/403/redirect-protected paths.`);
    return;
  }

  const strategy = String(opt.strategy || 'all');
  const categories = categoriesFor(strategy);
  log(`[ACTIVE] Running ${strategy} strategy against ${target.path}...`);

  let handler: ((req: Request) => Promise<Response>) | null = null;
  try {
    const mod = await import('../functions/bypass-403.js');
    handler = (mod as any).handler;
  } catch (error: any) {
    log(`[ERROR] Could not load the 403 core: ${error?.message || error}`);
    return;
  }
  if (!handler) {
    log(`[ERROR] The 403 core did not export a handler.`);
    return;
  }

  const body = {
    domain: target.origin,
    targetPath: target.path,
    originalStatus: baseline.status,
    mode: String(opt.mode || 'deep'),
    concurrency: 20,
    timeoutMs: 4500,
    deadlineMs: Math.max(3000, Math.min(Number(opt.deadlineMs) || 46_000, 46_000)),
    ...(categories ? { categories } : {}),
  };

  let response: Response;
  try {
    response = await handler(new Request('http://authunt.local/bypass-403', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }));
  } catch (error: any) {
    log(`[ERROR] 403 core failed: ${error?.message || error}`);
    return;
  }

  if (!response.ok) {
    log(`[ERROR] 403 core returned HTTP ${response.status}.`);
    return;
  }

  const text = await response.text();
  const events = parseSse(text);
  const successes: BypassResult[] = [];
  let stats: any = null;
  let coreError = '';

  for (const frame of events) {
    if (frame.event === 'result' && frame.data) {
      const result = frame.data as BypassResult;
      if (result.success) {
        successes.push(result);
        const via = result.alsoVia?.length ? ` (also via: ${result.alsoVia.slice(0, 6).join(', ')})` : '';
        const targetTitle = result.title ? `, title="${result.title.slice(0, 70)}"` : '';
        log(`[SUCCESS] [${String(result.confidence).toUpperCase()}] ${result.technique} → HTTP ${result.statusCode} | ${result.evidence}${targetTitle}${via}`);
      } else if (result.confidence === 'low' && result.kind === 'partial') {
        log(`[INFO] Partial match (not counted): ${result.technique} → HTTP ${result.statusCode} | ${result.evidence}`);
      }
    } else if (frame.event === 'result_update' && frame.data) {
      // The core merges byte-identical successes into `alsoVia`; keep the
      // wrapper's success list in sync so the log and downstream UI see every
      // technique that reaches the same protected page.
      const updated = frame.data as BypassResult;
      if (updated.success) {
        const index = successes.findIndex(existing =>
          existing.technique === updated.technique &&
          existing.url === updated.url &&
          existing.statusCode === updated.statusCode);
        if (index >= 0) successes[index] = updated;
        else successes.push(updated);
      }
    } else if (frame.event === 'progress' && frame.data?.phase === 'baseline_done') {
      log(`[DEBUG] ${frame.data.message}`);
    } else if (frame.event === 'complete') {
      stats = frame.data?.stats;
    } else if (frame.event === 'error') {
      coreError = frame.data?.error || 'unknown core error';
    }
  }

  if (coreError) log(`[ERROR] 403 core: ${coreError}`);

  if (stats) {
    log(`[DONE] 403 engine: ${stats.successCount ?? successes.length} confirmed, ${stats.highConfidence ?? 0} high / ${stats.mediumConfidence ?? 0} medium / ${stats.lowConfidence ?? 0} low confidence; ${stats.totalTested}/${stats.planned} payloads, ${stats.requestsSent} requests, ${stats.deduped} deduped, ${stats.falsePositivesFiltered ?? 0} false positives filtered, ${stats.reverified ?? 0} re-verified, ${stats.unstableFiltered ?? 0} unstable rejected.`);
  } else {
    log(`[DONE] 403 engine: ${successes.length} confirmed bypass(es).`);
  }
  if (successes.length === 0) {
    log(`[INFO] No calibrated bypass was confirmed. A 200 response alone is not counted; the core requires a real content difference from the baseline.`);
  }
}
