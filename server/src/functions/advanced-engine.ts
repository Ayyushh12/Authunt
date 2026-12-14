import { ReadableStream } from 'stream/web';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, content-type',
};

import { parseTarget, type LogFn, type Target } from '../advanced/shared.js';
import { runFuzzer } from '../advanced/fuzzer.js';
import { runWafDetection } from '../advanced/waf.js';
import { run403Engine } from '../advanced/bypass.js';
import { runCSRFTracker } from '../advanced/csrf.js';
import { runNessusLoader } from '../advanced/sensitive.js';
import { runTimestampInjector } from '../advanced/cache.js';
import { runCookieFetcher } from '../advanced/cookies.js';
import { runCMSScanner } from '../advanced/cms.js';
import { runRateLimit } from '../advanced/ratelimit.js';
import { runCaptchaDetector } from '../advanced/captcha.js';
import { runJwtDetector } from '../advanced/jwt.js';
import { runLogger } from '../advanced/logger.js';
import { runInjectionScanner } from '../advanced/injection.js';

type ModuleFn = (target: Target, log: LogFn, options: Record<string, any>) => Promise<void>;

const MODULES: Record<string, ModuleFn> = {
  fuzzer: runFuzzer,
  waf: runWafDetection,
  '403-engine': run403Engine,
  csrf: runCSRFTracker,
  nessus: runNessusLoader,
  timestamp: runTimestampInjector,
  cookie: runCookieFetcher,
  cms: runCMSScanner,
  'rate-limit': runRateLimit,
  captcha: runCaptchaDetector,
  jwt: runJwtDetector,
  logger: runLogger,
  injection: runInjectionScanner,
};

function normalizeOptions(featureId: string, options: Record<string, any>): Record<string, any> {
  const opts = { ...(options || {}) };

  // The 403 module historically accepted a "path" override; keep that contract.
  if (featureId === '403-engine' && typeof opts.path === 'string') {
    const raw = opts.path.trim();
    if (raw && raw.startsWith('/')) opts.path = raw;
    else delete opts.path;
  }
  if (featureId === 'rate-limit' && opts.burst === undefined) {
    opts.burst = opts.mode === 'stealth' || opts.intensity === 'stealth' ? 15 : 30;
  }
  return opts;
}

export const handler = async (req: Request): Promise<Response> => {
  if (req.method === 'OPTIONS') return new Response(null, { headers: corsHeaders });

  let payload: any;
  try {
    payload = await req.json();
  } catch {
    return new Response(JSON.stringify({ error: 'Invalid JSON body' }), {
      status: 400,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' },
    });
  }

  const { featureId, targetUrl } = payload || {};
  const options = normalizeOptions(String(featureId || ''), payload?.options || {});
  if (!targetUrl || !featureId) {
    return new Response(JSON.stringify({ error: 'targetUrl and featureId required' }), {
      status: 400,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' },
    });
  }

  const base = parseTarget(String(targetUrl));
  if (!base) {
    return new Response(JSON.stringify({ error: 'targetUrl must be a valid http(s) URL' }), {
      status: 400,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' },
    });
  }

  // Path override is applied before the module runs so every request the
  // module makes uses the same restricted path.
  const target: Target = options.path && featureId === '403-engine'
    ? { ...base, path: options.path, url: new URL(`${base.origin}${options.path}`) }
    : base;

  const fn = MODULES[String(featureId)];
  if (!fn) {
    return new Response(JSON.stringify({ error: `Unknown module: ${featureId}` }), {
      status: 400,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' },
    });
  }

  const stream = new ReadableStream({
    async start(controller: any) {
      const encoder = new TextEncoder();
      const log: LogFn = message => {
        try {
          controller.enqueue(encoder.encode(`${message}\n`));
        } catch {
          // Client disconnected; keep running so the module finishes cleanly.
        }
      };

      try {
        await fn(target, log, options);
      } catch (error: any) {
        log(`[ERROR] ${error?.message || error}`);
      } finally {
        try {
          controller.close();
        } catch { /* already closed */ }
      }
    },
  });

  return new Response(stream as any, {
    headers: {
      ...corsHeaders,
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      'X-Accel-Buffering': 'no',
      Connection: 'keep-alive',
    },
  });
};
