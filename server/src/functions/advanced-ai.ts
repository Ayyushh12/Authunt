import { runAiTriage } from '../lib/ai-triage.js';
import { clampText } from '../lib/ai-sanitize.js';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, content-type',
};

const MODULES: Record<string, string> = {
  fuzzer: 'Deep URL Fuzzer',
  '403-engine': '403/401 Heuristic Engine',
  csrf: 'CSRF Token Tracker',
  waf: 'WAF Detection & Bypass',
  nessus: 'Modular Scan Loader',
  timestamp: 'Timestamp Injector',
  cookie: 'Cookie & Auth Fetcher',
  cms: 'CMS Deep Scanner',
  'rate-limit': '429 Rate-Limit Bypasser',
  captcha: 'CAPTCHA Detection Engine',
  jwt: 'JWT Analyzer',
  logger: 'Log Injection / CORS Tracer',
};

function normalizeKeys(input: any) {
  const clean = (value: unknown) => {
    const key = typeof value === 'string' ? value.trim() : '';
    return key.length >= 10 && key.length <= 300 ? key : undefined;
  };
  return {
    gemini: clean(input?.gemini),
    groq: clean(input?.groq),
    nvidia: clean(input?.nvidia),
  };
}

export const handler = async (req: Request): Promise<Response> => {
  if (req.method === 'OPTIONS') return new Response(null, { headers: corsHeaders });
  if (req.method !== 'POST') {
    return new Response(JSON.stringify({ error: 'POST required' }), {
      status: 405,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' },
    });
  }

  let payload: any;
  try {
    payload = await req.json();
  } catch {
    return new Response(JSON.stringify({ error: 'Invalid JSON body' }), {
      status: 400,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' },
    });
  }

  const featureId = clampText(payload?.featureId, 40);
  if (!MODULES[featureId]) {
    return new Response(JSON.stringify({ error: 'Unknown module' }), {
      status: 400,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' },
    });
  }

  let target: URL;
  try {
    target = new URL(String(payload?.targetUrl || ''));
  } catch {
    return new Response(JSON.stringify({ error: 'targetUrl must be a valid URL' }), {
      status: 400,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' },
    });
  }
  if (target.protocol !== 'https:' && target.protocol !== 'http:') {
    return new Response(JSON.stringify({ error: 'targetUrl must use http(s)' }), {
      status: 400,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' },
    });
  }

  const rawFindings = Array.isArray(payload?.findings) ? payload.findings.slice(0, 30) : [];
  if (rawFindings.length === 0) {
    return new Response(JSON.stringify({
      aiAssisted: false,
      degraded: false,
      provider: 'deterministic',
      model: 'rules',
      latencyMs: 0,
      cached: false,
      scope: '0 confirmed · 0 need review · 0 observations',
      overview: 'No findings to triage. Nothing is reported as a vulnerability.',
      priority: 'No confirmed finding to prioritise.',
      nextSteps: ['Run the module against an in-scope target and keep the raw evidence.'],
      assessments: [],
    }), { headers: { ...corsHeaders, 'Content-Type': 'application/json' } });
  }

  // Bound the payload before it reaches the model. The triage layer re-validates
  // every field, but this avoids transporting a huge report.
  const findings = rawFindings.map((finding: any, index: number) => ({
    id: clampText(finding?.id, 80) || `f-${index + 1}`,
    severity: clampText(finding?.severity, 20),
    message: clampText(finding?.message, 500),
    raw: clampText(finding?.raw, 1200),
  })).filter((finding: any) => finding.message);

  try {
    const result = await runAiTriage({
      moduleId: featureId,
      moduleName: MODULES[featureId],
      targetUrl: target.toString(),
      findings,
      apiKeys: normalizeKeys(payload?.apiKeys),
      // Leave room inside the 60s function limit even on a cold provider.
      overallMs: 18000,
    });

    return new Response(JSON.stringify(result), {
      headers: {
        ...corsHeaders,
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store',
      },
    });
  } catch (error: any) {
    // The triage layer normally catches provider failures; this is a last
    // resort so the UI still gets deterministic guidance.
    return new Response(JSON.stringify({
      aiAssisted: false,
      degraded: true,
      provider: 'deterministic',
      model: 'rules',
      latencyMs: 0,
      cached: false,
      scope: `${findings.length} findings`,
      overview: 'AI triage failed unexpectedly, so no model guidance is included. Review the raw evidence below.',
      priority: 'Review the highest-severity finding first.',
      nextSteps: ['Reproduce the finding manually and keep the raw evidence.'],
      assessments: [],
      error: clampText(error?.message || error, 300),
    }), { status: 200, headers: { ...corsHeaders, 'Content-Type': 'application/json' } });
  }
};
