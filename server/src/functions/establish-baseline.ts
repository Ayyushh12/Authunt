
const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, content-type',
};

interface BaselineFingerprint {
  // Final status after redirects (kept for backwards compatibility)
  statusCode: number;
  // Status of the very first request — this is what distinguishes a real 404
  // from a catch-all login/homepage redirect.
  firstStatusCode: number;
  finalStatusCode: number;
  contentLength: number;
  title: string;
  htmlHash: string;
  headers: Record<string, string>;
  // True only when the *first* response was 200 for a random path (custom 404 / SPA)
  isCustom404: boolean;
  bodySignature: string;
  commonPatterns: string[];
  body?: string;
  // New soft-404 / catch-all metadata
  isSoft404: boolean;
  redirectLocation: string | null;
  isCatchAllRedirect: boolean;
  catchAllAuthRedirect: boolean;
  notFoundTokens: string[];
}

interface ProbeResult {
  url: string;
  firstStatusCode: number;
  finalStatusCode: number;
  finalUrl: string;
  redirectLocation: string | null;
  headers: Record<string, string>;
  body: string;
  firstBody: string;
}

const AUTH_URL_PATTERN = /(?:^|[\/._-])(login|log-in|signin|sign-in|signon|auth|sso|saml|oauth|session|account\/login)(?:[\/._-]|$)/i;

const NOT_FOUND_TOKENS = [
  'page not found',
  'not found',
  '404',
  'does not exist',
  'could not be found',
  'no longer available',
  'nothing here',
  'oops',
];

function computeHash(str: string): string {
  let hash = 0;
  for (let i = 0; i < str.length; i++) {
    const char = str.charCodeAt(i);
    hash = ((hash << 5) - hash) + char;
    hash = hash & hash;
  }
  return hash.toString(16);
}

function extractTitle(html: string): string {
  const match = html.match(/<title[^>]*>([^<]+)<\/title>/i);
  return match ? match[1].trim().slice(0, 200) : '';
}

function extractBodySignature(html: string): string {
  const lower = html.toLowerCase();
  const patterns: string[] = [];

  if (lower.includes('404')) patterns.push('404');
  if (lower.includes('not found')) patterns.push('not_found');
  if (lower.includes('page not found')) patterns.push('page_not_found');
  if (lower.includes('does not exist')) patterns.push('not_exist');
  if (lower.includes('error')) patterns.push('error');
  if (lower.includes('sorry')) patterns.push('sorry');
  if (lower.includes('oops')) patterns.push('oops');

  const mainMatch = html.match(/<main[^>]*>([\s\S]*?)<\/main>/i) ||
    html.match(/<body[^>]*>([\s\S]*?)<\/body>/i);
  if (mainMatch) {
    patterns.push(computeHash(mainMatch[1].slice(0, 2000)));
  }

  return patterns.join('|');
}

function extractNotFoundTokens(html: string): string[] {
  const lower = html.toLowerCase();
  return NOT_FOUND_TOKENS.filter(token => lower.includes(token)).slice(0, 6);
}

function isAuthUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    return AUTH_URL_PATTERN.test(parsed.pathname + parsed.search);
  } catch {
    return AUTH_URL_PATTERN.test(url);
  }
}

function makeAbsolute(location: string, origin: string, current: string): string {
  if (location.startsWith('http://') || location.startsWith('https://')) return location;
  if (location.startsWith('/')) return `${origin}${location}`;
  try {
    return new URL(location, current).toString();
  } catch {
    return `${origin}/${location}`;
  }
}

// Fetch a path while recording the status of *every* hop manually.
// The first-hop status is the only reliable way to tell "real 404" from
// "catch-all redirect to login" or "SPA returns 200 for everything".
async function probePath(domain: string, path: string): Promise<ProbeResult | null> {
  const randomSuffix = `${Date.now()}_${Math.random().toString(36).slice(2)}`;
  const probeUrl = `${path}${path.includes('?') ? '&' : '?'}authunt_probe=${randomSuffix}`;

  for (const scheme of ['https', 'http']) {
    const origin = `${scheme}://${domain}`;
    let current = `${origin}${probeUrl}`;

    try {
      const first = await fetch(current, {
        method: 'GET',
        redirect: 'manual',
        signal: AbortSignal.timeout(12000),
        headers: {
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
          'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          'Accept-Language': 'en-US,en;q=0.5',
          'Cache-Control': 'no-cache',
        },
      });

      const firstStatusCode = first.status;
      const headers: Record<string, string> = {};
      first.headers.forEach((value, key) => {
        // Avoid set-cookie collisions; header names are lower-cased by undici
        if (key.toLowerCase() === 'set-cookie') {
          headers['set-cookie'] = `${headers['set-cookie'] || ''}${value}; `;
        } else {
          headers[key.toLowerCase()] = value;
        }
      });

      let firstBody = '';
      if (!(firstStatusCode >= 300 && firstStatusCode < 400)) {
        try { firstBody = await first.text(); } catch { firstBody = ''; }
      } else {
        try { await first.text(); } catch { /* consume */ }
      }

      const redirectLocation = first.headers.get('location');
      let finalStatusCode = firstStatusCode;
      let finalUrl = current;
      let body = firstBody;

      // Follow up to 3 redirects to learn where the catch-all lands.
      if (firstStatusCode >= 300 && firstStatusCode < 400 && redirectLocation) {
        let next = makeAbsolute(redirectLocation, origin, current);
        for (let hop = 0; hop < 3; hop++) {
          if (!next.startsWith(origin)) {
            // External redirect — record it but do not chase off-host.
            finalUrl = next;
            break;
          }
          try {
            const resp = await fetch(next, {
              method: 'GET',
              redirect: 'manual',
              signal: AbortSignal.timeout(10000),
              headers: {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
                'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
              },
            });
            finalStatusCode = resp.status;
            finalUrl = next;
            resp.headers.forEach((value, key) => {
              if (!headers[key.toLowerCase()]) headers[key.toLowerCase()] = value;
            });
            const loc = resp.headers.get('location');
            if (resp.status >= 300 && resp.status < 400 && loc) {
              try { await resp.text(); } catch { /* consume */ }
              next = makeAbsolute(loc, origin, next);
              continue;
            }
            try { body = await resp.text(); } catch { body = ''; }
            break;
          } catch {
            finalUrl = next;
            break;
          }
        }
      }

      return {
        url: `${origin}${path}`,
        firstStatusCode,
        finalStatusCode,
        finalUrl,
        redirectLocation,
        headers,
        body,
        firstBody,
      };
    } catch {
      // Try the next scheme (http) on connection failure.
      continue;
    }
  }

  return null;
}

export const handler = async (req: Request): Promise<Response> => {
  if (req.method === 'OPTIONS') {
    return new Response(null, { headers: corsHeaders });
  }

  try {
    const { domain } = await req.json();

    if (!domain) {
      return new Response(
        JSON.stringify({ error: 'Domain is required' }),
        { status: 400, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
      );
    }

    console.log(`[AuthHunt] Establishing baseline for ${domain}`);

    // Multiple random, non-existent paths with different shapes so catch-all
    // routers and extension-specific handlers are both exercised.
    const randomPaths = [
      `/authunt-nonexistent-${Date.now()}`,
      `/random_nonexistent_${Math.random().toString(36).slice(2)}`,
      `/fake_path_baseline_${Math.random().toString(36).slice(2)}.html`,
      `/definitely-not-real-${Date.now()}.php`,
      `/invented_directory_${Math.random().toString(36).slice(2)}/fake.json`,
      `/.authunt-missing-${Math.random().toString(36).slice(2)}`,
    ];

    const probes: ProbeResult[] = [];
    // Probe in parallel: five sequential 12s requests could exceed the function
    // timeout. Independent probes are safe to run together.
    const probeResults = await Promise.all(randomPaths.map(path => probePath(domain, path)));
    for (const probe of probeResults) {
      if (probe) probes.push(probe);
    }

    if (probes.length === 0) {
      console.warn('[AuthHunt] All baseline probes failed — using synthetic fallback baseline');
      const syntheticBaseline: BaselineFingerprint = {
        statusCode: 404,
        firstStatusCode: 404,
        finalStatusCode: 404,
        contentLength: 0,
        title: '',
        htmlHash: 'synthetic-fallback',
        headers: {},
        isCustom404: false,
        bodySignature: '',
        commonPatterns: [],
        isSoft404: false,
        redirectLocation: null,
        isCatchAllRedirect: false,
        catchAllAuthRedirect: false,
        notFoundTokens: [],
      };
      return new Response(
        JSON.stringify({
          baseline: syntheticBaseline,
          isConsistent: false,
          samplesChecked: 0,
          consistencyRate: 0,
          patterns: [],
        }),
        { headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
      );
    }

    const redirectProbes = probes.filter(p => p.firstStatusCode >= 300 && p.firstStatusCode < 400);
    const isCatchAllRedirect = redirectProbes.length === probes.length;
    const catchAllAuthRedirect = isCatchAllRedirect && redirectProbes.every(p => {
      const loc = p.redirectLocation || p.finalUrl;
      return isAuthUrl(loc);
    });

    // Choose the most representative probe. Prefer non-redirect probes for the
    // content fingerprint; redirect-only sites use the first redirect.
    const contentProbes = probes.filter(p => !(p.firstStatusCode >= 300 && p.firstStatusCode < 400));
    const pool = contentProbes.length > 0 ? contentProbes : probes;

    const bucketCounts = new Map<string, { count: number; probe: ProbeResult }>();
    for (const probe of pool) {
      const key = `${probe.firstStatusCode}:${computeHash(probe.body.slice(0, 5000))}`;
      const existing = bucketCounts.get(key);
      if (existing) existing.count++;
      else bucketCounts.set(key, { count: 1, probe });
    }
    let chosen = pool[0];
    let maxCount = 0;
    bucketCounts.forEach(entry => {
      if (entry.count > maxCount) {
        maxCount = entry.count;
        chosen = entry.probe;
      }
    });

    // For auth catch-all redirects the final page is a login screen shared by
    // every path, so we must NOT fingerprint it as "not found". Use the tiny
    // first-hop body instead so real protected paths are not silently filtered.
    const fingerprintBody = catchAllAuthRedirect ? chosen.firstBody : chosen.body;
    const title = extractTitle(fingerprintBody);
    const htmlHash = computeHash(fingerprintBody.slice(0, 5000));
    const bodySignature = extractBodySignature(fingerprintBody);
    const notFoundTokens = extractNotFoundTokens(fingerprintBody);

    const relevantHeaders: Record<string, string> = {};
    for (const [key, value] of Object.entries(chosen.headers)) {
      if (['server', 'x-powered-by', 'content-type', 'x-frame-options', 'location'].includes(key)) {
        relevantHeaders[key] = value;
      }
    }

    const isCustom404 = chosen.firstStatusCode === 200;
    const isSoft404 = isCustom404;

    const baseline: BaselineFingerprint = {
      statusCode: chosen.firstStatusCode,
      firstStatusCode: chosen.firstStatusCode,
      finalStatusCode: chosen.finalStatusCode,
      contentLength: fingerprintBody.length,
      title,
      htmlHash,
      headers: relevantHeaders,
      isCustom404,
      bodySignature,
      commonPatterns: [
        ...(title ? [`title:${title}`] : []),
        ...notFoundTokens.map(t => `contains:${t.replace(/\s+/g, '_')}`),
      ],
      body: fingerprintBody.slice(0, 5000),
      isSoft404,
      redirectLocation: chosen.redirectLocation,
      isCatchAllRedirect,
      catchAllAuthRedirect,
      notFoundTokens,
    };

    const isConsistent = probes.every(p =>
      p.firstStatusCode === baseline.firstStatusCode &&
      (catchAllAuthRedirect || computeHash(p.body.slice(0, 5000)) === baseline.htmlHash)
    );
    const consistencyRate = probes.filter(p =>
      p.firstStatusCode === baseline.firstStatusCode &&
      (catchAllAuthRedirect || computeHash(p.body.slice(0, 5000)) === baseline.htmlHash)
    ).length / probes.length;

    console.log(
      `[AuthHunt] Baseline: first=${baseline.firstStatusCode} final=${baseline.finalStatusCode} ` +
      `custom404=${baseline.isCustom404} catchAllRedirect=${isCatchAllRedirect} ` +
      `catchAllAuth=${catchAllAuthRedirect} consistent=${isConsistent} ` +
      `confidence=${Math.round(consistencyRate * 100)}%`
    );

    return new Response(
      JSON.stringify({
        baseline,
        isConsistent,
        samplesChecked: probes.length,
        consistencyRate: Math.round(consistencyRate * 100),
        patterns: baseline.commonPatterns,
        redirectBehavior: {
          isCatchAllRedirect,
          catchAllAuthRedirect,
          location: chosen.redirectLocation,
          finalUrl: chosen.finalUrl,
        },
      }),
      { headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    );

  } catch (error) {
    console.error('[AuthHunt] Baseline error:', error);
    return new Response(
      JSON.stringify({ error: error instanceof Error ? error.message : 'Failed to establish baseline' }),
      { status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    );
  }
}
