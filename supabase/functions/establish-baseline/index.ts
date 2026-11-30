import { serve } from "https://deno.land/std@0.168.0/http/server.ts";

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version',
};

interface BaselineFingerprint {
  statusCode: number;
  contentLength: number;
  title: string;
  htmlHash: string;
  headers: Record<string, string>;
  isCustom404: boolean;
  // Enhanced baseline fields
  bodySignature: string;
  commonPatterns: string[];
}

// Hash function for content fingerprinting
function computeHash(str: string): string {
  let hash = 0;
  for (let i = 0; i < str.length; i++) {
    const char = str.charCodeAt(i);
    hash = ((hash << 5) - hash) + char;
    hash = hash & hash;
  }
  return hash.toString(16);
}

// Extract title from HTML
function extractTitle(html: string): string {
  const match = html.match(/<title[^>]*>([^<]+)<\/title>/i);
  return match ? match[1].trim() : '';
}

// Extract common 404 patterns from body
function extractBodySignature(html: string): string {
  // Normalize and extract key structural elements
  const lower = html.toLowerCase();
  const patterns: string[] = [];
  
  // Check for common 404 indicators
  if (lower.includes('404')) patterns.push('404');
  if (lower.includes('not found')) patterns.push('not_found');
  if (lower.includes('page not found')) patterns.push('page_not_found');
  if (lower.includes('does not exist')) patterns.push('not_exist');
  if (lower.includes('error')) patterns.push('error');
  if (lower.includes('sorry')) patterns.push('sorry');
  if (lower.includes('oops')) patterns.push('oops');
  
  // Extract main content area hash (more stable than full body)
  const mainMatch = html.match(/<main[^>]*>([\s\S]*?)<\/main>/i) ||
                    html.match(/<body[^>]*>([\s\S]*?)<\/body>/i);
  if (mainMatch) {
    patterns.push(computeHash(mainMatch[1].slice(0, 2000)));
  }
  
  return patterns.join('|');
}

serve(async (req) => {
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

    // ENHANCED: Request multiple random non-existent paths with varying patterns
    const randomPaths = [
      `/this_should_not_exist_${Date.now()}`,
      `/random_nonexistent_${Math.random().toString(36).slice(2)}`,
      `/fake_path_baseline_${Math.random().toString(36).slice(2)}`,
      `/definitely-not-real-${Date.now()}.php`,
      `/invented_directory_${Math.random().toString(36).slice(2)}/fake.html`,
    ];

    const baselineResults: BaselineFingerprint[] = [];

    for (const path of randomPaths) {
      const url = `https://${domain}${path}`;
      
      try {
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 15000);

        const response = await fetch(url, {
          method: 'GET',
          redirect: 'follow',
          signal: controller.signal,
          headers: {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          },
        });

        clearTimeout(timeoutId);

        const html = await response.text();
        const contentLength = html.length;
        const title = extractTitle(html);
        const htmlHash = computeHash(html.slice(0, 5000));
        const bodySignature = extractBodySignature(html);

        const relevantHeaders: Record<string, string> = {};
        response.headers.forEach((value, key) => {
          if (['server', 'x-powered-by', 'content-type', 'x-frame-options'].includes(key.toLowerCase())) {
            relevantHeaders[key.toLowerCase()] = value;
          }
        });

        // If server returns 200 for non-existent path, it's using custom 404
        const isCustom404 = response.status === 200;

        // Extract common patterns for matching
        const commonPatterns: string[] = [];
        if (title) commonPatterns.push(`title:${title}`);
        if (html.toLowerCase().includes('404')) commonPatterns.push('contains:404');
        if (html.toLowerCase().includes('not found')) commonPatterns.push('contains:not_found');

        baselineResults.push({
          statusCode: response.status,
          contentLength,
          title,
          htmlHash,
          headers: relevantHeaders,
          isCustom404,
          bodySignature,
          commonPatterns,
        });
      } catch (error) {
        console.error(`[AuthHunt] Baseline error for ${path}:`, error);
      }
    }

    if (baselineResults.length === 0) {
      return new Response(
        JSON.stringify({ error: 'Could not establish baseline - domain may be unreachable' }),
        { status: 400, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
      );
    }

    // Use the most common result as baseline (voting mechanism)
    const hashCounts = new Map<string, number>();
    baselineResults.forEach(r => {
      hashCounts.set(r.htmlHash, (hashCounts.get(r.htmlHash) || 0) + 1);
    });
    
    let mostCommonHash = '';
    let maxCount = 0;
    hashCounts.forEach((count, hash) => {
      if (count > maxCount) {
        maxCount = count;
        mostCommonHash = hash;
      }
    });
    
    const baseline = baselineResults.find(r => r.htmlHash === mostCommonHash) || baselineResults[0];
    
    // Check if all results are consistent (strong baseline)
    const isConsistent = baselineResults.every(r => 
      r.statusCode === baseline.statusCode &&
      Math.abs(r.contentLength - baseline.contentLength) < 500 &&
      r.htmlHash === baseline.htmlHash
    );
    
    // Calculate baseline confidence
    const consistencyRate = baselineResults.filter(r => r.htmlHash === baseline.htmlHash).length / baselineResults.length;

    console.log(`[AuthHunt] Baseline: status=${baseline.statusCode}, custom404=${baseline.isCustom404}, consistent=${isConsistent}, confidence=${Math.round(consistencyRate * 100)}%`);

    return new Response(
      JSON.stringify({
        baseline,
        isConsistent,
        samplesChecked: baselineResults.length,
        consistencyRate: Math.round(consistencyRate * 100),
        patterns: baseline.commonPatterns,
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
});
