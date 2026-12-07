import { getAIStatus, probeProviders } from '../ai-provider.js';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, content-type',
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

  let payload: any = {};
  try {
    payload = req.method === 'POST' ? await req.json() : {};
  } catch {
    payload = {};
  }

  const apiKeys = normalizeKeys(payload?.apiKeys);
  const probe = payload?.probe === true;
  const status = getAIStatus();

  // A key pasted in Settings should count as configured even if the server
  // environment has none.
  const providers = status.providers.map(provider => ({
    ...provider,
    configured: provider.configured || !!apiKeys[provider.id as 'gemini' | 'groq' | 'nvidia'],
  }));

  let probes = null;
  if (probe) {
    try {
      probes = await probeProviders(apiKeys, 9000);
    } catch (error: any) {
      probes = null;
    }
  }

  return new Response(JSON.stringify({
    providers,
    probes,
    probed: probe,
    cacheEntries: status.cacheEntries,
    at: new Date().toISOString(),
  }), {
    headers: {
      ...corsHeaders,
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store',
    },
  });
};
