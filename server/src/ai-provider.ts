// ─── AuthHunt AI Provider v4.1 — Multi-Model Cascade ───
// Priority: 1) Gemini (free) → 2) Groq (free) → 3) NVIDIA NIM (free)
// All models verified working as of July 2026

interface AIMessage {
    role: 'system' | 'user' | 'assistant';
    content: string;
}

interface AIRequest {
    purpose: string;
    messages: AIMessage[];
    maxTokens?: number;
    temperature?: number;
    /** Hard wall-clock budget for the whole provider cascade (ms). */
    overallMs?: number;
    apiKeys?: {
        gemini?: string;
        groq?: string;
        nvidia?: string;
    };
}

interface AIResponse {
    success: boolean;
    content: string;
    model: string;
    provider: string;
    latencyMs: number;
}

const TIMEOUT_MS = 15000; // 15s per provider — keeps the cascade inside serverless limits

// ── JSON Extraction Utility ──
export function extractJSON(text: string): string {
    if (!text) return '';

    // Try direct parse first
    try {
        JSON.parse(text);
        return text;
    } catch { /* continue */ }

    // Strip markdown code fences
    const fenceMatch = text.match(/```(?:json)?\s*\n?([\s\S]*?)\n?\s*```/);
    if (fenceMatch) {
        try {
            JSON.parse(fenceMatch[1].trim());
            return fenceMatch[1].trim();
        } catch { /* continue */ }
    }

    // Find first { or [ and match to closing
    const jsonStart = text.search(/[{\[]/);
    if (jsonStart === -1) return text;

    const opener = text[jsonStart];
    const closer = opener === '{' ? '}' : ']';
    let depth = 0;
    let inString = false;
    let escape = false;

    for (let i = jsonStart; i < text.length; i++) {
        const ch = text[i];
        if (escape) { escape = false; continue; }
        if (ch === '\\') { escape = true; continue; }
        if (ch === '"') { inString = !inString; continue; }
        if (inString) continue;
        if (ch === opener || ch === '{' || ch === '[') depth++;
        if (ch === closer || ch === '}' || ch === ']') depth--;
        if (depth === 0) {
            const candidate = text.slice(jsonStart, i + 1);
            try {
                JSON.parse(candidate);
                return candidate;
            } catch {
                return candidate;
            }
        }
    }

    return text;
}

// ── Timeout signal helper ──
function createTimeoutSignal(ms: number): AbortSignal {
    const controller = new AbortController();
    setTimeout(() => controller.abort(), ms);
    return controller.signal;
}

// ── Fetch with 429 retry ──
async function fetchWithRetry(url: string, options: RequestInit, providerName: string): Promise<Response | null> {
    const resp = await fetch(url, options);

    if (resp.status === 429) {
        // Rate limited — wait and retry once
        console.warn(`[AI] ${providerName} rate limited (429), retrying in 1.5s...`);
        await new Promise(resolve => setTimeout(resolve, 1500));
        const retryResp = await fetch(url, {
            ...options,
            signal: createTimeoutSignal(TIMEOUT_MS),
        });
        return retryResp;
    }

    return resp;
}

// ══════════════════════════════════════════════════════════════
// ══ Provider 1: Google Gemini (Free tier — 15 RPM)
// ══ Model: gemini-2.5-flash-preview-05-20 (current stable)
// ══════════════════════════════════════════════════════════════
async function tryGemini(messages: AIMessage[], maxTokens: number, temperature: number, apiKey?: string): Promise<AIResponse | null> {
    const key = apiKey || (globalThis as any).process?.env?.GEMINI_API_KEY;
    if (!key || key.length < 10) return null;

    try {
        const start = Date.now();

        const systemMsg = messages.find(m => m.role === 'system');
        const nonSystemMessages = messages.filter(m => m.role !== 'system');
        const geminiContents = nonSystemMessages.map(m => ({
            role: m.role === 'assistant' ? 'model' : 'user',
            parts: [{ text: m.content }]
        }));

        const body: any = {
            contents: geminiContents,
            generationConfig: {
                maxOutputTokens: maxTokens,
                temperature,
            },
        };

        if (systemMsg) {
            body.systemInstruction = { parts: [{ text: systemMsg.content }] };
        }

        const MODEL = (globalThis as any).process?.env?.GEMINI_MODEL || 'gemini-3.6-flash';
        const resp = await fetchWithRetry(
            `https://generativelanguage.googleapis.com/v1beta/models/${MODEL}:generateContent?key=${key}`,
            {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(body),
                signal: createTimeoutSignal(TIMEOUT_MS),
            },
            'Gemini'
        );

        if (!resp || !resp.ok) {
            const errText = resp ? await resp.text().catch(() => '') : 'No response';
            console.warn(`[AI] Gemini HTTP ${resp?.status}: ${errText.slice(0, 200)}`);
            return null;
        }

        const data = await resp.json();
        const content = data?.candidates?.[0]?.content?.parts?.[0]?.text || '';
        if (!content) return null;

        return {
            success: true,
            content,
            model: MODEL,
            provider: 'Google Gemini',
            latencyMs: Date.now() - start,
        };
    } catch (e) {
        console.warn(`[AI] Gemini failed:`, (e as Error).message);
        return null;
    }
}

// ══════════════════════════════════════════════════════════════
// ══ Provider 2: Groq (Free tier — 30 RPM)
// ══ Model: openai/gpt-oss-120b (131K context, current stable)
// ══════════════════════════════════════════════════════════════
async function tryGroq(messages: AIMessage[], maxTokens: number, temperature: number, apiKey?: string): Promise<AIResponse | null> {
    const key = apiKey || (globalThis as any).process?.env?.GROQ_API_KEY;
    if (!key || key.length < 10) return null;

    try {
        const start = Date.now();
        const MODEL = (globalThis as any).process?.env?.GROQ_MODEL || 'openai/gpt-oss-120b';

        const resp = await fetchWithRetry(
            'https://api.groq.com/openai/v1/chat/completions',
            {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Authorization': `Bearer ${key}`,
                },
                body: JSON.stringify({
                    model: MODEL,
                    messages: messages.map(m => ({ role: m.role, content: m.content })),
                    max_tokens: maxTokens,
                    temperature,
                }),
                signal: createTimeoutSignal(TIMEOUT_MS),
            },
            'Groq'
        );

        if (!resp || !resp.ok) {
            const errText = resp ? await resp.text().catch(() => '') : 'No response';
            console.warn(`[AI] Groq HTTP ${resp?.status}: ${errText.slice(0, 200)}`);
            return null;
        }

        const data = await resp.json();
        const content = data?.choices?.[0]?.message?.content || '';
        if (!content) return null;

        return {
            success: true,
            content,
            model: MODEL,
            provider: 'Groq',
            latencyMs: Date.now() - start,
        };
    } catch (e) {
        console.warn(`[AI] Groq failed:`, (e as Error).message);
        return null;
    }
}

// ══════════════════════════════════════════════════════════════
// ══ Provider 3: NVIDIA NIM (best-effort fallback)
// ══ Override with NVIDIA_MODEL if your account exposes a different model.
// ══════════════════════════════════════════════════════════════
async function tryNvidia(messages: AIMessage[], maxTokens: number, temperature: number, apiKey?: string): Promise<AIResponse | null> {
    const key = apiKey
        || (globalThis as any).process?.env?.NVIDIA_API_KEY
        || (globalThis as any).process?.env?.NVIDIA_NIM_API_KEY;
    if (!key || key.length < 10) return null;

    try {
        const start = Date.now();
        const MODEL = (globalThis as any).process?.env?.NVIDIA_MODEL || 'mistralai/mistral-large-4-1t-a52b';

        const resp = await fetchWithRetry(
            'https://integrate.api.nvidia.com/v1/chat/completions',
            {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Authorization': `Bearer ${key}`,
                },
                body: JSON.stringify({
                    model: MODEL,
                    messages: messages.map(m => ({ role: m.role, content: m.content })),
                    max_tokens: maxTokens,
                    temperature,
                }),
                signal: createTimeoutSignal(TIMEOUT_MS),
            },
            'NVIDIA'
        );

        if (!resp || !resp.ok) {
            const errText = resp ? await resp.text().catch(() => '') : 'No response';
            console.warn(`[AI] NVIDIA HTTP ${resp?.status}: ${errText.slice(0, 200)}`);
            return null;
        }

        const data = await resp.json();
        const content = data?.choices?.[0]?.message?.content || '';
        if (!content) return null;

        return {
            success: true,
            content,
            model: MODEL,
            provider: 'NVIDIA NIM',
            latencyMs: Date.now() - start,
        };
    } catch (e) {
        console.warn(`[AI] NVIDIA failed:`, (e as Error).message);
        return null;
    }
}

// ══════════════════════════════════════════════════════════════
// ══ Main Entry Point: Cascading providers
// ══ Priority: Gemini (fastest free) → Groq (large context) → NVIDIA
// ══════════════════════════════════════════════════════════════
export async function callAI(req: AIRequest): Promise<AIResponse> {
    const maxTokens = req.maxTokens || 4096;
    const temperature = req.temperature ?? 0.3;
    const msgs = req.messages;
    const keys = req.apiKeys || {};

    console.log(`[AI] Request: ${req.purpose} (${msgs.length} messages, maxTokens=${maxTokens})`);

    // Hard overall budget so a slow/dead provider chain can never push the
    // serverless function past its timeout.
    const overallBudget = req.overallMs ?? 40000;
    const deadline = Date.now() + overallBudget;

    // Provider cascade: Gemini → Groq → NVIDIA
    const providers: Array<{ name: string; fn: () => Promise<AIResponse | null> }> = [
        { name: 'Gemini', fn: () => tryGemini(msgs, maxTokens, temperature, keys.gemini) },
        { name: 'Groq', fn: () => tryGroq(msgs, maxTokens, temperature, keys.groq) },
        { name: 'NVIDIA', fn: () => tryNvidia(msgs, maxTokens, temperature, keys.nvidia) },
    ];

    for (const provider of providers) {
        const remaining = deadline - Date.now();
        if (remaining < 1500) {
            console.warn(`[AI] Overall budget exhausted before ${provider.name}`);
            break;
        }
        try {
            const result = await Promise.race([
                provider.fn(),
                new Promise<null>(resolve => setTimeout(() => resolve(null), remaining)),
            ]);
            if (result) {
                console.log(`[AI] ✓ ${result.provider} → ${result.model} (${result.latencyMs}ms)`);
                return result;
            }
            console.log(`[AI] ✗ ${provider.name} failed, trying next...`);
        } catch (e) {
            console.warn(`[AI] ✗ ${provider.name} crashed: ${(e as Error).message}`);
        }
    }

    // All providers failed — return built-in fallback
    console.warn(`[AI] All providers failed for: ${req.purpose}`);
    return {
        success: false,
        content: '',
        model: 'none',
        provider: 'none',
        latencyMs: 0,
    };
}
