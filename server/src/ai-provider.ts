// ─── AuthHunt AI Provider v4.2 — Multi-Model Cascade ───
// Priority: 1) Gemini (fast, free) → 2) Groq (large context) → 3) NVIDIA NIM
//
// Accuracy-critical design notes:
// - Structured callers opt into `json: true`, so providers are asked for raw
//   JSON (Gemini responseMimeType / OpenAI-compatible response_format).
// - Gemini 3.x models spend output budget on hidden "thinking"; we disable it
//   for structured tasks. Without this, a 64-token request returns `{"ok"`
//   and every downstream JSON parser fails. That was a real bug.
// - A provider that returns invalid JSON is not accepted when the caller
//   requires JSON; the cascade tries the next provider instead.
// - Provider health is remembered (circuit breaker), so a dead key cannot add
//   its full timeout to every request.
// - Identical prompts are cached briefly and in-flight duplicates share one
//   request. Scan flows repeatedly ask for the same analysis.

import { createHash } from 'crypto';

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
    /** Ask the provider for machine-readable JSON. */
    json?: boolean;
    /** Set false to bypass the response cache (default: cache). */
    cache?: boolean;
    /** Cache lifetime in ms (default: 10 minutes). */
    cacheTtlMs?: number;
    /** Per-provider attempt timeout (default: 15s, capped by overallMs). */
    providerTimeoutMs?: number;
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
    /** True when the response came from the short-lived response cache. */
    cached?: boolean;
    /** Number of provider attempts made before returning. */
    attempts?: number;
    /** When `json: true`, whether the returned content parsed as JSON. */
    jsonValid?: boolean;
    /** True when the provider stopped because it hit the token limit. */
    truncated?: boolean;
    /** Human-readable reason when success is false. */
    error?: string;
}

const DEFAULT_TIMEOUT_MS = 15000;
const DEFAULT_OVERALL_MS = 40000;
const CACHE_TTL_MS = 10 * 60 * 1000;
const CACHE_MAX_ENTRIES = 80;
const MAX_MESSAGE_CHARS = 30000;
const MAX_TOTAL_CHARS = 120000;
const MAX_TOKENS_LIMIT = 8192;

// ── JSON Extraction Utility ──

function stripCodeFences(text: string): string {
    return text
        .replace(/^\uFEFF/, '')
        .replace(/```(?:json|JSON)?\s*\n?([\s\S]*?)\n?\s*```/g, (_, inner) => inner.trim());
}

function balancedJsonSlice(text: string): string | null {
    const start = text.search(/[{\[]/);
    if (start === -1) return null;

    const stack: string[] = [];
    let inString = false;
    let escape = false;

    for (let i = start; i < text.length; i++) {
        const ch = text[i];
        if (escape) { escape = false; continue; }
        if (ch === '\\') { escape = true; continue; }
        if (ch === '"') { inString = !inString; continue; }
        if (inString) continue;

        if (ch === '{' || ch === '[') {
            stack.push(ch);
            continue;
        }
        if (ch === '}' || ch === ']') {
            const opener = stack.pop();
            if (!opener) return null;
            if (opener === '{' && ch !== '}') return null;
            if (opener === '[' && ch !== ']') return null;
            if (stack.length === 0) return text.slice(start, i + 1);
        }
    }
    return null;
}

function repairJson(candidate: string): string {
    return candidate
        // Curly/smart quotes produced by chatty models.
        .replace(/[\u201C\u201D]/g, '"')
        .replace(/[\u2018\u2019]/g, "'")
        // Trailing commas before a closing bracket.
        .replace(/,\s*([}\]])/g, '$1')
        // Leading `+` on numbers (invalid JSON).
        .replace(/:\s*\+(\d)/g, ': $1');
}

/** Parse model output into JSON, tolerating fences, prose and small defects. */
export function parseAIJson<T = any>(text: string): T | null {
    if (!text || typeof text !== 'string') return null;

    const candidates = new Set<string>();
    const trimmed = text.trim();
    candidates.add(trimmed);
    candidates.add(stripCodeFences(trimmed));

    const sliced = balancedJsonSlice(trimmed);
    if (sliced) candidates.add(sliced);
    const slicedFenced = balancedJsonSlice(stripCodeFences(trimmed));
    if (slicedFenced) candidates.add(slicedFenced);

    for (const candidate of candidates) {
        for (const attempt of [candidate, repairJson(candidate)]) {
            if (!attempt) continue;
            try {
                return JSON.parse(attempt) as T;
            } catch { /* try the next form */ }
        }
    }
    return null;
}

/** Backwards-compatible helper: returns the best JSON-looking substring. */
export function extractJSON(text: string): string {
    if (!text) return '';
    const parsed = parseAIJson(text);
    if (parsed !== null) {
        const trimmed = text.trim();
        if (trimmed.startsWith('{') || trimmed.startsWith('[')) return trimmed;
        const sliced = balancedJsonSlice(trimmed);
        if (sliced) return sliced;
        const fenced = stripCodeFences(trimmed);
        if (fenced.startsWith('{') || fenced.startsWith('[')) return fenced;
    }
    const sliced = balancedJsonSlice(text);
    return sliced ?? text;
}

// ── Timeout / sleep helpers ──
function createTimeoutSignal(ms: number): AbortSignal {
    const controller = new AbortController();
    const timer: any = setTimeout(() => controller.abort(), ms);
    timer?.unref?.();
    return controller.signal;
}

async function withTimeout<T>(promise: Promise<T>, ms: number, message: string): Promise<T> {
    let timer: any;
    try {
        return await Promise.race([
            promise,
            new Promise<T>((_, reject) => {
                timer = setTimeout(
                    () => reject(new ProviderError(message, { cooldownMs: 20 * 1000, retryable: false })),
                    ms,
                );
                timer?.unref?.();
            }),
        ]);
    } finally {
        if (timer) clearTimeout(timer);
    }
}

function sleep(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, Math.max(0, ms)));
}

// ── Provider health (circuit breaker) ──
type ProviderId = 'gemini' | 'groq' | 'nvidia';

interface BreakerState {
    until: number;
    reason: string;
}

const breakers = new Map<ProviderId, BreakerState>();
const providerStats = new Map<ProviderId, { ok: number; fail: number; lastLatencyMs: number; lastError?: string }>();

function breakerOpen(id: ProviderId): BreakerState | null {
    const state = breakers.get(id);
    if (!state) return null;
    if (Date.now() >= state.until) {
        breakers.delete(id);
        return null;
    }
    return state;
}

function tripBreaker(id: ProviderId, cooldownMs: number, reason: string) {
    breakers.set(id, { until: Date.now() + Math.max(1000, cooldownMs), reason });
    const stats = providerStats.get(id) ?? { ok: 0, fail: 0, lastLatencyMs: 0 };
    stats.fail += 1;
    stats.lastError = reason;
    providerStats.set(id, stats);
}

function noteSuccess(id: ProviderId, latencyMs: number) {
    breakers.delete(id);
    const stats = providerStats.get(id) ?? { ok: 0, fail: 0, lastLatencyMs: 0 };
    stats.ok += 1;
    stats.lastLatencyMs = latencyMs;
    stats.lastError = undefined;
    providerStats.set(id, stats);
}

// ── Response cache / in-flight dedupe ──
interface CacheEntry {
    expires: number;
    response: AIResponse;
}

const responseCache = new Map<string, CacheEntry>();
const inFlight = new Map<string, Promise<AIResponse>>();

function cacheKeyFor(req: AIRequest, messages: AIMessage[], json: boolean, temperature: number): string {
    const keyPrints = [
        req.apiKeys?.gemini ?? env('GEMINI_API_KEY') ?? '',
        req.apiKeys?.groq ?? env('GROQ_API_KEY') ?? '',
        req.apiKeys?.nvidia ?? env('NVIDIA_API_KEY') ?? env('NVIDIA_NIM_API_KEY') ?? '',
    ].map(key => key ? createHash('sha256').update(key).digest('hex').slice(0, 12) : 'none');

    return createHash('sha256')
        .update(JSON.stringify({
            purpose: req.purpose,
            messages,
            json,
            temperature,
            maxTokens: req.maxTokens ?? 2048,
            models: [modelFor('gemini'), modelFor('groq'), modelFor('nvidia')],
            keys: keyPrints,
        }))
        .digest('hex');
}

function readCache(key: string): AIResponse | null {
    const entry = responseCache.get(key);
    if (!entry) return null;
    if (Date.now() >= entry.expires) {
        responseCache.delete(key);
        return null;
    }
    return entry.response;
}

function writeCache(key: string, response: AIResponse, ttlMs: number) {
    if (responseCache.size >= CACHE_MAX_ENTRIES) {
        const oldest = responseCache.keys().next().value;
        if (oldest) responseCache.delete(oldest);
    }
    responseCache.set(key, { expires: Date.now() + Math.max(5000, ttlMs), response });
}

// ── Small utilities ──
function env(name: string): string | undefined {
    return (globalThis as any).process?.env?.[name];
}

function modelFor(id: ProviderId): string {
    if (id === 'gemini') return env('GEMINI_MODEL') || 'gemini-3.6-flash';
    if (id === 'groq') return env('GROQ_MODEL') || 'openai/gpt-oss-120b';
    return env('NVIDIA_MODEL') || 'mistralai/mistral-large-4-1t-a52b';
}

function baseUrlFor(id: ProviderId): string {
    if (id === 'gemini') return (env('GEMINI_BASE_URL') || 'https://generativelanguage.googleapis.com').replace(/\/+$/, '');
    if (id === 'groq') return (env('GROQ_BASE_URL') || 'https://api.groq.com/openai/v1').replace(/\/+$/, '');
    return (env('NVIDIA_BASE_URL') || 'https://integrate.api.nvidia.com/v1').replace(/\/+$/, '');
}

function keyFor(id: ProviderId, apiKeys: AIRequest['apiKeys']): string | undefined {
    if (id === 'gemini') return apiKeys?.gemini || env('GEMINI_API_KEY');
    if (id === 'groq') return apiKeys?.groq || env('GROQ_API_KEY');
    return apiKeys?.nvidia || env('NVIDIA_API_KEY') || env('NVIDIA_NIM_API_KEY');
}

function sanitizeMessages(messages: AIMessage[]): AIMessage[] {
    const out: AIMessage[] = [];
    let total = 0;
    for (const message of Array.isArray(messages) ? messages : []) {
        if (!message || typeof message.content !== 'string') continue;
        const role: AIMessage['role'] = message.role === 'assistant' ? 'assistant' : message.role === 'system' ? 'system' : 'user';
        let content = message.content;
        if (content.length > MAX_MESSAGE_CHARS) {
            content = `${content.slice(0, MAX_MESSAGE_CHARS)}\n[content truncated for transport]`;
        }
        if (total + content.length > MAX_TOTAL_CHARS) {
            content = content.slice(0, Math.max(0, MAX_TOTAL_CHARS - total));
        }
        total += content.length;
        out.push({ role, content });
    }
    if (out.length === 0) out.push({ role: 'user', content: 'Return JSON: {"ok":true}' });
    return out;
}

function clampTokens(value: number | undefined, fallback = 2048): number {
    const n = typeof value === 'number' && Number.isFinite(value) ? Math.round(value) : fallback;
    return Math.max(64, Math.min(MAX_TOKENS_LIMIT, n));
}

class ProviderError extends Error {
    status?: number;
    cooldownMs: number;
    retryable: boolean;
    constructor(message: string, options: { status?: number; cooldownMs?: number; retryable?: boolean } = {}) {
        super(message);
        this.name = 'ProviderError';
        this.status = options.status;
        this.cooldownMs = options.cooldownMs ?? 0;
        this.retryable = options.retryable ?? false;
    }
}

function failureForStatus(status: number, body: string): ProviderError {
    const short = body.slice(0, 180).replace(/\s+/g, ' ');
    if (status === 401 || status === 403) {
        return new ProviderError(`auth rejected (HTTP ${status})`, { status, cooldownMs: 10 * 60 * 1000 });
    }
    if (status === 404) {
        return new ProviderError(`model or endpoint missing (HTTP 404)`, { status, cooldownMs: 5 * 60 * 1000 });
    }
    if (status === 429) {
        return new ProviderError(`rate limited (HTTP 429)`, { status, cooldownMs: 60 * 1000, retryable: true });
    }
    if (status >= 500) {
        return new ProviderError(`upstream error (HTTP ${status}) ${short}`, { status, cooldownMs: 30 * 1000, retryable: true });
    }
    if (status === 400 || status === 422) {
        return new ProviderError(`request rejected (HTTP ${status}) ${short}`, { status, cooldownMs: 0 });
    }
    return new ProviderError(`HTTP ${status} ${short}`, { status, cooldownMs: 15 * 1000, retryable: status === 408 });
}

async function readResponseBody(resp: Response): Promise<string> {
    try {
        return await resp.text();
    } catch {
        return '';
    }
}

// ── Provider 1: Google Gemini ──
async function tryGemini(
    messages: AIMessage[],
    maxTokens: number,
    temperature: number,
    json: boolean,
    timeoutMs: number,
    apiKey?: string,
): Promise<AIResponse> {
    const key = apiKey || env('GEMINI_API_KEY');
    if (!key || key.length < 10) throw new ProviderError('not configured', { cooldownMs: 0 });

    const model = modelFor('gemini');
    const systemMessages = messages.filter(m => m.role === 'system').map(m => m.content);
    const nonSystem = messages.filter(m => m.role !== 'system');
    const contents = (nonSystem.length > 0 ? nonSystem : [{ role: 'user' as const, content: 'Return JSON: {"ok":true}' }])
        .map(m => ({ role: m.role === 'assistant' ? 'model' : 'user', parts: [{ text: m.content }] }));

    const generationConfig: Record<string, any> = {
        maxOutputTokens: Math.min(MAX_TOKENS_LIMIT, maxTokens + (json ? 256 : 384)),
        temperature,
    };
    if (json) {
        generationConfig.responseMimeType = 'application/json';
    }
    // Disable hidden thinking for structured tasks. It consumes output budget
    // and is the reason tiny JSON requests were being truncated.
    if (json || /gemini-(2\.5|3)/i.test(model)) {
        generationConfig.thinkingConfig = { thinkingBudget: 0 };
    }

    const body: Record<string, any> = {
        contents,
        generationConfig,
        // Security-analysis text can otherwise be blocked as dangerous content.
        safetySettings: [
            'HARM_CATEGORY_HARASSMENT',
            'HARM_CATEGORY_HATE_SPEECH',
            'HARM_CATEGORY_SEXUALLY_EXPLICIT',
            'HARM_CATEGORY_DANGEROUS_CONTENT',
        ].map(category => ({ category, threshold: 'BLOCK_ONLY_HIGH' })),
    };
    if (systemMessages.length > 0) {
        body.systemInstruction = { parts: [{ text: systemMessages.join('\n\n') }] };
    }

    const start = Date.now();
    const resp = await fetch(
        `${baseUrlFor('gemini')}/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(key)}`,
        {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
            signal: createTimeoutSignal(timeoutMs),
        },
    );

    if (!resp.ok) {
        throw failureForStatus(resp.status, await readResponseBody(resp));
    }

    const data: any = await resp.json().catch(() => ({}));
    const candidate = data?.candidates?.[0];
    const content = candidate?.content?.parts?.map((part: any) => part?.text || '').join('') || '';
    if (!content) {
        const blockReason = data?.promptFeedback?.blockReason || candidate?.finishReason;
        throw new ProviderError(`empty response (${blockReason || 'no candidates'})`, { cooldownMs: 0 });
    }

    const latencyMs = Date.now() - start;
    noteSuccess('gemini', latencyMs);
    return {
        success: true,
        content,
        model,
        provider: 'Google Gemini',
        latencyMs,
        truncated: candidate?.finishReason === 'MAX_TOKENS',
    };
}

// ── Provider 2: Groq (OpenAI-compatible) ──
async function tryGroq(
    messages: AIMessage[],
    maxTokens: number,
    temperature: number,
    json: boolean,
    timeoutMs: number,
    apiKey?: string,
): Promise<AIResponse> {
    const key = apiKey || env('GROQ_API_KEY');
    if (!key || key.length < 10) throw new ProviderError('not configured', { cooldownMs: 0 });

    const model = modelFor('groq');
    const reasoningModel = /gpt-oss/i.test(model);

    // OpenAI JSON mode requires the word "JSON" somewhere in the prompt.
    const hasJsonWord = messages.some(m => /json/i.test(m.content));
    const outbound = [...messages];
    if (json && !hasJsonWord) {
        outbound.unshift({ role: 'system', content: 'Return only valid JSON with no markdown fences or commentary.' });
    }

    const body: Record<string, any> = {
        model,
        messages: outbound.map(m => ({ role: m.role, content: m.content })),
        // Reasoning tokens count against max_tokens, so add headroom.
        max_tokens: Math.min(MAX_TOKENS_LIMIT, maxTokens + (reasoningModel ? 512 : 0)),
        temperature,
    };
    if (json) body.response_format = { type: 'json_object' };
    if (reasoningModel) body.reasoning_effort = 'low';

    const start = Date.now();
    const resp = await fetch(`${baseUrlFor('groq')}/chat/completions`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${key}`,
        },
        body: JSON.stringify(body),
        signal: createTimeoutSignal(timeoutMs),
    });

    if (!resp.ok) {
        throw failureForStatus(resp.status, await readResponseBody(resp));
    }

    const data: any = await resp.json().catch(() => ({}));
    const content = data?.choices?.[0]?.message?.content || '';
    if (!content) throw new ProviderError('empty response', { cooldownMs: 0 });

    const latencyMs = Date.now() - start;
    noteSuccess('groq', latencyMs);
    return {
        success: true,
        content,
        model,
        provider: 'Groq',
        latencyMs,
        truncated: data?.choices?.[0]?.finish_reason === 'length',
    };
}

// ── Provider 3: NVIDIA NIM (OpenAI-compatible, best effort) ──
async function tryNvidia(
    messages: AIMessage[],
    maxTokens: number,
    temperature: number,
    json: boolean,
    timeoutMs: number,
    apiKey?: string,
): Promise<AIResponse> {
    const key = apiKey || env('NVIDIA_API_KEY') || env('NVIDIA_NIM_API_KEY');
    if (!key || key.length < 10) throw new ProviderError('not configured', { cooldownMs: 0 });

    const model = modelFor('nvidia');
    const body: Record<string, any> = {
        model,
        messages: messages.map(m => ({ role: m.role, content: m.content })),
        max_tokens: maxTokens,
        temperature,
    };
    if (json) body.response_format = { type: 'json_object' };

    const start = Date.now();
    const resp = await fetch(`${baseUrlFor('nvidia')}/chat/completions`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${key}`,
        },
        body: JSON.stringify(body),
        // NVIDIA is the last resort and has been slow historically.
        signal: createTimeoutSignal(Math.min(timeoutMs, 9000)),
    });

    if (!resp.ok) {
        throw failureForStatus(resp.status, await readResponseBody(resp));
    }

    const data: any = await resp.json().catch(() => ({}));
    const content = data?.choices?.[0]?.message?.content || '';
    if (!content) throw new ProviderError('empty response', { cooldownMs: 0 });

    const latencyMs = Date.now() - start;
    noteSuccess('nvidia', latencyMs);
    return {
        success: true,
        content,
        model,
        provider: 'NVIDIA NIM',
        latencyMs,
        truncated: data?.choices?.[0]?.finish_reason === 'length',
    };
}

async function attemptProvider(
    id: ProviderId,
    request: AIRequest,
    messages: AIMessage[],
    maxTokens: number,
    temperature: number,
    json: boolean,
    timeoutMs: number,
): Promise<AIResponse> {
    const key = keyFor(id, request.apiKeys);
    const fn = id === 'gemini' ? tryGemini : id === 'groq' ? tryGroq : tryNvidia;

    let lastError: any;
    for (let attempt = 0; attempt < 2; attempt++) {
        try {
            return await fn(messages, maxTokens, temperature, json, timeoutMs, key);
        } catch (error: any) {
            lastError = error;
            const providerError = error instanceof ProviderError
                ? error
                : new ProviderError(String(error?.message || error), { cooldownMs: 20 * 1000, retryable: true });

            if (!providerError.retryable || attempt === 1) {
                throw providerError;
            }
            // Retry budget: never start a retry that cannot finish.
            if (timeoutMs < 2500) throw providerError;
            await sleep(Math.min(900, timeoutMs / 4) + Math.random() * 250);
        }
    }
    throw lastError;
}

// ── Main entry point ──
export async function callAI(req: AIRequest): Promise<AIResponse> {
    const started = Date.now();
    const messages = sanitizeMessages(req.messages);
    const json = req.json === true;
    const temperature = typeof req.temperature === 'number' ? req.temperature : 0.3;
    const maxTokens = clampTokens(req.maxTokens);
    const overallMs = Math.max(3000, Math.min(120000, req.overallMs ?? DEFAULT_OVERALL_MS));
    const deadline = started + overallMs;

    const cacheable = req.cache !== false && temperature <= 0.5;
    const cacheKey = cacheKeyFor(req, messages, json, temperature);
    if (cacheable) {
        const cached = readCache(cacheKey);
        if (cached) {
            return { ...cached, cached: true, latencyMs: 0 };
        }
        const pending = inFlight.get(cacheKey);
        if (pending) return pending;
    }

    console.log(`[AI] Request: ${req.purpose} (${messages.length} messages, json=${json}, maxTokens=${maxTokens})`);

    const run = async (): Promise<AIResponse> => {
        const configured = (['gemini', 'groq', 'nvidia'] as ProviderId[]).filter(id => {
            const key = keyFor(id, req.apiKeys);
            return !!key && key.length >= 10;
        });

        if (configured.length === 0) {
            return {
                success: false,
                content: '',
                model: 'none',
                provider: 'none',
                latencyMs: 0,
                error: 'No AI provider configured',
            };
        }

        let attempts = 0;
        let invalidJsonFallback: AIResponse | null = null;
        let lastError = 'No provider succeeded';

        for (const id of configured) {
            const open = breakerOpen(id);
            if (open) {
                console.log(`[AI] ${id} skipped: ${open.reason} (cooldown ${Math.ceil((open.until - Date.now()) / 1000)}s)`);
                lastError = `${id}: ${open.reason}`;
                continue;
            }

            const remaining = deadline - Date.now();
            if (remaining < 1500) {
                console.warn('[AI] Overall budget exhausted');
                break;
            }

            attempts += 1;
            const attemptMs = Math.max(1500, Math.min(req.providerTimeoutMs ?? DEFAULT_TIMEOUT_MS, remaining - 250));

            try {
                const result = await withTimeout(
                    attemptProvider(id, req, messages, maxTokens, temperature, json, attemptMs),
                    attemptMs + 500,
                    'attempt timed out',
                );

                const jsonValid = json ? parseAIJson(result.content) !== null : true;
                const finished: AIResponse = {
                    ...result,
                    attempts,
                    jsonValid,
                };

                if (json && !jsonValid) {
                    invalidJsonFallback = finished;
                    console.warn(`[AI] ${id} returned invalid JSON; trying next provider`);
                    continue;
                }

                console.log(`[AI] ✓ ${finished.provider} → ${finished.model} (${finished.latencyMs}ms, attempt ${attempts})`);
                if (cacheable) writeCache(cacheKey, finished, req.cacheTtlMs ?? CACHE_TTL_MS);
                return finished;
            } catch (error: any) {
                const providerError = error instanceof ProviderError
                    ? error
                    : new ProviderError(String(error?.message || error), { cooldownMs: 20 * 1000, retryable: true });
                tripBreaker(id, providerError.cooldownMs, providerError.message);
                lastError = `${id}: ${providerError.message}`;
                console.warn(`[AI] ✗ ${id}: ${providerError.message}`);
            }
        }

        // No provider returned valid JSON, but one did return content. Hand it
        // back flagged so callers can use their deterministic fallback without
        // losing the provider metadata.
        if (invalidJsonFallback) {
            console.warn('[AI] All providers failed JSON validation; returning best raw response');
            return { ...invalidJsonFallback, jsonValid: false };
        }

        console.warn(`[AI] All providers failed for: ${req.purpose}`);
        return {
            success: false,
            content: '',
            model: 'none',
            provider: 'none',
            latencyMs: Date.now() - started,
            attempts,
            error: lastError,
        };
    };

    const promise = run();
    if (cacheable) {
        inFlight.set(cacheKey, promise);
        promise.finally(() => inFlight.delete(cacheKey)).catch(() => { /* handled by caller */ });
    }
    return promise;
}

// ── Diagnostics / settings UI support ──
export interface AIProviderProbe {
    id: ProviderId;
    label: string;
    configured: boolean;
    ok: boolean;
    model: string;
    latencyMs: number;
    error?: string;
}

export async function probeProviders(apiKeys?: AIRequest['apiKeys'], timeoutMs = 9000): Promise<AIProviderProbe[]> {
    const runProbe = async (id: ProviderId): Promise<AIProviderProbe> => {
        const label = id === 'gemini' ? 'Google Gemini' : id === 'groq' ? 'Groq' : 'NVIDIA NIM';
        const key = keyFor(id, apiKeys);
        if (!key || key.length < 10) {
            return { id, label, configured: false, ok: false, model: modelFor(id), latencyMs: 0, error: 'Not configured' };
        }
        const started = Date.now();
        try {
            const result = await attemptProvider(
                id,
                { purpose: 'probe', messages: [], apiKeys },
                [{ role: 'user', content: 'Return exactly {"ok":true} as JSON.' }],
                64,
                0,
                true,
                timeoutMs,
            );
            const valid = parseAIJson(result.content) !== null;
            if (!valid) {
                return { id, label, configured: true, ok: false, model: result.model, latencyMs: Date.now() - started, error: 'Invalid JSON response' };
            }
            noteSuccess(id, result.latencyMs);
            return { id, label, configured: true, ok: true, model: result.model, latencyMs: Date.now() - started };
        } catch (error: any) {
            const providerError = error instanceof ProviderError
                ? error
                : new ProviderError(String(error?.message || error));
            tripBreaker(id, providerError.cooldownMs, providerError.message);
            return { id, label, configured: true, ok: false, model: modelFor(id), latencyMs: Date.now() - started, error: providerError.message };
        }
    };

    return Promise.all((['gemini', 'groq', 'nvidia'] as ProviderId[]).map(runProbe));
}

/** Test/diagnostic helper: clear breakers, stats, cache and in-flight state. */
export function resetAIState() {
    breakers.clear();
    providerStats.clear();
    responseCache.clear();
    inFlight.clear();
}

export function getAIStatus() {
    const providers = (['gemini', 'groq', 'nvidia'] as ProviderId[]).map(id => {
        const open = breakerOpen(id);
        return {
            id,
            model: modelFor(id),
            configured: !!keyFor(id, undefined),
            cooldownUntil: open ? new Date(open.until).toISOString() : null,
            lastError: open?.reason ?? providerStats.get(id)?.lastError ?? null,
            ok: providerStats.get(id)?.ok ?? 0,
            fail: providerStats.get(id)?.fail ?? 0,
            lastLatencyMs: providerStats.get(id)?.lastLatencyMs ?? 0,
        };
    });
    return { providers, cacheEntries: responseCache.size, inFlight: inFlight.size };
}

export type { AIMessage, AIRequest, AIResponse };
