// ─── AuthHunt AI Provider v5.0 — Schema-Aware Multi-Model Cascade ───
// Priority: 1) Gemini (fast, free) → 2) Groq (large context) → 3) NVIDIA NIM
//
// Accuracy-critical design notes:
// - Structured callers pass a real JSON Schema (`jsonSchema`). Gemini gets
//   `generationConfig.responseSchema`, Groq gets `response_format.json_schema`
//   (strict constrained decoding where supported), NVIDIA gets JSON object
//   mode. A provider that returns invalid JSON is still rejected.
// - Reasoning is explicit. Fast extraction uses `minimal`; triage uses
//   `medium`/`high`. Gemini 3.x/4.x use `thinkingLevel`; Gemini 2.5 uses
//   `thinkingBudget`. Thought tokens can consume the output budget, so the
//   provider adds headroom instead of letting a valid answer truncate.
// - Some registries lag behind the API. If a provider rejects a thinking or
//   schema field with HTTP 400, the request is retried once in compatibility
//   mode (plain JSON + minimal reasoning) instead of failing the whole scan.
// - Provider health is remembered (circuit breaker) and honors Retry-After.
// - Identical prompts are cached briefly and in-flight duplicates share one
//   request. Scan flows repeatedly ask for the same analysis.

import { createHash } from 'crypto';
import type { AIJsonSchema } from './lib/ai-schemas.js';

interface AIMessage {
    role: 'system' | 'user' | 'assistant';
    content: string;
}

type AIReasoningLevel = 'minimal' | 'low' | 'medium' | 'high';

interface AIRequest {
    purpose: string;
    messages: AIMessage[];
    maxTokens?: number;
    temperature?: number;
    /** Hard wall-clock budget for the whole provider cascade (ms). */
    overallMs?: number;
    /** Ask the provider for machine-readable JSON. */
    json?: boolean;
    /**
     * Optional JSON Schema. When present, providers that support structured
     * output receive it. Defaults to `json: true`.
     */
    jsonSchema?: AIJsonSchema;
    /**
     * Reasoning budget. Defaults to `minimal` for JSON extraction and
     * `medium` for prose. Callers doing triage should pass `medium`/`high`.
     */
    reasoning?: AIReasoningLevel;
    /** Deterministic sampling seed (used by Groq/NVIDIA). */
    seed?: number;
    /** Optional provider order override, e.g. ['groq','gemini','nvidia']. */
    providers?: Array<'gemini' | 'groq' | 'nvidia'>;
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
    /** Reasoning budget requested for this call. */
    reasoning?: AIReasoningLevel;
    /** True when the provider accepted the caller's JSON Schema. */
    schemaApplied?: boolean;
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

function cacheKeyFor(
    req: AIRequest,
    messages: AIMessage[],
    json: boolean,
    temperature: number,
    reasoning: AIReasoningLevel,
): string {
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
            reasoning,
            seed: req.seed ?? null,
            schema: req.jsonSchema ? { name: req.jsonSchema.name, schema: req.jsonSchema.schema, strict: !!req.jsonSchema.strict } : null,
            providers: req.providers ?? null,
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
    retryAfterMs?: number;
    constructor(message: string, options: { status?: number; cooldownMs?: number; retryable?: boolean; retryAfterMs?: number } = {}) {
        super(message);
        this.name = 'ProviderError';
        this.status = options.status;
        this.cooldownMs = options.cooldownMs ?? 0;
        this.retryable = options.retryable ?? false;
        this.retryAfterMs = options.retryAfterMs;
    }
}

function retryAfterMs(resp: Response): number | undefined {
    const raw = resp.headers?.get?.('retry-after');
    if (!raw) return undefined;
    const seconds = Number(raw);
    if (Number.isFinite(seconds) && seconds >= 0) {
        return Math.min(5 * 60 * 1000, Math.round(seconds * 1000));
    }
    const date = Date.parse(raw);
    if (Number.isFinite(date)) {
        return Math.max(0, Math.min(5 * 60 * 1000, date - Date.now()));
    }
    return undefined;
}

function failureForStatus(status: number, body: string, retryMs?: number): ProviderError {
    const short = body.slice(0, 180).replace(/\s+/g, ' ');
    if (status === 401 || status === 403) {
        return new ProviderError(`auth rejected (HTTP ${status})`, { status, cooldownMs: 10 * 60 * 1000 });
    }
    if (status === 404) {
        return new ProviderError(`model or endpoint missing (HTTP 404)`, { status, cooldownMs: 5 * 60 * 1000 });
    }
    if (status === 429) {
        return new ProviderError(`rate limited (HTTP 429)`, {
            status,
            cooldownMs: retryMs ?? 60 * 1000,
            retryable: true,
            retryAfterMs: retryMs,
        });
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

// ── Reasoning / schema helpers ──

function resolveReasoning(req: AIRequest, json: boolean): AIReasoningLevel {
    if (req.reasoning) return req.reasoning;
    return json ? 'minimal' : 'medium';
}

/** Extra output budget so reasoning tokens cannot truncate the answer. */
function thinkingHeadroom(reasoning: AIReasoningLevel, json: boolean): number {
    if (reasoning === 'high') return 4096;
    if (reasoning === 'medium') return json ? 1536 : 2048;
    return json ? 256 : 384;
}

function normalizeThinkingLevel(model: string, reasoning: AIReasoningLevel): 'minimal' | 'low' | 'medium' | 'high' {
    let level: 'minimal' | 'low' | 'medium' | 'high' = reasoning;
    // Gemini 4 and 3.8 do not accept `minimal`.
    if (level === 'minimal' && /gemini-(?:4|3\.8)/i.test(model)) level = 'low';
    // These models support low/high but not medium.
    if (level === 'medium' && /gemini-(?:3-pro-preview|3\.1-pro)/i.test(model)) level = 'high';
    return level;
}

function geminiThinkingConfig(model: string, reasoning: AIReasoningLevel, maxOutputTokens: number): Record<string, any> {
    if (/gemini-2\.5/i.test(model)) {
        const desired = reasoning === 'minimal' ? 0
            : reasoning === 'low' ? 1024
                : reasoning === 'medium' ? 8192
                    : 24576;
        // On 2.5 models the thinking budget counts against maxOutputTokens.
        // Keep room for the actual answer instead of letting reasoning consume
        // the whole reply and truncating the JSON.
        const reserveForAnswer = Math.max(512, Math.min(2048, Math.floor(maxOutputTokens * 0.25)));
        const budget = Math.min(desired, Math.max(0, maxOutputTokens - reserveForAnswer));
        return { thinkingBudget: budget };
    }
    // Unknown/legacy names keep the historical behaviour: a zero budget is
    // widely accepted and prevents silent truncation of tiny JSON replies.
    if (!/gemini-(?:3|4)/i.test(model)) return { thinkingBudget: 0 };
    return { thinkingLevel: normalizeThinkingLevel(model, reasoning) };
}

/**
 * Convert a standard JSON Schema into the OpenAPI subset Gemini accepts.
 * Unknown keywords are dropped rather than sent as an invalid schema.
 */
function toGeminiSchema(value: any): any {
    if (!value || typeof value !== 'object') return value;
    if (Array.isArray(value)) return value.map(toGeminiSchema);

    const out: Record<string, any> = {};
    const allowed = new Set([
        'type', 'format', 'description', 'enum', 'items', 'properties',
        'required', 'nullable', 'anyOf', 'minimum', 'maximum', 'pattern',
    ]);
    for (const [key, inner] of Object.entries(value)) {
        if (!allowed.has(key)) continue;
        if (key === 'properties' && inner && typeof inner === 'object') {
            const properties: Record<string, any> = {};
            for (const [name, schema] of Object.entries(inner as Record<string, any>)) {
                properties[name] = toGeminiSchema(schema);
            }
            out.properties = properties;
        } else if (key === 'items' || key === 'anyOf') {
            out[key] = toGeminiSchema(inner);
        } else {
            out[key] = inner;
        }
    }
    // Gemini follows propertyOrdering better than raw insertion order.
    if (out.type === 'object' && out.properties && typeof out.properties === 'object') {
        out.propertyOrdering = Object.keys(out.properties);
    }
    return out;
}

// ── Provider 1: Google Gemini ──
async function tryGemini(
    messages: AIMessage[],
    maxTokens: number,
    temperature: number,
    json: boolean,
    timeoutMs: number,
    apiKey: string | undefined,
    reasoning: AIReasoningLevel,
    schema: AIJsonSchema | undefined,
    compat: boolean,
): Promise<AIResponse> {
    const key = apiKey || env('GEMINI_API_KEY');
    if (!key || key.length < 10) throw new ProviderError('not configured', { cooldownMs: 0 });

    const model = modelFor('gemini');
    const systemMessages = messages.filter(m => m.role === 'system').map(m => m.content);
    const nonSystem = messages.filter(m => m.role !== 'system');
    const contents = (nonSystem.length > 0 ? nonSystem : [{ role: 'user' as const, content: 'Return JSON: {"ok":true}' }])
        .map(m => ({ role: m.role === 'assistant' ? 'model' : 'user', parts: [{ text: m.content }] }));

    const generationConfig: Record<string, any> = {
        maxOutputTokens: Math.min(MAX_TOKENS_LIMIT, maxTokens + thinkingHeadroom(reasoning, json)),
        temperature,
        candidateCount: 1,
    };
    if (json) {
        generationConfig.responseMimeType = 'application/json';
    }
    if (json && schema && !compat) {
        generationConfig.responseSchema = toGeminiSchema(schema.schema);
    }
    // Reasoning is explicit: minimal for extraction, medium/high for triage.
    // `compat` mode keeps the request shape accepted by older registries.
    generationConfig.thinkingConfig = compat
        ? { thinkingBudget: 0 }
        : geminiThinkingConfig(model, reasoning, generationConfig.maxOutputTokens);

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
        throw failureForStatus(resp.status, await readResponseBody(resp), retryAfterMs(resp));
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
        reasoning,
        schemaApplied: !!(json && schema && !compat),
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
    apiKey: string | undefined,
    reasoning: AIReasoningLevel,
    schema: AIJsonSchema | undefined,
    compat: boolean,
    seed?: number,
): Promise<AIResponse> {
    const key = apiKey || env('GROQ_API_KEY');
    if (!key || key.length < 10) throw new ProviderError('not configured', { cooldownMs: 0 });

    const model = modelFor('groq');
    const reasoningModel = /gpt-oss|qwen3\.8|muse-spark/i.test(model);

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
        max_tokens: Math.min(MAX_TOKENS_LIMIT, maxTokens + thinkingHeadroom(reasoning, json)),
        temperature,
    };
    if (typeof seed === 'number' && Number.isFinite(seed)) body.seed = Math.round(seed);
    if (json) {
        if (schema && !compat) {
            body.response_format = {
                type: 'json_schema',
                json_schema: {
                    name: schema.name,
                    strict: schema.strict === true,
                    schema: schema.schema,
                },
            };
        } else {
            body.response_format = { type: 'json_object' };
        }
    }
    if (reasoningModel) {
        body.reasoning_effort = compat ? 'low' : (reasoning === 'minimal' ? 'low' : reasoning);
        // GPT-OSS returns reasoning in a side channel by default. Not sending
        // it back saves output budget without changing the answer.
        if (!/qwen3\.8|muse-spark/i.test(model)) body.include_reasoning = false;
    }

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
        throw failureForStatus(resp.status, await readResponseBody(resp), retryAfterMs(resp));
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
        reasoning,
        schemaApplied: !!(json && schema && !compat),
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
    apiKey: string | undefined,
    reasoning: AIReasoningLevel,
    schema: AIJsonSchema | undefined,
    compat: boolean,
    seed?: number,
): Promise<AIResponse> {
    const key = apiKey || env('NVIDIA_API_KEY') || env('NVIDIA_NIM_API_KEY');
    if (!key || key.length < 10) throw new ProviderError('not configured', { cooldownMs: 0 });

    const model = modelFor('nvidia');
    const body: Record<string, any> = {
        model,
        messages: messages.map(m => ({ role: m.role, content: m.content })),
        max_tokens: Math.min(MAX_TOKENS_LIMIT, maxTokens + thinkingHeadroom(reasoning, json)),
        temperature,
    };
    if (typeof seed === 'number' && Number.isFinite(seed)) body.seed = Math.round(seed);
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
        throw failureForStatus(resp.status, await readResponseBody(resp), retryAfterMs(resp));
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
        reasoning,
        // NVIDIA receives JSON object mode, not a typed schema.
        schemaApplied: false,
        truncated: data?.choices?.[0]?.finish_reason === 'length',
    };
}

function isSchemaOrThinkingRejection(error: ProviderError): boolean {
    if (error.status !== 400 && error.status !== 422) return false;
    return /thinking|responseSchema|response_schema|response_format|json_schema|json schema|reasoning_effort|schema/i.test(error.message);
}

async function attemptProvider(
    id: ProviderId,
    request: AIRequest,
    messages: AIMessage[],
    maxTokens: number,
    temperature: number,
    json: boolean,
    timeoutMs: number,
    reasoning: AIReasoningLevel,
): Promise<AIResponse> {
    const key = keyFor(id, request.apiKeys);
    const fn = id === 'gemini' ? tryGemini : id === 'groq' ? tryGroq : tryNvidia;

    let lastError: any;
    let attempt = 0;
    while (attempt < 2) {
        // The first attempt may use the schema + requested reasoning. If the
        // provider rejects that request shape, retry immediately in
        // compatibility mode (no schema, minimal reasoning) before tripping
        // the breaker or spending the next provider's budget.
        const compat = attempt === 1;
        try {
            return await fn(
                messages,
                maxTokens,
                temperature,
                json,
                timeoutMs,
                key,
                reasoning,
                request.jsonSchema,
                compat,
                request.seed,
            );
        } catch (error: any) {
            lastError = error;
            const providerError = error instanceof ProviderError
                ? error
                : new ProviderError(String(error?.message || error), { cooldownMs: 20 * 1000, retryable: true });

            if (attempt === 0 && isSchemaOrThinkingRejection(providerError)) {
                console.warn(`[AI] ${id} rejected schema/thinking fields; retrying in compatibility mode`);
                attempt += 1;
                continue;
            }

            if (!providerError.retryable || attempt === 1) {
                throw providerError;
            }
            // Retry budget: never start a retry that cannot finish.
            if (timeoutMs < 2500) throw providerError;
            // Honor the server's Retry-After, but never spend more than a
            // third of this provider's remaining budget waiting.
            const backoff = providerError.retryAfterMs !== undefined
                ? Math.min(providerError.retryAfterMs, timeoutMs / 3)
                : Math.min(900, timeoutMs / 4) + Math.random() * 250;
            await sleep(backoff);
            attempt += 1;
        }
    }
    throw lastError;
}

// ── Main entry point ──
export async function callAI(req: AIRequest): Promise<AIResponse> {
    const started = Date.now();
    const messages = sanitizeMessages(req.messages);
    const json = req.json === true || !!req.jsonSchema;
    const temperature = typeof req.temperature === 'number' ? req.temperature : 0.3;
    const maxTokens = clampTokens(req.maxTokens);
    const reasoning = resolveReasoning(req, json);
    const overallMs = Math.max(3000, Math.min(120000, req.overallMs ?? DEFAULT_OVERALL_MS));
    const deadline = started + overallMs;

    const cacheable = req.cache !== false && temperature <= 0.5;
    const cacheKey = cacheKeyFor(req, messages, json, temperature, reasoning);
    if (cacheable) {
        const cached = readCache(cacheKey);
        if (cached) {
            return { ...cached, cached: true, latencyMs: 0 };
        }
        const pending = inFlight.get(cacheKey);
        if (pending) return pending;
    }

    console.log(
        `[AI] Request: ${req.purpose} (${messages.length} messages, json=${json}, reasoning=${reasoning}, ` +
        `schema=${req.jsonSchema?.name ?? 'none'}, maxTokens=${maxTokens})`,
    );

    const run = async (): Promise<AIResponse> => {
        const order = req.providers && req.providers.length > 0
            ? [...new Set(req.providers)]
            : (['gemini', 'groq', 'nvidia'] as ProviderId[]);
        const configured = order.filter(id => {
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
                    attemptProvider(id, req, messages, maxTokens, temperature, json, attemptMs, reasoning),
                    attemptMs + 500,
                    'attempt timed out',
                );

                const jsonValid = json ? parseAIJson(result.content) !== null : true;
                const finished: AIResponse = {
                    ...result,
                    attempts,
                    jsonValid,
                    reasoning,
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
                'minimal',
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

export type { AIMessage, AIReasoningLevel, AIRequest, AIResponse };
