import { createHash } from 'crypto';
import * as http from 'http';
import * as https from 'https';
import { callAI } from '../ai-provider.js';
import { sanitizeCredentialList } from '../lib/ai-sanitize.js';
import { CREDENTIAL_SCHEMA, RECON_SYSTEM_PROMPT } from '../lib/ai-schemas.js';

const corsHeaders = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'authorization, content-type',
};

const MAX_BODY_BYTES = 2 * 1024 * 1024;

// ──────────────────────────────────────────
// TYPES
// ──────────────────────────────────────────
type FindingType =
    | 'login-success'
    | 'mfa-required'
    | 'password-change-required'
    | 'account-locked'
    | 'username-enumeration'
    | 'none';

type AuthState = 'authenticated' | 'mfa' | 'password-change' | 'locked' | 'invalid' | 'unknown';

interface IntruderResult {
    payload: string;
    payload2?: string;
    processedPayload: string;
    statusCode: number;
    contentLength: number;
    responseTime: number;
    redirectUrl?: string;
    match: boolean;
    confidence: number;
    confidenceLevel: 'HIGH' | 'MEDIUM' | 'LOW' | 'NONE';
    findingType: FindingType;
    authState: AuthState;
    matchReason: string;
    matchSignals: string[];
    responseSnippet: string;
    responseTitle?: string;
    isRateLimited: boolean;
    isWafBlocked: boolean;
    wafName?: string;
    grepExtracts?: Record<string, string>;
    setCookies?: string[];
    requestUrl: string;
    requestMethod: string;
    requestHeaders?: Record<string, string>;
    curlCommand?: string;
    retryAfter?: number;
    /** Credential pair that produced the verdict (used for confirmation replay). */
    username?: string;
    password?: string;
    /** True only when a second, independent request reproduced the decisive signal. */
    confirmed?: boolean;
    confirmation?: string;
    /** Conservative timing-based username-enumeration signal. */
    timingAnomaly?: boolean;
}

interface IntruderStats {
    totalTested: number;
    totalPlanned: number;
    truncated: boolean;
    matchCount: number;
    highConfidenceCount: number;
    mediumConfidenceCount: number;
    lowConfidenceCount: number;
    rateLimitedCount: number;
    wafBlockedCount: number;
    findingCounts: Record<FindingType, number>;
    baseline: {
        status: number;
        contentLength: number;
        contentLengthStdDev: number;
        bodyHash: string;
        title: string;
    };
    formDetected: boolean;
    formInfo?: {
        action: string;
        method: string;
        usernameField: string;
        passwordField: string;
        hasCsrf: boolean;
        isJsonEndpoint?: boolean;
    };
    wordlistSize: number;
    attackMode: string;
    avgResponseTime: number;
    adaptiveThrottleActivated: boolean;
    elapsedMs: number;
    timedOut: boolean;
    confirmedMatchCount: number;
    lockoutDetected: boolean;
    timingEnumerationSuspected: boolean;
}

// ──────────────────────────────────────────
// PAYLOAD PROCESSING RULES
// ──────────────────────────────────────────
type PayloadRule = 'none' | 'url-encode' | 'double-url-encode' | 'base64' | 'md5' | 'sha1' | 'sha256'
    | 'uppercase' | 'lowercase' | 'reverse' | 'html-encode' | 'unicode-escape' | 'case-substitution';

function applyPayloadRules(payload: string, rules: PayloadRule[], prefix = '', suffix = ''): string {
    let result = payload;
    for (const rule of rules) {
        switch (rule) {
            case 'url-encode': result = encodeURIComponent(result); break;
            case 'double-url-encode': result = encodeURIComponent(encodeURIComponent(result)); break;
            case 'base64': result = Buffer.from(result).toString('base64'); break;
            case 'md5': result = createHash('md5').update(result).digest('hex'); break;
            case 'sha1': result = createHash('sha1').update(result).digest('hex'); break;
            case 'sha256': result = createHash('sha256').update(result).digest('hex'); break;
            case 'uppercase': result = result.toUpperCase(); break;
            case 'lowercase': result = result.toLowerCase(); break;
            case 'reverse': result = result.split('').reverse().join(''); break;
            case 'html-encode': result = result.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;'); break;
            case 'unicode-escape': result = Array.from(result).map(c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`).join(''); break;
            case 'case-substitution': result = result.replace(/a/gi, '@').replace(/s/gi, '$').replace(/o/gi, '0').replace(/i/gi, '1').replace(/e/gi, '3'); break;
            case 'none': break;
        }
    }
    return `${prefix}${result}${suffix}`;
}

// ──────────────────────────────────────────
// WORDLIST GENERATION
// ──────────────────────────────────────────
/**
 * Deterministic credential seeds. These are always tried even when the model
 * returns a list: the model adds context-specific ideas, it does not replace
 * the default/target-derived coverage that makes a small wordlist useful.
 */
function deterministicCredentialList(target: string, username: string, mode: 'passwords' | 'usernames'): string[] {
    const domain = target.split('.')[0] || target;
    const brand = domain.charAt(0).toUpperCase() + domain.slice(1);
    const year = new Date().getFullYear();

    if (mode === 'usernames') {
        return [
            'admin', 'administrator', 'root', 'user', 'test', 'guest', 'info', 'adm',
            'webmaster', 'manager', 'support', 'operator', 'superadmin', 'sysadmin',
            'admin1', 'admin123', 'adminadmin', 'demo', 'master', 'backup',
            'service', 'system', 'staff', 'moderator', 'editor', 'owner',
            'deploy', 'devops', 'sre', 'security', 'helpdesk', 'billing',
            domain, `${domain}.admin`, `${domain}_admin`, `admin@${domain}`,
            `admin@${target}`, `info@${target}`, `root@${target}`, `support@${target}`,
        ].filter(Boolean);
    }

    const years = [year, year - 1, year - 2];
    const seasons = ['Spring', 'Summer', 'Fall', 'Autumn', 'Winter'];
    const base = [
        'password', '123456', '12345678', '123456789', '1234567890',
        'admin', 'admin123', 'admin1234', 'password1', 'password123',
        'letmein', 'welcome', 'monkey', 'dragon', 'master',
        'qwerty', 'abc123', 'login', 'princess', 'passw0rd',
        '111111', '123123', 'shadow', 'sunshine', 'trust',
        'iloveyou', 'batman', 'access', 'hello', 'charlie',
        'donald', 'test', 'test123', 'root', 'toor',
        'P@ssw0rd', 'P@ssword1', 'Pa$$w0rd', 'Passw0rd!',
        'Welcome1', 'Welcome123', 'Admin123!', 'Admin@123',
        'changeme', 'changeme1', 'default', 'secret',
        'guest', 'guest123', 'temp', 'temp123',
        'pass', 'pass123', 'pass1234', 'passwd',
        'qwe123', 'asd123', 'zxc123', 'wsx123', 'Admin12345',
        'Password123!', 'Welcome@123',
        'Company@123', 'Company123!', 'Company#1', 'Corporate123!',
    ];

    for (const y of years) {
        base.push(
            `${domain}${y}`, `${domain}@${y}`, `${domain}${y}!`, `${domain}#${y}`, `${domain}@${y}!`,
            `admin${y}`, `password${y}`, `P@ssw0rd${y}`,
            `${y}`, `${y}!`, `${y}#`,
            `${domain}!${y}`, `${brand}${y}`, `${brand}${y}!`, `${brand}@${y}`,
            `Welcome${y}`, `${domain.charAt(0).toUpperCase()}${domain.slice(1)}@${y}`,
        );
        for (const season of seasons) base.push(`${season}${y}`, `${season}${y}!`, `${season}@${y}`);
    }

    if (username) {
        base.push(
            username, `${username}123`, `${username}1234`, `${username}!`,
            `${username}@123`, `${username}${year}`, `${username}@${year}`,
            `${username}1`, `${username}12`, `${username}#${year}`,
        );
    }

    base.push(
        domain, `${domain}123`, `${domain}1234`, `${domain}!`,
        `${domain}@123`, `${domain}#1`, `${domain}admin`,
        `${brand}123!`, `${brand}!`, `${brand}@123`, `${brand}#${year}`,
    );

    return [...new Set(base)];
}

function mergeCredentialLists(primary: string[], secondary: string[], mode: 'passwords' | 'usernames', limit: number): string[] {
    const seen = new Set<string>();
    const out: string[] = [];
    for (const value of [...primary, ...secondary]) {
        const key = mode === 'usernames' ? value.toLowerCase() : value;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push(value);
        if (out.length >= limit) break;
    }
    return out;
}

export async function generateSmartWordlist(target: string, username: string, mode: 'passwords' | 'usernames', aiPrompt?: string): Promise<string[]> {
    const deterministic = deterministicCredentialList(target, username, mode);
    const domain = target.split('.')[0] || target;
    const year = new Date().getFullYear();

    // Always ask the provider for a targeted list; the response cache makes
    // repeated runs against the same target effectively free. The operator's
    // hint is optional — without it we still use the target and mode as context.
    const context = (aiPrompt || '').trim()
        || (mode === 'usernames'
            ? `Common and target-derived usernames for ${target}, including role accounts and email-style names.`
            : `Realistic default and target-derived passwords for ${target} and username "${username || 'unknown'}".`);

    try {
        const result = await callAI({
            purpose: `Login Intruder ${mode} wordlist`,
            json: true,
            jsonSchema: CREDENTIAL_SCHEMA,
            reasoning: 'low',
            maxTokens: 1200,
            temperature: 0.45,
            overallMs: 9000,
            messages: [
                {
                    role: 'system',
                    content: `${RECON_SYSTEM_PROMPT} One credential per array entry. Values are case-sensitive. No commentary, numbering, markdown or duplicates.`
                },
                {
                    role: 'user',
                    content: `Target: ${target}
Domain label: ${domain}
Current year: ${year}
Mode: ${mode}
Known username: ${username || 'unknown'}
Operator context: "${context}"

Generate at most 50 ${mode} candidates ordered by likelihood.
- For usernames: include role accounts, service accounts, email-style names, and target-derived names. Respect common enterprise conventions (firstname.lastname, j.doe, admin, svc_<app>).
- For passwords: include current default patterns, product/company-derived values, season+year, and realistic operator-chosen passwords. Do not use leaked-password dumps.
- Prefer candidates that are plausible for THIS target over generic lists.`
                }
            ]
        });

        if (result.success && result.content) {
            const parsed = (() => {
                try { return JSON.parse(result.content); } catch { return null; }
            })();
            const list = sanitizeCredentialList(parsed ?? result.content, { maxItems: 50, maxLength: 128 });
            if (list.length >= 5) {
                const merged = mergeCredentialLists(list, deterministic, mode, 260);
                console.log(`[Intruder] AI ${mode} list via ${result.provider}/${result.model}: ${list.length} AI + ${merged.length - list.length} deterministic entries`);
                return merged;
            }
            console.warn('[Intruder] AI list had too few usable entries, using deterministic list');
        }
    } catch (aiError) {
        console.warn('[Intruder] AI wordlist generation failed, using deterministic list:', aiError instanceof Error ? aiError.message : 'unknown');
    }

    return [...deterministic];
}

// ──────────────────────────────────────────
// RAW HTTP CLIENT
// http/https gives exact control over cookies, redirects and raw statuses.
// Every request chain gets its own cookie jar snapshot, so concurrent
// requests can never corrupt each other's session state.
// ──────────────────────────────────────────
interface RawResponse {
    status: number;
    headers: Record<string, string>;
    body: string;
    location?: string;
    setCookies: string[];
    responseTime: number;
    finalUrl: string;
}

interface RawRequestOptions {
    method?: string;
    headers?: Record<string, string>;
    body?: string;
    cookies?: string;
    timeoutMs?: number;
    followRedirects?: boolean;
    maxRedirects?: number;
    deadlineAt?: number;
}

const USER_AGENTS = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15',
    'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1',
    'Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0',
];

function randomUA(): string {
    return USER_AGENTS[Math.floor(Math.random() * USER_AGENTS.length)];
}

function spoofIP(): string {
    return `${Math.floor(Math.random() * 224) + 1}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 254) + 1}`;
}

function normalizeHeaders(raw: http.IncomingHttpHeaders): Record<string, string> {
    const out: Record<string, string> = {};
    for (const [key, value] of Object.entries(raw)) {
        if (value === undefined) continue;
        out[key.toLowerCase()] = Array.isArray(value) ? value.join(', ') : String(value);
    }
    return out;
}

function parseCookieHeader(value: string | undefined): Map<string, string> {
    const jar = new Map<string, string>();
    if (!value) return jar;
    for (const part of value.split(';')) {
        const eq = part.indexOf('=');
        if (eq <= 0) continue;
        const name = part.slice(0, eq).trim();
        if (name) jar.set(name, part.slice(eq + 1).trim());
    }
    return jar;
}

function setCookiesToJar(jar: Map<string, string>, setCookies: string[]): void {
    for (const header of setCookies) {
        const first = header.split(';')[0];
        const eq = first.indexOf('=');
        if (eq <= 0) continue;
        const name = first.slice(0, eq).trim();
        const value = first.slice(eq + 1).trim();
        if (name) jar.set(name, value);
    }
}

function jarToHeader(jar: Map<string, string>): string {
    return Array.from(jar.entries()).map(([name, value]) => `${name}=${value}`).join('; ');
}

function singleRequest(
    urlStr: string,
    method: string,
    headers: Record<string, string>,
    body: string | undefined,
    cookieHeader: string | undefined,
    timeoutMs: number,
): Promise<RawResponse | null> {
    return new Promise((resolve) => {
        const startedAt = Date.now();
        let settled = false;

        const done = (result: RawResponse | null) => {
            if (settled) return;
            settled = true;
            resolve(result);
        };

        let parsed: URL;
        try {
            parsed = new URL(urlStr);
        } catch {
            return done(null);
        }

        const isHttps = parsed.protocol === 'https:';
        const lib = isHttps ? https : http;

        const reqHeaders: Record<string, string> = {
            'User-Agent': randomUA(),
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.9',
            'Accept-Encoding': 'identity',
            'Connection': 'close',
            ...headers,
        };

        if (!Object.keys(reqHeaders).some(key => key.toLowerCase() === 'x-forwarded-for')) {
            const fakeIP = spoofIP();
            reqHeaders['X-Forwarded-For'] = fakeIP;
            reqHeaders['X-Real-IP'] = fakeIP;
        }

        if (cookieHeader) reqHeaders['Cookie'] = cookieHeader;
        if (body !== undefined && !Object.keys(reqHeaders).some(key => key.toLowerCase() === 'content-length')) {
            reqHeaders['Content-Length'] = Buffer.byteLength(body).toString();
        }

        let req: http.ClientRequest;
        try {
            req = lib.request({
                hostname: parsed.hostname,
                port: parsed.port || (isHttps ? 443 : 80),
                path: `${parsed.pathname}${parsed.search}`,
                method,
                headers: reqHeaders,
                rejectUnauthorized: false,
                servername: isHttps ? parsed.hostname : undefined,
                timeout: timeoutMs,
            } as https.RequestOptions, (res: http.IncomingMessage) => {
                const chunks: Buffer[] = [];
                let total = 0;

                res.on('data', (chunk: Buffer) => {
                    total += chunk.length;
                    if (total > MAX_BODY_BYTES) {
                        res.destroy();
                        return;
                    }
                    chunks.push(chunk);
                });

                res.on('end', () => {
                    const rawCookies = res.headers['set-cookie'] || [];
                    const setCookies = Array.isArray(rawCookies) ? rawCookies : [rawCookies];
                    const normalized = normalizeHeaders(res.headers);
                    done({
                        status: res.statusCode || 500,
                        headers: normalized,
                        body: Buffer.concat(chunks).toString('utf8'),
                        location: normalized['location'],
                        setCookies,
                        responseTime: Date.now() - startedAt,
                        finalUrl: urlStr,
                    });
                });

                res.on('error', () => done(null));
            });

            req.on('error', () => done(null));
            req.on('timeout', () => {
                req.destroy();
                done(null);
            });

            if (body !== undefined) req.write(body);
            req.end();
        } catch {
            done(null);
        }
    });
}

async function rawRequest(urlStr: string, opts: RawRequestOptions = {}): Promise<RawResponse | null> {
    let method = (opts.method || 'GET').toUpperCase();
    let body = opts.body;
    const jar = parseCookieHeader(opts.cookies);
    const maxRedirects = opts.maxRedirects ?? 5;
    const followRedirects = opts.followRedirects ?? false;
    const timeoutMs = opts.timeoutMs ?? 15000;
    const allSetCookies: string[] = [];

    let currentUrl = urlStr;
    let redirects = 0;
    let totalTime = 0;

    while (true) {
        if (opts.deadlineAt && Date.now() >= opts.deadlineAt) return null;

        const remaining = opts.deadlineAt
            ? Math.min(timeoutMs, opts.deadlineAt - Date.now())
            : timeoutMs;
        if (remaining <= 100) return null;

        const cookieHeader = jar.size > 0 ? jarToHeader(jar) : undefined;
        const result = await singleRequest(currentUrl, method, opts.headers || {}, body, cookieHeader, remaining);
        if (!result) return null;

        totalTime += result.responseTime;
        allSetCookies.push(...result.setCookies);
        setCookiesToJar(jar, result.setCookies);

        const isRedirect = [301, 302, 303, 307, 308].includes(result.status) && !!result.location;
        if (!followRedirects || !isRedirect || redirects >= maxRedirects) {
            result.setCookies = allSetCookies;
            result.responseTime = totalTime;
            result.finalUrl = currentUrl;
            return result;
        }

        redirects++;
        let nextUrl: string;
        try {
            nextUrl = new URL(result.location as string, currentUrl).href;
        } catch {
            result.setCookies = allSetCookies;
            result.responseTime = totalTime;
            result.finalUrl = currentUrl;
            return result;
        }

        // Browser semantics: 303 always switches to GET. 301/302 also switch
        // non-GET requests to GET, which is what real login flows do.
        if (result.status === 303 || ((result.status === 301 || result.status === 302) && method !== 'GET' && method !== 'HEAD')) {
            method = 'GET';
            body = undefined;
            if (opts.headers) {
                const filtered: Record<string, string> = {};
                for (const [key, value] of Object.entries(opts.headers)) {
                    if (!['content-type', 'content-length'].includes(key.toLowerCase())) filtered[key] = value;
                }
                opts.headers = filtered;
            }
        }

        currentUrl = nextUrl;
    }
}

// ──────────────────────────────────────────
// FORM DETECTION
// ──────────────────────────────────────────
interface FormInfo {
    action: string;
    method: string;
    usernameField: string;
    passwordField: string;
    csrfField?: string;
    csrfValue?: string;
    extraFields: Record<string, string>;
    isJsonEndpoint: boolean;
    pageUrl: string;
}

function parseAttributes(tag: string): Record<string, string> {
    const attrs: Record<string, string> = {};
    const re = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(tag)) !== null) {
        attrs[m[1].toLowerCase()] = m[2] ?? m[3] ?? m[4] ?? '';
    }
    return attrs;
}

function extractForms(html: string): Array<{ attrs: Record<string, string>; inner: string }> {
    const forms: Array<{ attrs: Record<string, string>; inner: string }> = [];
    const re = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
    let m: RegExpExecArray | null;
    while ((m = re.exec(html)) !== null) {
        forms.push({ attrs: parseAttributes(`<form ${m[1]}>`), inner: m[2] });
    }
    return forms;
}

const CSRF_FIELD_NAMES = [
    'csrf_token', 'csrf-token', 'csrfmiddlewaretoken', '_csrf', '_csrf_token', '_token',
    'authenticity_token', '__requestverificationtoken', 'security_token', 'xsrf_token',
    'csrf', 'token', 'nonce', 'requestverificationtoken',
];

const USERNAME_FIELD_RE = /(user|login|email|account|uname|usr|identity|credential|j_username|log)/i;
const PASSWORD_FIELD_RE = /(pass|pwd|password|senha|contrase|passwd)/i;

function findInputs(formHtml: string): Array<Record<string, string>> {
    const inputs: Array<Record<string, string>> = [];
    const re = /<input\b[^>]*>/gi;
    let m: RegExpExecArray | null;
    while ((m = re.exec(formHtml)) !== null) {
        inputs.push(parseAttributes(m[0]));
    }
    return inputs;
}

function detectLoginForm(html: string, pageUrl: string): FormInfo | null {
    const forms = extractForms(html);
    const passwordForm = forms.find(form => /type\s*=\s*["']?password/i.test(form.inner)) || null;
    const scope = passwordForm ? passwordForm.inner : html;
    const inputs = findInputs(scope);

    const passwordInput = inputs.find(input => (input.type || '').toLowerCase() === 'password')
        || inputs.find(input => PASSWORD_FIELD_RE.test(input.name || ''));
    const passwordField = passwordInput?.name || 'password';

    const usernameInput = inputs.find(input =>
        (input.type || '').toLowerCase() !== 'password' &&
        (input.type || '').toLowerCase() !== 'hidden' &&
        USERNAME_FIELD_RE.test(input.name || ''));
    const usernameField = usernameInput?.name || 'username';

    // Resolve the action against the page URL, NOT the origin. This matters on
    // nested login pages such as /portal/auth/login where a relative action
    // like "authenticate" must resolve to /portal/auth/authenticate.
    const rawAction = passwordForm?.attrs.action || '';
    let action = pageUrl;
    try {
        action = rawAction ? new URL(rawAction, pageUrl).href : pageUrl;
    } catch {
        action = pageUrl;
    }

    const method = (passwordForm?.attrs.method || 'POST').toUpperCase();

    // CSRF token: look in the chosen form first, then the whole page, then meta tags.
    let csrfField: string | undefined;
    let csrfValue: string | undefined;

    const candidateTags = [
        ...inputs.filter(input => (input.type || '').toLowerCase() === 'hidden'),
        ...findInputs(html).filter(input => (input.type || '').toLowerCase() === 'hidden'),
    ];

    for (const input of candidateTags) {
        const name = input.name || '';
        if (CSRF_FIELD_NAMES.includes(name.toLowerCase()) && input.value !== undefined) {
            csrfField = name;
            csrfValue = input.value;
            break;
        }
    }

    if (!csrfField) {
        const metaRe = /<meta[^>]+name=["']([^"']*(?:csrf|token)[^"']*)["'][^>]+content=["']([^"']*)["'][^>]*>/i;
        const metaMatch = html.match(metaRe) || html.match(/<meta[^>]+content=["']([^"']*)["'][^>]+name=["']([^"']*(?:csrf|token)[^"']*)["'][^>]*>/i);
        if (metaMatch) {
            const isNameFirst = /name=/i.test(metaMatch[0].slice(0, metaMatch[0].indexOf('content=') + 1));
            csrfField = isNameFirst ? metaMatch[1] : metaMatch[2];
            csrfValue = isNameFirst ? metaMatch[2] : metaMatch[1];
        }
    }

    // Extra hidden fields (framework state, timestamps, redirect targets, etc.).
    const extraFields: Record<string, string> = {};
    for (const input of inputs) {
        if ((input.type || '').toLowerCase() !== 'hidden') continue;
        const name = input.name || '';
        if (!name || input.value === undefined) continue;
        if (name === csrfField || name === passwordField || name === usernameField) continue;
        extraFields[name] = input.value;
    }

    const hint = `${action} ${html.slice(0, 4000)}`.toLowerCase();
    const isJsonEndpoint =
        /\/api\/|\/graphql|\.json\b/.test(hint) ||
        /application\/json/.test(hint) ||
        /fetch\(|axios\.|\.ajax\(/.test(hint);

    return { action, method, usernameField, passwordField, csrfField, csrfValue, extraFields, isJsonEndpoint, pageUrl };
}

function extractCsrfToken(html: string, field: string): string | undefined {
    const escaped = field.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const patterns = [
        new RegExp(`name=["']${escaped}["'][^>]*value=["']([^"']*)["']`, 'i'),
        new RegExp(`value=["']([^"']*)["'][^>]*name=["']${escaped}["']`, 'i'),
    ];
    for (const pattern of patterns) {
        const match = html.match(pattern);
        if (match) return match[1];
    }
    return undefined;
}

function buildRequestBody(fields: Record<string, string>, isJson: boolean): string {
    return isJson ? JSON.stringify(fields) : new URLSearchParams(fields).toString();
}

function buildRequestUrl(action: string, method: string, fields: Record<string, string>): string {
    if (method.toUpperCase() !== 'GET') return action;
    try {
        const url = new URL(action);
        for (const [key, value] of Object.entries(fields)) url.searchParams.set(key, value);
        return url.href;
    } catch {
        return action;
    }
}

// ──────────────────────────────────────────
// WAF DETECTION
// ──────────────────────────────────────────
const WAF_FINGERPRINTS = [
    { name: 'Cloudflare', body: ['cloudflare', 'cf-ray', 'checking your browser', 'attention required'], header: ['cf-ray', 'cf-mitigated'] },
    { name: 'Akamai', body: ['akamai', 'access denied', 'reference #'], header: ['x-akamai-request-id'] },
    { name: 'Imperva', body: ['incapsula', 'imperva', 'incident id'], header: ['x-iinfo'] },
    { name: 'AWS WAF', body: ['awswaf', 'request blocked'], header: ['x-amzn-waf-action'] },
    { name: 'F5 BIG-IP', body: ['the requested url was rejected', 'request rejected'], header: ['x-wa-info'] },
    { name: 'ModSecurity', body: ['mod_security', 'not acceptable', 'security violation'], header: [] },
    { name: 'Wordfence', body: ['wordfence', 'a potentially unsafe operation'], header: [] },
    { name: 'Sucuri', body: ['sucuri', 'access denied - sucuri'], header: ['x-sucuri-id'] },
    { name: 'DDoS-Guard', body: ['ddos-guard', 'please wait while'], header: [] },
    { name: 'Barracuda', body: ['barracuda', 'web application firewall'], header: [] },
];

const WAF_STRONG_BODY = /(attention required|checking your browser|access denied|request blocked|request rejected|not acceptable|security violation|potentially unsafe operation|incident id|ddos-guard|please wait while|web application firewall)/i;

function detectWaf(
    body: string,
    headers: Record<string, string>,
    status: number,
): { isWaf: boolean; name: string } {
    const lowerBody = body.toLowerCase();
    const blockingStatus = [401, 403, 406, 429, 502, 503, 520, 521, 522, 523, 524].includes(status);
    const strongBody = WAF_STRONG_BODY.test(body);

    for (const waf of WAF_FINGERPRINTS) {
        const bodyMatch = waf.body.some(pattern => lowerBody.includes(pattern));
        // Header-only matches are only trustworthy on blocking responses. CDNs
        // add cf-ray / x-amzn-requestid to every successful response, and a 200
        // login page can legitimately mention "Cloudflare".
        const headerMatch = blockingStatus && waf.header.some(header => headers[header] !== undefined);
        if (headerMatch) return { isWaf: true, name: waf.name };
        if (bodyMatch && (blockingStatus || strongBody)) return { isWaf: true, name: waf.name };
    }

    if (blockingStatus &&
        (lowerBody.includes('request blocked') ||
            lowerBody.includes('access denied') ||
            lowerBody.includes('security violation') ||
            lowerBody.includes('captcha'))) {
        return { isWaf: true, name: 'Generic WAF' };
    }

    return { isWaf: false, name: '' };
}

// ──────────────────────────────────────────
// BODY FINGERPRINTING
// ──────────────────────────────────────────
function structuralHash(html: string): string {
    const tags = html.match(/<\/?[a-zA-Z][a-zA-Z0-9]*[^>]*>/g) || [];
    const skeleton = tags.map(t => {
        const match = t.match(/^<\/?([a-zA-Z][a-zA-Z0-9]*)/);
        return match ? (t.startsWith('</') ? `</${match[1]}>` : `<${match[1]}>`) : '';
    }).join('');
    return createHash('md5').update(skeleton).digest('hex').substring(0, 16);
}

function extractTitle(html: string): string {
    const match = html.match(/<title[^>]*>([^<]+)<\/title>/i);
    return match ? match[1].trim() : '';
}

function stableBodyHash(html: string): string {
    let cleaned = html;
    cleaned = cleaned.replace(/value=["'][a-zA-Z0-9+/=]{24,64}["']/g, 'value="STRIPPED"');
    cleaned = cleaned.replace(/nonce=["'][^"']*["']/g, 'nonce="STRIPPED"');
    cleaned = cleaned.replace(/\b\d{10,13}\b/g, 'TS');
    cleaned = cleaned.replace(/\s+/g, ' ');
    return createHash('md5').update(cleaned).digest('hex').substring(0, 16);
}

function ngramSimilarity(a: string, b: string, n: number = 3): number {
    if (!a || !b) return 0;
    const sA = a.substring(0, 5000).toLowerCase().replace(/\s+/g, ' ');
    const sB = b.substring(0, 5000).toLowerCase().replace(/\s+/g, ' ');

    const gramsA = new Set<string>();
    const gramsB = new Set<string>();
    for (let i = 0; i <= sA.length - n; i++) gramsA.add(sA.substring(i, i + n));
    for (let i = 0; i <= sB.length - n; i++) gramsB.add(sB.substring(i, i + n));
    if (gramsA.size === 0 || gramsB.size === 0) return 0;

    let intersection = 0;
    for (const gram of gramsA) if (gramsB.has(gram)) intersection++;
    return Math.round((intersection / (gramsA.size + gramsB.size - intersection)) * 100);
}

function visibleText(html: string): string {
    return html
        .replace(/<script\b[\s\S]*?<\/script>/gi, ' ')
        .replace(/<style\b[\s\S]*?<\/style>/gi, ' ')
        .replace(/<!--[\s\S]*?-->/g, ' ')
        .replace(/<[^>]+>/g, ' ')
        .replace(/&nbsp;/gi, ' ')
        .replace(/\s+/g, ' ')
        .trim();
}

function detectAuthElements(html: string): { hasLogout: boolean; hasDashboard: boolean; hasErrorDiv: boolean; hasLoginForm: boolean } {
    const lower = html.toLowerCase();
    return {
        hasLogout: /logout|sign.?out|log.?out|退出/.test(lower),
        hasDashboard: /dashboard|control.?panel|admin.?panel|my.?account|profile|welcome|inbox|settings/.test(lower),
        hasErrorDiv: /class=["'][^"']*(?:error|alert|warning|invalid)[^"']*["']/i.test(lower),
        hasLoginForm: /type=["']password["']/i.test(lower),
    };
}

// ──────────────────────────────────────────
// FINDING CLASSIFICATION
// ──────────────────────────────────────────
const MFA_PATTERNS = [
    'verification code', 'two-factor', 'two factor', '2fa', 'authenticator', 'one-time',
    'one time code', 'otp code', 'enter otp', 'one-time password', 'verify your identity',
    'security code', 'enter the code', 'multi-factor', 'multifactor', 'mfa required',
    'confirm your identity',
];

const PASSWORD_CHANGE_PATTERNS = [
    'change your password', 'must change your password', 'password expired',
    'update your password', 'reset your password', 'password has expired',
    'set a new password', 'create a new password', 'password change required',
];

const LOCKED_PATTERNS = [
    'account locked', 'account has been locked', 'account is locked', 'too many attempts',
    'too many failed', 'temporarily locked', 'locked out', 'try again later',
    'account temporarily disabled', 'exceeded the maximum',
];

const USER_NOT_FOUND_PATTERNS = [
    'user not found', 'username not found', 'no account', 'account not found',
    'invalid username', 'unknown user', 'user does not exist', 'incorrect username',
    'unrecognized user', 'user does not exist', 'no user with',
];

const WRONG_PASSWORD_PATTERNS = [
    'incorrect password', 'invalid password', 'wrong password', 'password is incorrect',
    'password incorrect', 'password does not match', 'bad password',
];

const AUTH_REDIRECT_RE = /(login|signin|sign-in|signout|logout|auth|oauth|sso|error|denied|forbidden|not[-_ ]?found|404|register|signup|mfa|2fa|verify|verification|challenge|consent)/i;

interface Classification {
    findingType: FindingType;
    authState: AuthState;
    scoreDelta: number;
    signals: string[];
    strongSuccess: boolean;
    redirectUrl?: string;
}

function classifyResponse(
    status: number,
    body: string,
    location: string | undefined,
    baseline: BaselineProfile,
): Classification {
    const text = `${visibleText(body)} ${body}`.toLowerCase();
    const signals: string[] = [];
    let scoreDelta = 0;
    let findingType: FindingType = 'none';
    let strongSuccess = false;
    let clientRedirect: string | undefined;

    // Some login endpoints return 200 and redirect with JavaScript or a meta
    // refresh instead of an HTTP 3xx. Treat those as redirects too.
    const jsRedirect = body.match(/(?:window\.)?location(?:\.href|\.replace\(|\s*=)\s*["']?([^"'\s)]+)["']?/i)
        || body.match(/<meta[^>]+http-equiv=["']refresh["'][^>]+content=["'][^"']*url=([^"'\s>]+)["']/i);
    if (jsRedirect) clientRedirect = jsRedirect[1];

    const baselineHasMfa = MFA_PATTERNS.some(p => baseline.bodyLower.includes(p));
    const baselineHasLocked = LOCKED_PATTERNS.some(p => baseline.bodyLower.includes(p));
    const baselineHasUserNotFound = USER_NOT_FOUND_PATTERNS.some(p => baseline.bodyLower.includes(p));

    // ── MFA gate ──
    const mfaHit = MFA_PATTERNS.find(pattern => text.includes(pattern));
    if (mfaHit && !baselineHasMfa) {
        signals.push(`MFA challenge detected: "${mfaHit}"`);
        scoreDelta += 45;
        findingType = 'mfa-required';
    }

    // Redirects to an MFA/verification route are just as telling as page text.
    if (findingType === 'none' && location &&
        /(mfa|2fa|two-factor|otp|verify|verification|challenge)/i.test(location) &&
        location !== baseline.redirectUrl) {
        signals.push(`Redirected to MFA/verification route: ${location}`);
        scoreDelta += 40;
        findingType = 'mfa-required';
    }

    // ── Forced password change ──
    const pwChangeHit = PASSWORD_CHANGE_PATTERNS.find(pattern => text.includes(pattern));
    if (pwChangeHit && !baseline.bodyLower.includes(pwChangeHit)) {
        signals.push(`Password change required: "${pwChangeHit}"`);
        scoreDelta += 45;
        if (findingType === 'none') findingType = 'password-change-required';
    }

    if (findingType === 'none' && location &&
        /(change-password|change_password|password-reset|reset-password|update-password|password\/change)/i.test(location) &&
        location !== baseline.redirectUrl) {
        signals.push(`Redirected to password-change route: ${location}`);
        scoreDelta += 40;
        findingType = 'password-change-required';
    }

    // ── Lockout ──
    const lockedHit = LOCKED_PATTERNS.find(pattern => text.includes(pattern));
    if (lockedHit && !baselineHasLocked) {
        signals.push(`Account lockout signal: "${lockedHit}"`);
        if (findingType === 'none') findingType = 'account-locked';
    }

    // ── Username enumeration ──
    const userNotFoundHit = USER_NOT_FOUND_PATTERNS.find(pattern => text.includes(pattern));
    const wrongPasswordHit = WRONG_PASSWORD_PATTERNS.find(pattern => text.includes(pattern));
    if (userNotFoundHit && !baselineHasUserNotFound) {
        signals.push(`Distinct "user not found" response: "${userNotFoundHit}" (valid usernames likely produce a different error)`);
        scoreDelta += 30;
        if (findingType === 'none') findingType = 'username-enumeration';
    } else if (wrongPasswordHit && baselineHasUserNotFound) {
        signals.push(`Password-specific error appeared: "${wrongPasswordHit}" (username exists — enumeration confirmed)`);
        scoreDelta += 30;
        if (findingType === 'none') findingType = 'username-enumeration';
    }

    // ── Successful authentication ──
    const elements = detectAuthElements(body);
    const baselineElements = baseline.authElements;

    if (status >= 300 && status < 400 && location) {
        const locationLower = location.toLowerCase();
        const redirectedToAuth = AUTH_REDIRECT_RE.test(locationLower);
        const sameAsBaselineRedirect = baseline.redirectUrl && location === baseline.redirectUrl;

        if (!redirectedToAuth && !sameAsBaselineRedirect) {
            signals.push(`Redirected away from auth flow: ${location}`);
            scoreDelta += 35;
            if (findingType === 'none') findingType = 'login-success';
            strongSuccess = true;
        } else if (sameAsBaselineRedirect) {
            signals.push(`Redirect matches the failed-login baseline: ${location}`);
            scoreDelta -= 15;
        } else {
            signals.push(`Redirected back to an auth page: ${location}`);
            scoreDelta -= 10;
        }
    }

    if (elements.hasLogout && !baselineElements.hasLogout) {
        signals.push('Logout control appeared');
        scoreDelta += 30;
        if (findingType === 'none') findingType = 'login-success';
        strongSuccess = true;
    }

    if (elements.hasDashboard && !baselineElements.hasDashboard) {
        signals.push('Authenticated-area content appeared');
        scoreDelta += 20;
        if (findingType === 'none') findingType = 'login-success';
    }

    // Client-side redirect (200 + JS/meta refresh).
    if (findingType === 'none' && clientRedirect) {
        const fixed = clientRedirect.replace(/\\\//g, '/');
        if (/(mfa|2fa|two-factor|otp|verify|verification|challenge)/i.test(fixed)) {
            signals.push(`Client-side redirect to MFA/verification: ${fixed}`);
            scoreDelta += 35;
            findingType = 'mfa-required';
        } else if (/(change-password|password-reset|reset-password|update-password)/i.test(fixed)) {
            signals.push(`Client-side redirect to password change: ${fixed}`);
            scoreDelta += 35;
            findingType = 'password-change-required';
        } else if (!AUTH_REDIRECT_RE.test(fixed) && fixed !== baseline.redirectUrl) {
            signals.push(`Client-side redirect away from auth flow: ${fixed}`);
            scoreDelta += 30;
            findingType = 'login-success';
            strongSuccess = true;
        }
    }

    if (status >= 200 && status < 300 && baselineElements.hasLoginForm && !elements.hasLoginForm && body.length > 200) {
        signals.push('Login form disappeared from the response');
        scoreDelta += 20;
        if (findingType === 'none') findingType = 'login-success';
    }

    if (baseline.statusCode >= 400 && status >= 200 && status < 300) {
        signals.push(`Status improved: ${baseline.statusCode} → ${status}`);
        scoreDelta += 15;
    }

    let authState: AuthState = 'unknown';
    if (findingType === 'login-success' && strongSuccess) authState = 'authenticated';
    else if (findingType === 'login-success') authState = 'authenticated';
    else if (findingType === 'mfa-required') authState = 'mfa';
    else if (findingType === 'password-change-required') authState = 'password-change';
    else if (findingType === 'account-locked') authState = 'locked';
    else if (status >= 200 && status < 300) authState = 'invalid';
    else if (status >= 300 && status < 400) authState = 'invalid';

    return { findingType, authState, scoreDelta, signals, strongSuccess, redirectUrl: clientRedirect };
}

// ──────────────────────────────────────────
// MATCH ENGINE
// ──────────────────────────────────────────
interface BaselineProfile {
    statusCode: number;
    contentLengths: number[];
    medianLength: number;
    stdDevLength: number;
    bodyHashes: string[];
    structuralHashes: string[];
    title: string;
    authElements: ReturnType<typeof detectAuthElements>;
    bodies: string[];
    bodyLower: string;
    redirectUrl?: string;
}

function computeMedian(nums: number[]): number {
    const sorted = [...nums].sort((a, b) => a - b);
    const mid = Math.floor(sorted.length / 2);
    return sorted.length % 2 !== 0 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

function computeStdDev(nums: number[]): number {
    if (nums.length < 2) return 0;
    const mean = nums.reduce((a, b) => a + b, 0) / nums.length;
    const variance = nums.reduce((sum, val) => sum + Math.pow(val - mean, 2), 0) / nums.length;
    return Math.sqrt(variance);
}

interface MatchComputation {
    confidence: number;
    level: 'HIGH' | 'MEDIUM' | 'LOW' | 'NONE';
    signals: string[];
    isRateLimited: boolean;
    isWafBlocked: boolean;
    wafName: string;
    grepExtracts: Record<string, string>;
    findingType: FindingType;
    authState: AuthState;
    retryAfter?: number;
    redirectUrl?: string;
}

function computeConfidence(
    res: {
        status: number;
        body: string;
        responseTime: number;
        location?: string;
        headers: Record<string, string>;
    },
    baseline: BaselineProfile,
    successIndicators: string[],
    failureIndicators: string[],
    avgBaselineTime: number,
    responseTimeThreshold: number,
    customMatchRe: RegExp | null,
    customNegativeRe: RegExp | null,
    grepPatterns: Record<string, string>,
): MatchComputation {
    const lower = res.body.toLowerCase();
    const signals: string[] = [];
    let score = 0;

    // ── WAF / RATE LIMIT ──
    const waf = detectWaf(res.body, res.headers, res.status);
    const isRateLimited = res.status === 429;
    const isWafBlocked = waf.isWaf && [403, 406, 503].includes(res.status) && res.status !== baseline.statusCode;

    const retryAfterRaw = res.headers['retry-after'];
    const retryAfter = retryAfterRaw ? parseInt(retryAfterRaw, 10) : undefined;

    if (isRateLimited) {
        return {
            confidence: 0,
            level: 'NONE',
            signals: [`Rate-limited (HTTP 429${Number.isFinite(retryAfter) ? `, retry after ${retryAfter}s` : ''})`],
            isRateLimited: true,
            isWafBlocked: false,
            wafName: '',
            grepExtracts: {},
            findingType: 'none',
            authState: 'unknown',
            retryAfter: Number.isFinite(retryAfter) ? retryAfter : undefined,
        };
    }

    if (isWafBlocked) {
        return {
            confidence: 0,
            level: 'NONE',
            signals: [`WAF blocked by ${waf.name} (HTTP ${res.status})`],
            isRateLimited: false,
            isWafBlocked: true,
            wafName: waf.name,
            grepExtracts: {},
            findingType: 'none',
            authState: 'unknown',
        };
    }

    // ── FINDING CLASSIFICATION (MFA, lockout, enumeration, success) ──
    const finding = classifyResponse(res.status, res.body, res.location, baseline);
    score += finding.scoreDelta;
    signals.push(...finding.signals);

    // ── EXPLICIT FAILURE INDICATORS ──
    for (const indicator of failureIndicators) {
        const needle = indicator.toLowerCase().trim();
        if (!needle || needle === 'error') continue; // "error" alone is too broad
        if (lower.includes(needle)) {
            signals.push(`Failure indicator: "${indicator}"`);
            score -= 25;
        }
    }

    // ── STATUS DIVERGENCE ──
    if (res.status !== baseline.statusCode && !(res.status >= 300 && res.status < 400)) {
        signals.push(`Status diverged: ${baseline.statusCode} → ${res.status}`);
        score += res.status >= 200 && res.status < 300 ? 15 : 5;
    }

    // ── LENGTH DEVIATION ──
    const lenDiff = Math.abs(res.body.length - baseline.medianLength);
    const threshold = Math.max(baseline.stdDevLength * 2, baseline.medianLength * 0.03);
    if (lenDiff > threshold && threshold > 0) {
        const sigma = baseline.stdDevLength > 0 ? (lenDiff / baseline.stdDevLength).toFixed(1) : 'inf';
        signals.push(`Length deviation: ${res.body.length} vs median ${baseline.medianLength} (${sigma}σ)`);
        score += Math.min(15, Math.round((lenDiff / Math.max(baseline.medianLength, 1)) * 100));
    }

    // ── STRUCTURE / CONTENT ──
    const resStructHash = structuralHash(res.body);
    const structuralMatch = baseline.structuralHashes.includes(resStructHash);
    if (!structuralMatch) {
        signals.push(`HTML structure changed (${resStructHash})`);
        score += 15;
    }

    const resBodyHash = stableBodyHash(res.body);
    if (!baseline.bodyHashes.includes(resBodyHash) && structuralMatch) {
        signals.push(`Content changed (${resBodyHash})`);
        score += 8;
    }

    // ── SUCCESS KEYWORDS ──
    for (const indicator of successIndicators) {
        const needle = indicator.toLowerCase().trim();
        if (needle && lower.includes(needle)) {
            signals.push(`Success indicator: "${indicator}"`);
            score += 12;
            break;
        }
    }

    // ── AUTH ELEMENTS ──
    const resElements = detectAuthElements(res.body);
    if (resElements.hasLogout && !baseline.authElements.hasLogout) score += 10;
    if (resElements.hasDashboard && !baseline.authElements.hasDashboard) score += 8;
    if (!resElements.hasLoginForm && baseline.authElements.hasLoginForm) score += 8;
    if (resElements.hasErrorDiv && baseline.authElements.hasErrorDiv) score -= 5;

    // ── TITLE ──
    const resTitle = extractTitle(res.body);
    if (resTitle && baseline.title && resTitle !== baseline.title) {
        signals.push(`Title changed: "${baseline.title}" → "${resTitle}"`);
        score += 5;
    }

    // ── RESPONSE TIME ──
    if (responseTimeThreshold > 0 && res.responseTime > responseTimeThreshold) {
        signals.push(`Response time anomaly: ${res.responseTime}ms (threshold ${responseTimeThreshold}ms)`);
        score += 5;
    } else if (avgBaselineTime > 0 && res.responseTime > avgBaselineTime * 3) {
        signals.push(`3x slower than baseline: ${res.responseTime}ms vs ${Math.round(avgBaselineTime)}ms`);
        score += 3;
    }

    // ── SIMILARITY ──
    if (baseline.bodies.length > 0) {
        const maxSimilarity = Math.max(...baseline.bodies.map(b => ngramSimilarity(res.body, b)));
        if (maxSimilarity > 95) {
            signals.push(`Response nearly identical to baseline (${maxSimilarity}%)`);
            score -= 15;
        } else if (maxSimilarity < 50 && res.body.length > 100) {
            signals.push(`Substantially different from baseline (${maxSimilarity}%)`);
            score += 5;
        }
    }

    // ── CUSTOM REGEX ──
    if (customMatchRe && customMatchRe.test(res.body)) {
        signals.push('Custom match regex matched');
        score += 20;
    }
    if (customNegativeRe && customNegativeRe.test(res.body)) {
        signals.push('Negative regex matched — suppressed');
        score -= 40;
    }

    // ── GREP-EXTRACT ──
    const grepExtracts: Record<string, string> = {};
    for (const [name, pattern] of Object.entries(grepPatterns || {})) {
        try {
            const re = new RegExp(pattern, 'i');
            const match = res.body.match(re);
            if (match) grepExtracts[name] = match[1] || match[0];
        } catch { /* skip invalid regex */ }
    }

    // A confirmed structural finding should never be buried by generic noise.
    if (finding.findingType !== 'none' && score < 50) score = 50;

    const finalScore = Math.max(0, Math.min(100, score));
    const level: MatchComputation['level'] = finalScore >= 80 ? 'HIGH'
        : finalScore >= 50 ? 'MEDIUM'
            : finalScore >= 20 ? 'LOW' : 'NONE';

    return {
        confidence: finalScore,
        level,
        signals,
        isRateLimited: false,
        isWafBlocked: false,
        wafName: '',
        grepExtracts,
        findingType: finding.findingType,
        authState: finding.authState,
        retryAfter: Number.isFinite(retryAfter) ? retryAfter : undefined,
        redirectUrl: finding.redirectUrl,
    };
}

// ──────────────────────────────────────────
// ATTACK MODE GENERATORS
// ──────────────────────────────────────────
type AttackMode = 'sniper' | 'pitchfork' | 'cluster-bomb' | 'credential-stuffing' | 'spray';

interface AttackPayload {
    username: string;
    password: string;
    rawPayload: string;
    rawPayload2?: string;
}

function generateAttackPayloads(
    mode: AttackMode,
    payloadMode: 'passwords' | 'usernames',
    wordlist: string[],
    wordlist2: string[],
    staticUsername: string,
    staticPassword: string,
    comboList: string[],
): AttackPayload[] {
    const payloads: AttackPayload[] = [];

    switch (mode) {
        case 'sniper':
            for (const payload of wordlist) {
                payloads.push({
                    username: payloadMode === 'usernames' ? payload : staticUsername,
                    password: payloadMode === 'passwords' ? payload : staticPassword,
                    rawPayload: payload,
                });
            }
            break;

        case 'pitchfork': {
            const len = Math.min(wordlist.length, wordlist2.length);
            for (let i = 0; i < len; i++) {
                payloads.push({
                    username: wordlist[i],
                    password: wordlist2[i],
                    rawPayload: wordlist[i],
                    rawPayload2: wordlist2[i],
                });
            }
            break;
        }

        case 'cluster-bomb':
            for (const user of wordlist) {
                for (const pass of wordlist2) {
                    payloads.push({
                        username: user,
                        password: pass,
                        rawPayload: user,
                        rawPayload2: pass,
                    });
                }
            }
            break;

        case 'credential-stuffing':
            for (const combo of comboList) {
                const sepIdx = combo.indexOf(':');
                if (sepIdx > 0) {
                    payloads.push({
                        username: combo.substring(0, sepIdx),
                        password: combo.substring(sepIdx + 1),
                        rawPayload: combo,
                    });
                }
            }
            break;

        case 'spray': {
            // Password spraying: one password against every username before
            // moving to the next password. This spreads the lockout budget
            // across accounts instead of burning one account with hundreds of
            // guesses. The password list is deliberately small.
            const users = wordlist.length > 0 ? wordlist : [staticUsername || 'admin'];
            const passwords = (wordlist2.length > 0 ? wordlist2 : [staticPassword || 'password']).slice(0, 8);
            for (const pass of passwords) {
                for (const user of users) {
                    payloads.push({
                        username: user,
                        password: pass,
                        rawPayload: user,
                        rawPayload2: pass,
                    });
                }
            }
            break;
        }
    }

    // Deduplicate identical credential pairs while preserving order. A combo
    // list copied from a breach dump often repeats the same pair hundreds of
    // times; replaying duplicates only burns lockout budget.
    const seen = new Set<string>();
    return payloads.filter(payload => {
        const key = `${payload.username}\u0000${payload.password}`;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
    });
}

// ──────────────────────────────────────────
// CURL BUILDER
// ──────────────────────────────────────────
function shellQuote(value: string): string {
    return `'${value.replace(/'/g, `'\\''`)}'`;
}

function buildCurl(url: string, method: string, headers: Record<string, string>, body?: string): string {
    const parts = ['curl -i -sS', '-X', method, shellQuote(url)];
    for (const [key, value] of Object.entries(headers)) {
        if (!value) continue;
        parts.push('-H', shellQuote(`${key}: ${value}`));
    }
    if (body !== undefined) parts.push('--data-raw', shellQuote(body));
    return parts.join(' ');
}

// ──────────────────────────────────────────
// MAIN HANDLER
// ──────────────────────────────────────────
export const handler = async (req: Request): Promise<Response> => {
    if (req.method === 'OPTIONS') {
        return new Response(null, { headers: corsHeaders });
    }

    let body: any;
    try {
        body = await req.json();
    } catch {
        return new Response(
            JSON.stringify({ error: 'Invalid JSON body' }),
            { status: 400, headers: { ...corsHeaders, 'Content-Type': 'application/json' } },
        );
    }

    const {
        targetUrl,
        username = '',
        password = 'password',
        usernameField,
        passwordField,
        method,
        payloads,
        payloads2 = [],
        payloadMode = 'passwords',
        comboList = [],
        attackMode = 'sniper' as AttackMode,
        csrfField,
        csrfValue,
        extraFields = {},
        autoDetect = true,
        aiPrompt = '',
        successIndicators = ['dashboard', 'welcome', 'logout', 'my account', 'profile', 'signed in', 'logged in'],
        failureIndicators = ['invalid', 'incorrect', 'wrong', 'failed', 'denied', 'try again', 'bad credentials', 'unauthorized', 'authentication failed'],
        payloadRules = ['none'] as PayloadRule[],
        payloadPrefix = '',
        payloadSuffix = '',
        delayMs = 150,
        concurrency = 4,
        adaptiveThrottle = true,
        refreshCsrf = false,
        matchRegex = '',
        negativeMatchRegex = '',
        responseTimeThreshold = 0,
        grepPatterns = {} as Record<string, string>,
        customHeaders = {} as Record<string, string>,
        contentType = 'auto',
        maxRequests = 2000,
        deadlineMs = 180000,
        baselineRequests = 1,
        stopOnSuccess = true,
        followAuthRedirects = true,
    } = body || {};

    if (!targetUrl) {
        return new Response(
            JSON.stringify({ error: 'targetUrl is required' }),
            { status: 400, headers: { ...corsHeaders, 'Content-Type': 'application/json' } },
        );
    }

    if (!['sniper', 'pitchfork', 'cluster-bomb', 'credential-stuffing', 'spray'].includes(attackMode)) {
        return new Response(
            JSON.stringify({ error: 'attackMode must be sniper, pitchfork, cluster-bomb, credential-stuffing, or spray' }),
            { status: 400, headers: { ...corsHeaders, 'Content-Type': 'application/json' } },
        );
    }

    let target: URL;
    try {
        const urlStr = String(targetUrl).match(/^https?:\/\//i) ? String(targetUrl) : `https://${targetUrl}`;
        target = new URL(urlStr);
    } catch {
        return new Response(
            JSON.stringify({ error: `Invalid target URL: "${targetUrl}". Provide a URL like https://example.com/login` }),
            { status: 400, headers: { ...corsHeaders, 'Content-Type': 'application/json' } },
        );
    }

    const resolvedTargetUrl = target.href;
    const encoder = new TextEncoder();

    const stream = new ReadableStream({
        async start(controller) {
            const send = (event: string, data: any) => {
                try {
                    controller.enqueue(encoder.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`));
                } catch { /* client disconnected */ }
            };

            try {
                console.log(`[Intruder] Starting attack on ${resolvedTargetUrl} | user: ${username} | mode: ${payloadMode} | attackMode: ${attackMode}`);
                send('progress', { phase: 'detect', message: 'Fetching login page...', tested: 0, total: 0 });

                const perRequestTimeout = Math.max(3000, Math.min(15000, Number(body?.timeoutMs) || 15000));
                const overallDeadline = Date.now() + Math.max(15000, Math.min(Number(deadlineMs) || 180000, 260000));
                const maxAttackRequests = Math.max(1, Math.min(Number(maxRequests) || 2000, 5000));

                // ── STEP 1: Fetch login page + form detection ──
                let formInfo: FormInfo | null = null;
                let loginPageUrl = resolvedTargetUrl;
                let baseCookies = '';

                if (autoDetect) {
                    try {
                        const pageResp = await rawRequest(resolvedTargetUrl, {
                            followRedirects: true,
                            maxRedirects: 5,
                            timeoutMs: perRequestTimeout,
                            deadlineAt: overallDeadline,
                        });
                        if (pageResp) {
                            loginPageUrl = pageResp.finalUrl;
                            const jar = new Map<string, string>();
                            setCookiesToJar(jar, pageResp.setCookies);
                            baseCookies = jarToHeader(jar);
                            formInfo = detectLoginForm(pageResp.body, pageResp.finalUrl);
                            console.log(`[Intruder] Form: action=${formInfo?.action} user=${formInfo?.usernameField} pass=${formInfo?.passwordField} csrf=${formInfo?.csrfField} json=${formInfo?.isJsonEndpoint}`);
                        }
                    } catch (e) {
                        console.log(`[Intruder] Form detection failed: ${e instanceof Error ? e.message : e}`);
                    }
                }

                const actualUserField = usernameField || formInfo?.usernameField || 'username';
                const actualPassField = passwordField || formInfo?.passwordField || 'password';
                const actualMethod = (method || formInfo?.method || 'POST').toUpperCase();
                const actualAction = formInfo?.action || resolvedTargetUrl;
                const actualCsrfField = csrfField || formInfo?.csrfField;
                const initialCsrfValue = csrfValue || formInfo?.csrfValue;
                const actualExtraFields: Record<string, string> = { ...formInfo?.extraFields, ...extraFields };

                const isJsonEndpoint = contentType === 'json' ||
                    (contentType === 'auto' && !!formInfo?.isJsonEndpoint);

                // ── STEP 2: Generate wordlist(s) ──
                let wordlist: string[] = payloads && Array.isArray(payloads) && payloads.length > 0
                    ? payloads.map((value: unknown) => String(value))
                    : await generateSmartWordlist(
                        target.hostname,
                        username,
                        attackMode === 'spray' ? 'usernames' : payloadMode,
                        aiPrompt,
                    );

                let wordlist2Items: string[] = payloads2 && Array.isArray(payloads2) && payloads2.length > 0
                    ? payloads2.map((value: unknown) => String(value))
                    : [];

                let comboListItems: string[] = comboList && Array.isArray(comboList) && comboList.length > 0
                    ? comboList.map((value: unknown) => String(value))
                    : [];

                if (['pitchfork', 'cluster-bomb'].includes(attackMode) && wordlist2Items.length === 0) {
                    wordlist2Items = await generateSmartWordlist(
                        target.hostname,
                        username,
                        payloadMode === 'passwords' ? 'usernames' : 'passwords',
                        aiPrompt,
                    );
                }

                if (attackMode === 'spray') {
                    // In spray mode list 1 is always the username set and list 2
                    // is a deliberately small password set. Ignore the generic
                    // payloadMode toggle so a user who left it on "passwords"
                    // does not accidentally spray passwords as usernames.
                    if (wordlist.length === 0) {
                        wordlist = await generateSmartWordlist(target.hostname, username, 'usernames', aiPrompt);
                    }
                    if (wordlist2Items.length === 0) {
                        wordlist2Items = await generateSmartWordlist(target.hostname, username, 'passwords', aiPrompt);
                    }
                }

                let attackPayloads = generateAttackPayloads(
                    attackMode as AttackMode,
                    payloadMode,
                    wordlist,
                    wordlist2Items,
                    username || 'admin',
                    password || 'password',
                    comboListItems,
                );

                const truncate = (list: AttackPayload[], limit: number): { list: AttackPayload[]; truncated: boolean } => {
                    if (list.length <= limit) return { list, truncated: false };
                    return { list: list.slice(0, limit), truncated: true };
                };
                const limited = truncate(attackPayloads, maxAttackRequests);
                attackPayloads = limited.list;
                const truncated = limited.truncated;

                if (attackPayloads.length === 0) {
                    send('error', { error: 'No attack payloads generated. Provide a wordlist or an AI prompt.' });
                    controller.close();
                    return;
                }

                send('progress', {
                    phase: 'baseline',
                    message: `Testing ${attackPayloads.length} payloads against ${actualAction}...`,
                    tested: 0,
                    total: attackPayloads.length,
                    formDetected: !!formInfo,
                    formInfo: formInfo ? {
                        action: formInfo.action,
                        method: formInfo.method,
                        usernameField: actualUserField,
                        passwordField: actualPassField,
                        hasCsrf: !!actualCsrfField,
                        isJsonEndpoint,
                    } : null,
                    wordlistSize: attackPayloads.length,
                    truncated,
                });

                // ── STEP 3: Build a per-request prepared login attempt ──
                const prepareAttempt = async (): Promise<{ cookies: string; csrf: string | undefined }> => {
                    if (!refreshCsrf || !actualCsrfField) {
                        return { cookies: baseCookies, csrf: initialCsrfValue };
                    }

                    const fresh = await rawRequest(loginPageUrl, {
                        followRedirects: true,
                        maxRedirects: 3,
                        cookies: baseCookies,
                        timeoutMs: perRequestTimeout,
                        deadlineAt: overallDeadline,
                    });
                    if (!fresh) return { cookies: baseCookies, csrf: initialCsrfValue };

                    const jar = parseCookieHeader(baseCookies);
                    setCookiesToJar(jar, fresh.setCookies);
                    const token = extractCsrfToken(fresh.body, actualCsrfField) ?? initialCsrfValue;
                    return { cookies: jarToHeader(jar), csrf: token };
                };

                const buildFields = (user: string, pass: string, csrf: string | undefined): Record<string, string> => {
                    const fields: Record<string, string> = {
                        [actualUserField]: user,
                        [actualPassField]: pass,
                        ...actualExtraFields,
                    };
                    if (actualCsrfField && csrf) fields[actualCsrfField] = csrf;
                    return fields;
                };

                const sendAttempt = async (
                    user: string,
                    pass: string,
                ): Promise<{ response: RawResponse | null; fields: Record<string, string>; headers: Record<string, string>; requestUrl: string; body?: string }> => {
                    const prepared = await prepareAttempt();
                    const fields = buildFields(user, pass, prepared.csrf);
                    const requestUrl = buildRequestUrl(actualAction, actualMethod, fields);
                    const payloadBody = actualMethod === 'GET' ? undefined : buildRequestBody(fields, isJsonEndpoint);

                    const headers: Record<string, string> = { ...customHeaders };
                    const hasContentType = Object.keys(headers).some(key => key.toLowerCase() === 'content-type');
                    if (actualMethod !== 'GET' && !hasContentType) {
                        headers['Content-Type'] = isJsonEndpoint ? 'application/json' : 'application/x-www-form-urlencoded';
                    }

                    const response = await rawRequest(requestUrl, {
                        method: actualMethod,
                        headers,
                        body: payloadBody,
                        cookies: prepared.cookies,
                        followRedirects: false,
                        timeoutMs: perRequestTimeout,
                        deadlineAt: overallDeadline,
                    });

                    return { response, fields, headers, requestUrl, body: payloadBody };
                };

                // ── STEP 4: Baseline (sequential; cookie state stays consistent) ──
                // One failed login is usually enough and avoids burning through a
                // small lockout budget before the real attack starts.
                const baselineCount = Math.max(1, Math.min(Number(baselineRequests) || 1, 3));
                const baselineResponses: RawResponse[] = [];
                const baselineTimes: number[] = [];

                for (let i = 0; i < baselineCount; i++) {
                    if (Date.now() >= overallDeadline) break;

                    const marker = `authunt_invalid_${Date.now()}_${i}_${Math.random().toString(36).slice(2, 8)}`;
                    const baselineUser = (payloadMode === 'usernames' || attackMode === 'spray') ? marker : (username || 'admin');
                    const baselinePass = (payloadMode === 'passwords' || attackMode === 'spray') ? marker : 'invalidpassword_baseline';

                    const attempt = await sendAttempt(baselineUser, baselinePass);
                    if (attempt.response) {
                        baselineResponses.push(attempt.response);
                        baselineTimes.push(attempt.response.responseTime);

                        const jar = parseCookieHeader(baseCookies);
                        setCookiesToJar(jar, attempt.response.setCookies);
                        baseCookies = jarToHeader(jar);
                    }

                    if (i < baselineCount - 1) {
                        await new Promise(resolve => setTimeout(resolve, 120));
                    }
                }

                if (baselineResponses.length === 0) {
                    send('error', { error: 'All baseline requests failed — target may be unreachable' });
                    controller.close();
                    return;
                }

                const primaryBaseline = baselineResponses[0];
                const baselineProfile: BaselineProfile = {
                    statusCode: primaryBaseline.status,
                    contentLengths: baselineResponses.map(r => r.body.length),
                    medianLength: computeMedian(baselineResponses.map(r => r.body.length)),
                    stdDevLength: computeStdDev(baselineResponses.map(r => r.body.length)),
                    bodyHashes: baselineResponses.map(r => stableBodyHash(r.body)),
                    structuralHashes: [...new Set(baselineResponses.map(r => structuralHash(r.body)))],
                    title: extractTitle(primaryBaseline.body),
                    authElements: detectAuthElements(primaryBaseline.body),
                    bodies: baselineResponses.map(r => r.body.substring(0, 5000)),
                    bodyLower: baselineResponses.map(r => r.body.toLowerCase()).join(' '),
                    redirectUrl: primaryBaseline.location,
                };

                const avgBaselineTime = baselineTimes.reduce((a, b) => a + b, 0) / Math.max(baselineTimes.length, 1);

                send('progress', {
                    phase: 'baseline_done',
                    message: `Baseline: HTTP ${baselineProfile.statusCode} | ${baselineProfile.medianLength}B | title "${baselineProfile.title || 'N/A'}"`,
                    tested: 0,
                    total: attackPayloads.length,
                    baseline: {
                        status: baselineProfile.statusCode,
                        contentLength: baselineProfile.medianLength,
                        contentLengthStdDev: Math.round(baselineProfile.stdDevLength),
                        bodyHash: baselineProfile.bodyHashes[0],
                        title: baselineProfile.title,
                    },
                });

                // ── STEP 5: Attack ──
                const results: IntruderResult[] = [];
                const findingCounts: Record<FindingType, number> = {
                    'login-success': 0,
                    'mfa-required': 0,
                    'password-change-required': 0,
                    'account-locked': 0,
                    'username-enumeration': 0,
                    'none': 0,
                };

                const successIndicatorsList = Array.isArray(successIndicators) ? successIndicators : [];
                const failureIndicatorsList = Array.isArray(failureIndicators) ? failureIndicators : [];

                let batchSize = Math.max(1, Math.min(Number(concurrency) || 4, 15));
                let actualDelay = Math.max(0, Math.min(Number(delayMs) || 0, 5000));
                let adaptiveThrottleActivated = false;
                let timedOut = false;
                let stopReason = '';
                let lockoutDetected = false;
                let lockoutHits = 0;
                let timingEnumerationSuspected = false;

                let customMatchRe: RegExp | null = null;
                let customNegativeRe: RegExp | null = null;
                try { if (matchRegex) customMatchRe = new RegExp(matchRegex, 'i'); } catch { /* skip */ }
                try { if (negativeMatchRegex) customNegativeRe = new RegExp(negativeMatchRegex, 'i'); } catch { /* skip */ }

                const scanStartedAt = Date.now();

                for (let i = 0; i < attackPayloads.length; i += batchSize) {
                    if (Date.now() >= overallDeadline) {
                        timedOut = true;
                        stopReason = 'deadline';
                        break;
                    }

                    const batch = attackPayloads.slice(i, i + batchSize);

                    const batchResults = await Promise.all(batch.map(async (attackPayload): Promise<IntruderResult> => {
                        const processedPassword = applyPayloadRules(attackPayload.password, payloadRules, payloadPrefix, payloadSuffix);
                        const processedUsername = attackPayload.username;

                        let attempt: Awaited<ReturnType<typeof sendAttempt>>;
                        try {
                            attempt = await sendAttempt(processedUsername, processedPassword);
                        } catch (e) {
                            return {
                                payload: attackPayload.rawPayload,
                                payload2: attackPayload.rawPayload2,
                                processedPayload: processedPassword,
                                statusCode: 0,
                                contentLength: 0,
                                responseTime: 0,
                                match: false,
                                confidence: 0,
                                confidenceLevel: 'NONE',
                                findingType: 'none',
                                authState: 'unknown',
                                matchReason: `Request error: ${e instanceof Error ? e.message : 'unknown'}`,
                                matchSignals: [],
                                responseSnippet: '',
                                isRateLimited: false,
                                isWafBlocked: false,
                                requestUrl: actualAction,
                                requestMethod: actualMethod,
                                username: processedUsername,
                                password: processedPassword,
                            };
                        }

                        const resp = attempt.response;
                        const requestHeaders: Record<string, string> = { ...attempt.headers };
                        if (!refreshCsrf && baseCookies) requestHeaders.Cookie = baseCookies;

                        if (!resp) {
                            return {
                                payload: attackPayload.rawPayload,
                                payload2: attackPayload.rawPayload2,
                                processedPayload: processedPassword,
                                statusCode: 0,
                                contentLength: 0,
                                responseTime: 0,
                                match: false,
                                confidence: 0,
                                confidenceLevel: 'NONE',
                                findingType: 'none',
                                authState: 'unknown',
                                matchReason: 'Request failed (timeout or network error)',
                                matchSignals: [],
                                responseSnippet: '',
                                isRateLimited: false,
                                isWafBlocked: false,
                                requestUrl: attempt.requestUrl,
                                requestMethod: actualMethod,
                                requestHeaders,
                                curlCommand: buildCurl(attempt.requestUrl, actualMethod, requestHeaders, attempt.body),
                                username: processedUsername,
                                password: processedPassword,
                            };
                        }

                        // Follow auth-like redirects only to read the resulting page
                        // body. The original status/redirect is preserved in the result.
                        let effectiveBody = resp.body;
                        let effectiveHeaders = resp.headers;
                        let totalTime = resp.responseTime;

                        if (followAuthRedirects && resp.status >= 300 && resp.status < 400 && resp.location) {
                            try {
                                const jar = parseCookieHeader(baseCookies);
                                setCookiesToJar(jar, resp.setCookies);
                                const followed = await rawRequest(new URL(resp.location, attempt.requestUrl).href, {
                                    method: 'GET',
                                    cookies: jarToHeader(jar),
                                    followRedirects: true,
                                    maxRedirects: 3,
                                    timeoutMs: perRequestTimeout,
                                    deadlineAt: overallDeadline,
                                });
                                if (followed) {
                                    effectiveBody = followed.body;
                                    effectiveHeaders = followed.headers;
                                    totalTime += followed.responseTime;
                                    setCookiesToJar(jar, followed.setCookies);
                                    requestHeaders.Cookie = jarToHeader(jar);
                                }
                            } catch { /* keep the redirect response */ }
                        }

                        const matchResult = computeConfidence(
                            {
                                status: resp.status,
                                body: effectiveBody,
                                responseTime: totalTime,
                                location: resp.location,
                                headers: effectiveHeaders,
                            },
                            baselineProfile,
                            successIndicatorsList,
                            failureIndicatorsList,
                            avgBaselineTime,
                            Number(responseTimeThreshold) || 0,
                            customMatchRe,
                            customNegativeRe,
                            grepPatterns,
                        );

                        // A lockout blocks further meaningful attempts; report it as
                        // a finding but do not count it as a successful login.
                        const isMatch = matchResult.confidence >= 50 && matchResult.findingType !== 'account-locked';

                        return {
                            payload: attackPayload.rawPayload,
                            payload2: attackPayload.rawPayload2,
                            processedPayload: processedPassword,
                            statusCode: resp.status,
                            contentLength: effectiveBody.length,
                            responseTime: totalTime,
                            redirectUrl: resp.location || matchResult.redirectUrl,
                            match: isMatch,
                            confidence: matchResult.confidence,
                            confidenceLevel: matchResult.level,
                            findingType: matchResult.findingType,
                            authState: matchResult.authState,
                            matchReason: matchResult.signals.join(' | ') || 'Same as baseline (no divergence)',
                            matchSignals: matchResult.signals,
                            responseSnippet: effectiveBody.substring(0, 300).replace(/\s+/g, ' ').trim(),
                            responseTitle: extractTitle(effectiveBody) || undefined,
                            isRateLimited: matchResult.isRateLimited,
                            isWafBlocked: matchResult.isWafBlocked,
                            wafName: matchResult.wafName || undefined,
                            grepExtracts: Object.keys(matchResult.grepExtracts).length > 0 ? matchResult.grepExtracts : undefined,
                            setCookies: resp.setCookies.length > 0 ? resp.setCookies : undefined,
                            requestUrl: attempt.requestUrl,
                            requestMethod: actualMethod,
                            requestHeaders,
                            curlCommand: buildCurl(attempt.requestUrl, actualMethod, requestHeaders, attempt.body),
                            retryAfter: matchResult.retryAfter,
                            username: processedUsername,
                            password: processedPassword,
                        };
                    }));

                    for (const result of batchResults) {
                        results.push(result);
                        findingCounts[result.findingType] = (findingCounts[result.findingType] || 0) + 1;
                        send('result', result);
                    }

                    // A lockout is a hard stop: continuing would only deepen the
                    // lockout and burn the remaining budget on meaningless 423/403
                    // responses. The lockout itself is still reported.
                    const lockedInBatch = batchResults.filter(r => r.findingType === 'account-locked').length;
                    if (lockedInBatch > 0) {
                        lockoutHits += lockedInBatch;
                        lockoutDetected = true;
                    }

                    // Adaptive throttling on rate-limit / WAF blocks.
                    if (adaptiveThrottle) {
                        const blockedInBatch = batchResults.filter(r => r.isRateLimited || r.isWafBlocked).length;
                        if (blockedInBatch > 0) {
                            adaptiveThrottleActivated = true;
                            batchSize = 1;
                            actualDelay = Math.min(Math.max(actualDelay * 2, 500), 5000);
                        }
                    }

                    const matchCount = results.filter(r => r.match).length;
                    const highCount = results.filter(r => r.confidenceLevel === 'HIGH').length;
                    send('progress', {
                        phase: 'scanning',
                        message: `Tested ${results.length}/${attackPayloads.length} · ${matchCount} match(es)`,
                        tested: results.length,
                        total: attackPayloads.length,
                        matchCount,
                        highConfidenceCount: highCount,
                        rateLimitedCount: results.filter(r => r.isRateLimited).length,
                        wafBlockedCount: results.filter(r => r.isWafBlocked).length,
                    });

                    // Stop early on a decisive finding (also avoids locking accounts).
                    if (stopOnSuccess) {
                        const decisive = batchResults.find(r =>
                            r.findingType === 'login-success' ||
                            r.findingType === 'mfa-required' ||
                            r.findingType === 'password-change-required' ||
                            r.findingType === 'account-locked');
                        if (decisive) {
                            stopReason = decisive.findingType;
                            break;
                        }
                    }

                    if (lockoutDetected) {
                        stopReason = 'lockout';
                        break;
                    }

                    if (i + batchSize < attackPayloads.length) {
                        // Honour Retry-After when the server sends one; otherwise
                        // use the configured delay. Hard-capped so a hostile
                        // header cannot stall the whole run.
                        const retryWait = Math.max(0, ...batchResults.map(r => (Number(r.retryAfter) || 0) * 1000));
                        const waitMs = Math.min(Math.max(actualDelay, retryWait), 5000);
                        if (waitMs > 0) {
                            const jitter = waitMs * 0.3 * (Math.random() * 2 - 1);
                            await new Promise(resolve => setTimeout(resolve, Math.max(0, waitMs + jitter)));
                        }
                    }
                }

                // ── STEP 5b: Confirmation replay ──
                // A decisive verdict is only "confirmed" when a second,
                // independent request reproduces it. This filters flaky or
                // one-shot positives (rotating A/B buckets, transitional WAF
                // pages, captcha interstitials) without guessing.
                const decisiveTypes: FindingType[] = ['login-success', 'mfa-required', 'password-change-required'];
                const confirmTargets = results
                    .filter(r => decisiveTypes.includes(r.findingType) && r.confidence >= 50 && typeof r.username === 'string' && typeof r.password === 'string')
                    .slice(0, 5);

                if (confirmTargets.length > 0) {
                    if (lockoutDetected) {
                        for (const target of confirmTargets) {
                            target.confirmed = undefined;
                            target.confirmation = 'Replay skipped: an account lockout was detected, so a second attempt could deepen it.';
                        }
                        send('progress', {
                            phase: 'confirmed',
                            message: 'Confirmation replay skipped because an account lockout was detected.',
                            tested: results.length,
                            total: attackPayloads.length,
                        });
                    } else {
                    send('progress', {
                        phase: 'confirming',
                        message: `Replaying ${confirmTargets.length} candidate hit(s) to confirm reproducibility...`,
                        tested: results.length,
                        total: attackPayloads.length,
                    });

                    for (const target of confirmTargets) {
                        if (Date.now() >= overallDeadline - 1500) {
                            target.confirmed = false;
                            target.confirmation = 'Replay skipped: time budget exhausted.';
                            continue;
                        }

                        let replayVerdict: MatchComputation | null = null;
                        let replayError = '';
                        try {
                            const replay = await sendAttempt(target.username!, target.password!);
                            if (!replay.response) {
                                replayError = 'Replay request failed (network or timeout).';
                            } else {
                                replayVerdict = computeConfidence(
                                    {
                                        status: replay.response.status,
                                        body: replay.response.body,
                                        responseTime: replay.response.responseTime,
                                        location: replay.response.location,
                                        headers: replay.response.headers,
                                    },
                                    baselineProfile,
                                    successIndicatorsList,
                                    failureIndicatorsList,
                                    avgBaselineTime,
                                    Number(responseTimeThreshold) || 0,
                                    customMatchRe,
                                    customNegativeRe,
                                    grepPatterns,
                                );
                            }
                        } catch {
                            replayError = 'Replay request threw an error.';
                        }

                        if (replayVerdict && decisiveTypes.includes(replayVerdict.findingType) && replayVerdict.confidence >= 50) {
                            target.confirmed = true;
                            target.confirmation = `Replay reproduced ${replayVerdict.findingType} (confidence ${replayVerdict.confidence}%).`;
                            for (const signal of replayVerdict.signals) {
                                if (!target.matchSignals.includes(signal)) target.matchSignals.push(`Replay: ${signal}`);
                            }
                        } else if (replayVerdict) {
                            // The first response looked decisive but the replay did
                            // not reproduce it: suppress it instead of shipping a
                            // false positive.
                            target.confirmed = false;
                            target.confirmation = `Replay did not reproduce the signal (got ${replayVerdict.findingType}, confidence ${replayVerdict.confidence}%).`;
                            target.match = false;
                            target.confidence = Math.min(target.confidence, 49);
                            target.confidenceLevel = 'LOW';
                            target.matchSignals.push('Suppressed: the decisive response was not reproducible on a second request.');
                        } else {
                            // A transport failure is not evidence of a false
                            // positive; keep the hit but mark it unconfirmed.
                            target.confirmed = false;
                            target.confirmation = replayError;
                            target.matchSignals.push(`Unconfirmed: ${replayError}`);
                        }
                    }

                    const confirmedNow = confirmTargets.filter(t => t.confirmed).length;
                    send('progress', {
                        phase: 'confirmed',
                        message: `${confirmedNow}/${confirmTargets.length} candidate hit(s) reproduced on replay.`,
                        tested: results.length,
                        total: attackPayloads.length,
                    });
                    }
                }

                // ── STEP 5c: Conservative timing enumeration ──
                // Only for username-focused runs. We use median absolute
                // deviation so a generally slow site does not create outliers,
                // and require at least two outliers with near-identical bodies.
                if (payloadMode === 'usernames' && !lockoutDetected) {
                    const measurable = results.filter(r =>
                        r.responseTime > 0 &&
                        !r.isRateLimited &&
                        !r.isWafBlocked &&
                        r.findingType === 'none' &&
                        !r.match);
                    if (measurable.length >= 4) {
                        const times = measurable.map(r => r.responseTime);
                        const median = computeMedian(times);
                        const mad = computeMedian(times.map(t => Math.abs(t - median)));
                        const cutoff = median + Math.max(600, mad * 4);
                        const lengthTolerance = Math.max(baselineProfile.stdDevLength * 3, baselineProfile.medianLength * 0.15);
                        const outliers = measurable.filter(r => r.responseTime >= cutoff &&
                            r.contentLength > 0 &&
                            Math.abs(r.contentLength - baselineProfile.medianLength) <= lengthTolerance);
                        const maxAllowed = Math.max(2, Math.ceil(measurable.length * 0.34));
                        if (outliers.length >= 2 && outliers.length <= maxAllowed) {
                            timingEnumerationSuspected = true;
                            findingCounts['none'] = Math.max(0, (findingCounts['none'] || 0) - outliers.length);
                            for (const result of outliers) {
                                result.timingAnomaly = true;
                                result.findingType = 'username-enumeration';
                                result.confidence = Math.max(result.confidence, 50);
                                result.confidenceLevel = result.confidence >= 80 ? 'HIGH' : 'MEDIUM';
                                result.match = true;
                                result.matchSignals = [
                                    ...result.matchSignals,
                                    `Timing outlier: ${result.responseTime}ms vs median ${Math.round(median)}ms across ${measurable.length} attempts (MAD ${Math.round(mad)}ms).`,
                                    'Body and status matched the failure baseline, so this is a timing-side-channel signal and should be manually verified.',
                                ];
                                findingCounts['username-enumeration'] = (findingCounts['username-enumeration'] || 0) + 1;
                            }
                        }
                    }
                }

                // ── STEP 6: Compile stats ──
                const highConfidence = results.filter(r => r.confidenceLevel === 'HIGH');
                const mediumConfidence = results.filter(r => r.confidenceLevel === 'MEDIUM');
                const lowConfidence = results.filter(r => r.confidenceLevel === 'LOW');
                const matches = results.filter(r => r.match);
                const responseTimes = results.filter(r => r.responseTime > 0).map(r => r.responseTime);
                const avgResponseTime = responseTimes.length > 0
                    ? responseTimes.reduce((a, b) => a + b, 0) / responseTimes.length
                    : 0;

                const confidenceOrder: Record<IntruderResult['confidenceLevel'], number> = {
                    HIGH: 0, MEDIUM: 1, LOW: 2, NONE: 3,
                };
                results.sort((a, b) => {
                    if (a.match !== b.match) return a.match ? -1 : 1;
                    if (confidenceOrder[a.confidenceLevel] !== confidenceOrder[b.confidenceLevel]) {
                        return confidenceOrder[a.confidenceLevel] - confidenceOrder[b.confidenceLevel];
                    }
                    return b.confidence - a.confidence;
                });

                const stats: IntruderStats = {
                    totalTested: results.length,
                    totalPlanned: attackPayloads.length,
                    truncated,
                    matchCount: matches.length,
                    highConfidenceCount: highConfidence.length,
                    mediumConfidenceCount: mediumConfidence.length,
                    lowConfidenceCount: lowConfidence.length,
                    rateLimitedCount: results.filter(r => r.isRateLimited).length,
                    wafBlockedCount: results.filter(r => r.isWafBlocked).length,
                    findingCounts,
                    baseline: {
                        status: baselineProfile.statusCode,
                        contentLength: baselineProfile.medianLength,
                        contentLengthStdDev: Math.round(baselineProfile.stdDevLength),
                        bodyHash: baselineProfile.bodyHashes[0],
                        title: baselineProfile.title,
                    },
                    formDetected: !!formInfo,
                    formInfo: formInfo ? {
                        action: formInfo.action,
                        method: formInfo.method,
                        usernameField: actualUserField,
                        passwordField: actualPassField,
                        hasCsrf: !!actualCsrfField,
                        isJsonEndpoint,
                    } : null,
                    wordlistSize: attackPayloads.length,
                    attackMode,
                    avgResponseTime: Math.round(avgResponseTime),
                    adaptiveThrottleActivated,
                    elapsedMs: Date.now() - scanStartedAt,
                    timedOut,
                    confirmedMatchCount: results.filter(r => r.confirmed).length,
                    lockoutDetected,
                    timingEnumerationSuspected,
                };

                console.log(`[Intruder] Complete: ${results.length} tested | matches ${matches.length} | confirmed ${results.filter(r => r.confirmed).length} | lockout hits ${lockoutHits} | HIGH ${highConfidence.length} | stop: ${stopReason || 'done'}`);

                send('complete', { results, stats, stopReason: stopReason || undefined });
            } catch (error) {
                console.error('[Intruder] Error:', error);
                send('error', { error: error instanceof Error ? error.message : 'Intruder attack failed' });
            } finally {
                try { controller.close(); } catch { /* already closed */ }
            }
        },
    });

    return new Response(stream, {
        headers: {
            ...corsHeaders,
            'Content-Type': 'text/event-stream',
            'Cache-Control': 'no-cache',
            'Connection': 'keep-alive',
        },
    });
};
