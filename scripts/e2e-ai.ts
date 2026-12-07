import http from 'node:http';
import { AddressInfo } from 'node:net';

// Offline harness for the AI layer. No real provider is contacted: three local
// mock servers stand in for Gemini, Groq and a failing provider. This verifies
// the accuracy contract (JSON mode, grounding, fallbacks, caching) without
// spending API quota or depending on the network.

let passed = 0;
let failed = 0;

function check(name: string, condition: boolean, detail?: unknown) {
    if (condition) {
        passed += 1;
        console.log(`  PASS  ${name}`);
    } else {
        failed += 1;
        console.log(`  FAIL  ${name}${detail === undefined ? '' : ` :: ${JSON.stringify(detail).slice(0, 300)}`}`);
    }
}

type Mock = {
    server: http.Server;
    url: string;
    hits: () => number;
    lastBody: () => any;
};

async function mockServer(name: string, mode: 'gemini' | 'groq' | 'fail'): Promise<Mock> {
    let hits = 0;
    let lastBody: any = null;

    const server = http.createServer((req, res) => {
        let body = '';
        req.on('data', chunk => { body += chunk; });
        req.on('end', () => {
            hits += 1;
            try { lastBody = body ? JSON.parse(body) : null; } catch { lastBody = body; }

            if (mode === 'fail') {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ error: { message: 'mock upstream failure' } }));
                return;
            }

            const full = mode === 'gemini'
                ? `${(lastBody?.systemInstruction?.parts || []).map((p: any) => p.text).join('\n')}\n${(lastBody?.contents || []).map((c: any) => (c.parts || []).map((p: any) => p.text).join('')).join('\n')}`
                : `${(lastBody?.messages || []).map((m: any) => `${m.role}: ${m.content}`).join('\n')}`;

            const content = contentFor(full);

            res.writeHead(200, { 'Content-Type': 'application/json' });
            if (mode === 'gemini') {
                res.end(JSON.stringify({
                    candidates: [{ content: { parts: [{ text: content }] }, finishReason: 'STOP' }],
                    usageMetadata: { promptTokenCount: 10, candidatesTokenCount: 10, totalTokenCount: 20 },
                }));
            } else {
                res.end(JSON.stringify({
                    choices: [{ message: { content }, finish_reason: 'stop' }],
                    usage: { prompt_tokens: 10, completion_tokens: 10, total_tokens: 20 },
                }));
            }
        });
    });

    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    return { server, url: `http://127.0.0.1:${port}`, hits: () => hits, lastBody: () => lastBody };
}

function contentFor(prompt: string): string {
    // Triage prompt: return one real assessment (with ungrounded references)
    // and one invented id. The validator must drop the invented one and strip
    // the fake URL/CVE.
    if (/machine-verified findings/i.test(prompt) || /COUNTS:/.test(prompt)) {
        const ids = [...prompt.matchAll(/"id":\s*"([^"]+)"/g)].map(match => match[1]);
        const first = ids[0] || 'missing';
        return JSON.stringify({
            overview: 'One confirmed issue and one warning require review.',
            priority: 'Fix the confirmed JWT issue first.',
            nextSteps: ['Reproduce the issue', 'Capture evidence', 'Apply the fix'],
            assessments: [
                {
                    id: first,
                    impact: 'If accepted, an attacker could authenticate as another user. See http://evil.example/proof and CVE-2024-9999.',
                    verification: ['Replay the modified token against a protected endpoint.'],
                    remediation: ['Pin the accepted algorithm and verify the signature.'],
                    confidence: 'high',
                    severity: 'critical',
                },
                {
                    id: 'invented-finding',
                    impact: 'This finding does not exist.',
                    verification: ['nope'],
                    remediation: ['nope'],
                    confidence: 'high',
                },
            ],
        });
    }

    // Scan analysis prompt: deliberately over-claims and invents a URL/path.
    if (/DEEP ANALYSIS REQUIREMENTS|SENIOR OFFENSIVE SECURITY ANALYST/i.test(prompt)) {
        return JSON.stringify({
            riskLevel: 'CRITICAL',
            confidenceScore: 99,
            attackSurfaceScore: 99,
            mostLikelyAdminUrl: 'https://evil.example/admin',
            cmsDetected: 'WordPress',
            vulnerabilityChains: ['invented chain'],
            zeroDay: ['invented zero day'],
            pathInsights: [
                { path: '/admin', whyItMatters: 'Admin content is reachable.', verify: ['Open it from a clean session.'] },
                { path: '/invented', whyItMatters: 'Should be dropped.', verify: ['nope'] },
            ],
            securityRecommendations: ['Review access controls'],
            technicalExplanation: 'Grounded explanation.',
            summary: 'Grounded summary.',
            validatedPaths: 1,
            falsePositivesFiltered: 2,
        });
    }

    if (/bounded credential candidates/i.test(prompt)) {
        return JSON.stringify({ values: ['admin', 'admin', 'Spring2026!', 'note: generated list'] });
    }

    if (/CATEGORIES TO COVER|discovery paths/i.test(prompt)) {
        return JSON.stringify({
            highProbability: ['/admin', 'https://evil.example/x', '/../../etc/passwd'],
            mediumProbability: ['/api/v1'],
            lowProbability: ['/backup.zip'],
            reasoning: 'mock',
        });
    }

    return JSON.stringify({ ok: true });
}

async function main() {
    const gemini = await mockServer('gemini', 'gemini');
    const groq = await mockServer('groq', 'groq');
    const failing = await mockServer('fail', 'fail');

    process.env.GEMINI_API_KEY = 'test-gemini-key-1234567890';
    process.env.GEMINI_BASE_URL = gemini.url;
    process.env.GEMINI_MODEL = 'gemini-test';
    process.env.GROQ_API_KEY = 'test-groq-key-1234567890';
    process.env.GROQ_BASE_URL = groq.url;
    process.env.GROQ_MODEL = 'groq-test';
    delete process.env.NVIDIA_API_KEY;
    delete process.env.NVIDIA_NIM_API_KEY;
    delete process.env.NVIDIA_BASE_URL;
    delete process.env.NVIDIA_MODEL;

    // Dynamic imports run after env is set.
    const provider: any = await import('../server/src/ai-provider');
    const sanitize: any = await import('../server/src/lib/ai-sanitize');
    const triage: any = await import('../server/src/lib/ai-triage');
    const advancedAi: any = await import('../server/src/functions/advanced-ai');
    const aiHealth: any = await import('../server/src/functions/ai-health');
    const analyzeResults: any = await import('../server/src/functions/analyze-results');

    const { callAI, parseAIJson, resetAIState } = provider;
    const { sanitizePathCandidate, sanitizeCredentialList } = sanitize;
    const { runAiTriage } = triage;

    console.log('\nJSON parsing');
    const repaired = parseAIJson('```json\n{"a":1,"b":"x",}\n```');
    check('parses fenced JSON with a trailing comma', repaired?.a === 1 && repaired?.b === 'x', repaired);
    check('parses prose-wrapped JSON', parseAIJson('Here you go: {"ok":true} thanks')?.ok === true);
    check('returns null for truncated JSON', parseAIJson('{"a":1') === null);

    console.log('\nPath and credential sanitizers');
    check('accepts a normal path', sanitizePathCandidate('/wp-admin') === '/wp-admin');
    check('rejects absolute URLs', sanitizePathCandidate('https://evil.example/x') === null);
    check('rejects traversal', sanitizePathCandidate('/../../etc/passwd') === null);
    check('rejects whitespace', sanitizePathCandidate('/a b') === null);
    check('strips query strings', sanitizePathCandidate('/api?x=1') === '/api');
    check('strips list numbering', sanitizePathCandidate('1. /admin') === '/admin');
    const creds = sanitizeCredentialList('1. admin\n2. Spring2026!\n- admin\nnote: generated list');
    check('credential list removes numbering/dupes/noise', JSON.stringify(creds) === JSON.stringify(['admin', 'Spring2026!']), creds);
    const jsonCreds = sanitizeCredentialList({ values: ['a', 'a', 'b'] });
    check('credential JSON object is de-duplicated', JSON.stringify(jsonCreds) === JSON.stringify(['a', 'b']), jsonCreds);

    console.log('\nProvider: JSON mode, thinking budget and cache');
    resetAIState();
    const prompt = `cache probe ${Date.now()}`;
    const first = await callAI({
        purpose: 'e2e-json',
        json: true,
        maxTokens: 64,
        temperature: 0,
        messages: [{ role: 'user', content: prompt }],
    });
    check('callAI returns JSON-mode success', first.success === true && first.jsonValid === true, first);
    check('callAI uses the configured provider', first.provider === 'Google Gemini', first.provider);
    check('Gemini request asks for JSON mime type', gemini.lastBody()?.generationConfig?.responseMimeType === 'application/json', gemini.lastBody()?.generationConfig);
    check('Gemini thinking is disabled for structured output', gemini.lastBody()?.generationConfig?.thinkingConfig?.thinkingBudget === 0, gemini.lastBody()?.generationConfig);
    const hitsBeforeCache = gemini.hits();
    const second = await callAI({
        purpose: 'e2e-json',
        json: true,
        maxTokens: 64,
        temperature: 0,
        messages: [{ role: 'user', content: prompt }],
    });
    check('identical prompt is served from cache', second.cached === true, second);
    check('cache does not hit the provider again', gemini.hits() === hitsBeforeCache, { before: hitsBeforeCache, after: gemini.hits() });

    console.log('\nProvider: cascade and circuit breaker');
    resetAIState();
    process.env.GEMINI_BASE_URL = failing.url;
    const fallback = await callAI({
        purpose: 'e2e-fallback',
        json: true,
        maxTokens: 64,
        temperature: 0,
        messages: [{ role: 'user', content: `fallback probe ${Date.now()}` }],
    });
    check('falls back to Groq when Gemini fails', fallback.success === true && fallback.provider === 'Groq', fallback);
    check('counts both provider attempts', fallback.attempts === 2, fallback.attempts);
    process.env.GEMINI_BASE_URL = gemini.url;
    const skipped = await callAI({
        purpose: 'e2e-breaker',
        json: true,
        maxTokens: 64,
        temperature: 0,
        messages: [{ role: 'user', content: `breaker probe ${Date.now()}` }],
    });
    check('breaker skips the cooling provider', skipped.success === true && skipped.provider === 'Groq' && skipped.attempts === 1, skipped);

    console.log('\nGrounded triage');
    resetAIState();
    const triageResult = await runAiTriage({
        moduleId: 'jwt',
        moduleName: 'JWT Analyzer',
        targetUrl: 'https://example.test',
        findings: [
            { id: 'a', severity: 'critical', message: 'JWT accepts an altered signature', raw: '[CRITICAL] alg confusion accepted' },
            { id: 'b', severity: 'warn', message: 'Cookie missing SameSite', raw: '[WARN] Set-Cookie lacks SameSite' },
            { id: 'c', severity: 'success', message: 'Session rotates on login', raw: '[SUCCESS] new session id' },
        ],
    });
    check('triage is AI-assisted', triageResult.aiAssisted === true, triageResult);
    check('triage keeps every finding', triageResult.assessments.length === 3, triageResult.assessments);
    check('triage drops the invented finding id', !triageResult.assessments.some((a: any) => a.id === 'invented-finding'), triageResult.assessments);
    const assessedA = triageResult.assessments.find((a: any) => a.id === 'a');
    check('triage strips invented URLs', String(assessedA?.impact).includes('[unverified link removed]'), assessedA);
    check('triage strips invented CVEs', String(assessedA?.impact).includes('[unverified CVE reference removed]'), assessedA);
    check('triage does not expose a model-controlled severity', assessedA && !('severity' in assessedA), assessedA);
    const assessedB = triageResult.assessments.find((a: any) => a.id === 'b');
    check('warn findings are forced to low confidence', assessedB?.confidence === 'low', assessedB);
    const assessedC = triageResult.assessments.find((a: any) => a.id === 'c');
    check('observations get deterministic wording', /Verified observation only/.test(assessedC?.impact || ''), assessedC);
    check('scope reports the true counts', triageResult.scope.includes('1 confirmed') && triageResult.scope.includes('1 need review'), triageResult.scope);

    console.log('\nTriage when every provider fails');
    resetAIState();
    process.env.GEMINI_BASE_URL = failing.url;
    process.env.GROQ_BASE_URL = failing.url;
    const failedTriage = await runAiTriage({
        moduleId: 'csrf',
        moduleName: 'CSRF Token Tracker',
        targetUrl: 'https://example.test',
        findings: [
            { id: 'x', severity: 'high', message: 'State change accepted without a token', raw: '[HIGH] no token' },
        ],
    });
    check('triage degrades instead of failing', failedTriage.degraded === true && failedTriage.aiAssisted === false, failedTriage);
    check('triage still returns deterministic guidance', failedTriage.assessments.length === 1 && failedTriage.assessments[0].verification.length > 0, failedTriage.assessments);

    console.log('\nAI health endpoint');
    resetAIState();
    process.env.GEMINI_BASE_URL = gemini.url;
    process.env.GROQ_BASE_URL = groq.url;
    const healthRes = await aiHealth.handler(new Request('http://local/ai-health', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ probe: true }),
    }));
    const healthData = await healthRes.json();
    const geminiProbe = healthData.probes?.find((p: any) => p.id === 'gemini');
    const groqProbe = healthData.probes?.find((p: any) => p.id === 'groq');
    const nvidiaProbe = healthData.probes?.find((p: any) => p.id === 'nvidia');
    check('health probe reaches Gemini', geminiProbe?.ok === true, geminiProbe);
    check('health probe reaches Groq', groqProbe?.ok === true, groqProbe);
    check('health probe reports an unconfigured NVIDIA key', nvidiaProbe?.configured === false, nvidiaProbe);

    console.log('\nAdvanced triage endpoint');
    resetAIState();
    const advancedRes = await advancedAi.handler(new Request('http://local/advanced-ai', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            featureId: 'jwt',
            targetUrl: 'https://example.test/app',
            findings: [
                { id: 'z1', severity: 'high', message: 'JWT signature accepted after modification', raw: '[HIGH] modified token accepted' },
                { id: 'z2', severity: 'warn', message: 'Cookie missing Secure', raw: '[WARN] Set-Cookie lacks Secure' },
            ],
        }),
    }));
    const advancedData = await advancedRes.json();
    check('advanced-ai returns 200 JSON', advancedRes.status === 200 && Array.isArray(advancedData.assessments), advancedData);
    check('advanced-ai keeps only supplied ids', advancedData.assessments.every((a: any) => ['z1', 'z2'].includes(a.id)), advancedData.assessments);
    check('advanced-ai reports AI assistance', advancedData.aiAssisted === true, advancedData);

    const unknownRes = await advancedAi.handler(new Request('http://local/advanced-ai', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ featureId: 'not-a-module', targetUrl: 'https://example.test', findings: [] }),
    }));
    check('advanced-ai rejects an unknown module', unknownRes.status === 400, unknownRes.status);

    console.log('\nScan analysis guardrails');
    resetAIState();
    const analyzeRes = await analyzeResults.handler(new Request('http://local/analyze-results', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            domain: 'example.test',
            results: [{
                path: '/admin',
                url: 'https://example.test/admin',
                isValidAdmin: true,
                confidenceScore: 85,
                finalClassification: 'VERIFIED_ADMIN',
                statusCode: 200,
                contentLength: 1234,
                title: 'Admin',
            }],
            sensitiveFiles: [],
            techFingerprint: { technologies: ['WordPress'], detectedStack: [], confidence: 80 },
            scanStats: { scanned: 10, filtered: 2 },
        }),
    }));
    const analyzeData = await analyzeRes.json();
    check('analysis rejects an invented admin URL', analyzeData.mostLikelyAdminUrl === 'https://example.test/admin', analyzeData.mostLikelyAdminUrl);
    check('analysis caps CRITICAL without critical evidence', analyzeData.riskLevel === 'HIGH', analyzeData.riskLevel);
    check('analysis caps confidence', analyzeData.confidenceScore <= 90, analyzeData.confidenceScore);
    check('analysis caps attack surface', analyzeData.attackSurfaceScore <= 85, analyzeData.attackSurfaceScore);
    check('analysis keeps only validated path insights', analyzeData.pathInsights?.length === 1 && analyzeData.pathInsights[0].path === '/admin', analyzeData.pathInsights);
    check('analysis reports AI provenance', analyzeData.ai?.assisted === true && analyzeData.ai?.provider === 'Google Gemini', analyzeData.ai);

    await Promise.all([gemini, groq, failing].map(mock => new Promise<void>(resolve => mock.server.close(() => resolve()))));

    console.log(`\n${passed} passed, ${failed} failed`);
    if (failed > 0) process.exitCode = 1;
}

main().catch(error => {
    console.error(error);
    process.exit(1);
});
