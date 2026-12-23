// test-403-intruder.mjs
// Smoke-test both engines against a locally running server.
// Both endpoints stream Server-Sent Events, so the helper collects the
// `complete` event (or falls back to a JSON body).

function parseSse(text) {
    let complete = null;
    let lastError = null;

    for (const block of text.split('\n\n')) {
        if (!block.trim()) continue;
        const event = (block.match(/^event: (.+)$/m) || [])[1];
        const dataLine = (block.match(/^data: (.+)$/m) || [])[1];
        if (!event || !dataLine) continue;

        try {
            const data = JSON.parse(dataLine);
            if (event === 'complete') complete = data;
            if (event === 'error') lastError = data.error || 'Unknown stream error';
        } catch {
            // ignore malformed event
        }
    }

    if (!complete && lastError) throw new Error(lastError);
    return complete;
}

async function testPhase(name, url, body, timeoutMs = 60000) {
    const start = Date.now();
    console.log(`\n[${name}] Starting...`);
    try {
        const res = await fetch(url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
            signal: AbortSignal.timeout(timeoutMs),
        });

        const contentType = res.headers.get('content-type') || '';
        const text = await res.text();
        const data = contentType.includes('text/event-stream')
            ? parseSse(text)
            : JSON.parse(text);

        const elapsed = ((Date.now() - start) / 1000).toFixed(1);
        console.log(`[${name}] PASS Status: ${res.status} | Time: ${elapsed}s`);
        return data;
    } catch (e) {
        const elapsed = ((Date.now() - start) / 1000).toFixed(1);
        console.log(`[${name}] FAIL after ${elapsed}s: ${e.message}`);
        return null;
    }
}

async function run() {
    const PORT = process.env.API_PORT || 5000;
const BASE = `http://localhost:${PORT}/functions/v1`;

    // Test 1: 403 Bypasser
    const bypassData = await testPhase('403-BYPASS', `${BASE}/bypass-403`, {
        domain: 'example.com',
        targetPath: '/admin',
        originalStatus: 403,
    }, 90000);

    if (bypassData?.stats) {
        console.log(`  Tests run: ${bypassData.stats.totalTested}`);
        console.log(`  Bypass success: ${bypassData.stats.successCount}`);
    }

    // Test 2: Login Intruder
    const intruderData = await testPhase('LOGIN-INTRUDER', `${BASE}/login-intruder`, {
        targetUrl: 'https://example.com/login',
        username: 'admin',
        payloadMode: 'passwords',
        autoDetect: false,
        payloads: ['admin', 'password', '123456'], // keep small for test
    }, 90000);

    if (intruderData?.stats) {
        console.log(`  Tests run: ${intruderData.stats.totalTested}`);
        console.log(`  Matches found: ${intruderData.stats.matchCount}`);
        console.log(`  Findings: ${JSON.stringify(intruderData.stats.findingCounts)}`);
    }
}

run();
