// test-403-intruder.mjs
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
        const data = await res.json();
        const elapsed = ((Date.now() - start) / 1000).toFixed(1);
        console.log(`[${name}] ✅ Status: ${res.status} | Time: ${elapsed}s`);
        return data;
    } catch (e) {
        const elapsed = ((Date.now() - start) / 1000).toFixed(1);
        console.log(`[${name}] ❌ FAILED after ${elapsed}s: ${e.message}`);
        return null;
    }
}

async function run() {
    const BASE = 'http://localhost:3000/functions/v1';

    // Test 1: 403 Bypasser
    const bypassData = await testPhase('403-BYPASS', `${BASE}/bypass-403`, {
        domain: 'example.com',
        targetPath: '/admin',
        originalStatus: 403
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
        payloads: ['admin', 'password', '123456'] // keep small for test
    }, 90000);

    if (intruderData?.stats) {
        console.log(`  Tests run: ${intruderData.stats.totalTested}`);
        console.log(`  Matches found: ${intruderData.stats.matchCount}`);
    }
}

run();
