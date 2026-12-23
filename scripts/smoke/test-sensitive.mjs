// test-sensitive.mjs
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
        console.log(`[${name}] PASS Status: ${res.status} | Time: ${elapsed}s`);
        return data;
    } catch (e) {
        const elapsed = ((Date.now() - start) / 1000).toFixed(1);
        console.log(`[${name}] FAIL after ${elapsed}s: ${e.message}`);
        return null;
    }
}

async function run() {
    const domain = 'example.com';
    const PORT = process.env.API_PORT || 5000;
    const BASE = `http://localhost:${PORT}/functions/v1`;

    const sensitiveData = await testPhase('SENSITIVE-FILES', `${BASE}/scan-sensitive-files`, {
        domain,
        baseline: null, // Test how it behaves even without baseline, though it fetches its own now
    }, 60000);

    if (sensitiveData?.results) {
        console.log(`  Found: ${sensitiveData.foundCount || sensitiveData.results.length} files`);
        console.log(`  Scanned: ${sensitiveData.scannedCount || 0} total`);
        if (sensitiveData.results.length > 0) {
            console.log('  Files found:');
            sensitiveData.results.forEach((res) => {
                console.log(`    - ${res.path} (${res.category}, ${res.severity}): ${res.validationReason}`);
            });
        }
    }
}

run();
