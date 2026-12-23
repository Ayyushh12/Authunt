// Test all 13 advanced engine modules
const PORT = process.env.API_PORT || 5000;
const modules = ['waf', 'fuzzer', '403-engine', 'csrf', 'nessus', 'timestamp', 'cookie', 'cms', 'rate-limit', 'captcha', 'jwt', 'logger', 'injection'];
const target = 'https://example.com';

async function testModule(featureId) {
    console.log(`\n${'═'.repeat(60)}`);
    console.log(`  MODULE: ${featureId.toUpperCase()}`);
    console.log(`${'═'.repeat(60)}`);
    const start = Date.now();
    try {
        const res = await fetch(`http://localhost:${PORT}/functions/v1/advanced-engine`, {
            method: 'POST',
            body: JSON.stringify({ featureId, targetUrl: target }),
            headers: { 'Content-Type': 'application/json' }
        });
        console.log(`Status: ${res.status}`);
        const reader = res.body.getReader();
        const dec = new TextDecoder();
        let lines = 0;
        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            const text = dec.decode(value);
            lines += text.split('\n').filter(l => l.trim()).length;
            process.stdout.write(text);
        }
        console.log(`\n--- PASS (${lines} log lines, ${Date.now() - start}ms) ---`);
    } catch (e) {
        console.error(`FAIL: ${e.message}`);
    }
}

(async () => {
    for (const m of modules) {
        await testModule(m);
    }
    console.log('\n\n=== ALL MODULES TESTED ===');
})();
