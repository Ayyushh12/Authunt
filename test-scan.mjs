// Test ALL endpoints 
async function test(name, body) {
    try {
        const response = await fetch(`http://localhost:3000/functions/v1/${name}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
        });
        const text = await response.text();
        let result;
        try { result = JSON.parse(text); } catch (e) { result = text.slice(0, 100); }
        const status = response.status;
        const err = typeof result === 'object' && result.error ? result.error : null;
        console.log(`${status === 200 ? '✅' : '❌'} ${name}: ${status} ${err ? '→ ' + (typeof err === 'string' ? err : JSON.stringify(err).slice(0, 80)) : '→ OK'}`);
    } catch (e) {
        console.log(`❌ ${name}: Connection failed - ${e.message}`);
    }
}

async function main() {
    console.log('Testing all endpoints (server must be running on :3000)...\n');

    await test('fingerprint-tech', { domain: 'example.com' });
    await test('establish-baseline', { domain: 'example.com' });
    await test('generate-wordlist', { domain: 'example.com', techFingerprint: { server: 'nginx' } });
    await test('scan-paths', { domain: 'example.com', paths: ['/admin'], baseline: { statusCode: 404 } });
    await test('deep-intel', { domain: 'example.com', html: '<html></html>', validatedPaths: [] });
    await test('scan-sensitive-files', { domain: 'example.com' });
    await test('analyze-results', { domain: 'example.com', results: [], wordlist: {}, baseline: {} });
    await test('bypass-403', { url: 'https://example.com/admin', originalStatus: 403 });
    await test('login-intruder', { url: 'https://example.com', method: 'POST', body: {} });
}

main();
