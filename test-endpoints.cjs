// Test endpoints against the running server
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
        console.log(`${status === 200 ? '\u2705' : '\u274C'} ${name}: ${status} ${err ? '\u2192 ' + (typeof err === 'string' ? err.slice(0, 80) : JSON.stringify(err).slice(0, 80)) : '\u2192 OK'}`);
        if (status !== 200) console.log(text.substring(0, 200));
    } catch (e) {
        console.log(`\u274C ${name}: CONNECTION FAILED - Is the server running? (${e.message})`);
    }
}

async function main() {
    console.log('Testing all endpoints...\n');
    await test('generate-wordlist', { domain: 'example.com', techFingerprint: { server: 'nginx' } });
    await test('analyze-results', { domain: 'example.com', results: [], wordlist: {}, baseline: {} });
    console.log('\nDone!');
}

main();
