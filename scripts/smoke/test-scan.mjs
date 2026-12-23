// Smoke-test all scanner endpoints against the local server
const PORT = process.env.API_PORT || 5000;

async function test(name, body) {
  try {
    const response = await fetch(`http://localhost:${PORT}/functions/v1/${name}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const text = await response.text();
    let result;
    try {
      result = JSON.parse(text);
    } catch {
      result = text.slice(0, 100);
    }
    const status = response.status;
    const err = typeof result === 'object' && result?.error ? result.error : null;
    const detail = err ? ` -> ${typeof err === 'string' ? err.slice(0, 80) : JSON.stringify(err).slice(0, 80)}` : ' -> OK';
    console.log(`${status === 200 ? '[PASS]' : '[FAIL]'} ${name}: ${status}${detail}`);
  } catch (e) {
    console.log(`[FAIL] ${name}: connection failed - ${e.message}`);
  }
}

async function main() {
  console.log(`Testing all endpoints against localhost:${PORT}...\n`);

  await test('fingerprint-tech', { domain: 'example.com' });
  await test('establish-baseline', { domain: 'example.com' });
  await test('generate-wordlist', { domain: 'example.com', techFingerprint: { server: 'nginx' } });
  await test('scan-paths', { domain: 'example.com', paths: ['/admin'], baseline: { statusCode: 404 } });
  await test('deep-intel', { domain: 'example.com', html: '<html></html>', validatedPaths: [] });
  await test('scan-sensitive-files', { domain: 'example.com' });
  await test('analyze-results', { domain: 'example.com', results: [], wordlist: {}, baseline: {} });
  await test('bypass-403', { domain: 'example.com', targetPath: '/admin', originalStatus: 403 });
  await test('login-intruder', { targetUrl: 'https://example.com/login', username: 'admin', payloads: ['admin'] });
}

main();
