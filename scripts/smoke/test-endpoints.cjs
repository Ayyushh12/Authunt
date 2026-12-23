// Smoke-test model synthesis & analysis endpoints against the local server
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
    console.log(`[FAIL] ${name}: connection failed (${e.message})`);
  }
}

async function main() {
  console.log(`Testing endpoints on localhost:${PORT}...\n`);
  await test('generate-wordlist', { domain: 'example.com', techFingerprint: { server: 'nginx' } });
  await test('analyze-results', { domain: 'example.com', results: [], wordlist: {}, baseline: {} });
  console.log('\nDone.');
}

main();
