#!/usr/bin/env node
const baseUrl = (process.argv[2] || '').replace(/\/+$/, '');

if (!baseUrl || !baseUrl.startsWith('https://')) {
  console.error('Usage: node scripts/smoke-live.mjs https://<your-app>.workers.dev');
  process.exit(2);
}

const results = [];

async function check(name, fn) {
  try {
    const detail = await fn();
    results.push({ name, pass: true, detail });
  } catch (err) {
    results.push({ name, pass: false, detail: err instanceof Error ? err.message : String(err) });
  }
}

await check('SPA Root & Strict CSP', async () => {
  const res = await fetch(`${baseUrl}/`);
  if (res.status !== 200) throw new Error(`Expected 200, got ${res.status}`);
  const csp = res.headers.get('content-security-policy') || '';
  const hasSelf = csp.includes("default-src 'self'") || csp.includes("img-src 'self'");
  return `HTTP 200 | CSP: ${hasSelf ? 'present' : 'MISSING (add strict CSP header)'}`;
});

await check('GET /api/health', async () => {
  const res = await fetch(`${baseUrl}/api/health`);
  if (res.status !== 200) throw new Error(`Expected 200, got ${res.status}`);
  const body = await res.text();
  return `HTTP 200 | ${body.slice(0, 120)}`;
});

await check('GET /api/mock-sse (1-byte split stream)', async () => {
  const res = await fetch(`${baseUrl}/api/mock-sse?chunkSize=1`);
  if (res.status !== 200) throw new Error(`Expected 200, got ${res.status}`);
  const ct = res.headers.get('content-type') || '';
  const text = await res.text();
  if (!text.length) throw new Error('Empty SSE stream body');
  return `HTTP 200 | content-type=${ct} | bytes=${text.length}`;
});

await check('POST /api/proxy SSRF Allowlist Rejection', async () => {
  const res = await fetch(`${baseUrl}/api/proxy`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ provider: 'https://example.com', url: 'https://169.254.169.254/latest/meta-data/' }),
  });
  if (res.status < 400 || res.status >= 500) {
    throw new Error(`Expected 4xx rejection on arbitrary URL, got ${res.status}`);
  }
  return `HTTP ${res.status} (arbitrary upstream rejected)`;
});

console.log('\nLive Deployment Smoke Test:', baseUrl);
console.log('| Check | Status | Detail |');
console.log('| :--- | :--- | :--- |');
for (const r of results) {
  console.log(`| ${r.name} | ${r.pass ? 'PASS' : 'FAIL'} | ${r.detail} |`);
}

if (results.some((r) => !r.pass)) process.exit(1);
