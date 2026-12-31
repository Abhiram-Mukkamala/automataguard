# Installation, Usage & Atomic Evaluation Guide

## 1. Prerequisites & Local Install

- Node.js v22+ and npm v10+
- Optional: Cloudflare account (`npx wrangler login`) for edge deployment; JDK 17+ for `sdk/kotlin/`

```bash
git clone https://github.com/Abhiram-Mukkamala/automataguard.git
cd automataguard
npm ci
npm run dev
```

Open Vite's local URL: `/` loads the editorial technical overview and `/workbench` loads the interactive 3-pane workbench.

## 2. Using `@automataguard/core` in TypeScript / Node

```ts
import {
  StreamRedactor,
  analyzeReDoS,
  repairRegex,
  proveEquivalence,
} from '@automataguard/core';

// 1) Zero-idle streaming redaction
const redactor = new StreamRedactor({ boundary: 'stream_output' });
for (const chunk of ['Invoice for ', 'PAN ', 'ABCDE', '1234F ', 'approved. ']) {
  const step = redactor.push(chunk);
  console.log({ emitted: step.emitted, heldChars: step.metrics.heldChars, idle: step.metrics.dfaStateIdle });
}
console.log(redactor.flush().emitted);

// 2) ReDoS diagnosis, auto-repair & Hopcroft formal proof
const diag = analyzeReDoS(parseRegex('(a+)+$').ast!);
const repaired = repairRegex(parseRegex('(a+)+$').ast!);
const diff = proveEquivalence(parseRegex('a+$').ast!, parseRegex('a{2,}$').ast!); // negative control -> counterexample "a"
console.log({ diag: diag.type, repaired: repaired.repairedPattern, diff: diff.equivalent });
```

## 3. Edge Deployment & Kotlin/JVM SDK

```bash
npm run build
npx wrangler deploy --dry-run
npx wrangler deploy
```

For Kotlin/JVM services (check-digit validators, streaming prefix buffering, Ktor interceptor, and shared `eval-40.json` conformance tests), see [`sdk/kotlin/README.md`](../sdk/kotlin/README.md).

## 4. Atomic Evaluator Playbook (6 Independent Verification Checks)

Run these 6 checks in under 3 minutes to audit every claim from source without trusting screenshots:

1. **Zero Native `RegExp` in Core:** `npm run verify:no-regexp` (audits all 24 `.ts` files under `packages/core/src/`).
2. **Strict Types, 169 Tests & Negative-Control Witnesses:** `npm run typecheck && npm test` (inspect `tests/witnesses/` for broken baselines proving assertions fail when invariants break).
3. **Reproducible Local Benchmarks:** `npm run bench` (runs `scripts/bench.ts` live against `tests/fixtures/eval-40.json`).
4. **Production Bundle & Static CSP `_headers`:** `npm run build && npx wrangler deploy --dry-run` (confirm `dist/_headers` enforces `img-src 'self' data:` and `object-src 'none'`).
5. **Live Production Security Probe (SSRF + CSP + 1-Byte SSE):** `node scripts/smoke-live.mjs https://automataguard.wind-board.workers.dev`.
6. **Live Browser Probe:** Open `https://automataguard.wind-board.workers.dev` in incognito Chrome with DevTools open -> verify zero CSP/console errors -> launch `CASE-01` (verify `0 chars` idle holdback, intact `क्‌ष`, preserved git SHA, crimson `EXFIL_BLOCKED`) -> launch `CASE-03` (verify Spencer VM stall vs Lazy-DFA pass + emerald Hopcroft proof) -> click `Tamper 1 Byte & Verify` in Audit tab.
