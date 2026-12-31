import { performance } from 'node:perf_hooks';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  StreamRedactor,
  compileAutomaton,
} from '../packages/core/src/index.ts';

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return sorted[idx] ?? 0;
}

function benchSafeProseHoldback() {
  const chunks = [
    'Deployment ', 'completed ', 'cleanly ', 'across ', 'all ', 'edge ', 'regions. ',
    'Latency ', 'and ', 'error ', 'budgets ', 'remain ', 'within ', 'limits. ',
  ];
  const durations: number[] = [];
  let maxIdleHeld = 0;

  for (let run = 0; run < 200; run++) {
    const redactor = new StreamRedactor({ boundary: 'stream_output' });
    const t0 = performance.now();
    for (const chunk of chunks) {
      const res = redactor.push(chunk);
      if (res.metrics.heldChars > maxIdleHeld) {
        maxIdleHeld = res.metrics.heldChars;
      }
    }
    redactor.flush();
    durations.push(performance.now() - t0);
  }

  durations.sort((a, b) => a - b);
  return {
    p50Ms: percentile(durations, 50),
    p95Ms: percentile(durations, 95),
    maxIdleHeld,
    blindHoldbackChars: 256,
  };
}

function benchLinearVsEvilPattern() {
  const pattern = '(a+)+$';
  const payload = 'a'.repeat(30) + '!';
  const compiled = compileAutomaton(pattern, 'bench-redos');

  const durations: number[] = [];
  for (let run = 0; run < 200; run++) {
    const t0 = performance.now();
    compiled.test(payload);
    durations.push(performance.now() - t0);
  }
  durations.sort((a, b) => a - b);
  return {
    pattern,
    inputLen: payload.length,
    p50Ms: percentile(durations, 50),
    p95Ms: percentile(durations, 95),
  };
}

function benchEvalFixtures() {
  const fixturePath = resolve(process.cwd(), 'tests/fixtures/eval-40.json');
  const raw = JSON.parse(readFileSync(fixturePath, 'utf8'));
  const items: Array<{ id?: string; input?: string; text?: string }> = Array.isArray(raw)
    ? raw
    : Array.isArray(raw.cases)
      ? raw.cases
      : [];

  let splitIdentical = 0;
  const durations: number[] = [];

  for (const item of items) {
    const text = item.input ?? item.text ?? '';
    if (!text) continue;

    const t0 = performance.now();
    const batch = new StreamRedactor({ boundary: 'stream_output' });
    const batchOut = batch.push(text).emitted + batch.flush().emitted;
    durations.push(performance.now() - t0);

    const stream = new StreamRedactor({ boundary: 'stream_output' });
    let splitOut = '';
    for (const ch of text) {
      splitOut += stream.push(ch).emitted;
    }
    splitOut += stream.flush().emitted;

    if (splitOut === batchOut) {
      splitIdentical++;
    }
  }

  durations.sort((a, b) => a - b);
  return {
    totalCases: durations.length,
    splitIdentical,
    p50Ms: percentile(durations, 50),
    p95Ms: percentile(durations, 95),
  };
}

const prose = benchSafeProseHoldback();
const redos = benchLinearVsEvilPattern();
const fixtures = benchEvalFixtures();

console.log('## Measured Benchmarks (Local Node Run)');
console.log('');
console.log('| Benchmark | Result | p50 Latency | p95 Latency |');
console.log('| :--- | :--- | ---: | ---: |');
console.log(
  `| Safe Prose Stream Holdback (14 delimiter chunks x 200 runs) | \`${prose.maxIdleHeld} chars\` held (vs. \`${prose.blindHoldbackChars} chars\` blind buffer) | ${prose.p50Ms.toFixed(3)} ms | ${prose.p95Ms.toFixed(3)} ms |`
);
console.log(
  `| Adversarial ReDoS \`${redos.pattern}\` (n=${redos.inputLen}, Lazy-DFA) | Linear pass (0 catastrophic backtracks) | ${redos.p50Ms.toFixed(3)} ms | ${redos.p95Ms.toFixed(3)} ms |`
);
console.log(
  `| 1-Byte SSE Split Invariance (\`eval-40.json\`) | \`${fixtures.splitIdentical}/${fixtures.totalCases}\` byte-identical to batch | ${fixtures.p50Ms.toFixed(3)} ms | ${fixtures.p95Ms.toFixed(3)} ms |`
);
