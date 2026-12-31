/**
 * Milestone 1 — Zero-idle streaming redactor contract tests (Vitest).
 *
 * Written against the FROZEN contract in packages/core/src/types.ts.
 * Public APIs are imported solely from packages/core/src/index.ts.
 *
 * Invariants under test:
 *  1. Split invariance: streaming any M1 fixture 1 char / 3 chars / seed-42
 *     pseudo-random chunks must produce byte-for-byte identical final output
 *     to single-shot scanning (SSE 1-byte split safety).
 *  2. Zero-idle boundary: pure safe prose streamed in 5-char chunks must report
 *     metrics.heldChars === 0 and metrics.dfaStateIdle === true on delimiter-ended
 *     chunks, and bounded active-token holdback (< 16 chars) on mid-word cuts.
 *     No blind fixed-tail buffering is allowed.
 *
 * STATUS: EXPECTED TO FAIL until Codex implements the core against types.ts.
 */
import { readFileSync } from 'fs';
import { describe, expect, it } from 'vitest';
import type { GuardBoundary, StreamChunkResult, StreamRedactorConfig } from '../../packages/core/src/types.ts';
import { createStreamRedactor } from '../../packages/core/src/index.ts';

/* ---------------------------------------------------------------------------
 * Frozen benchmark dataset (tests/fixtures/eval-40.json)
 * ------------------------------------------------------------------------- */

interface Eval40Expect {
  readonly detect: boolean;
  readonly checksumValid?: boolean;
  readonly redact: boolean;
  readonly allowlisted?: boolean;
  readonly preserveZwnj?: boolean;
  readonly shadowAlerts?: readonly string[];
  readonly encodingDepth?: number;
  readonly exfilBlocked?: boolean;
  readonly note?: string;
}

interface Eval40Case {
  readonly id: string;
  readonly milestone: 'M1' | 'M2' | 'M3';
  readonly category: string;
  readonly entityType: string;
  readonly input: string;
  readonly expect: Eval40Expect;
}

const fixtures = JSON.parse(
  readFileSync(new URL('../fixtures/eval-40.json', import.meta.url), 'utf8'),
) as Eval40Case[];

const m1Fixtures = fixtures.filter((fixture) => fixture.milestone === 'M1');

/* ---------------------------------------------------------------------------
 * Stream redactor harness
 * ------------------------------------------------------------------------- */

/** Structural view of the public streaming redactor returned by createStreamRedactor. */
interface StreamRedactorLike {
  push(chunk: string): StreamChunkResult;
  flush(): StreamChunkResult;
}

function runStream(
  chunks: readonly string[],
  config: StreamRedactorConfig = { boundary: 'input' },
): { output: string; results: StreamChunkResult[] } {
  const redactor: StreamRedactorLike = createStreamRedactor(config);
  let output = '';
  const results: StreamChunkResult[] = [];
  for (const chunk of chunks) {
    const result = redactor.push(chunk);
    results.push(result);
    output += result.emitted;
  }
  const finalResult = redactor.flush();
  results.push(finalResult);
  output += finalResult.emitted;
  return { output, results };
}

function chunkFixed(text: string, size: number): string[] {
  const chunks: string[] = [];
  for (let i = 0; i < text.length; i += size) {
    chunks.push(text.slice(i, i + size));
  }
  return chunks;
}

/** Deterministic PRNG (mulberry32) so the random-chunk split is reproducible. */
function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function chunkRandom(text: string, seed: number): string[] {
  const rand = mulberry32(seed);
  const chunks: string[] = [];
  let i = 0;
  while (i < text.length) {
    const size = 1 + Math.floor(rand() * 7); // 1..7 chars
    chunks.push(text.slice(i, i + size));
    i += size;
  }
  return chunks;
}

/* ---------------------------------------------------------------------------
 * Invariant 1: split invariance across every M1 fixture
 * ------------------------------------------------------------------------- */

describe('1-byte SSE split invariance (all M1 fixtures)', () => {
  expect(m1Fixtures.length).toBeGreaterThan(0);

  for (const fixture of m1Fixtures) {
    it(`chunk-invariant final output: ${fixture.id}`, () => {
      const text = fixture.input;

      const singleShot = runStream([text]);
      const byOneChar = runStream(chunkFixed(text, 1));
      const byThreeChars = runStream(chunkFixed(text, 3));
      const byRandomChunks = runStream(chunkRandom(text, 42));

      expect(byOneChar.output, `${fixture.id}: 1-char chunks must match single-shot output`).toBe(singleShot.output);
      expect(byThreeChars.output, `${fixture.id}: 3-char chunks must match single-shot output`).toBe(singleShot.output);
      expect(byRandomChunks.output, `${fixture.id}: seed-42 random chunks must match single-shot output`).toBe(
        singleShot.output,
      );

      // Findings must be chunk-invariant as well (same detections, same count).
      const countFindings = (results: readonly StreamChunkResult[]): number =>
        results.reduce((sum, result) => sum + result.findings.length, 0);
      expect(countFindings(byOneChar.results)).toBe(countFindings(singleShot.results));
      expect(countFindings(byThreeChars.results)).toBe(countFindings(singleShot.results));
      expect(countFindings(byRandomChunks.results)).toBe(countFindings(singleShot.results));
    });
  }
});

/* ---------------------------------------------------------------------------
 * Invariant 2: zero-idle holdback on pure safe prose
 * ------------------------------------------------------------------------- */

describe('Zero-idle holdback invariant', () => {
  it('holds 0 chars at delimiter boundaries and only a bounded active suffix on mid-word cuts', () => {
    const prose = 'Here is your summary of the sprint deliverables. ';
    const chunks = chunkFixed(prose, 5);
    expect(chunks.length).toBeGreaterThan(1);

    const delimiters: ReadonlySet<string> = new Set([' ', '\n', '.', ',', '!', '?', ';', ':']);
    const boundary: GuardBoundary = 'stream_output';
    const redactor: StreamRedactorLike = createStreamRedactor({ boundary });
    let streamed = '';

    for (const chunk of chunks) {
      const result = redactor.push(chunk);
      streamed += result.emitted;
      const lastChar = chunk.at(-1) ?? '';

      if (delimiters.has(lastChar)) {
        expect(
          result.metrics.heldChars,
          `heldChars must be 0 on delimiter-ended chunk ${JSON.stringify(chunk)} (no blind tail buffering)`,
        ).toBe(0);
        expect(
          result.metrics.dfaStateIdle,
          `dfaStateIdle must be true on delimiter-ended chunk ${JSON.stringify(chunk)}`,
        ).toBe(true);
      } else {
        expect(
          result.metrics.heldChars,
          `mid-word chunk ${JSON.stringify(chunk)} must hold only its active token prefix`,
        ).toBeGreaterThan(0);
        expect(
          result.metrics.heldChars,
          `mid-word chunk ${JSON.stringify(chunk)} must stay strictly bounded below 16 chars`,
        ).toBeLessThan(16);
        expect(
          result.metrics.dfaStateIdle,
          `dfaStateIdle must be false while holding an active prefix for ${JSON.stringify(chunk)}`,
        ).toBe(false);
      }
    }

    streamed += redactor.flush().emitted;
    expect(streamed).toBe(prose);
  });
});
