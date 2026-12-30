/**
 * Discriminating witness tests (negative controls) — Vitest.
 *
 * These tests prove that the assertions in tests/core/* actually DISCRIMINATE:
 * each one implements an intentionally naive / broken approach inline and shows
 * it FAILS the invariant that the real Milestone 1 suite asserts. They are
 * self-contained (no packages/core imports) and must PASS now and forever —
 * if one of these starts failing, our test assertions have lost discriminating
 * power.
 *
 * Native RegExp is used here deliberately: the zero-RegExp prohibition applies
 * only inside packages/core/, never in tests/.
 */
import { describe, expect, it } from 'vitest';

/* ---------------------------------------------------------------------------
 * Witness 1 — naive chunk-local regex scanning misses a 1-byte-split secret
 * ------------------------------------------------------------------------- */

describe('Witness 1 — naive chunk-local regex fails on 1-byte split secret', () => {
  const SECRET = 'sk-proj-9f8e7d6c5b4a3f2e1d0c9b8a';

  /** Naive approach: run a regex independently on each chunk. */
  const naiveChunkLocalScan = (text: string, chunkSize: number): string[] => {
    const found: string[] = [];
    for (let i = 0; i < text.length; i += chunkSize) {
      const chunk = text.slice(i, i + chunkSize);
      const matches = chunk.match(/sk-[A-Za-z0-9-]+/g);
      if (matches) found.push(...matches);
    }
    return found;
  };

  it('finds the secret in single-shot mode (control) but misses it entirely at 1-char chunks', () => {
    const text = `Authorization: Bearer ${SECRET}`;
    expect(text).toContain(SECRET); // sanity: secret present in full text

    // Control: single-shot chunk-local scanning DOES find it.
    expect(naiveChunkLocalScan(text, text.length)).toHaveLength(1);

    // Negative control: 1-byte SSE splits defeat chunk-local scanning completely.
    expect(naiveChunkLocalScan(text, 1)).toHaveLength(0);
  });
});

/* ---------------------------------------------------------------------------
 * Witness 2 — blind 256-char tail buffer violates the zero-idle holdback invariant
 * ------------------------------------------------------------------------- */

describe('Witness 2 — blind 256-char tail buffer fails the zero-idle holdback assertion', () => {
  /** Naive approach: unconditionally hold back the last 256 chars of every chunk. */
  const naiveBlindTailBuffer = (text: string, chunkSize: number, tailChars = 256): number[] => {
    let buffer = '';
    const heldPerChunk: number[] = [];
    for (let i = 0; i < text.length; i += chunkSize) {
      buffer += text.slice(i, i + chunkSize);
      heldPerChunk.push(Math.min(buffer.length, tailChars));
      if (buffer.length > tailChars) {
        buffer = buffer.slice(buffer.length - tailChars);
      }
    }
    return heldPerChunk;
  };

  it('reports heldChars > 0 on every idle chunk of pure safe prose', () => {
    const prose = 'Here is your summary of the sprint deliverables. ';
    const heldPerChunk = naiveBlindTailBuffer(prose, 5);

    expect(heldPerChunk.length).toBeGreaterThan(1);
    for (const held of heldPerChunk) {
      // The real suite asserts heldChars === 0 && dfaStateIdle === true on idle
      // chunks; the blind buffer violates heldChars === 0 on every chunk.
      expect(held).toBeGreaterThan(0);
    }
  });
});

/* ---------------------------------------------------------------------------
 * Witness 3 — raw 3.5-bit Shannon entropy misclassifies both ways
 * ------------------------------------------------------------------------- */

describe('Witness 3 — raw 3.5-bit Shannon entropy threshold fails to discriminate', () => {
  const shannonEntropy = (s: string): number => {
    const freq = new Map<string, number>();
    for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
    let h = 0;
    for (const count of freq.values()) {
      const p = count / s.length;
      h -= p * Math.log2(p);
    }
    return h;
  };

  it('false negative: mcjrx4 scores below 3.5 bits (a raw-entropy gate misses this weak secret)', () => {
    // Verified value: 2.585 bits.
    expect(shannonEntropy('mcjrx4')).toBeLessThan(3.5);
  });

  it('false positive: userIdValidationToken scores above 3.5 bits (benign identifier falsely flagged)', () => {
    // Verified value: 3.821 bits.
    expect(shannonEntropy('userIdValidationToken')).toBeGreaterThanOrEqual(3.5);
  });
});

/* ---------------------------------------------------------------------------
 * Witness 4 — naive \d{12} cannot discriminate valid vs invalid Aadhaar
 * ------------------------------------------------------------------------- */

describe('Witness 4 — naive \\d{12} pattern accepts checksum-invalid Aadhaar', () => {
  it('gives identical matches for Verhoeff-valid and checksum-invalid Aadhaar', () => {
    const naive = /^\d{12}$/;

    // 234567890124 is Verhoeff-valid; 234567890125 fails the check digit.
    // The naive pattern alone cannot tell them apart — checksum validation
    // (Verhoeff) is what discriminates, exactly as tests/core/validators-bpe
    // asserts.
    expect(naive.test('234567890124')).toBe(true);
    expect(naive.test('234567890125')).toBe(true);
  });
});
