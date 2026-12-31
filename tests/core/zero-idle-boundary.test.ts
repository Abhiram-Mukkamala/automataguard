/**
 * Zero-idle word-boundary + 1-byte split-capture regression tests.
 *
 * These invariants must hold simultaneously:
 *  1. A chunk ending on a word delimiter resets the Lazy-DFA to q0 and holds
 *     zero characters (no blind fixed-tail buffering).
 *  2. A chunk ending mid-token holds only the active token prefix (bounded far
 *     below 256 chars) and flushes immediately when the next char kills it.
 *  3. PAN, Voter ID / EPIC, Email, UPI VPA, and API secret tokens are still
 *     captured 100% when streamed one Unicode code point at a time.
 */
import { describe, expect, it } from 'vitest';
import { StreamRedactor } from '../../packages/core/src/stream/redactor.ts';

const WORD_DELIMITERS = [' ', '\n', '.', ',', '!', '?', ';', ':'] as const;

interface SplitResult {
  readonly output: string;
  readonly tokens: readonly string[];
  readonly ruleIds: readonly string[];
}

function streamByCodePoint(input: string): SplitResult {
  const redactor = new StreamRedactor();
  let output = '';
  const tokens: string[] = [];
  const ruleIds: string[] = [];

  for (const character of input) {
    const result = redactor.push(character);
    output += result.emitted;
    for (const redaction of result.redactions) {
      tokens.push(redaction.token);
      ruleIds.push(redaction.ruleId);
    }
  }

  const finalResult = redactor.flush();
  output += finalResult.emitted;
  for (const redaction of finalResult.redactions) {
    tokens.push(redaction.token);
    ruleIds.push(redaction.ruleId);
  }

  return { output, tokens, ruleIds };
}

describe('zero-idle boundary resets at word delimiters', () => {
  for (const delimiter of WORD_DELIMITERS) {
    it(`flushes with 0 held chars when a chunk ends with ${JSON.stringify(delimiter)}`, () => {
      const redactor = new StreamRedactor();
      const chunk = `Safe prose${delimiter}`;
      const result = redactor.push(chunk);

      expect(result.output).toBe(chunk);
      expect(result.metrics.heldChars).toBe(0);
      expect(result.metrics.dfaStateIdle).toBe(true);
      expect(redactor.getBufferedLength()).toBe(0);
    });
  }

  it('flushes mid-word active suffix immediately when the next char kills the candidate', () => {
    const redactor = new StreamRedactor();

    const prefix = redactor.push('is yo');
    expect(prefix.output).toBe('is ');
    expect(prefix.metrics.heldChars).toBe(2);
    expect(prefix.metrics.heldChars).toBeLessThan(16);
    expect(prefix.metrics.dfaStateIdle).toBe(false);
    expect(redactor.getBufferedLength()).toBe(2);

    const killed = redactor.push('u ');
    expect(killed.output).toBe('you ');
    expect(killed.metrics.heldChars).toBe(0);
    expect(killed.metrics.dfaStateIdle).toBe(true);
    expect(redactor.getBufferedLength()).toBe(0);
  });
});

describe('100% capture across 1-code-point SSE chunks', () => {
  it('captures PAN in a single-byte stream', () => {
    const result = streamByCodePoint('Customer PAN AAPFU0939F verified.');

    expect(result.output.includes('AAPFU0939F')).toBe(false);
    expect(result.output.includes('[INDIA_PAN_1]')).toBe(true);
    expect(result.ruleIds).toContain('INDIA_PAN');
  });

  it('captures Voter ID / EPIC in a single-byte stream', () => {
    const result = streamByCodePoint('Voter EPIC ABC1234567 verified.');

    expect(result.output.includes('ABC1234567')).toBe(false);
    expect(result.output.includes('[INDIA_VOTER_ID_1]')).toBe(true);
    expect(result.ruleIds).toContain('INDIA_VOTER_ID');
  });

  it('captures Email in a single-byte stream', () => {
    const result = streamByCodePoint('Contact alice@example.com today.');

    expect(result.output.includes('alice@example.com')).toBe(false);
    expect(result.output.includes('[EMAIL_ADDRESS_1]')).toBe(true);
    expect(result.ruleIds).toContain('EMAIL_ADDRESS');
  });

  it('captures UPI VPA in a single-byte stream', () => {
    const result = streamByCodePoint('Pay to pay@okhdfcbank today.');

    expect(result.output.includes('pay@okhdfcbank')).toBe(false);
    expect(result.output.includes('[UPI_VPA_1]')).toBe(true);
    expect(result.ruleIds).toContain('UPI_VPA');
  });

  it('captures API secrets in a single-byte stream', () => {
    const githubToken = 'ghp_9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f';
    const githubResult = streamByCodePoint(`Token ${githubToken} done.`);
    expect(githubResult.output.includes(githubToken)).toBe(false);
    expect(githubResult.output.includes('[GITHUB_PAT_1]')).toBe(true);
    expect(githubResult.ruleIds).toContain('GITHUB_PAT');

    const openaiKey = 'sk-proj-1234567890abcdef12345678';
    const openaiResult = streamByCodePoint(`Key ${openaiKey} done.`);
    expect(openaiResult.output.includes(openaiKey)).toBe(false);
    expect(openaiResult.output.includes('[OPENAI_API_KEY_1]')).toBe(true);
    expect(openaiResult.ruleIds).toContain('OPENAI_API_KEY');
  });

  it('does not detect lowercase KYC lookalikes as uppercase rules', () => {
    const panResult = streamByCodePoint('Reference aapfu0939f only.');
    expect(panResult.output).toBe('Reference aapfu0939f only.');
    expect(panResult.ruleIds).not.toContain('INDIA_PAN');

    const voterResult = streamByCodePoint('Reference abc1234567 only.');
    expect(voterResult.output).toBe('Reference abc1234567 only.');
    expect(voterResult.ruleIds).not.toContain('INDIA_VOTER_ID');
  });
});
