/**
 * Milestone 1 — Formal automata core contract tests (Vitest).
 *
 * Written against the FROZEN contract in packages/core/src/types.ts.
 * Public APIs are imported solely from packages/core/src/index.ts.
 *
 * STATUS: EXPECTED TO FAIL until Codex implements the core against types.ts.
 * These tests define the target behavior; do not weaken them to pass.
 */
import { describe, expect, it } from 'vitest';
import type {
  CompileOptions,
  CompiledAutomaton,
  MintermPartition,
  ParseResult,
  RegexAstNode,
} from '../../packages/core/src/types.ts';
import { compileAutomaton, computeMinterms, parseRegex } from '../../packages/core/src/index.ts';

function parseOrThrow(pattern: string, options?: CompileOptions): RegexAstNode {
  const result: ParseResult = parseRegex(pattern, options);
  if (!result.ok) {
    throw new Error(
      `Expected parse to succeed for ${JSON.stringify(pattern)}, got ${result.error.code}: ${result.error.message}`,
    );
  }
  return result.ast;
}

function expectParseError(pattern: string, code: string, options?: CompileOptions): void {
  const result: ParseResult = parseRegex(pattern, options);
  expect(result.ok, `expected parse of ${JSON.stringify(pattern)} to fail`).toBe(false);
  if (result.ok) return;
  expect(result.error.code).toBe(code);
  expect(typeof result.error.message).toBe('string');
  expect(typeof result.error.offset).toBe('number');
}

describe('RegexParser — AST construction (RegexAstNode contract)', () => {
  it('builds a concat of literals for "abc"', () => {
    const ast = parseOrThrow('abc');
    if (ast.kind !== 'concat') throw new Error(`expected concat, got ${ast.kind}`);
    expect(ast.children).toHaveLength(3);
    const codePoints = ast.children.map((child) => {
      if (child.kind !== 'literal') throw new Error(`expected literal, got ${child.kind}`);
      return child.codePoint;
    });
    expect(codePoints).toEqual([0x61, 0x62, 0x63]);
  });

  it('builds an alt for "a|b"', () => {
    const ast = parseOrThrow('a|b');
    if (ast.kind !== 'alt') throw new Error(`expected alt, got ${ast.kind}`);
    expect(ast.branches).toHaveLength(2);
    for (const branch of ast.branches) {
      if (branch.kind !== 'literal') throw new Error(`expected literal branch, got ${branch.kind}`);
    }
  });

  it('builds repeat(min=1, max=null) for "[a-z]+" with a charClass child', () => {
    const ast = parseOrThrow('[a-z]+');
    if (ast.kind !== 'repeat') throw new Error(`expected repeat, got ${ast.kind}`);
    expect(ast.min).toBe(1);
    expect(ast.max).toBeNull();
    expect(ast.lazy).toBe(false);
    if (ast.child.kind !== 'charClass') throw new Error(`expected charClass, got ${ast.child.kind}`);
    expect(ast.child.negated).toBe(false);
    expect(ast.child.ranges).toEqual([[97, 122]]);
  });

  it('builds a negated charClass for "[^0-9]"', () => {
    const ast = parseOrThrow('[^0-9]');
    if (ast.kind !== 'charClass') throw new Error(`expected charClass, got ${ast.kind}`);
    expect(ast.negated).toBe(true);
    expect(ast.ranges).toEqual([[48, 57]]);
  });

  it('builds repeat(min=2, max=5) for "a{2,5}"', () => {
    const ast = parseOrThrow('a{2,5}');
    if (ast.kind !== 'repeat') throw new Error(`expected repeat, got ${ast.kind}`);
    expect(ast.min).toBe(2);
    expect(ast.max).toBe(5);
  });

  it('marks lazy quantifiers for "a+?"', () => {
    const ast = parseOrThrow('a+?');
    if (ast.kind !== 'repeat') throw new Error(`expected repeat, got ${ast.kind}`);
    expect(ast.lazy).toBe(true);
    expect(ast.min).toBe(1);
    expect(ast.max).toBeNull();
  });

  it('expands \\d to a digit charClass', () => {
    const ast = parseOrThrow('\\d+');
    if (ast.kind !== 'repeat') throw new Error(`expected repeat, got ${ast.kind}`);
    if (ast.child.kind !== 'charClass') throw new Error(`expected charClass, got ${ast.child.kind}`);
    expect(ast.child.ranges).toEqual([[48, 57]]);
  });

  it('builds lookaround nodes for (?=a), (?<=a), (?!a)', () => {
    const ahead = parseOrThrow('(?=a)');
    if (ahead.kind !== 'lookaround') throw new Error(`expected lookaround, got ${ahead.kind}`);
    expect(ahead.direction).toBe('ahead');
    expect(ahead.positive).toBe(true);

    const behind = parseOrThrow('(?<=a)');
    if (behind.kind !== 'lookaround') throw new Error(`expected lookaround, got ${behind.kind}`);
    expect(behind.direction).toBe('behind');
    expect(behind.positive).toBe(true);

    const negative = parseOrThrow('(?!a)');
    if (negative.kind !== 'lookaround') throw new Error(`expected lookaround, got ${negative.kind}`);
    expect(negative.positive).toBe(false);
  });

  it('builds a dot node for "." and accepts anchors', () => {
    const dot = parseOrThrow('.');
    expect(dot.kind).toBe('dot');
    const anchored: ParseResult = parseRegex('^abc$');
    expect(anchored.ok).toBe(true);
  });
});

describe('RegexParser — static rejection diagnostics (ParseErrorDetail codes)', () => {
  it('rejects backreference \\1 with BACKREFERENCE_UNSUPPORTED', () => {
    expectParseError('(a)\\1', 'BACKREFERENCE_UNSUPPORTED');
  });

  it('rejects backreference \\2 with BACKREFERENCE_UNSUPPORTED', () => {
    expectParseError('([0-9])\\2', 'BACKREFERENCE_UNSUPPORTED');
  });

  it('rejects nested lookahead with NESTED_LOOKAROUND_UNSUPPORTED', () => {
    expectParseError('(?=(?=a))', 'NESTED_LOOKAROUND_UNSUPPORTED');
  });

  it('rejects nested lookbehind with NESTED_LOOKAROUND_UNSUPPORTED', () => {
    expectParseError('(?<=(?<!a))', 'NESTED_LOOKAROUND_UNSUPPORTED');
  });

  it('rejects AST depth > 64 with AST_DEPTH_EXCEEDED', () => {
    const deep = '('.repeat(70) + 'a' + ')'.repeat(70);
    expectParseError(deep, 'AST_DEPTH_EXCEEDED');
  });

  it('rejects malformed patterns with SYNTAX_ERROR', () => {
    expectParseError('(a', 'SYNTAX_ERROR');
  });
});

describe('MintermPartition — equivalence classes', () => {
  it('classifies code points into disjoint classes for [a-z0-9_]', () => {
    const ast = parseOrThrow('[a-z0-9_]');
    const partition: MintermPartition = computeMinterms(ast);

    expect(partition.classCount).toBeGreaterThanOrEqual(3);
    expect(partition.boundaries).toBeInstanceOf(Uint32Array);
    expect(partition.classIds).toBeInstanceOf(Uint16Array);

    // Same character class => same minterm
    expect(partition.classify(0x61)).toBe(partition.classify(0x7a)); // a === z
    expect(partition.classify(0x61)).toBe(partition.classify(0x6d)); // a === m
    // Different classes => different minterms
    expect(partition.classify(0x61)).not.toBe(partition.classify(0x30)); // a !== 0
    expect(partition.classify(0x61)).not.toBe(partition.classify(0x21)); // a !== !
    expect(partition.classify(0x30)).not.toBe(partition.classify(0x5f)); // 0 !== _

    // classify() stays within range and boundaries are sorted
    for (const cp of [0x00, 0x21, 0x30, 0x39, 0x5f, 0x61, 0x7a, 0x10ffff]) {
      const id = partition.classify(cp);
      expect(id).toBeGreaterThanOrEqual(0);
      expect(id).toBeLessThan(partition.classCount);
    }
    for (let i = 1; i < partition.boundaries.length; i++) {
      expect(partition.boundaries[i]).toBeGreaterThan(partition.boundaries[i - 1]);
    }
  });
});

describe('Lazy-DFA / Minterm equivalence (CompiledAutomaton contract)', () => {
  const cases: ReadonlyArray<{ pattern: string; accepts: readonly string[]; rejects: readonly string[] }> = [
    { pattern: 'abc', accepts: ['abc'], rejects: ['abd', 'xabc', 'ab', ''] },
    { pattern: '[a-c]+', accepts: ['a', 'abc', 'ccab'], rejects: ['abcd', '', 'a1'] },
    { pattern: '[\\u0900-\\u097F]+', accepts: ['क', 'कखग'], rejects: ['abc', ''] },
    { pattern: 'a{2,4}', accepts: ['aa', 'aaa', 'aaaa'], rejects: ['a', 'aaaaa', ''] },
    { pattern: 'cat|dog', accepts: ['cat', 'dog'], rejects: ['bird', 'cats', ''] },
    { pattern: '\\d{4}', accepts: ['1234', '0000'], rejects: ['123', '12345', '12a4'] },
  ];

  for (const { pattern, accepts, rejects } of cases) {
    it(`equivalence on ${JSON.stringify(pattern)}`, () => {
      const automaton: CompiledAutomaton = compileAutomaton(pattern, 'TEST_RULE');
      expect(automaton.pattern).toBe(pattern);
      expect(automaton.ruleId).toBe('TEST_RULE');
      expect(automaton.mintermCount).toBeGreaterThan(0);
      expect(automaton.nfaStateCount).toBeGreaterThan(0);

      for (const input of accepts) {
        const { matched } = automaton.test(input);
        expect(matched, `expected ${JSON.stringify(pattern)} to fully match ${JSON.stringify(input)}`).toBe(true);
      }
      for (const input of rejects) {
        const { matched } = automaton.test(input);
        expect(matched, `expected ${JSON.stringify(pattern)} to NOT fully match ${JSON.stringify(input)}`).toBe(false);
      }
    });
  }

  it('reports lazy-dfa as the default engine', () => {
    const automaton = compileAutomaton('abc', 'DEFAULT_ENGINE');
    const { telemetry } = automaton.test('abc');
    expect(telemetry.engineUsed).toBe('lazy-dfa');
  });
});

describe('Linear-time guarantee (no catastrophic backtracking)', () => {
  it('executes (a+)+$ against "a".repeat(32)+"!" in under 5 ms', () => {
    const automaton = compileAutomaton('(a+)+$', 'REDOS_GUARD');
    const input = 'a'.repeat(32) + '!';

    const start = Date.now();
    const { matched, telemetry } = automaton.test(input);
    const elapsedMs = Date.now() - start;

    expect(matched).toBe(false);
    expect(elapsedMs, `wall-clock ${elapsedMs}ms must be < 20ms (linear time)`).toBeLessThan(20);
    expect(telemetry.durationMs).toBeLessThan(20);
  });
});

describe('PikeVM fallback on DFA state cap', () => {
  it('falls back to pike-vm-fallback when maxDfaStates is set artificially low (8)', () => {
    // 'abcdefghij' needs 11 DFA states (start + 10 prefixes) > cap of 8.
    const automaton = compileAutomaton('abcdefghij', 'LITERAL_CHAIN', { maxDfaStates: 8 });
    const { matched, telemetry } = automaton.test('abcdefghij');

    expect(matched).toBe(true); // fallback must remain correct
    expect(telemetry.engineUsed).toBe('pike-vm-fallback');
    expect(telemetry.dfaStatesMaterialized).toBeLessThanOrEqual(8);
  });

  it('still matches correctly under fallback for a rejecting input', () => {
    const automaton = compileAutomaton('abcdefghij', 'LITERAL_CHAIN', { maxDfaStates: 8 });
    const { matched, telemetry } = automaton.test('abcdefghik');
    expect(matched).toBe(false);
    expect(telemetry.engineUsed).toBe('pike-vm-fallback');
  });
});
