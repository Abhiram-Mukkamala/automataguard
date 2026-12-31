import { test, expect } from 'vitest';
import { parseRegex } from '../../packages/core/src/regex/parser.ts';

test('RegexParser - Literals and Concatenation', () => {
  const res = parseRegex('abc');
  expect(res.ok).toBe(true);
  if (res.ok) {
    expect(res.ast.kind).toBe('concat');
    expect((res.ast as any).children).toHaveLength(3);
    expect((res.ast as any).children[0].kind).toBe('literal');
    expect((res.ast as any).children[0].codePoint).toBe(0x61); // 'a'
  }
});

test('RegexParser - Alternation', () => {
  const res = parseRegex('a|b|c');
  expect(res.ok).toBe(true);
  if (res.ok) {
    expect(res.ast.kind).toBe('alt');
    expect((res.ast as any).branches).toHaveLength(3);
  }
});

test('RegexParser - Quantifiers', () => {
  const star = parseRegex('a*');
  expect(star.ok).toBe(true);
  if (star.ok && star.ast.kind === 'repeat') {
    expect(star.ast.lazy).toBe(false);
  }

  const lazyPlus = parseRegex('a+?');
  expect(lazyPlus.ok).toBe(true);
  if (lazyPlus.ok && lazyPlus.ast.kind === 'repeat') {
    expect(lazyPlus.ast.lazy).toBe(true);
  }

  const repeatRange = parseRegex('a{2,5}');
  expect(repeatRange.ok).toBe(true);
  if (repeatRange.ok && repeatRange.ast.kind === 'repeat') {
    expect(repeatRange.ast.min).toBe(2);
    expect(repeatRange.ast.max).toBe(5);
  }
});

test('RegexParser - Character Classes and Shorthands', () => {
  const cls = parseRegex('[a-zA-Z0-9_]');
  expect(cls.ok).toBe(true);
  if (cls.ok && cls.ast.kind === 'charClass') {
    expect(cls.ast.negated).toBe(false);
    expect(cls.ast.ranges.length).toBeGreaterThan(0);
  }

  const negated = parseRegex('[^0-9]');
  expect(negated.ok).toBe(true);
  if (negated.ok && negated.ast.kind === 'charClass') {
    expect(negated.ast.negated).toBe(true);
  }

  const digit = parseRegex('\\d+');
  expect(digit.ok).toBe(true);
  if (digit.ok) {
    expect(digit.ast.kind).toBe('repeat');
  }
});

test('RegexParser - HARD INVARIANT: Rejects Backreferences', () => {
  const r1 = parseRegex('(a)\\1');
  expect(r1.ok).toBe(false);
  if (!r1.ok) {
    expect(r1.error.code).toBe('BACKREFERENCE_UNSUPPORTED');
  }

  const r2 = parseRegex('([0-9])\\2');
  expect(r2.ok).toBe(false);
  if (!r2.ok) {
    expect(r2.error.code).toBe('BACKREFERENCE_UNSUPPORTED');
  }
});

test('RegexParser - Rejects recursion beyond depth 64', () => {
  const deep = '('.repeat(70) + 'a' + ')'.repeat(70);
  const r = parseRegex(deep);
  expect(r.ok).toBe(false);
  if (!r.ok) {
    expect(r.error.code).toBe('AST_DEPTH_EXCEEDED');
  }
});
