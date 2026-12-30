import test from 'node:test';
import assert from 'node:assert/strict';
import { parseRegex, RegexCompileError } from '../../packages/core/src/regex/parser.ts';

test('RegexParser - Literals and Concatenation', () => {
  const ast = parseRegex('abc');
  assert.strictEqual(ast.type, 'concat');
  if (ast.type === 'concat') {
    assert.strictEqual(ast.children.length, 3);
    assert.strictEqual(ast.children[0].type, 'literal');
    assert.strictEqual((ast.children[0] as any).codePoint, 0x61); // 'a'
  }
});

test('RegexParser - Alternation', () => {
  const ast = parseRegex('a|b|c');
  assert.strictEqual(ast.type, 'alt');
  if (ast.type === 'alt') {
    assert.strictEqual(ast.children.length, 3);
  }
});

test('RegexParser - Quantifiers', () => {
  const star = parseRegex('a*');
  assert.strictEqual(star.type, 'star');
  if (star.type === 'star') {
    assert.strictEqual(star.greedy, true);
  }

  const lazyPlus = parseRegex('a+?');
  assert.strictEqual(lazyPlus.type, 'plus');
  if (lazyPlus.type === 'plus') {
    assert.strictEqual(lazyPlus.greedy, false);
  }

  const repeatRange = parseRegex('a{2,5}');
  assert.strictEqual(repeatRange.type, 'repeat');
  if (repeatRange.type === 'repeat') {
    assert.strictEqual(repeatRange.min, 2);
    assert.strictEqual(repeatRange.max, 5);
  }
});

test('RegexParser - Character Classes and Shorthands', () => {
  const cls = parseRegex('[a-zA-Z0-9_]');
  assert.strictEqual(cls.type, 'class');
  if (cls.type === 'class') {
    assert.strictEqual(cls.negated, false);
    assert.ok(cls.ranges.length > 0);
  }

  const negated = parseRegex('[^0-9]');
  assert.strictEqual(negated.type, 'class');
  if (negated.type === 'class') {
    assert.strictEqual(negated.negated, true);
  }

  const digit = parseRegex('\\d+');
  assert.strictEqual(digit.type, 'plus');
});

test('RegexParser - HARD INVARIANT: Rejects Backreferences', () => {
  assert.throws(
    () => parseRegex('(a)\\1'),
    (err: any) => {
      assert.ok(err instanceof RegexCompileError);
      assert.match(err.message, /Backreferences \(\\1\) are forbidden/);
      return true;
    },
  );

  assert.throws(
    () => parseRegex('([0-9])\\2'),
    (err: any) => {
      assert.ok(err instanceof RegexCompileError);
      assert.match(err.message, /Backreferences \(\\2\) are forbidden/);
      return true;
    },
  );
});

test('RegexParser - Rejects recursion beyond depth 64', () => {
  const deep = '('.repeat(70) + 'a' + ')'.repeat(70);
  assert.throws(
    () => parseRegex(deep),
    (err: any) => {
      assert.ok(err instanceof RegexCompileError);
      assert.match(err.message, /AST recursion limit/);
      return true;
    },
  );
});
