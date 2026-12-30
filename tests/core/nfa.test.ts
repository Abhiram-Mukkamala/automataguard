import test from 'node:test';
import assert from 'node:assert/strict';
import { parseRegex } from '../../packages/core/src/regex/parser.ts';
import { compileNFA, PikeVM } from '../../packages/core/src/regex/nfa.ts';

test('NFA & PikeVM - Basic Matching', () => {
  const ast = parseRegex('foo|bar');
  const nfa = compileNFA(ast);
  const vm = new PikeVM(nfa);

  assert.strictEqual(vm.test('foo'), true);
  assert.strictEqual(vm.test('bar'), true);
  assert.strictEqual(vm.test('baz'), false);
  assert.strictEqual(vm.test('fo'), false);
});

test('NFA & PikeVM - Aadhaar-like 12-digit pattern', () => {
  const ast = parseRegex('\\d{12}');
  const nfa = compileNFA(ast);
  const vm = new PikeVM(nfa);

  assert.strictEqual(vm.test('123456789012'), true);
  assert.strictEqual(vm.test('12345678901'), false);
  assert.strictEqual(vm.test('1234567890123'), false);
  assert.strictEqual(vm.test('1234abcd5678'), false);
});

test('NFA & PikeVM - Substring Search', () => {
  const ast = parseRegex('sk-[a-zA-Z0-9]{8}');
  const nfa = compileNFA(ast);
  const vm = new PikeVM(nfa);

  const text = 'Bearer sk-abcdef12 in authorization header';
  const match = vm.search(text);

  assert.ok(match !== null);
  assert.strictEqual(text.slice(match.start, match.end), 'sk-abcdef12');
});

test('NFA & PikeVM - ReDoS Immunity Linear Execution Guarantee', () => {
  // Vulnerable pattern that causes catastrophic backtracking in Spencer engines: (a+)+b
  const ast = parseRegex('(a+)+b');
  const nfa = compileNFA(ast);
  const vm = new PikeVM(nfa);

  const t0 = performance.now();
  // 30 'a's without 'b' at the end. In V8 RegExp this would take >1 second or freeze.
  const input = 'a'.repeat(30);
  const matched = vm.test(input);
  const elapsed = performance.now() - t0;

  assert.strictEqual(matched, false);
  // Guarantee linear time: must finish in under 20 milliseconds
  assert.ok(elapsed < 20, `Execution took ${elapsed}ms, expected < 20ms linear time`);
});
