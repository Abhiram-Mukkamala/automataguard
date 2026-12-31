import { test, expect } from 'vitest';
import { parseAst } from './parse-helper.ts';
import { compileNFA, PikeVM } from '../../packages/core/src/regex/nfa.ts';

test('NFA & PikeVM - Basic Matching', () => {
  const ast = parseAst('foo|bar');
  const nfa = compileNFA(ast);
  const vm = new PikeVM(nfa);

  expect(vm.test('foo')).toBe(true);
  expect(vm.test('bar')).toBe(true);
  expect(vm.test('baz')).toBe(false);
  expect(vm.test('fo')).toBe(false);
});

test('NFA & PikeVM - Aadhaar-like 12-digit pattern', () => {
  const ast = parseAst('\\d{12}');
  const nfa = compileNFA(ast);
  const vm = new PikeVM(nfa);

  expect(vm.test('123456789012')).toBe(true);
  expect(vm.test('12345678901')).toBe(false);
  expect(vm.test('1234567890123')).toBe(false);
  expect(vm.test('1234abcd5678')).toBe(false);
});

test('NFA & PikeVM - Substring Search', () => {
  const ast = parseAst('sk-[a-zA-Z0-9]{8}');
  const nfa = compileNFA(ast);
  const vm = new PikeVM(nfa);

  const text = 'Bearer sk-abcdef12 in authorization header';
  const match = vm.search(text);

  expect(match).not.toBeNull();
  expect(text.slice(match!.start, match!.end)).toBe('sk-abcdef12');
});

test('NFA & PikeVM - ReDoS Immunity Linear Execution Guarantee', () => {
  const ast = parseAst('(a+)+b');
  const nfa = compileNFA(ast);
  const vm = new PikeVM(nfa);

  const t0 = performance.now();
  const input = 'a'.repeat(30);
  const matched = vm.test(input);
  const elapsed = performance.now() - t0;

  expect(matched).toBe(false);
  expect(elapsed).toBeLessThan(20);
});
