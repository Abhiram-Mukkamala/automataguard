import { test, expect } from 'vitest';
import { parseAst } from './parse-helper.ts';
import { computeMinterms } from '../../packages/core/src/regex/minterms.ts';
import { compileNFA } from '../../packages/core/src/regex/nfa.ts';
import { LazyDFA } from '../../packages/core/src/regex/lazy-dfa.ts';

test('LazyDFA - 0-character idle streaming holdback state', () => {
  const ast = parseAst('\\d{12}');
  const partition = computeMinterms(ast);
  const nfa = compileNFA(ast);
  const dfa = new LazyDFA(nfa, partition);

  // At stream start (state 0), DFA is idle -> 0 chars need to be held back!
  expect(dfa.isIdle(dfa.startStateId)).toBe(true);

  // Step with non-digit 'x' -> drops to dead state, still idle
  const deadState = dfa.step(dfa.startStateId, 'x'.charCodeAt(0));
  expect(dfa.isIdle(deadState)).toBe(true);

  // Step with digit '1' -> enters active prefix matching state (not idle! Hold back prefix)
  const activeState = dfa.step(dfa.startStateId, '1'.charCodeAt(0));
  expect(dfa.isIdle(activeState)).toBe(false);
});

test('LazyDFA - Linear Time Full Matching', () => {
  const ast = parseAst('(secret|token|apikey)-[0-9]{4}');
  const partition = computeMinterms(ast);
  const nfa = compileNFA(ast);
  const dfa = new LazyDFA(nfa, partition);

  expect(dfa.test('secret-1234')).toBe(true);
  expect(dfa.test('token-9999')).toBe(true);
  expect(dfa.test('apikey-0000')).toBe(true);
  expect(dfa.test('password-1234')).toBe(false);
  expect(dfa.test('token-123')).toBe(false);
});
