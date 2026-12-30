import test from 'node:test';
import assert from 'node:assert/strict';
import { parseRegex } from '../../packages/core/src/regex/parser.ts';
import { computeMinterms } from '../../packages/core/src/regex/minterms.ts';
import { compileNFA } from '../../packages/core/src/regex/nfa.ts';
import { LazyDFA } from '../../packages/core/src/regex/lazy-dfa.ts';

test('LazyDFA - 0-character idle streaming holdback state', () => {
  const ast = parseRegex('\\d{12}'); // 12-digit Aadhaar
  const partition = computeMinterms(ast);
  const nfa = compileNFA(ast);
  const dfa = new LazyDFA(nfa, partition);

  // At stream start (state 0), DFA is idle -> 0 chars need to be held back!
  assert.strictEqual(dfa.isIdle(dfa.startStateId), true);

  // Step with non-digit 'x' -> drops to dead state, still idle
  const deadState = dfa.step(dfa.startStateId, 'x'.charCodeAt(0));
  assert.strictEqual(dfa.isIdle(deadState), true);

  // Step with digit '1' -> enters active prefix matching state (not idle! Hold back prefix)
  const activeState = dfa.step(dfa.startStateId, '1'.charCodeAt(0));
  assert.strictEqual(dfa.isIdle(activeState), false);
});

test('LazyDFA - Linear Time Full Matching', () => {
  const ast = parseRegex('(secret|token|apikey)-[0-9]{4}');
  const partition = computeMinterms(ast);
  const nfa = compileNFA(ast);
  const dfa = new LazyDFA(nfa, partition);

  assert.strictEqual(dfa.test('secret-1234'), true);
  assert.strictEqual(dfa.test('token-9999'), true);
  assert.strictEqual(dfa.test('apikey-0000'), true);
  assert.strictEqual(dfa.test('password-1234'), false);
  assert.strictEqual(dfa.test('token-123'), false);
});
