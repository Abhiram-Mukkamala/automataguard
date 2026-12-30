import test from 'node:test';
import assert from 'node:assert/strict';
import { parseRegex } from '../../packages/core/src/regex/parser.ts';
import { SpencerVM } from '../../packages/core/src/regex/spencer-vm.ts';
import { analyzeReDoS } from '../../packages/core/src/regex/redos.ts';
import { repairRegex } from '../../packages/core/src/regex/repair.ts';
import { proveEquivalence } from '../../packages/core/src/regex/hopcroft.ts';

test('SpencerVM - Step-Count Race Demonstrates Backtracking Blowup', () => {
  const ast = parseRegex('(a+)+b');
  const vm = new SpencerVM(ast, 50_000);

  // Short attack string: 15 'a's without 'b'
  const result = vm.match('a'.repeat(15));
  assert.strictEqual(result.matched, false);
  // Backtracking explores exponential branches -> steps must be > 10,000
  assert.ok(result.steps > 10_000, `Expected > 10,000 steps, got ${result.steps}`);
});

test('ReDoSAnalyzer - EDA Ambiguity Detection and Attack Witness', () => {
  const ast = parseRegex('(a+)+b');
  const analysis = analyzeReDoS(ast);

  assert.strictEqual(analysis.vulnerable, true);
  assert.strictEqual(analysis.type, 'EDA');
  assert.strictEqual(analysis.complexity, 'O(2^n)');
  assert.ok(analysis.attackWitness.length > 0);
  assert.ok(analysis.attackWitness.endsWith('!'));
});

test('RegexScalpel - AST Auto-Repair for Nested Quantifiers', () => {
  const ast = parseRegex('(a+)+');
  const repair = repairRegex(ast);

  assert.strictEqual(repair.repairedPattern, 'a+');
  assert.ok(repair.appliedRules.length > 0);
  assert.match(repair.appliedRules[0], /NQ/);
});

test('HopcroftEquivalenceProver - Proves Equivalent vs Non-Equivalent Patterns', () => {
  // 1. Equivalent: (a+)+ and a+ recognize the exact same regular language
  const astOriginal = parseRegex('(a+)+');
  const astRepaired = parseRegex('a+');
  const proofEquivalent = proveEquivalence(astOriginal, astRepaired);

  assert.strictEqual(proofEquivalent.equivalent, true);
  assert.strictEqual(proofEquivalent.counterexample, undefined);

  // 2. Non-Equivalent: a+ and b+
  const astDiff = parseRegex('b+');
  const proofDiff = proveEquivalence(astOriginal, astDiff);

  assert.strictEqual(proofDiff.equivalent, false);
  assert.ok(proofDiff.counterexample !== undefined);
  assert.ok(proofDiff.counterexample.length > 0);
});
