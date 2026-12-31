import { test, expect } from 'vitest';
import { parseAst } from './parse-helper.ts';
import { SpencerVM } from '../../packages/core/src/regex/spencer-vm.ts';
import { analyzeReDoS } from '../../packages/core/src/regex/redos.ts';
import { repairRegex } from '../../packages/core/src/regex/repair.ts';
import { proveEquivalence } from '../../packages/core/src/regex/hopcroft.ts';

test('SpencerVM - Step-Count Race Demonstrates Backtracking Blowup', () => {
  const ast = parseAst('(a+)+b');
  const vm = new SpencerVM(ast, 50_000);

  // Short attack string: 15 'a's without 'b'
  const result = vm.match('a'.repeat(15));
  expect(result.matched).toBe(false);
  expect(result.steps).toBeGreaterThan(10_000);
});

test('ReDoSAnalyzer - EDA Ambiguity Detection and Attack Witness', () => {
  const ast = parseAst('(a+)+b');
  const analysis = analyzeReDoS(ast);

  expect(analysis.vulnerable).toBe(true);
  expect(analysis.type).toBe('EDA');
  expect(analysis.complexity).toBe('O(2^n)');
  expect(analysis.attackWitness.length).toBeGreaterThan(0);
  expect(analysis.attackWitness.endsWith('!')).toBe(true);
});

test('RegexScalpel - AST Auto-Repair for Nested Quantifiers', () => {
  const ast = parseAst('(a+)+');
  const repair = repairRegex(ast);

  expect(repair.repairedPattern).toBe('a+');
  expect(repair.appliedRules.length).toBeGreaterThan(0);
  expect(repair.appliedRules[0]).toContain('NQ');
});

test('HopcroftEquivalenceProver - Proves Equivalent vs Non-Equivalent Patterns', () => {
  const astOriginal = parseAst('(a+)+');
  const astRepaired = parseAst('a+');
  const proofEquivalent = proveEquivalence(astOriginal, astRepaired);

  expect(proofEquivalent.equivalent).toBe(true);
  expect(proofEquivalent.counterexample).toBeUndefined();

  const astDiff = parseAst('b+');
  const proofDiff = proveEquivalence(astOriginal, astDiff);

  expect(proofDiff.equivalent).toBe(false);
  expect(proofDiff.counterexample).toBeDefined();
  expect(proofDiff.counterexample!.length).toBeGreaterThan(0);
});
