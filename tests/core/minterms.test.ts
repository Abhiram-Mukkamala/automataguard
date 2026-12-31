import { test, expect } from 'vitest';
import { parseAst } from './parse-helper.ts';
import { computeMinterms, MintermBuilder } from '../../packages/core/src/regex/minterms.ts';

test('MintermBuilder - Disjoint elementary partitioning', () => {
  const ast = parseAst('[a-z]|[m-z]');
  const partition = computeMinterms(ast);

  expect(partition.classCount).toBeGreaterThanOrEqual(2);

  // 'a' (0x61) is in [a-z] but not [m-z]
  const mintermA = partition.classify(0x61);
  // 'n' (0x6e) is in both [a-z] and [m-z]
  const mintermN = partition.classify(0x6e);
  // '1' (0x31) is in neither
  const minterm1 = partition.classify(0x31);

  expect(mintermA).not.toBe(mintermN);
  expect(mintermA).not.toBe(minterm1);
});
