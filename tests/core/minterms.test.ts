import test from 'node:test';
import assert from 'node:assert/strict';
import { parseRegex } from '../../packages/core/src/regex/parser.ts';
import { computeMinterms, MintermBuilder } from '../../packages/core/src/regex/minterms.ts';

test('MintermBuilder - Disjoint elementary partitioning', () => {
  // Pattern with overlapping sets: [a-z] and [m-z]
  const ast = parseRegex('[a-z]|[m-z]');
  const partition = computeMinterms(ast);

  assert.ok(partition.count >= 2);
  assert.ok(partition.partitionPoints.length > 2);

  // 'a' (0x61) is in [a-z] but not [m-z]
  const mintermA = MintermBuilder.getMintermId(partition, 0x61);
  // 'n' (0x6e) is in both [a-z] and [m-z]
  const mintermN = MintermBuilder.getMintermId(partition, 0x6e);
  // '1' (0x31) is in neither
  const minterm1 = MintermBuilder.getMintermId(partition, 0x31);

  assert.notStrictEqual(mintermA, mintermN);
  assert.notStrictEqual(mintermA, minterm1);
});
