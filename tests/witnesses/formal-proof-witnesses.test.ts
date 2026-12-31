/**
 * Formal proof witness tests — Vitest.
 *
 * Every vector in tests/fixtures/formal-proof-vectors.json is executed against
 * the real public exports from packages/core/src/index.ts:
 * - ReDoS ambiguity detection (EDA must not be a shallow nested-quantifier check)
 * - Scalpel auto-repair followed by Hopcroft equivalence proof
 * - Discriminating Hopcroft negative controls with concrete counterexamples
 */
import { readFileSync } from 'fs';
import { describe, expect, it } from 'vitest';
import {
  analyzeReDoS,
  parseRegex,
  proveEquivalence,
  repairRegex,
} from '../../packages/core/src/index.ts';
import type {
  AmbiguityClass,
  HopcroftEquivalenceProof,
  RedosVulnCategory,
  RegexAstNode,
} from '../../packages/core/src/index.ts';

interface RedosExpect {
  readonly ambiguity: AmbiguityClass;
  readonly vulnerable: boolean;
  readonly vulnCategory: RedosVulnCategory;
  readonly requiresWitness: boolean;
}

interface RepairExpect {
  readonly equivalent: boolean;
  readonly relation: HopcroftEquivalenceProof['relation'];
  readonly repairedAmbiguity: AmbiguityClass;
  readonly appliedRule: RedosVulnCategory;
  readonly repairedPattern: string;
}

interface EquivalenceExpect {
  readonly equivalent: boolean;
  readonly relation: HopcroftEquivalenceProof['relation'];
  readonly onlyInOriginalWitness: string | null;
  readonly onlyInRepairedWitness: string | null;
}

interface RedosVector {
  readonly id: string;
  readonly kind: 'redos';
  readonly pattern: string;
  readonly expect: RedosExpect;
}

interface RepairVector {
  readonly id: string;
  readonly kind: 'repair';
  readonly pattern: string;
  readonly expect: RepairExpect;
}

interface EquivalenceVector {
  readonly id: string;
  readonly kind: 'equivalence';
  readonly original: string;
  readonly repaired: string;
  readonly expect: EquivalenceExpect;
}

type FormalProofVector = RedosVector | RepairVector | EquivalenceVector;

const vectors = JSON.parse(
  readFileSync(new URL('../fixtures/formal-proof-vectors.json', import.meta.url), 'utf8'),
) as readonly FormalProofVector[];

function parseOrThrow(pattern: string): RegexAstNode {
  const parsed = parseRegex(pattern);
  if (!parsed.ok) {
    throw new Error(`Vector pattern failed to parse: ${pattern}: ${parsed.error.message}`);
  }
  return parsed.ast;
}

function assertRedosVector(vector: RedosVector): void {
  const analysis = analyzeReDoS(parseOrThrow(vector.pattern));
  expect(analysis.ambiguity).toBe(vector.expect.ambiguity);
  expect(analysis.vulnerable).toBe(vector.expect.vulnerable);
  expect(analysis.vulnCategory).toBe(vector.expect.vulnCategory);

  if (vector.expect.requiresWitness) {
    const witness = analysis.witness;
    expect(witness).not.toBeNull();
    expect(analysis.spencerResult).not.toBeNull();
    expect(analysis.lazyDfaTelemetry).not.toBeNull();
    if (witness !== null) {
      expect(witness.prefix).toBeTypeOf('string');
      expect(witness.pump.length).toBeGreaterThan(0);
      expect(witness.failSuffix.length).toBeGreaterThan(0);
      expect(witness.sampleAttack).toBe(
        witness.prefix + witness.pump.repeat(witness.pumpCount) + witness.failSuffix,
      );
      expect(witness.sampleAttack.length).toBeGreaterThan(0);
    }
  } else {
    expect(analysis.witness).toBeNull();
    expect(analysis.spencerResult).toBeNull();
    expect(analysis.lazyDfaTelemetry).toBeNull();
  }
}

function assertRepairVector(vector: RepairVector): void {
  const repaired = repairRegex(parseOrThrow(vector.pattern));
  expect(repaired.repairedAmbiguity).toBe(vector.expect.repairedAmbiguity);
  expect(repaired.proof.equivalent).toBe(vector.expect.equivalent);
  expect(repaired.proof.relation).toBe(vector.expect.relation);
  expect(repaired.proof.onlyInOriginalWitness).toBeNull();
  expect(repaired.proof.onlyInRepairedWitness).toBeNull();
  expect(repaired.appliedRules).toContain(vector.expect.appliedRule);
  expect(repaired.repairedPattern).toBe(vector.expect.repairedPattern);
}

function assertEquivalenceVector(vector: EquivalenceVector): void {
  const proof = proveEquivalence(
    parseOrThrow(vector.original),
    parseOrThrow(vector.repaired),
  );
  expect(proof.equivalent).toBe(vector.expect.equivalent);
  expect(proof.relation).toBe(vector.expect.relation);
  expect(proof.onlyInOriginalWitness).toBe(vector.expect.onlyInOriginalWitness);
  expect(proof.onlyInRepairedWitness).toBe(vector.expect.onlyInRepairedWitness);

  if (proof.onlyInOriginalWitness !== null) {
    expect(proof.onlyInOriginalWitness.length).toBeGreaterThan(0);
  }
  if (proof.onlyInRepairedWitness !== null) {
    expect(proof.onlyInRepairedWitness.length).toBeGreaterThan(0);
  }
}

describe('Formal proof vectors (fixture-driven)', () => {
  expect(vectors.length).toBeGreaterThan(0);

  for (const vector of vectors) {
    it(vector.id, () => {
      switch (vector.kind) {
        case 'redos':
          assertRedosVector(vector);
          break;
        case 'repair':
          assertRepairVector(vector);
          break;
        case 'equivalence':
          assertEquivalenceVector(vector);
          break;
        default: {
          const unreachable: never = vector;
          throw new Error(`Unhandled formal proof vector: ${JSON.stringify(unreachable)}`);
        }
      }
    });
  }
});
