/**
 * Disjoint Unicode equivalence classes for AST character predicates.
 * Classification uses a binary search over sorted interval boundaries.
 */

import type { CharRange, MintermPartition, RegexAstNode } from '../types.ts';

export interface CodePointRange {
  readonly start: number;
  readonly end: number;
}

export interface Minterm {
  readonly id: number;
  readonly ranges: readonly CodePointRange[];
}

export interface BuiltMintermPartition extends MintermPartition {
  readonly count: number;
  readonly partitionPoints: readonly number[];
  readonly minterms: readonly Minterm[];
}

interface Predicate {
  readonly ranges: readonly CharRange[];
  readonly negated: boolean;
}

const UNICODE_END = 0x110000;

export class MintermBuilder {
  private readonly predicates: Predicate[] = [];

  constructor(ast: RegexAstNode) {
    this.collectPredicates(ast);
  }

  private collectPredicates(node: RegexAstNode): void {
    switch (node.kind) {
      case 'empty':
      case 'anchor':
        return;
      case 'literal':
        this.predicates.push({ ranges: [[node.codePoint, node.codePoint]], negated: false });
        return;
      case 'charClass':
        for (const range of node.ranges) {
          this.predicates.push({ ranges: [range], negated: node.negated });
        }
        return;
      case 'dot':
        this.predicates.push({
          ranges: [[0, 0x09], [0x0b, 0x0c], [0x0e, 0x10ffff]],
          negated: false,
        });
        return;
      case 'concat':
        for (const child of node.children) this.collectPredicates(child);
        return;
      case 'alt':
        for (const child of node.branches) this.collectPredicates(child);
        return;
      case 'repeat':
      case 'group':
      case 'lookaround':
        this.collectPredicates(node.child);
        return;
      case 'intersect':
        this.collectPredicates(node.left);
        this.collectPredicates(node.right);
        return;
    }
  }

  public build(): BuiltMintermPartition {
    const boundarySet = new Set<number>([0, UNICODE_END]);
    for (const predicate of this.predicates) {
      for (const [start, end] of predicate.ranges) {
        const boundedStart = Math.max(0, Math.min(0x10ffff, start));
        const boundedEnd = Math.max(boundedStart, Math.min(0x10ffff, end));
        boundarySet.add(boundedStart);
        if (boundedEnd < 0x10ffff) boundarySet.add(boundedEnd + 1);
      }
    }

    const boundaries = Uint32Array.from([...boundarySet].sort((a, b) => a - b));
    const signatureToId = new Map<string, number>();
    const classIds = new Uint16Array(Math.max(0, boundaries.length - 1));
    const mintermRanges: CodePointRange[][] = [];

    for (let index = 0; index < classIds.length; index++) {
      const sample = boundaries[index] ?? 0;
      const signature = this.predicates.map((predicate) => {
        const contained = predicate.ranges.some(([start, end]) => sample >= start && sample <= end);
        return predicate.negated ? !contained : contained;
      });
      const key = signature.map((matches) => (matches ? '1' : '0')).join('');
      let id = signatureToId.get(key);
      if (id === undefined) {
        id = signatureToId.size;
        if (id > 0xffff) throw new RangeError('Minterm class count exceeds the Uint16 contract');
        signatureToId.set(key, id);
        mintermRanges.push([]);
      }
      classIds[index] = id;
      const start = boundaries[index] ?? 0;
      const nextBoundary = boundaries[index + 1] ?? UNICODE_END;
      const ranges = mintermRanges[id];
      if (ranges !== undefined) ranges.push({ start, end: nextBoundary - 1 });
    }

    const minterms = mintermRanges.map((ranges, id): Minterm => ({ id, ranges }));
    const partitionPoints = [...boundaries];
    const classCount = signatureToId.size;
    const partition: BuiltMintermPartition = {
      classCount,
      count: classCount,
      boundaries,
      classIds,
      partitionPoints,
      minterms,
      classify(codePoint: number): number {
        if (!Number.isInteger(codePoint) || codePoint < 0 || codePoint > 0x10ffff) return 0;
        let low = 0;
        let high = boundaries.length - 1;
        while (low <= high) {
          const middle = Math.floor((low + high) / 2);
          const boundary = boundaries[middle];
          if (boundary === undefined) return 0;
          if (boundary <= codePoint) low = middle + 1;
          else high = middle - 1;
        }
        const id = classIds[high];
        return id ?? 0;
      },
    };
    return partition;
  }

  public static getMintermId(partition: BuiltMintermPartition, codePoint: number): number {
    return partition.classify(codePoint);
  }
}

export function computeMinterms(ast: RegexAstNode): BuiltMintermPartition {
  return new MintermBuilder(ast).build();
}
