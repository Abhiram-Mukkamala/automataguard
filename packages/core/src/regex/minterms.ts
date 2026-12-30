/**
 * @file minterms.ts
 * @description Minterm partitioning for alphabet compression over 0..0x10FFFF Unicode range.
 * Reduces 1.1 million Unicode codepoints to <= 200 disjoint elementary equivalence classes.
 * Zero native RegExp usage.
 */

import type { ASTNode } from '../types.ts';

export interface CodePointRange {
  start: number;
  end: number;
}

export interface Minterm {
  id: number;
  ranges: CodePointRange[];
}

export interface MintermPartition {
  count: number;
  classCount: number;
  partitionPoints: number[];
  boundaries: Uint32Array;
  classIds: Uint16Array;
  minterms: Minterm[];
  classify(codePoint: number): number;
}

export class MintermBuilder {
  private predicates: CodePointRange[][] = [];

  constructor(ast: ASTNode) {
    this.collectPredicates(ast);
  }

  private collectPredicates(node: any): void {
    if (!node) return;
    const kind = node.type || node.kind;

    switch (kind) {
      case 'literal':
        this.predicates.push([{ start: node.codePoint, end: node.codePoint }]);
        break;

      case 'class':
      case 'charClass': {
        if (node.ranges) {
          for (const r of node.ranges) {
            const start = Array.isArray(r) ? r[0] : r.start;
            const end = Array.isArray(r) ? r[1] : r.end;
            this.predicates.push([{ start, end }]);
          }
        }
        break;
      }

      case 'dot':
        this.predicates.push([
          { start: 0x00, end: 0x09 },
          { start: 0x0b, end: 0x0c },
          { start: 0x0e, end: 0x10ffff },
        ]);
        break;

      case 'concat':
      case 'alt':
        const children = node.children || node.branches || [];
        for (const child of children) {
          this.collectPredicates(child);
        }
        break;

      case 'star':
      case 'plus':
      case 'quest':
      case 'repeat':
      case 'group':
      case 'lookaround':
        if (node.child) this.collectPredicates(node.child);
        break;

      case 'intersect':
        if (node.left) this.collectPredicates(node.left);
        if (node.right) this.collectPredicates(node.right);
        break;
    }
  }

  public build(): MintermPartition {
    const pointsSet = new Set<number>([0, 0x10ffff + 1]);

    for (const pred of this.predicates) {
      for (const range of pred) {
        pointsSet.add(range.start);
        if (range.end < 0x10ffff) {
          pointsSet.add(range.end + 1);
        }
      }
    }

    const partitionPoints = Array.from(pointsSet).sort((a, b) => a - b);
    const signatureMap = new Map<string, number>();
    const mintermRanges = new Map<number, CodePointRange[]>();
    const classIds: number[] = [];

    for (let i = 0; i < partitionPoints.length - 1; i++) {
      const start = partitionPoints[i];
      const end = partitionPoints[i + 1] - 1;
      const sample = start;

      const sigParts: number[] = [];
      for (let pIdx = 0; pIdx < this.predicates.length; pIdx++) {
        const pred = this.predicates[pIdx];
        const satisfies = pred.some((r) => sample >= r.start && sample <= r.end);
        if (satisfies) {
          sigParts.push(pIdx);
        }
      }

      const sigKey = sigParts.join(',');
      let mintermId = signatureMap.get(sigKey);

      if (mintermId === undefined) {
        mintermId = signatureMap.size;
        signatureMap.set(sigKey, mintermId);
        mintermRanges.set(mintermId, []);
      }

      classIds.push(mintermId);
      mintermRanges.get(mintermId)!.push({ start, end });
    }

    const count = signatureMap.size;
    const minterms: Minterm[] = [];
    for (let id = 0; id < count; id++) {
      minterms.push({ id, ranges: mintermRanges.get(id) || [] });
    }

    const boundaries = Uint32Array.from(partitionPoints);
    const classIdsArr = Uint16Array.from(classIds);

    const partition: MintermPartition = {
      count,
      classCount: count,
      partitionPoints,
      boundaries,
      classIds: classIdsArr,
      minterms,
      classify(codePoint: number): number {
        return MintermBuilder.getMintermId(this, codePoint);
      },
    };

    return partition;
  }

  public static getMintermId(partition: MintermPartition, codePoint: number): number {
    const pts = partition.partitionPoints;
    let low = 0;
    let high = pts.length - 2;

    while (low <= high) {
      const mid = Math.floor((low + high) / 2);
      const start = pts[mid];
      const nextStart = pts[mid + 1];

      if (codePoint >= start && codePoint < nextStart) {
        for (const m of partition.minterms) {
          for (const r of m.ranges) {
            if (codePoint >= r.start && codePoint <= r.end) {
              return m.id;
            }
          }
        }
        return 0;
      }

      if (codePoint < start) {
        high = mid - 1;
      } else {
        low = mid + 1;
      }
    }

    return 0;
  }
}

export function computeMinterms(ast: ASTNode): MintermPartition {
  return new MintermBuilder(ast).build();
}
