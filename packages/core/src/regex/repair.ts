/** AST-based ReDoS repair transformations (NQ, QOD, QOA) with proof re-verification. */

import type {
  CharRange,
  RedosVulnCategory,
  RegexAstNode,
  RepairResult,
} from '../types.ts';
import { parseRegex } from './parser.ts';
import { analyzeReDoS } from './redos.ts';
import { proveEquivalence } from './hopcroft.ts';

export interface ScalpelRepairResult extends RepairResult {
  readonly repairedAst: RegexAstNode;
}

const WORD_RANGES: readonly CharRange[] = [
  [0x30, 0x39],
  [0x41, 0x5a],
  [0x5f, 0x5f],
  [0x61, 0x7a],
];
const DIGIT_RANGES: readonly CharRange[] = [[0x30, 0x39]];
const SPACE_RANGES: readonly CharRange[] = [
  [0x09, 0x0d],
  [0x20, 0x20],
  [0x00a0, 0x00a0],
  [0x1680, 0x1680],
  [0x2000, 0x200a],
  [0x2028, 0x2029],
  [0x202f, 0x202f],
  [0x205f, 0x205f],
  [0x3000, 0x3000],
  [0xfeff, 0xfeff],
];
const DOT_RANGES: readonly CharRange[] = [
  [0x00, 0x09],
  [0x0b, 0x0c],
  [0x0e, 0x2027],
  [0x202a, 0x10ffff],
];

interface FlattenedRepeat {
  readonly min: number;
  readonly max: number | null;
}

export class RegexScalpel {
  private appliedRules: RedosVulnCategory[] = [];

  public repair(ast: RegexAstNode): ScalpelRepairResult {
    this.appliedRules = [];
    const originalPattern = this.astToPattern(ast);
    const repairedAst = this.transformNode(ast);
    const repairedPattern = this.astToPattern(repairedAst);
    const reparsed = parseRegex(repairedPattern);
    if (!reparsed.ok) {
      throw new Error(`Repaired pattern failed to parse: ${reparsed.error.message}`);
    }
    const analysis = analyzeReDoS(reparsed.ast);
    const proof = proveEquivalence(ast, reparsed.ast);
    return {
      originalPattern,
      repairedAst,
      repairedPattern,
      appliedRules: [...this.appliedRules],
      repairedAmbiguity: analysis.ambiguity,
      proof,
    };
  }

  private markApplied(rule: RedosVulnCategory): void {
    if (!this.appliedRules.includes(rule)) this.appliedRules.push(rule);
  }

  private transformNode(node: RegexAstNode): RegexAstNode {
    switch (node.kind) {
      case 'repeat':
        return this.transformRepeat(node);
      case 'concat':
        return this.transformConcat(node);
      case 'alt':
        return {
          kind: 'alt',
          branches: node.branches.map((branch) => this.transformNode(branch)),
        };
      case 'group':
        return { ...node, child: this.transformNode(node.child) };
      case 'lookaround':
        return { ...node, child: this.transformNode(node.child) };
      case 'intersect':
        return {
          kind: 'intersect',
          left: this.transformNode(node.left),
          right: this.transformNode(node.right),
        };
      case 'empty':
      case 'literal':
      case 'charClass':
      case 'dot':
      case 'anchor':
        return node;
      default:
        return unsupportedNode(node);
    }
  }

  private transformRepeat(
    node: Extract<RegexAstNode, { readonly kind: 'repeat' }>,
  ): RegexAstNode {
    let child = this.transformNode(node.child);
    const unwrapped = unwrapGroup(child);

    if (unwrapped.kind === 'alt') {
      const simplified = simplifyDisjunction(unwrapped);
      if (simplified !== unwrapped) {
        this.markApplied('QOD');
        child = simplified;
      }
    }

    const inner = unwrapGroup(child);
    if (inner.kind === 'repeat') {
      const flattened = flattenNestedRepeat(node, inner);
      if (flattened !== null) {
        this.markApplied('NQ');
        return {
          kind: 'repeat',
          child: inner.child,
          min: flattened.min,
          max: flattened.max,
          lazy: node.lazy || inner.lazy,
        };
      }
    }

    return { ...node, child };
  }

  private transformConcat(
    node: Extract<RegexAstNode, { readonly kind: 'concat' }>,
  ): RegexAstNode {
    const transformed = node.children.map((child) => this.transformNode(child));
    const merged: RegexAstNode[] = [];
    for (const child of transformed) {
      const previous = merged[merged.length - 1];
      if (previous !== undefined && previous.kind === 'repeat' && child.kind === 'repeat') {
        const combined = mergeAdjacentRepeats(previous, child);
        if (combined !== null) {
          merged[merged.length - 1] = combined;
          this.markApplied('QOA');
          continue;
        }
      }
      merged.push(child);
    }
    return { kind: 'concat', children: merged };
  }

  public astToPattern(node: RegexAstNode): string {
    switch (node.kind) {
      case 'empty':
        return '';
      case 'literal':
        return escapeLiteral(node.codePoint);
      case 'charClass':
        return classToPattern(node.ranges, node.negated);
      case 'dot':
        return '.';
      case 'anchor':
        return node.anchor === 'start'
          ? '^'
          : node.anchor === 'end'
            ? '$'
            : node.anchor === 'wordBoundary'
              ? '\\b'
              : '\\B';
      case 'concat':
        return node.children.map((child) => wrapConcatChild(child, (item) => this.astToPattern(item))).join('');
      case 'alt':
        return node.branches.map((branch) => this.astToPattern(branch)).join('|');
      case 'repeat': {
        const inner = this.wrapGroup(node.child);
        const quantifier = node.min === 0 && node.max === null
          ? '*'
          : node.min === 1 && node.max === null
            ? '+'
            : node.min === 0 && node.max === 1
              ? '?'
              : node.max === null
                ? `{${node.min},}`
                : node.min === node.max
                  ? `{${node.min}}`
                  : `{${node.min},${node.max}}`;
        return `${inner}${quantifier}${node.lazy ? '?' : ''}`;
      }
      case 'group':
        return `(${this.astToPattern(node.child)})`;
      case 'intersect':
        return `${this.wrapGroup(node.left)}&${this.wrapGroup(node.right)}`;
      case 'lookaround': {
        const marker = node.direction === 'ahead'
          ? node.positive ? '?=' : '?!'
          : node.positive ? '?<=' : '?<!';
        return `(${marker}${this.astToPattern(node.child)})`;
      }
      default:
        return unsupportedNode(node);
    }
  }

  private wrapGroup(node: RegexAstNode): string {
    const rendered = this.astToPattern(node);
    return node.kind === 'concat' || node.kind === 'alt' || node.kind === 'intersect'
      ? `(?:${rendered})`
      : rendered;
  }
}

function unwrapGroup(node: RegexAstNode): RegexAstNode {
  let current = node;
  while (current.kind === 'group') current = current.child;
  return current;
}

function flattenNestedRepeat(
  outer: Extract<RegexAstNode, { readonly kind: 'repeat' }>,
  inner: Extract<RegexAstNode, { readonly kind: 'repeat' }>,
): FlattenedRepeat | null {
  const outerMin = outer.min;
  if (inner.max === null) {
    return { min: inner.min * outerMin, max: null };
  }
  if (outer.max === null) {
    if (outerMin === 0) {
      if (inner.min > 1) return null;
    } else if (inner.max < 2 * inner.min - 1) {
      return null;
    }
    return { min: inner.min * outerMin, max: null };
  }
  if (inner.min === inner.max && outer.min === outer.max) {
    return { min: inner.min * outerMin, max: inner.max * outer.max };
  }
  return null;
}

function simplifyDisjunction(
  node: Extract<RegexAstNode, { readonly kind: 'alt' }>,
): RegexAstNode {
  const branches = node.branches;
  if (branches.length <= 1) {
    const only = branches[0];
    return only ?? { kind: 'empty' };
  }

  const rangeLists: CharRange[][] = [];
  let allCharLike = true;
  for (const branch of branches) {
    const ranges = charRangesOf(branch);
    if (ranges === null) {
      allCharLike = false;
      break;
    }
    rangeLists.push(ranges);
  }

  if (allCharLike) {
    let overlaps = false;
    for (let i = 0; i < rangeLists.length && !overlaps; i++) {
      const left = rangeLists[i];
      if (left === undefined) continue;
      for (let j = i + 1; j < rangeLists.length && !overlaps; j++) {
        const right = rangeLists[j];
        if (right !== undefined && rangesOverlap(left, right)) overlaps = true;
      }
    }
    if (!overlaps) return node;
    const combined: CharRange[] = [];
    for (const ranges of rangeLists) {
      for (const range of ranges) combined.push(range);
    }
    return rangesToNode(normalizeRanges(combined));
  }

  const seen = new Set<string>();
  const unique: RegexAstNode[] = [];
  for (const branch of branches) {
    const key = renderKey(branch);
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(branch);
  }
  if (unique.length === branches.length) return node;
  if (unique.length === 1) {
    const single = unique[0];
    return single ?? { kind: 'empty' };
  }
  return { kind: 'alt', branches: unique };
}

function mergeAdjacentRepeats(
  left: Extract<RegexAstNode, { readonly kind: 'repeat' }>,
  right: Extract<RegexAstNode, { readonly kind: 'repeat' }>,
): RegexAstNode | null {
  const leftAtom = unwrapGroup(left.child);
  const rightAtom = unwrapGroup(right.child);
  const leftKey = charAtomKey(leftAtom);
  const rightKey = charAtomKey(rightAtom);
  if (leftKey === null || rightKey === null || leftKey !== rightKey) return null;
  const max = left.max === null || right.max === null ? null : left.max + right.max;
  return {
    kind: 'repeat',
    child: leftAtom,
    min: left.min + right.min,
    max,
    lazy: left.lazy && right.lazy,
  };
}

function charAtomKey(node: RegexAstNode): string | null {
  switch (node.kind) {
    case 'literal':
      return `L:${node.codePoint}`;
    case 'charClass': {
      const normalized = normalizeRanges(node.ranges);
      const parts = normalized.map(([start, end]) => `${start}-${end}`).join(',');
      return `C:${node.negated ? '1' : '0'}:${parts}`;
    }
    case 'dot':
      return 'DOT';
    default:
      return null;
  }
}

function charRangesOf(node: RegexAstNode): CharRange[] | null {
  const current = unwrapGroup(node);
  switch (current.kind) {
    case 'literal':
      return [[current.codePoint, current.codePoint]];
    case 'charClass':
      return current.negated ? complementRanges(current.ranges) : normalizeRanges(current.ranges);
    case 'dot':
      return [...DOT_RANGES];
    default:
      return null;
  }
}

function rangesOverlap(left: readonly CharRange[], right: readonly CharRange[]): boolean {
  for (const [ls, le] of left) {
    for (const [rs, re] of right) {
      if (ls <= re && rs <= le) return true;
    }
  }
  return false;
}

function normalizeRanges(ranges: readonly CharRange[]): CharRange[] {
  const sorted = [...ranges].sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const merged: CharRange[] = [];
  for (const range of sorted) {
    const last = merged[merged.length - 1];
    if (last !== undefined && range[0] <= last[1] + 1) {
      if (range[1] > last[1]) merged[merged.length - 1] = [last[0], range[1]];
    } else {
      merged.push([range[0], range[1]]);
    }
  }
  return merged;
}

function complementRanges(ranges: readonly CharRange[]): CharRange[] {
  const normalized = normalizeRanges(ranges);
  const result: CharRange[] = [];
  let cursor = 0;
  for (const [start, end] of normalized) {
    if (cursor < start) result.push([cursor, start - 1]);
    if (end + 1 > cursor) cursor = end + 1;
  }
  if (cursor <= 0x10ffff) result.push([cursor, 0x10ffff]);
  return result;
}

function rangesToNode(ranges: readonly CharRange[]): RegexAstNode {
  if (ranges.length === 0) return { kind: 'empty' };
  if (ranges.length === 1) {
    const only = ranges[0];
    if (only !== undefined && only[0] === only[1]) {
      return { kind: 'literal', codePoint: only[0] };
    }
  }
  return { kind: 'charClass', ranges, negated: false };
}

function renderKey(node: RegexAstNode): string {
  switch (node.kind) {
    case 'empty':
      return 'empty';
    case 'literal':
      return `L${node.codePoint}`;
    case 'charClass': {
      const parts = node.ranges.map(([start, end]) => `${start}-${end}`).join(',');
      return `C${node.negated ? '^' : ''}:${parts}`;
    }
    case 'dot':
      return 'dot';
    case 'anchor':
      return `A:${node.anchor}`;
    case 'concat':
      return `(${node.children.map(renderKey).join('')})`;
    case 'alt':
      return `(${node.branches.map(renderKey).join('|')})`;
    case 'repeat':
      return `${renderKey(node.child)}:{${node.min},${node.max ?? ''}}${node.lazy ? '?' : ''}`;
    case 'group':
      return `G(${renderKey(node.child)})`;
    case 'intersect':
      return `(${renderKey(node.left)}&${renderKey(node.right)})`;
    case 'lookaround':
      return `(${node.direction}${node.positive ? '+' : '-'}${renderKey(node.child)})`;
    default:
      return unsupportedNode(node);
  }
}

function datasetsEqual(ranges: readonly CharRange[], expected: readonly CharRange[]): boolean {
  if (ranges.length !== expected.length) return false;
  for (let i = 0; i < ranges.length; i++) {
    const actual = ranges[i];
    const target = expected[i];
    if (actual === undefined || target === undefined) return false;
    if (actual[0] !== target[0] || actual[1] !== target[1]) return false;
  }
  return true;
}

function classToPattern(ranges: readonly CharRange[], negated: boolean): string {
  if (datasetsEqual(ranges, WORD_RANGES)) return negated ? '\\W' : '\\w';
  if (datasetsEqual(ranges, DIGIT_RANGES)) return negated ? '\\D' : '\\d';
  if (datasetsEqual(ranges, SPACE_RANGES)) return negated ? '\\S' : '\\s';
  let output = `[${negated ? '^' : ''}`;
  for (const [start, end] of ranges) {
    if (start === end) output += escapeClassLiteral(start);
    else output += `${escapeClassLiteral(start)}-${escapeClassLiteral(end)}`;
  }
  return `${output}]`;
}

function wrapConcatChild(node: RegexAstNode, render: (child: RegexAstNode) => string): string {
  if (node.kind === 'alt' || node.kind === 'intersect') return `(?:${render(node)})`;
  return render(node);
}

function escapeLiteral(codePoint: number): string {
  const char = String.fromCodePoint(codePoint);
  return '^$\\.*+?()[]{}|&'.includes(char) ? `\\${char}` : char;
}

function escapeClassLiteral(codePoint: number): string {
  const char = String.fromCodePoint(codePoint);
  return char === ']' || char === '-' || char === '^' || char === '\\' ? `\\${char}` : char;
}

function unsupportedNode(node: never): never {
  const value: unknown = node;
  throw new Error(`Unsupported RegexAstNode: ${String(value)}`);
}

export function repairRegex(ast: RegexAstNode): ScalpelRepairResult {
  return new RegexScalpel().repair(ast);
}
