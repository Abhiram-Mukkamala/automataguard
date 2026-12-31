/** Step-counted backtracking simulator used only by the ReDoS proof lab. */

import type { RegexAstNode } from '../types.ts';

export interface SpencerMatchResult {
  readonly matched: boolean;
  readonly steps: number;
  readonly maxStackDepth: number;
  readonly timedOut: boolean;
}

export class SpencerVM {
  private steps = 0;
  private maxDepth = 0;
  private timedOut = false;

  constructor(private readonly ast: RegexAstNode, private readonly stepLimit = 100_000) {}

  public match(input: string): SpencerMatchResult {
    this.steps = 0;
    this.maxDepth = 0;
    this.timedOut = false;
    const matched = this.evalNode(this.ast, input, 0, (position) => position === input.length, 0);
    return {
      matched: !this.timedOut && matched,
      steps: this.steps,
      maxStackDepth: this.maxDepth,
      timedOut: this.timedOut,
    };
  }

  private evalNode(
    node: RegexAstNode,
    input: string,
    position: number,
    continuation: (nextPosition: number) => boolean,
    depth: number,
  ): boolean {
    this.steps++;
    this.maxDepth = Math.max(this.maxDepth, depth);
    if (this.steps >= this.stepLimit) {
      this.timedOut = true;
      return false;
    }

    switch (node.kind) {
      case 'empty':
        return continuation(position);
      case 'literal': {
        const codePoint = input.codePointAt(position);
        if (codePoint === undefined || codePoint !== node.codePoint) return false;
        return continuation(position + (codePoint > 0xffff ? 2 : 1));
      }
      case 'charClass': {
        const codePoint = input.codePointAt(position);
        if (codePoint === undefined) return false;
        const inside = node.ranges.some(([start, end]) => codePoint >= start && codePoint <= end);
        if (node.negated === inside) return false;
        return continuation(position + (codePoint > 0xffff ? 2 : 1));
      }
      case 'dot': {
        const codePoint = input.codePointAt(position);
        if (codePoint === undefined || isLineTerminator(codePoint)) return false;
        return continuation(position + (codePoint > 0xffff ? 2 : 1));
      }
      case 'concat': {
        const evaluateChild = (index: number, nextPosition: number): boolean => {
          if (this.timedOut) return false;
          if (index >= node.children.length) return continuation(nextPosition);
          const child = node.children[index];
          return child !== undefined && this.evalNode(
            child,
            input,
            nextPosition,
            (end) => evaluateChild(index + 1, end),
            depth + 1,
          );
        };
        return evaluateChild(0, position);
      }
      case 'alt':
        for (const branch of node.branches) {
          if (this.evalNode(branch, input, position, continuation, depth + 1)) return true;
          if (this.timedOut) return false;
        }
        return false;
      case 'repeat':
        return this.evalRepeat(node, input, position, continuation, depth);
      case 'group':
        return this.evalNode(node.child, input, position, continuation, depth + 1);
      case 'anchor': {
        const matched = node.anchor === 'start'
          ? position === 0
          : node.anchor === 'end'
            ? position === input.length
            : isWordBoundary(input, position) === (node.anchor === 'wordBoundary');
        return matched && continuation(position);
      }
      case 'lookaround':
      case 'intersect':
        // The educational backtracking simulator does not model assertions or Boolean regex ops.
        return false;
    }
  }

  private evalRepeat(
    node: Extract<RegexAstNode, { readonly kind: 'repeat' }>,
    input: string,
    position: number,
    continuation: (nextPosition: number) => boolean,
    depth: number,
  ): boolean {
    const max = node.max ?? Number.POSITIVE_INFINITY;
    const repeat = (count: number, currentPosition: number): boolean => {
      if (this.timedOut) return false;
      const canStop = count >= node.min;
      if (node.lazy && canStop && continuation(currentPosition)) return true;
      if (count < max) {
        const advanced = this.evalNode(
          node.child,
          input,
          currentPosition,
          (nextPosition) => nextPosition > currentPosition && repeat(count + 1, nextPosition),
          depth + 1,
        );
        if (advanced) return true;
      }
      return canStop && continuation(currentPosition);
    };
    return repeat(0, position);
  }
}

function isLineTerminator(codePoint: number): boolean {
  return codePoint === 0x0a || codePoint === 0x0d || codePoint === 0x2028 || codePoint === 0x2029;
}

function isWord(codePoint: number | undefined): boolean {
  if (codePoint === undefined) return false;
  return (
    (codePoint >= 0x30 && codePoint <= 0x39) ||
    (codePoint >= 0x41 && codePoint <= 0x5a) ||
    (codePoint >= 0x61 && codePoint <= 0x7a) ||
    codePoint === 0x5f
  );
}

function isWordBoundary(input: string, position: number): boolean {
  const previousOffset = position > 0 ? position - (isLowSurrogate(input.charCodeAt(position - 1)) ? 2 : 1) : 0;
  const previous = position > 0 ? input.codePointAt(previousOffset) : undefined;
  const current = position < input.length ? input.codePointAt(position) : undefined;
  return isWord(previous) !== isWord(current);
}

function isLowSurrogate(code: number): boolean {
  return code >= 0xdc00 && code <= 0xdfff;
}
