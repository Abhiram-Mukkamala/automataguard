/**
 * @file spencer-vm.ts
 * @description Step-counted Spencer backtracking regex VM.
 * Used for live ReDoS step-race visualization and demonstrating catastrophic backtracking.
 * Zero native RegExp usage.
 */

import type { ASTNode } from '../types.ts';

export interface SpencerMatchResult {
  matched: boolean;
  steps: number;
  maxStackDepth: number;
  timedOut: boolean;
}

export class SpencerVM {
  private readonly ast: ASTNode;
  private readonly stepLimit: number;
  private steps = 0;
  private maxDepth = 0;
  private timedOut = false;

  constructor(ast: ASTNode, stepLimit = 100_000) {
    this.ast = ast;
    this.stepLimit = stepLimit;
  }

  public match(input: string): SpencerMatchResult {
    this.steps = 0;
    this.maxDepth = 0;
    this.timedOut = false;

    const matched = this.evalNode(this.ast, input, 0, (pos) => pos === input.length, 0);

    return {
      matched: !this.timedOut && matched,
      steps: this.steps,
      maxStackDepth: this.maxDepth,
      timedOut: this.timedOut,
    };
  }

  private evalNode(
    node: ASTNode,
    input: string,
    pos: number,
    cont: (nextPos: number) => boolean,
    depth: number,
  ): boolean {
    this.steps++;
    if (depth > this.maxDepth) this.maxDepth = depth;

    if (this.steps >= this.stepLimit) {
      this.timedOut = true;
      return false;
    }

    switch (node.type) {
      case 'empty':
        return cont(pos);

      case 'literal': {
        if (pos >= input.length) return false;
        const cp = input.codePointAt(pos)!;
        if (cp !== node.codePoint) return false;
        const charLen = cp > 0xffff ? 2 : 1;
        return cont(pos + charLen);
      }

      case 'class': {
        if (pos >= input.length) return false;
        const cp = input.codePointAt(pos)!;
        let inRange = false;
        for (const r of node.ranges) {
          if (cp >= r.start && cp <= r.end) {
            inRange = true;
            break;
          }
        }
        const matches = node.negated ? !inRange : inRange;
        if (!matches) return false;
        const charLen = cp > 0xffff ? 2 : 1;
        return cont(pos + charLen);
      }

      case 'concat': {
        const evalConcat = (idx: number, currentPos: number): boolean => {
          if (this.timedOut) return false;
          if (idx >= node.children.length) {
            return cont(currentPos);
          }
          return this.evalNode(
            node.children[idx],
            input,
            currentPos,
            (nextPos) => evalConcat(idx + 1, nextPos),
            depth + 1,
          );
        };
        return evalConcat(0, pos);
      }

      case 'alt': {
        for (const child of node.children) {
          if (this.timedOut) return false;
          // Backtracking branch: try branch with continuation
          if (this.evalNode(child, input, pos, cont, depth + 1)) {
            return true;
          }
        }
        return false;
      }

      case 'star': {
        // Star evaluates 0 or more repetitions
        const evalStar = (currentPos: number): boolean => {
          if (this.timedOut) return false;
          // Greedy: try matching another repetition first
          const tryNext = this.evalNode(
            node.child,
            input,
            currentPos,
            (afterPos) => {
              if (afterPos === currentPos) return false; // Prevent zero-length loop freeze
              return evalStar(afterPos);
            },
            depth + 1,
          );
          if (tryNext) return true;
          // Backtrack to continuation
          return cont(currentPos);
        };
        return evalStar(pos);
      }

      case 'plus': {
        // Plus matches 1 or more
        return this.evalNode(
          node.child,
          input,
          pos,
          (afterPos) => {
            const starNode: ASTNode = { type: 'star', child: node.child, greedy: node.greedy };
            return this.evalNode(starNode, input, afterPos, cont, depth + 1);
          },
          depth + 1,
        );
      }

      case 'quest': {
        // Try matching child, then backtrack to continuation
        if (this.evalNode(node.child, input, pos, cont, depth + 1)) {
          return true;
        }
        return cont(pos);
      }

      case 'repeat': {
        const evalRep = (count: number, currentPos: number): boolean => {
          if (this.timedOut) return false;
          if (count >= node.min) {
            if (count >= node.max) {
              return cont(currentPos);
            }
            // Can continue or try more
            const tryMore = this.evalNode(
              node.child,
              input,
              currentPos,
              (afterPos) => (afterPos > currentPos ? evalRep(count + 1, afterPos) : false),
              depth + 1,
            );
            if (tryMore) return true;
            return cont(currentPos);
          }
          return this.evalNode(
            node.child,
            input,
            currentPos,
            (afterPos) => (afterPos > currentPos ? evalRep(count + 1, afterPos) : false),
            depth + 1,
          );
        };
        return evalRep(0, pos);
      }

      case 'anchor': {
        if (node.kind === 'start') {
          return pos === 0 ? cont(pos) : false;
        }
        if (node.kind === 'end') {
          return pos === input.length ? cont(pos) : false;
        }
        return cont(pos);
      }

      case 'lookaround':
        return cont(pos);
    }
  }
}
