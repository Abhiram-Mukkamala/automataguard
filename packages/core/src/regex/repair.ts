/**
 * @file repair.ts
 * @description RegexScalpel AST auto-repairer.
 * Detects and repairs ReDoS vulnerabilities via semantic AST transformations:
 * - Nested Quantifiers (NQ)
 * - Quantified Overlapping Disjunctions (QOD)
 * - Quantifier Overlapping Adjacent (QOA)
 * Zero native RegExp usage.
 */

import type { ASTNode } from '../types.ts';

export interface RepairResult {
  repairedAst: ASTNode;
  repairedPattern: string;
  appliedRules: string[];
}

export class RegexScalpel {
  private appliedRules: string[] = [];

  public repair(ast: ASTNode): RepairResult {
    this.appliedRules = [];
    const repairedAst = this.transformNode(ast);
    const repairedPattern = this.astToPattern(repairedAst);
    return {
      repairedAst,
      repairedPattern,
      appliedRules: [...this.appliedRules],
    };
  }

  private transformNode(node: ASTNode): ASTNode {
    switch (node.type) {
      case 'star': {
        const child = this.transformNode(node.child);
        // Rule NQ: (A+)+ -> A*, (A*)* -> A*, (A+)* -> A*
        if (child.type === 'plus' || child.type === 'star') {
          this.appliedRules.push('NQ: Flattened nested quantifier under Star');
          return { type: 'star', child: child.child, greedy: node.greedy };
        }
        return { type: 'star', child, greedy: node.greedy };
      }

      case 'plus': {
        const child = this.transformNode(node.child);
        // Rule NQ: (A+)+ -> A+, (A*)+ -> A*
        if (child.type === 'plus') {
          this.appliedRules.push('NQ: Flattened nested plus (A+)+ -> A+');
          return { type: 'plus', child: child.child, greedy: node.greedy };
        }
        if (child.type === 'star') {
          this.appliedRules.push('NQ: Flattened nested star-plus (A*)+ -> A*');
          return { type: 'star', child: child.child, greedy: node.greedy };
        }
        return { type: 'plus', child, greedy: node.greedy };
      }

      case 'concat': {
        const transformedChildren = node.children.map((c) => this.transformNode(c));
        const merged: ASTNode[] = [];

        // Rule QOA: a*a* -> a*, a+a* -> a+
        for (let i = 0; i < transformedChildren.length; i++) {
          const cur = transformedChildren[i];
          const prev = merged.length > 0 ? merged[merged.length - 1] : null;

          if (prev && this.areEquivalentNodes(prev, cur)) {
            if (prev.type === 'star' && cur.type === 'star') {
              this.appliedRules.push('QOA: Merged adjacent stars a*a* -> a*');
              continue;
            }
            if (prev.type === 'plus' && cur.type === 'star') {
              this.appliedRules.push('QOA: Merged adjacent plus-star a+a* -> a+');
              continue;
            }
          }
          merged.push(cur);
        }

        if (merged.length === 1) return merged[0];
        return { type: 'concat', children: merged };
      }

      case 'alt': {
        const transformedChildren = node.children.map((c) => this.transformNode(c));
        // Rule QOD: Deduplicate branches
        const unique: ASTNode[] = [];
        for (const branch of transformedChildren) {
          const isDuplicate = unique.some((u) => this.areEquivalentNodes(u, branch));
          if (!isDuplicate) {
            unique.push(branch);
          } else {
            this.appliedRules.push('QOD: Removed duplicate branch in alternation');
          }
        }
        if (unique.length === 1) return unique[0];
        return { type: 'alt', children: unique };
      }

      case 'quest':
        return { type: 'quest', child: this.transformNode(node.child), greedy: node.greedy };

      case 'repeat':
        return {
          type: 'repeat',
          child: this.transformNode(node.child),
          min: node.min,
          max: node.max,
          greedy: node.greedy,
        };

      default:
        return node;
    }
  }

  private areEquivalentNodes(a: ASTNode, b: ASTNode): boolean {
    if (a.type !== b.type) return false;
    if (a.type === 'literal' && b.type === 'literal') {
      return a.codePoint === b.codePoint;
    }
    if ((a.type === 'star' || a.type === 'plus') && (b.type === 'star' || b.type === 'plus')) {
      return this.areEquivalentNodes(a.child, b.child);
    }
    return false;
  }

  public astToPattern(node: ASTNode): string {
    switch (node.type) {
      case 'empty':
        return '';
      case 'literal': {
        const ch = String.fromCodePoint(node.codePoint);
        // Escape special regex chars
        if ('^$\\.*+?()[]{}|'.includes(ch)) {
          return '\\' + ch;
        }
        return ch;
      }
      case 'class': {
        let s = '[' + (node.negated ? '^' : '');
        for (const r of node.ranges) {
          if (r.start === r.end) {
            s += String.fromCodePoint(r.start);
          } else {
            s += `${String.fromCodePoint(r.start)}-${String.fromCodePoint(r.end)}`;
          }
        }
        return s + ']';
      }
      case 'concat':
        return node.children.map((c) => this.astToPattern(c)).join('');
      case 'alt':
        return node.children.map((c) => this.astToPattern(c)).join('|');
      case 'star':
        return `${this.wrapGroup(node.child)}*${node.greedy ? '' : '?'}`;
      case 'plus':
        return `${this.wrapGroup(node.child)}+${node.greedy ? '' : '?'}`;
      case 'quest':
        return `${this.wrapGroup(node.child)}?${node.greedy ? '' : '?'}`;
      case 'repeat':
        return `${this.wrapGroup(node.child)}{${node.min}${node.max === Infinity ? ',' : node.max === node.min ? '' : ',' + node.max}}${node.greedy ? '' : '?'}`;
      case 'anchor':
        if (node.kind === 'start') return '^';
        if (node.kind === 'end') return '$';
        if (node.kind === 'word_boundary') return '\\b';
        return '\\B';
      case 'lookaround':
        return `(?=${this.astToPattern(node.child)})`;
    }
  }

  private wrapGroup(node: ASTNode): string {
    const s = this.astToPattern(node);
    if (node.type === 'concat' || node.type === 'alt') {
      return `(?:${s})`;
    }
    return s;
  }
}

export function repairRegex(ast: ASTNode): RepairResult {
  return new RegexScalpel().repair(ast);
}
