/**
 * @file parser.ts
 * @description Recursive-descent AST parser for regular expressions conforming to RegexAstNode contract.
 * Zero native RegExp usage.
 * Strict formal invariants:
 * - Backreferences (\1..\9) are rejected with BACKREFERENCE_UNSUPPORTED
 * - Nested lookarounds are rejected with NESTED_LOOKAROUND_UNSUPPORTED
 * - AST recursion depth > 64 is rejected with AST_DEPTH_EXCEEDED
 * - Syntax errors return SYNTAX_ERROR
 */

import type {
  CharRange,
  CompileOptions,
  ParseErrorDetail,
  ParseResult,
  RegexAstNode,
} from '../types.ts';

export class RegexCompileError extends Error {
  readonly offset: number;
  readonly code: ParseErrorDetail['code'];

  constructor(message: string, offset: number, code: ParseErrorDetail['code'] = 'SYNTAX_ERROR') {
    super(message);
    this.name = 'RegexCompileError';
    this.offset = offset;
    this.code = code;
  }
}

export class RegexParser {
  private pos = 0;
  private depth = 0;
  private maxDepthReached = 0;
  private inLookaround = false;
  private readonly pattern: string;
  private readonly maxDepth: number;

  constructor(pattern: string, maxDepth = 64) {
    this.pattern = pattern;
    this.maxDepth = maxDepth;
  }

  public parse(): { ast: RegexAstNode; depth: number } {
    this.pos = 0;
    this.depth = 0;
    this.maxDepthReached = 0;
    this.inLookaround = false;

    const ast = this.parseDisjunction();
    if (this.pos < this.pattern.length) {
      throw new RegexCompileError(
        `Unexpected token '${this.pattern[this.pos]}' at position ${this.pos}`,
        this.pos,
        'SYNTAX_ERROR',
      );
    }
    return { ast, depth: this.maxDepthReached };
  }

  private enter(): void {
    this.depth++;
    if (this.depth > this.maxDepthReached) {
      this.maxDepthReached = this.depth;
    }
    if (this.depth > this.maxDepth) {
      throw new RegexCompileError(
        `AST recursion limit of ${this.maxDepth} exceeded`,
        this.pos,
        'AST_DEPTH_EXCEEDED',
      );
    }
  }

  private leave(): void {
    this.depth--;
  }

  private parseDisjunction(): RegexAstNode {
    this.enter();
    const branches: RegexAstNode[] = [this.parseSequence()];

    while (this.pos < this.pattern.length && this.pattern[this.pos] === '|') {
      this.pos++; // consume '|'
      branches.push(this.parseSequence());
    }

    this.leave();
    if (branches.length === 1) return branches[0];
    return this.createNode({
      kind: 'alt',
      branches,
      children: branches,
      type: 'alt',
    });
  }

  private parseSequence(): RegexAstNode {
    this.enter();
    const sequence: RegexAstNode[] = [];

    while (
      this.pos < this.pattern.length &&
      this.pattern[this.pos] !== '|' &&
      this.pattern[this.pos] !== ')'
    ) {
      const atom = this.parseQuantifiedAtom();
      sequence.push(atom);
    }

    this.leave();
    if (sequence.length === 0) return this.createNode({ kind: 'empty', type: 'empty' });
    if (sequence.length === 1) return sequence[0];
    return this.createNode({
      kind: 'concat',
      children: sequence,
      type: 'concat',
    });
  }

  private parseQuantifiedAtom(): RegexAstNode {
    const atom = this.parseAtom();

    if (this.pos >= this.pattern.length) return atom;

    const ch = this.pattern[this.pos];
    if (ch === '*') {
      this.pos++;
      const lazy = this.tryConsume('?');
      return this.createNode({
        kind: 'repeat',
        child: atom,
        min: 0,
        max: null,
        lazy,
        greedy: !lazy,
        type: 'star',
      });
    }
    if (ch === '+') {
      this.pos++;
      const lazy = this.tryConsume('?');
      return this.createNode({
        kind: 'repeat',
        child: atom,
        min: 1,
        max: null,
        lazy,
        greedy: !lazy,
        type: 'plus',
      });
    }
    if (ch === '?') {
      this.pos++;
      const lazy = this.tryConsume('?');
      return this.createNode({
        kind: 'repeat',
        child: atom,
        min: 0,
        max: 1,
        lazy,
        greedy: !lazy,
        type: 'quest',
      });
    }
    if (ch === '{') {
      return this.parseRepetition(atom);
    }

    return atom;
  }

  private parseRepetition(atom: RegexAstNode): RegexAstNode {
    const startPos = this.pos;
    this.pos++; // consume '{'

    const minStr = this.consumeDigits();
    if (minStr.length === 0) {
      this.pos = startPos;
      return atom;
    }
    const min = parseInt(minStr, 10);
    let max: number | null = min;

    if (this.tryConsume(',')) {
      const maxStr = this.consumeDigits();
      max = maxStr.length > 0 ? parseInt(maxStr, 10) : null;
    }

    if (!this.tryConsume('}')) {
      throw new RegexCompileError(
        `Unclosed quantifier repetition range '{${minStr}...' at offset ${startPos}`,
        startPos,
        'SYNTAX_ERROR',
      );
    }

    const lazy = this.tryConsume('?');
    return this.createNode({
      kind: 'repeat',
      child: atom,
      min,
      max,
      lazy,
      greedy: !lazy,
      type: 'repeat',
    });
  }

  private parseAtom(): RegexAstNode {
    if (this.pos >= this.pattern.length) {
      return this.createNode({ kind: 'empty', type: 'empty' });
    }

    const ch = this.pattern[this.pos];

    // Anchors
    if (ch === '^') {
      this.pos++;
      return this.createNode({ kind: 'anchor', anchor: 'start', type: 'anchor' });
    }
    if (ch === '$') {
      this.pos++;
      return this.createNode({ kind: 'anchor', anchor: 'end', type: 'anchor' });
    }
    if (ch === '.') {
      this.pos++;
      return this.createNode({ kind: 'dot', type: 'dot' });
    }

    // Groups & Lookarounds
    if (ch === '(') {
      const openParenPos = this.pos;
      this.pos++; // consume '('

      if (this.tryConsume('?')) {
        if (this.tryConsume(':')) {
          // Non-capturing group (?:...)
          const node = this.parseDisjunction();
          this.expect(')');
          return node;
        }

        // Lookarounds
        let direction: 'ahead' | 'behind' = 'ahead';
        let positive = true;

        if (this.tryConsume('=')) {
          direction = 'ahead';
          positive = true;
        } else if (this.tryConsume('!')) {
          direction = 'ahead';
          positive = false;
        } else if (this.tryConsume('<=')) {
          direction = 'behind';
          positive = true;
        } else if (this.tryConsume('<!')) {
          direction = 'behind';
          positive = false;
        } else {
          throw new RegexCompileError(
            `Invalid extended group syntax at offset ${openParenPos}`,
            openParenPos,
            'SYNTAX_ERROR',
          );
        }

        // HARD INVARIANT: Reject nested lookarounds
        if (this.inLookaround) {
          throw new RegexCompileError(
            'Nested lookarounds are unsupported',
            openParenPos,
            'NESTED_LOOKAROUND_UNSUPPORTED',
          );
        }

        this.inLookaround = true;
        let child: RegexAstNode;
        try {
          child = this.parseDisjunction();
        } finally {
          this.inLookaround = false;
        }
        this.expect(')');

        return this.createNode({
          kind: 'lookaround',
          direction,
          positive,
          child,
          type: 'lookaround',
        });
      }

      // Standard capturing group
      const node = this.parseDisjunction();
      this.expect(')');
      return this.createNode({
        kind: 'group',
        child: node,
        type: 'group',
      });
    }

    // Character Class [...]
    if (ch === '[') {
      return this.parseCharacterClass();
    }

    // Escape Sequences
    if (ch === '\\') {
      return this.parseEscape();
    }

    // Standard literal character
    this.pos++;
    return this.createNode({
      kind: 'literal',
      codePoint: ch.codePointAt(0)!,
      type: 'literal',
    });
  }

  private parseCharacterClass(): RegexAstNode {
    const classStartPos = this.pos;
    this.pos++; // consume '['
    const negated = this.tryConsume('^');
    const ranges: [number, number][] = [];

    while (this.pos < this.pattern.length && this.pattern[this.pos] !== ']') {
      const startCp = this.parseClassCodePoint();

      if (this.tryConsume('-')) {
        if (this.pos < this.pattern.length && this.pattern[this.pos] !== ']') {
          const endCp = this.parseClassCodePoint();
          ranges.push([startCp, endCp]);
        } else {
          ranges.push([startCp, startCp]);
          ranges.push([0x2d, 0x2d]); // '-' literal
        }
      } else {
        ranges.push([startCp, startCp]);
      }
    }

    if (!this.tryConsume(']')) {
      throw new RegexCompileError(
        `Unclosed character class '[' at offset ${classStartPos}`,
        classStartPos,
        'SYNTAX_ERROR',
      );
    }

    return this.createNode({
      kind: 'charClass',
      ranges,
      negated,
      type: 'class',
    });
  }

  private parseClassCodePoint(): number {
    const ch = this.pattern[this.pos++];
    if (ch === '\\') {
      return this.parseEscapeCodePoint();
    }
    return ch.codePointAt(0)!;
  }

  private parseEscapeCodePoint(): number {
    const esc = this.pattern[this.pos++];
    if (esc === 'n') return 0x0a;
    if (esc === 'r') return 0x0d;
    if (esc === 't') return 0x09;
    if (esc === 'v') return 0x0b;
    if (esc === 'f') return 0x0c;
    if (esc === '0') return 0x00;

    // Unicode escapes \uXXXX or \u{XXXXX}
    if (esc === 'u') {
      if (this.tryConsume('{')) {
        const closeIdx = this.pattern.indexOf('}', this.pos);
        if (closeIdx === -1) {
          throw new RegexCompileError('Unclosed unicode escape \\u{...}', this.pos, 'SYNTAX_ERROR');
        }
        const hex = this.pattern.slice(this.pos, closeIdx);
        this.pos = closeIdx + 1;
        return parseInt(hex, 16);
      }
      const hex = this.pattern.slice(this.pos, this.pos + 4);
      this.pos += 4;
      return parseInt(hex, 16);
    }

    // Hex escape \xHH
    if (esc === 'x') {
      const hex = this.pattern.slice(this.pos, this.pos + 2);
      this.pos += 2;
      return parseInt(hex, 16);
    }

    return esc.codePointAt(0)!;
  }

  private parseEscape(): RegexAstNode {
    const escPos = this.pos;
    this.pos++; // consume '\'
    if (this.pos >= this.pattern.length) {
      throw new RegexCompileError('Trailing backslash', escPos, 'SYNTAX_ERROR');
    }
    const esc = this.pattern[this.pos++];

    // HARD INVARIANT: Reject backreferences (\1..\9)
    if (esc >= '1' && esc <= '9') {
      throw new RegexCompileError(
        `Backreferences (\\${esc}) are forbidden to guarantee formal automata safety and ReDoS immunity.`,
        escPos,
        'BACKREFERENCE_UNSUPPORTED',
      );
    }

    // Word boundaries
    if (esc === 'b') return this.createNode({ kind: 'anchor', anchor: 'wordBoundary', type: 'anchor' });
    if (esc === 'B') return this.createNode({ kind: 'anchor', anchor: 'nonWordBoundary', type: 'anchor' });

    // Shorthands
    if (esc === 'd') {
      return this.createNode({
        kind: 'charClass',
        ranges: [[0x30, 0x39]],
        negated: false,
        type: 'class',
      });
    }
    if (esc === 'D') {
      return this.createNode({
        kind: 'charClass',
        ranges: [[0x30, 0x39]],
        negated: true,
        type: 'class',
      });
    }
    if (esc === 'w') {
      return this.createNode({
        kind: 'charClass',
        ranges: [
          [0x30, 0x39],
          [0x41, 0x5a],
          [0x5f, 0x5f],
          [0x61, 0x7a],
        ],
        negated: false,
        type: 'class',
      });
    }
    if (esc === 'W') {
      return this.createNode({
        kind: 'charClass',
        ranges: [
          [0x30, 0x39],
          [0x41, 0x5a],
          [0x5f, 0x5f],
          [0x61, 0x7a],
        ],
        negated: true,
        type: 'class',
      });
    }
    if (esc === 's') {
      return this.createNode({
        kind: 'charClass',
        ranges: [
          [0x09, 0x0d],
          [0x20, 0x20],
        ],
        negated: false,
        type: 'class',
      });
    }
    if (esc === 'S') {
      return this.createNode({
        kind: 'charClass',
        ranges: [
          [0x09, 0x0d],
          [0x20, 0x20],
        ],
        negated: true,
        type: 'class',
      });
    }

    // Unicode / hex escape in atom position
    if (esc === 'u' || esc === 'x') {
      this.pos--; // back up to esc
      const cp = this.parseEscapeCodePoint();
      return this.createNode({ kind: 'literal', codePoint: cp, type: 'literal' });
    }

    // Standard control escapes
    if (esc === 'n') return this.createNode({ kind: 'literal', codePoint: 0x0a, type: 'literal' });
    if (esc === 'r') return this.createNode({ kind: 'literal', codePoint: 0x0d, type: 'literal' });
    if (esc === 't') return this.createNode({ kind: 'literal', codePoint: 0x09, type: 'literal' });

    return this.createNode({ kind: 'literal', codePoint: esc.codePointAt(0)!, type: 'literal' });
  }

  private tryConsume(str: string): boolean {
    if (this.pattern.startsWith(str, this.pos)) {
      this.pos += str.length;
      return true;
    }
    return false;
  }

  private expect(ch: string): void {
    if (this.pattern[this.pos] !== ch) {
      throw new RegexCompileError(
        `Expected '${ch}' at offset ${this.pos}, found '${this.pattern[this.pos]}'`,
        this.pos,
        'SYNTAX_ERROR',
      );
    }
    this.pos++;
  }

  private consumeDigits(): string {
    let digits = '';
    while (this.pos < this.pattern.length && this.pattern[this.pos] >= '0' && this.pattern[this.pos] <= '9') {
      digits += this.pattern[this.pos++];
    }
    return digits;
  }

  private createNode(data: any): RegexAstNode {
    return data as RegexAstNode;
  }
}

export function parseRegex(pattern: string, options?: CompileOptions): ParseResult {
  try {
    const parser = new RegexParser(pattern, options?.maxAstDepth ?? 64);
    const { ast, depth } = parser.parse();
    return { ok: true, ast, depth };
  } catch (err: any) {
    if (err instanceof RegexCompileError) {
      return {
        ok: false,
        error: {
          code: err.code,
          message: err.message,
          offset: err.offset,
        },
      };
    }
    return {
      ok: false,
      error: {
        code: 'SYNTAX_ERROR',
        message: err.message || 'Syntax error',
        offset: 0,
      },
    };
  }
}
