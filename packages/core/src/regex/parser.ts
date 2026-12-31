/**
 * Recursive-descent parser for the supported regular-expression language.
 * Backreferences and nested lookarounds are rejected before compilation.
 */

import type {
  CharRange,
  CompileOptions,
  ParseErrorDetail,
  ParseResult,
  RegexAstNode,
} from '../types.ts';

const MAX_CODE_POINT = 0x10ffff;

class ParseFailure extends Error {
  constructor(
    readonly code: ParseErrorDetail['code'],
    message: string,
    readonly offset: number,
  ) {
    super(message);
    this.name = 'ParseFailure';
  }
}

type EscapeValue =
  | { readonly kind: 'literal'; readonly codePoint: number }
  | { readonly kind: 'ranges'; readonly ranges: readonly CharRange[]; readonly negated: boolean }
  | { readonly kind: 'anchor'; readonly anchor: 'wordBoundary' | 'nonWordBoundary' };

class Parser {
  private offset = 0;
  private lookaroundDepth = 0;
  private groupDepth = 0;
  private readonly maxDepth: number;

  constructor(private readonly pattern: string, maxDepth: number) {
    this.maxDepth = maxDepth;
  }

  parse(): { readonly ast: RegexAstNode; readonly depth: number } {
    const ast = this.parseAlternation();
    if (this.offset !== this.pattern.length) {
      this.fail('SYNTAX_ERROR', `Unexpected '${this.pattern[this.offset]}'`, this.offset);
    }
    const depth = this.measureDepth(ast);
    if (depth > this.maxDepth) {
      this.fail('AST_DEPTH_EXCEEDED', `AST depth ${depth} exceeds the limit ${this.maxDepth}`, this.offset);
    }
    return { ast, depth };
  }

  private parseAlternation(): RegexAstNode {
    const branches: RegexAstNode[] = [this.parseIntersection()];
    while (this.consume('|')) branches.push(this.parseIntersection());
    return branches.length === 1 ? branches[0] : { kind: 'alt', branches };
  }

  private parseIntersection(): RegexAstNode {
    let left = this.parseConcatenation();
    while (this.consume('&')) {
      const right = this.parseConcatenation();
      left = { kind: 'intersect', left, right };
    }
    return left;
  }

  private parseConcatenation(): RegexAstNode {
    const children: RegexAstNode[] = [];
    while (
      this.offset < this.pattern.length &&
      this.peek() !== ')' &&
      this.peek() !== '|' &&
      this.peek() !== '&'
    ) {
      children.push(this.parseQuantifiedAtom());
    }
    if (children.length === 0) return { kind: 'empty' };
    return children.length === 1 ? children[0] : { kind: 'concat', children };
  }

  private parseQuantifiedAtom(): RegexAstNode {
    const atom = this.parseAtom();
    const quantifierOffset = this.offset;
    let min: number;
    let max: number | null;

    if (this.consume('*')) {
      min = 0;
      max = null;
    } else if (this.consume('+')) {
      min = 1;
      max = null;
    } else if (this.consume('?')) {
      min = 0;
      max = 1;
    } else if (this.peek() === '{') {
      const repetition = this.parseBraceQuantifier();
      if (repetition === null) return atom;
      min = repetition.min;
      max = repetition.max;
    } else {
      return atom;
    }

    const lazy = this.consume('?');
    if (this.peek() === '*' || this.peek() === '+' || this.peek() === '?' || this.peek() === '{') {
      this.fail('SYNTAX_ERROR', 'A repeated quantifier must be escaped', quantifierOffset);
    }
    return { kind: 'repeat', child: atom, min, max, lazy };
  }

  private parseBraceQuantifier(): { readonly min: number; readonly max: number | null } | null {
    const start = this.offset;
    this.offset++;
    const minText = this.readDigits();
    if (minText.length === 0) {
      this.offset = start;
      return null;
    }
    const min = Number(minText);
    if (!Number.isSafeInteger(min)) this.fail('SYNTAX_ERROR', 'Quantifier minimum is too large', start);

    let max: number | null = min;
    if (this.consume(',')) {
      const maxText = this.readDigits();
      max = maxText.length === 0 ? null : Number(maxText);
      if (max !== null && !Number.isSafeInteger(max)) {
        this.fail('SYNTAX_ERROR', 'Quantifier maximum is too large', start);
      }
    }
    if (!this.consume('}')) this.fail('SYNTAX_ERROR', 'Unclosed repetition quantifier', start);
    if (max !== null && max < min) this.fail('SYNTAX_ERROR', 'Quantifier maximum is less than its minimum', start);
    return { min, max };
  }

  private parseAtom(): RegexAstNode {
    const ch = this.peek();
    if (ch === undefined) return { kind: 'empty' };
    if (ch === '^') {
      this.offset++;
      return { kind: 'anchor', anchor: 'start' };
    }
    if (ch === '$') {
      this.offset++;
      return { kind: 'anchor', anchor: 'end' };
    }
    if (ch === '.') {
      this.offset++;
      return { kind: 'dot' };
    }
    if (ch === '[') return this.parseCharacterClass();
    if (ch === '(') return this.parseGroup();
    if (ch === '\\') {
      const value = this.parseEscape();
      if (value.kind === 'anchor') return { kind: 'anchor', anchor: value.anchor };
      if (value.kind === 'ranges') {
        return { kind: 'charClass', ranges: value.ranges, negated: value.negated };
      }
      return { kind: 'literal', codePoint: value.codePoint };
    }
    if (ch === ')' || ch === '|' || ch === '&' || ch === '*' || ch === '+' || ch === '?') {
      this.fail('SYNTAX_ERROR', `Unexpected metacharacter '${ch}'`, this.offset);
    }
    const codePoint = this.readCodePoint();
    return { kind: 'literal', codePoint };
  }

  private parseGroup(): RegexAstNode {
    const open = this.offset++;
    if (!this.consume('?')) {
      this.enterGroup(open);
      try {
        const child = this.parseAlternation();
        this.expect(')', open);
        return { kind: 'group', child };
      } finally {
        this.groupDepth--;
      }
    }
    if (this.consume(':')) {
      this.enterGroup(open);
      try {
        const child = this.parseAlternation();
        this.expect(')', open);
        return child;
      } finally {
        this.groupDepth--;
      }
    }

    let direction: 'ahead' | 'behind';
    let positive: boolean;
    if (this.consume('=')) {
      direction = 'ahead';
      positive = true;
    } else if (this.consume('!')) {
      direction = 'ahead';
      positive = false;
    } else if (this.consume('<=')) {
      direction = 'behind';
      positive = true;
    } else if (this.consume('<!')) {
      direction = 'behind';
      positive = false;
    } else {
      this.fail('SYNTAX_ERROR', 'Unsupported extended group syntax', open);
    }

    if (this.lookaroundDepth > 0) {
      this.fail('NESTED_LOOKAROUND_UNSUPPORTED', 'Nested lookarounds are unsupported', open);
    }
    this.lookaroundDepth++;
    this.enterGroup(open);
    let child: RegexAstNode;
    try {
      child = this.parseAlternation();
    } finally {
      this.lookaroundDepth--;
      this.groupDepth--;
    }
    this.expect(')', open);
    return { kind: 'lookaround', direction, positive, child };
  }

  private parseCharacterClass(): RegexAstNode {
    const start = this.offset++;
    const negated = this.consume('^');
    const ranges: CharRange[] = [];
    while (this.offset < this.pattern.length && this.peek() !== ']') {
      const left = this.parseClassAtom();
      if (left.kind !== 'literal') {
        if (this.peek() === '-') {
          this.fail('SYNTAX_ERROR', 'A character-class escape cannot begin a range', this.offset);
        }
        ranges.push(...this.expandClassEscape(left));
        continue;
      }

      if (this.peek() === '-' && this.peekAt(1) !== ']' && this.peekAt(1) !== undefined) {
        this.offset++;
        const right = this.parseClassAtom();
        if (right.kind !== 'literal') {
          this.fail('SYNTAX_ERROR', 'A character-class range must end in a literal', this.offset);
        }
        if (right.codePoint < left.codePoint) {
          this.fail('SYNTAX_ERROR', 'Character-class range is reversed', this.offset);
        }
        ranges.push([left.codePoint, right.codePoint]);
      } else {
        ranges.push([left.codePoint, left.codePoint]);
      }
    }
    if (!this.consume(']')) this.fail('SYNTAX_ERROR', 'Unclosed character class', start);
    const merged = mergeRanges(ranges);
    return { kind: 'charClass', ranges: merged, negated };
  }

  private parseClassAtom(): EscapeValue {
    if (this.peek() !== '\\') return { kind: 'literal', codePoint: this.readCodePoint() };
    return this.parseEscape();
  }

  private expandClassEscape(value: EscapeValue): readonly CharRange[] {
    if (value.kind !== 'ranges') {
      this.fail('SYNTAX_ERROR', 'Invalid character-class escape', this.offset);
    }
    return value.negated ? complementRanges(value.ranges) : value.ranges;
  }

  private parseEscape(): EscapeValue {
    const escapeOffset = this.offset++;
    const ch = this.readCodePointCharacter();
    if (ch === undefined) this.fail('SYNTAX_ERROR', 'Trailing escape character', escapeOffset);
    if (ch >= '1' && ch <= '9') {
      this.fail('BACKREFERENCE_UNSUPPORTED', `Backreference \\${ch} is unsupported`, escapeOffset);
    }
    if (ch === 'k' && this.peek() === '<') {
      this.fail('BACKREFERENCE_UNSUPPORTED', 'Named backreferences are unsupported', escapeOffset);
    }
    if (ch === 'b') return { kind: 'anchor', anchor: 'wordBoundary' };
    if (ch === 'B') return { kind: 'anchor', anchor: 'nonWordBoundary' };
    if (ch === 'd') return { kind: 'ranges', ranges: [[0x30, 0x39]], negated: false };
    if (ch === 'D') return { kind: 'ranges', ranges: [[0x30, 0x39]], negated: true };
    if (ch === 'w') return { kind: 'ranges', ranges: wordRanges(), negated: false };
    if (ch === 'W') return { kind: 'ranges', ranges: wordRanges(), negated: true };
    if (ch === 's') return { kind: 'ranges', ranges: whitespaceRanges(), negated: false };
    if (ch === 'S') return { kind: 'ranges', ranges: whitespaceRanges(), negated: true };
    if (ch === 'x') return { kind: 'literal', codePoint: this.readFixedHex(2, escapeOffset) };
    if (ch === 'u') return { kind: 'literal', codePoint: this.readFixedHex(4, escapeOffset) };
    if (ch === 'n') return { kind: 'literal', codePoint: 0x0a };
    if (ch === 'r') return { kind: 'literal', codePoint: 0x0d };
    if (ch === 't') return { kind: 'literal', codePoint: 0x09 };
    if (ch === 'f') return { kind: 'literal', codePoint: 0x0c };
    if (ch === 'v') return { kind: 'literal', codePoint: 0x0b };
    if (ch === '0') return { kind: 'literal', codePoint: 0 };
    return { kind: 'literal', codePoint: ch.codePointAt(0) ?? 0 };
  }

  private readFixedHex(count: number, start: number): number {
    const text = this.pattern.slice(this.offset, this.offset + count);
    if (text.length !== count) this.fail('SYNTAX_ERROR', 'Incomplete hexadecimal escape', start);
    let value = 0;
    for (const ch of text) {
      const digit = hexValue(ch);
      if (digit < 0) this.fail('SYNTAX_ERROR', 'Invalid hexadecimal escape', start);
      value = value * 16 + digit;
    }
    this.offset += count;
    return value;
  }

  private readDigits(): string {
    const start = this.offset;
    while (true) {
      const ch = this.peek();
      if (ch === undefined || ch < '0' || ch > '9') break;
      this.offset++;
    }
    return this.pattern.slice(start, this.offset);
  }

  private readCodePointCharacter(): string | undefined {
    if (this.offset >= this.pattern.length) return undefined;
    const cp = this.pattern.codePointAt(this.offset);
    if (cp === undefined) return undefined;
    const char = String.fromCodePoint(cp);
    this.offset += char.length;
    return char;
  }

  private readCodePoint(): number {
    const ch = this.readCodePointCharacter();
    return ch?.codePointAt(0) ?? 0;
  }

  private consume(text: string): boolean {
    if (!this.pattern.startsWith(text, this.offset)) return false;
    this.offset += text.length;
    return true;
  }

  private expect(text: string, groupOffset: number): void {
    if (!this.consume(text)) this.fail('SYNTAX_ERROR', 'Unclosed group', groupOffset);
  }

  private peek(): string | undefined {
    return this.pattern[this.offset];
  }

  private peekAt(delta: number): string | undefined {
    return this.pattern[this.offset + delta];
  }

  private enterGroup(at: number): void {
    this.groupDepth++;
    if (this.groupDepth > this.maxDepth) {
      this.groupDepth--;
      this.fail('AST_DEPTH_EXCEEDED', `AST depth exceeds the limit ${this.maxDepth}`, at);
    }
  }

  private measureDepth(root: RegexAstNode): number {
    let max = 0;
    const stack: { readonly node: RegexAstNode; readonly depth: number }[] = [{ node: root, depth: 1 }];
    while (stack.length > 0) {
      const current = stack.pop();
      if (current === undefined) break;
      max = Math.max(max, current.depth);
      if (max > this.maxDepth) return max;
      const nextDepth = current.depth + 1;
      switch (current.node.kind) {
        case 'empty':
        case 'literal':
        case 'charClass':
        case 'dot':
        case 'anchor':
          break;
        case 'concat':
          for (const child of current.node.children) stack.push({ node: child, depth: nextDepth });
          break;
        case 'alt':
          for (const child of current.node.branches) stack.push({ node: child, depth: nextDepth });
          break;
        case 'repeat':
        case 'group':
        case 'lookaround':
          stack.push({ node: current.node.child, depth: nextDepth });
          break;
        case 'intersect':
          stack.push({ node: current.node.left, depth: nextDepth });
          stack.push({ node: current.node.right, depth: nextDepth });
          break;
      }
    }
    return max;
  }

  private fail(code: ParseErrorDetail['code'], message: string, offset: number): never {
    throw new ParseFailure(code, message, offset);
  }
}

function hexValue(ch: string): number {
  const code = ch.charCodeAt(0);
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x41 && code <= 0x46) return code - 0x41 + 10;
  if (code >= 0x61 && code <= 0x66) return code - 0x61 + 10;
  return -1;
}

function wordRanges(): readonly CharRange[] {
  return [[0x30, 0x39], [0x41, 0x5a], [0x5f, 0x5f], [0x61, 0x7a]];
}

function whitespaceRanges(): readonly CharRange[] {
  return [[0x09, 0x0d], [0x20, 0x20], [0x00a0, 0x00a0], [0x1680, 0x1680], [0x2000, 0x200a], [0x2028, 0x2029], [0x202f, 0x202f], [0x205f, 0x205f], [0x3000, 0x3000], [0xfeff, 0xfeff]];
}

function mergeRanges(ranges: readonly CharRange[]): readonly CharRange[] {
  const ordered = [...ranges].sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const merged: [number, number][] = [];
  for (const range of ordered) {
    const last = merged[merged.length - 1];
    if (last !== undefined && range[0] <= last[1] + 1) last[1] = Math.max(last[1], range[1]);
    else merged.push([range[0], range[1]]);
  }
  return merged;
}

function complementRanges(ranges: readonly CharRange[]): readonly CharRange[] {
  const merged = mergeRanges(ranges);
  const output: [number, number][] = [];
  let next = 0;
  for (const [start, end] of merged) {
    if (start > next) output.push([next, start - 1]);
    next = Math.max(next, end + 1);
    if (next > MAX_CODE_POINT) break;
  }
  if (next <= MAX_CODE_POINT) output.push([next, MAX_CODE_POINT]);
  return output;
}

export function parseRegex(pattern: string, options?: CompileOptions): ParseResult {
  try {
    const maxDepth = options?.maxAstDepth ?? 64;
    if (!Number.isSafeInteger(maxDepth) || maxDepth < 1) {
      return {
        ok: false,
        error: { code: 'AST_DEPTH_EXCEEDED', message: 'Maximum AST depth must be a positive integer', offset: 0 },
      };
    }
    const parsed = new Parser(pattern, maxDepth).parse();
    return { ok: true, ast: parsed.ast, depth: parsed.depth };
  } catch (error: unknown) {
    if (error instanceof ParseFailure) {
      return { ok: false, error: { code: error.code, message: error.message, offset: error.offset } };
    }
    return {
      ok: false,
      error: { code: 'SYNTAX_ERROR', message: 'Unable to parse pattern', offset: 0 },
    };
  }
}
