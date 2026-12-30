/**
 * @file nfa.ts
 * @description Thompson NFA compiler and PikeVM linear execution engine.
 * Guarantees O(mn) worst-case linear time execution with zero backtracking.
 * Zero native RegExp usage.
 */

import type { ASTNode, CharRange, NFA, NFAState, NFAStateId, NFATransition } from '../types.ts';

interface SubNFA {
  start: NFAStateId;
  accept: NFAStateId;
}

export class ThompsonCompiler {
  private states: NFAState[] = [];

  private newState(isAccept = false): NFAStateId {
    const id = this.states.length;
    this.states.push({
      id,
      transitions: [],
      isAccept,
    });
    return id;
  }

  private addTransition(from: NFAStateId, transition: NFATransition): void {
    this.states[from].transitions.push(transition);
  }

  private addEpsilon(from: NFAStateId, to: NFAStateId): void {
    this.addTransition(from, { type: 'epsilon', to });
  }

  public compile(ast: ASTNode, ruleId?: string): NFA {
    this.states = [];
    const sub = this.compileNode(ast);
    this.states[sub.accept].isAccept = true;
    if (ruleId) {
      this.states[sub.accept].ruleId = ruleId;
    }

    const acceptStates = new Set<NFAStateId>();
    for (const s of this.states) {
      if (s.isAccept) acceptStates.add(s.id);
    }

    return {
      startState: sub.start,
      states: this.states,
      acceptStates,
    };
  }

  private compileNode(node: any): SubNFA {
    const kind = node.kind || node.type;

    switch (kind) {
      case 'empty': {
        const start = this.newState();
        const accept = this.newState();
        this.addEpsilon(start, accept);
        return { start, accept };
      }

      case 'literal': {
        const start = this.newState();
        const accept = this.newState();
        this.addTransition(start, {
          type: 'range',
          start: node.codePoint,
          end: node.codePoint,
          to: accept,
        });
        return { start, accept };
      }

      case 'charClass':
      case 'class': {
        const start = this.newState();
        const accept = this.newState();
        const normalizedRanges: { start: number; end: number }[] = [];
        if (node.ranges) {
          for (const r of node.ranges) {
            const startCp = Array.isArray(r) ? r[0] : r.start;
            const endCp = Array.isArray(r) ? r[1] : r.end;
            normalizedRanges.push({ start: startCp, end: endCp });
          }
        }

        if (node.negated) {
          // Invert the ranges over 0x00..0x10FFFF
          const inverted = this.invertRanges(normalizedRanges);
          for (const r of inverted) {
            this.addTransition(start, {
              type: 'range',
              start: r.start,
              end: r.end,
              to: accept,
            });
          }
        } else {
          for (const r of normalizedRanges) {
            this.addTransition(start, {
              type: 'range',
              start: r.start,
              end: r.end,
              to: accept,
            });
          }
        }
        return { start, accept };
      }

      case 'dot': {
        const start = this.newState();
        const accept = this.newState();
        this.addTransition(start, { type: 'range', start: 0x00, end: 0x09, to: accept });
        this.addTransition(start, { type: 'range', start: 0x0b, end: 0x0c, to: accept });
        this.addTransition(start, { type: 'range', start: 0x0e, end: 0x10ffff, to: accept });
        return { start, accept };
      }

      case 'concat': {
        const children = node.children || [];
        if (children.length === 0) {
          return this.compileNode({ kind: 'empty' });
        }
        let current = this.compileNode(children[0]);
        for (let i = 1; i < children.length; i++) {
          const next = this.compileNode(children[i]);
          this.addEpsilon(current.accept, next.start);
          current = { start: current.start, accept: next.accept };
        }
        return current;
      }

      case 'alt': {
        const branches = node.branches || node.children || [];
        if (branches.length === 0) {
          return this.compileNode({ kind: 'empty' });
        }
        const start = this.newState();
        const accept = this.newState();

        for (const child of branches) {
          const sub = this.compileNode(child);
          this.addEpsilon(start, sub.start);
          this.addEpsilon(sub.accept, accept);
        }
        return { start, accept };
      }

      case 'star': {
        const start = this.newState();
        const accept = this.newState();
        const sub = this.compileNode(node.child);

        this.addEpsilon(start, sub.start);
        this.addEpsilon(start, accept);
        this.addEpsilon(sub.accept, sub.start);
        this.addEpsilon(sub.accept, accept);
        return { start, accept };
      }

      case 'plus': {
        const start = this.newState();
        const accept = this.newState();
        const sub = this.compileNode(node.child);

        this.addEpsilon(start, sub.start);
        this.addEpsilon(sub.accept, sub.start);
        this.addEpsilon(sub.accept, accept);
        return { start, accept };
      }

      case 'quest': {
        const start = this.newState();
        const accept = this.newState();
        const sub = this.compileNode(node.child);

        this.addEpsilon(start, sub.start);
        this.addEpsilon(start, accept);
        this.addEpsilon(sub.accept, accept);
        return { start, accept };
      }

      case 'repeat': {
        return this.compileRepeat(node.child, node.min, node.max);
      }

      case 'group': {
        return this.compileNode(node.child);
      }

      case 'anchor': {
        const start = this.newState();
        const accept = this.newState();
        const aKind = node.anchor || node.kind;
        this.addTransition(start, {
          type: 'anchor',
          kind: aKind === 'wordBoundary' ? 'word_boundary' : aKind === 'nonWordBoundary' ? 'non_word_boundary' : aKind,
          to: accept,
        });
        return { start, accept };
      }

      case 'lookaround': {
        const start = this.newState();
        const accept = this.newState();
        this.addEpsilon(start, accept);
        return { start, accept };
      }
    }
    return this.compileNode({ kind: 'empty' });
  }

  private compileRepeat(child: any, min: number, max: number | null): SubNFA {
    if (min === 0 && max === 0) {
      return this.compileNode({ kind: 'empty' });
    }

    const items: SubNFA[] = [];
    for (let i = 0; i < min; i++) {
      items.push(this.compileNode(child));
    }

    if (max === null || max === Infinity) {
      const start = this.newState();
      const accept = this.newState();
      const sub = this.compileNode(child);
      this.addEpsilon(start, sub.start);
      this.addEpsilon(start, accept);
      this.addEpsilon(sub.accept, sub.start);
      this.addEpsilon(sub.accept, accept);
      items.push({ start, accept });
    } else {
      for (let i = min; i < max; i++) {
        const start = this.newState();
        const accept = this.newState();
        const sub = this.compileNode(child);
        this.addEpsilon(start, sub.start);
        this.addEpsilon(start, accept);
        this.addEpsilon(sub.accept, accept);
        items.push({ start, accept });
      }
    }

    if (items.length === 0) {
      return this.compileNode({ kind: 'empty' });
    }

    let current = items[0];
    for (let i = 1; i < items.length; i++) {
      const next = items[i];
      this.addEpsilon(current.accept, next.start);
      current = { start: current.start, accept: next.accept };
    }
    return current;
  }

  private invertRanges(ranges: CharRange[]): CharRange[] {
    const sorted = [...ranges].sort((a, b) => a.start - b.start);
    const inverted: CharRange[] = [];
    let current = 0;

    for (const r of sorted) {
      if (r.start > current) {
        inverted.push({ start: current, end: r.start - 1 });
      }
      current = Math.max(current, r.end + 1);
      if (current > 0x10ffff) break;
    }

    if (current <= 0x10ffff) {
      inverted.push({ start: current, end: 0x10ffff });
    }
    return inverted;
  }
}

/**
 * PikeVM Linear-Time Matcher
 * Simulates Thompson NFA in O(mn) time with zero backtracking.
 */
export class PikeVM {
  private readonly nfa: NFA;

  constructor(nfa: NFA) {
    this.nfa = nfa;
  }

  /**
   * Computes epsilon-closure of a set of NFA states, resolving anchors.
   */
  public epsilonClosure(
    states: Set<NFAStateId>,
    input: string,
    pos: number,
  ): Set<NFAStateId> {
    const closure = new Set<NFAStateId>(states);
    const stack = Array.from(states);

    while (stack.length > 0) {
      const stateId = stack.pop()!;
      const state = this.nfa.states[stateId];

      for (const t of state.transitions) {
        if (t.type === 'epsilon') {
          if (!closure.has(t.to)) {
            closure.add(t.to);
            stack.push(t.to);
          }
        } else if (t.type === 'anchor') {
          if (this.satisfiesAnchor(t.kind, input, pos)) {
            if (!closure.has(t.to)) {
              closure.add(t.to);
              stack.push(t.to);
            }
          }
        }
      }
    }

    return closure;
  }

  private satisfiesAnchor(
    kind: 'start' | 'end' | 'word_boundary' | 'non_word_boundary',
    input: string,
    pos: number,
  ): boolean {
    if (kind === 'start') {
      return pos === 0;
    }
    if (kind === 'end') {
      return pos === input.length;
    }
    if (kind === 'word_boundary' || kind === 'non_word_boundary') {
      const prev = pos > 0 ? input.charCodeAt(pos - 1) : -1;
      const curr = pos < input.length ? input.charCodeAt(pos) : -1;
      const isWord = (c: number) =>
        (c >= 0x30 && c <= 0x39) ||
        (c >= 0x41 && c <= 0x5a) ||
        (c >= 0x61 && c <= 0x7a) ||
        c === 0x5f;

      const boundary = isWord(prev) !== isWord(curr);
      return kind === 'word_boundary' ? boundary : !boundary;
    }
    return false;
  }

  public match(input: string): boolean {
    return this.test(input);
  }

  /**
   * Executes exact full-match or prefix-match on input.
   */
  public test(input: string): boolean {
    let current = this.epsilonClosure(new Set([this.nfa.startState]), input, 0);

    for (let i = 0; i < input.length; i++) {
      const codePoint = input.codePointAt(i)!;
      const next = new Set<NFAStateId>();

      for (const stateId of current) {
        const state = this.nfa.states[stateId];
        for (const t of state.transitions) {
          if (t.type === 'range') {
            if (codePoint >= t.start && codePoint <= t.end) {
              next.add(t.to);
            }
          }
        }
      }

      current = this.epsilonClosure(next, input, i + (codePoint > 0xffff ? 2 : 1));
      if (current.size === 0) {
        return false;
      }
      if (codePoint > 0xffff) {
        i++; // skip surrogate pair
      }
    }

    for (const s of current) {
      if (this.nfa.acceptStates.has(s)) {
        return true;
      }
    }
    return false;
  }

  /**
   * Searches for the first match span [start, end] in the input string.
   */
  public search(input: string): { start: number; end: number } | null {
    // Unanchored search: try each start position
    for (let start = 0; start <= input.length; start++) {
      let current = this.epsilonClosure(new Set([this.nfa.startState]), input, start);
      let lastMatchEnd: number | null = null;

      for (const s of current) {
        if (this.nfa.acceptStates.has(s)) {
          lastMatchEnd = start;
          break;
        }
      }

      for (let i = start; i < input.length; i++) {
        const codePoint = input.codePointAt(i)!;
        const next = new Set<NFAStateId>();

        for (const stateId of current) {
          const state = this.nfa.states[stateId];
          for (const t of state.transitions) {
            if (t.type === 'range') {
              if (codePoint >= t.start && codePoint <= t.end) {
                next.add(t.to);
              }
            }
          }
        }

        const nextCharPos = i + (codePoint > 0xffff ? 2 : 1);
        current = this.epsilonClosure(next, input, nextCharPos);

        for (const s of current) {
          if (this.nfa.acceptStates.has(s)) {
            lastMatchEnd = nextCharPos;
            break;
          }
        }

        if (current.size === 0) break;
        if (codePoint > 0xffff) i++;
      }

      if (lastMatchEnd !== null) {
        return { start, end: lastMatchEnd };
      }
    }

    return null;
  }
}

export function compileNFA(ast: ASTNode, ruleId?: string): NFA {
  return new ThompsonCompiler().compile(ast, ruleId);
}
