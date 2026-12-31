/**
 * Thompson NFA construction and Pike style NFA simulation.
 * All execution is state-set based and never uses backtracking.
 */

import type {
  CharRange,
  MintermPartition,
  NFA,
  NFAState,
  NFAStateId,
  NFATransition,
  RegexAstNode,
} from '../types.ts';

interface SubNFA {
  readonly start: NFAStateId;
  readonly accept: NFAStateId;
}

interface LookaroundGate {
  readonly child: NFA;
  readonly direction: 'ahead' | 'behind';
  readonly positive: boolean;
}

const LOOKAROUND_GATES = new WeakMap<NFA, ReadonlyMap<NFAStateId, ReadonlyMap<NFAStateId, LookaroundGate>>>();
const MAX_REPEAT_COPIES = 4096;
const MAX_INTERSECTION_STATES = 65536;

export class ThompsonCompiler {
  private states: NFAState[] = [];
  private readonly pendingGates = new Map<NFAStateId, Map<NFAStateId, LookaroundGate>>();
  private readonly partitionClasses: readonly (readonly CharRange[])[];

  constructor(private readonly partition?: MintermPartition) {
    const classes: CharRange[][] = [];
    if (partition !== undefined) {
      for (let id = 0; id < partition.classCount; id++) classes.push([]);
      for (let index = 0; index < partition.classIds.length; index++) {
        const id = partition.classIds[index];
        const start = partition.boundaries[index];
        const next = partition.boundaries[index + 1];
        if (id !== undefined && start !== undefined && next !== undefined) {
          classes[id]?.push([start, next - 1]);
        }
      }
    }
    this.partitionClasses = classes;
  }

  private newState(isAccept = false): NFAStateId {
    const id = this.states.length;
    this.states.push({ id, transitions: [], isAccept });
    return id;
  }

  private addTransition(from: NFAStateId, transition: NFATransition): void {
    const state = this.states[from];
    if (state !== undefined) state.transitions.push(transition);
  }

  private addEpsilon(from: NFAStateId, to: NFAStateId, gate?: LookaroundGate): void {
    this.addTransition(from, { type: 'epsilon', to });
    if (gate !== undefined) {
      let outgoing = this.pendingGates.get(from);
      if (outgoing === undefined) {
        outgoing = new Map();
        this.pendingGates.set(from, outgoing);
      }
      outgoing.set(to, gate);
    }
  }

  private addRange(from: NFAStateId, to: NFAStateId, start: number, end: number): void {
    this.addTransition(from, { type: 'range', to, start, end });
    if (this.partition === undefined) return;
    for (let mintermId = 0; mintermId < this.partition.classCount; mintermId++) {
      const ranges = this.partitionClasses[mintermId] ?? [];
      if (ranges.some((range) => range[0] <= end && range[1] >= start)) {
        this.addTransition(from, { type: 'minterm', to, mintermId });
      }
    }
  }

  public compile(ast: RegexAstNode, ruleId?: string): NFA {
    this.states = [];
    this.pendingGates.clear();
    const sub = this.compileNode(ast);
    const accept = this.states[sub.accept];
    if (accept !== undefined) {
      accept.isAccept = true;
      if (ruleId !== undefined) accept.ruleId = ruleId;
    }
    if (ruleId !== undefined) {
      for (const state of this.states) if (state.ruleId === undefined) state.ruleId = ruleId;
    }
    const acceptStates = new Set<NFAStateId>();
    for (const state of this.states) if (state.isAccept) acceptStates.add(state.id);
    const nfa: NFA = { startState: sub.start, states: this.states, acceptStates };
    LOOKAROUND_GATES.set(nfa, cloneGates(this.pendingGates));
    return nfa;
  }

  private compileNode(node: RegexAstNode): SubNFA {
    switch (node.kind) {
      case 'empty': {
        const start = this.newState();
        const accept = this.newState();
        this.addEpsilon(start, accept);
        return { start, accept };
      }
      case 'literal': {
        const start = this.newState();
        const accept = this.newState();
        this.addRange(start, accept, node.codePoint, node.codePoint);
        return { start, accept };
      }
      case 'charClass': {
        const start = this.newState();
        const accept = this.newState();
        for (const [rangeStart, rangeEnd] of node.negated ? complement(node.ranges) : node.ranges) {
          this.addRange(start, accept, rangeStart, rangeEnd);
        }
        return { start, accept };
      }
      case 'dot': {
        const start = this.newState();
        const accept = this.newState();
        this.addRange(start, accept, 0, 0x09);
        this.addRange(start, accept, 0x0b, 0x0c);
        this.addRange(start, accept, 0x0e, 0x10ffff);
        return { start, accept };
      }
      case 'concat': {
        if (node.children.length === 0) return this.compileNode({ kind: 'empty' });
        let result = this.compileNode(node.children[0] ?? { kind: 'empty' });
        for (let index = 1; index < node.children.length; index++) {
          const child = node.children[index];
          if (child === undefined) continue;
          const next = this.compileNode(child);
          this.addEpsilon(result.accept, next.start);
          result = { start: result.start, accept: next.accept };
        }
        return result;
      }
      case 'alt': {
        const start = this.newState();
        const accept = this.newState();
        if (node.branches.length === 0) {
          this.addEpsilon(start, accept);
          return { start, accept };
        }
        for (const branch of node.branches) {
          const child = this.compileNode(branch);
          this.addEpsilon(start, child.start);
          this.addEpsilon(child.accept, accept);
        }
        return { start, accept };
      }
      case 'repeat':
        return this.compileRepeat(node.child, node.min, node.max);
      case 'group':
        return this.compileNode(node.child);
      case 'anchor': {
        const start = this.newState();
        const accept = this.newState();
        const kind = node.anchor === 'wordBoundary'
          ? 'word_boundary'
          : node.anchor === 'nonWordBoundary'
            ? 'non_word_boundary'
            : node.anchor;
        this.addTransition(start, { type: 'anchor', kind, to: accept });
        return { start, accept };
      }
      case 'lookaround': {
        const start = this.newState();
        const accept = this.newState();
        const child = new ThompsonCompiler(this.partition).compile(node.child);
        this.addEpsilon(start, accept, { child, direction: node.direction, positive: node.positive });
        return { start, accept };
      }
      case 'intersect': {
        const left = this.compileNode(node.left);
        const right = this.compileNode(node.right);
        return this.compileIntersection(left, right);
      }
    }
  }

  private compileRepeat(child: RegexAstNode, min: number, max: number | null): SubNFA {
    if (min > MAX_REPEAT_COPIES || (max !== null && max > MAX_REPEAT_COPIES)) {
      throw new RangeError(`Repeat count exceeds the ${MAX_REPEAT_COPIES} compilation limit`);
    }
    if (max !== null && max < min) throw new RangeError('Repeat maximum is less than its minimum');

    const start = this.newState();
    let cursor = start;
    for (let index = 0; index < min; index++) {
      const required = this.compileNode(child);
      this.addEpsilon(cursor, required.start);
      cursor = required.accept;
    }
    const accept = this.newState();
    if (max === min) {
      this.addEpsilon(cursor, accept);
      return { start, accept };
    }
    if (max === null) {
      const repeated = this.compileNode(child);
      this.addEpsilon(cursor, accept);
      this.addEpsilon(cursor, repeated.start);
      this.addEpsilon(repeated.accept, cursor);
      return { start, accept };
    }
    for (let count = min; count < max; count++) {
      const optional = this.compileNode(child);
      const next = this.newState();
      this.addEpsilon(cursor, next);
      this.addEpsilon(cursor, optional.start);
      this.addEpsilon(optional.accept, next);
      cursor = next;
    }
    this.addEpsilon(cursor, accept);
    return { start, accept };
  }

  private compileIntersection(left: SubNFA, right: SubNFA): SubNFA {
    if (this.hasAssertions(left) || this.hasAssertions(right)) {
      throw new RangeError('Intersection with anchors or lookarounds is not supported by the Thompson product');
    }
    const leftStart = this.epsilonClosure([left.start]);
    const rightStart = this.epsilonClosure([right.start]);
    const pairKey = (a: readonly number[], b: readonly number[]): string => `${a.join(',')}|${b.join(',')}`;
    const productStart = this.newState();
    const productAccept = this.newState();
    const pairStates = new Map<string, { readonly left: readonly number[]; readonly right: readonly number[]; readonly state: number }>();
    const initialKey = pairKey(leftStart, rightStart);
    pairStates.set(initialKey, { left: leftStart, right: rightStart, state: productStart });
    const queue: string[] = [initialKey];

    while (queue.length > 0) {
      const key = queue.shift();
      if (key === undefined) break;
      const pair = pairStates.get(key);
      if (pair === undefined) continue;
      if (pair.left.includes(left.accept) && pair.right.includes(right.accept)) {
        this.addEpsilon(pair.state, productAccept);
      }

      const points = new Set<number>();
      this.addTransitionBoundaries(pair.left, points);
      this.addTransitionBoundaries(pair.right, points);
      const boundaries = [...points].sort((a, b) => a - b);
      for (let index = 0; index + 1 < boundaries.length; index++) {
        const start = boundaries[index];
        const nextBoundary = boundaries[index + 1];
        if (start === undefined || nextBoundary === undefined || nextBoundary <= start) continue;
        const leftNext = this.moveOnCodePoint(pair.left, start);
        const rightNext = this.moveOnCodePoint(pair.right, start);
        if (leftNext.length === 0 || rightNext.length === 0) continue;
        const closedLeft = this.epsilonClosure(leftNext);
        const closedRight = this.epsilonClosure(rightNext);
        const nextKey = pairKey(closedLeft, closedRight);
        let next = pairStates.get(nextKey);
        if (next === undefined) {
          if (pairStates.size >= MAX_INTERSECTION_STATES) {
            throw new RangeError('Intersection product exceeds its bounded state limit');
          }
          const state = this.newState();
          next = { left: closedLeft, right: closedRight, state };
          pairStates.set(nextKey, next);
          queue.push(nextKey);
        }
        this.addRange(pair.state, next.state, start, nextBoundary - 1);
      }
    }
    return { start: productStart, accept: productAccept };
  }

  private hasAssertions(sub: SubNFA): boolean {
    const seen = new Set<number>();
    const stack = [sub.start];
    while (stack.length > 0) {
      const stateId = stack.pop();
      if (stateId === undefined || seen.has(stateId)) continue;
      seen.add(stateId);
      if ((this.pendingGates.get(stateId)?.size ?? 0) > 0) return true;
      const state = this.states[stateId];
      if (state === undefined) continue;
      for (const transition of state.transitions) {
        if (transition.type === 'anchor') return true;
        if (transition.type === 'epsilon') stack.push(transition.to);
        else if (transition.type === 'range' || transition.type === 'minterm') stack.push(transition.to);
      }
    }
    return false;
  }

  private addTransitionBoundaries(stateIds: readonly number[], points: Set<number>): void {
    for (const stateId of stateIds) {
      const state = this.states[stateId];
      if (state === undefined) continue;
      for (const transition of state.transitions) {
        if (transition.type !== 'range') continue;
        points.add(transition.start);
        if (transition.end < 0x10ffff) points.add(transition.end + 1);
      }
    }
    if (points.size > 0) points.add(0x110000);
  }

  private moveOnCodePoint(stateIds: readonly number[], codePoint: number): number[] {
    const next = new Set<number>();
    for (const stateId of stateIds) {
      const state = this.states[stateId];
      if (state === undefined) continue;
      for (const transition of state.transitions) {
        if (transition.type === 'range' && codePoint >= transition.start && codePoint <= transition.end) {
          next.add(transition.to);
        }
      }
    }
    return [...next].sort((a, b) => a - b);
  }

  private epsilonClosure(stateIds: readonly number[]): number[] {
    const closed = new Set(stateIds);
    const stack = [...stateIds];
    while (stack.length > 0) {
      const current = stack.pop();
      if (current === undefined) break;
      const state = this.states[current];
      if (state === undefined) continue;
      for (const transition of state.transitions) {
        if (transition.type === 'epsilon' && !closed.has(transition.to)) {
          closed.add(transition.to);
          stack.push(transition.to);
        }
      }
    }
    return [...closed].sort((a, b) => a - b);
  }
}

function complement(ranges: readonly CharRange[]): readonly CharRange[] {
  const ordered = [...ranges].sort((left, right) => left[0] - right[0]);
  const result: [number, number][] = [];
  let cursor = 0;
  for (const [start, end] of ordered) {
    if (start > cursor) result.push([cursor, start - 1]);
    cursor = Math.max(cursor, end + 1);
    if (cursor > 0x10ffff) break;
  }
  if (cursor <= 0x10ffff) result.push([cursor, 0x10ffff]);
  return result;
}

function cloneGates(
  gates: ReadonlyMap<NFAStateId, ReadonlyMap<NFAStateId, LookaroundGate>>,
): ReadonlyMap<NFAStateId, ReadonlyMap<NFAStateId, LookaroundGate>> {
  const copy = new Map<NFAStateId, ReadonlyMap<NFAStateId, LookaroundGate>>();
  for (const [state, outgoing] of gates) copy.set(state, new Map(outgoing));
  return copy;
}

function gateFor(nfa: NFA, from: NFAStateId, to: NFAStateId): LookaroundGate | undefined {
  return LOOKAROUND_GATES.get(nfa)?.get(from)?.get(to);
}

export function hasNfaAssertions(nfa: NFA): boolean {
  if ((LOOKAROUND_GATES.get(nfa)?.size ?? 0) > 0) return true;
  return nfa.states.some((state) => state.transitions.some((transition) => transition.type === 'anchor'));
}

/** PikeVM epsilon simulation with optional assertions. */
export class PikeVM {
  constructor(private readonly nfa: NFA) {}

  public epsilonClosure(states: ReadonlySet<NFAStateId>, input: string, position: number): Set<NFAStateId> {
    const closure = new Set<NFAStateId>(states);
    const stack = [...states];
    while (stack.length > 0) {
      const stateId = stack.pop();
      if (stateId === undefined) break;
      const state = this.nfa.states[stateId];
      if (state === undefined) continue;
      for (const transition of state.transitions) {
        if (transition.type === 'epsilon') {
          const gate = gateFor(this.nfa, stateId, transition.to);
          if (gate !== undefined && !this.satisfiesLookaround(gate, input, position)) continue;
          if (!closure.has(transition.to)) {
            closure.add(transition.to);
            stack.push(transition.to);
          }
        } else if (transition.type === 'anchor' && this.satisfiesAnchor(transition.kind, input, position)) {
          if (!closure.has(transition.to)) {
            closure.add(transition.to);
            stack.push(transition.to);
          }
        }
      }
    }
    return closure;
  }

  private satisfiesLookaround(gate: LookaroundGate, input: string, position: number): boolean {
    const matcher = new PikeVM(gate.child);
    let found = false;
    if (gate.direction === 'ahead') {
      found = matcher.matchFrom(input, position, undefined);
    } else {
      const starts = codePointOffsets(input, position);
      for (const start of starts) {
        if (matcher.matchFrom(input, start, position)) {
          found = true;
          break;
        }
      }
    }
    return gate.positive ? found : !found;
  }

  private satisfiesAnchor(
    kind: 'start' | 'end' | 'word_boundary' | 'non_word_boundary',
    input: string,
    position: number,
  ): boolean {
    if (kind === 'start') return position === 0;
    if (kind === 'end') return position === input.length;
    const before = position > 0 ? input.codePointAt(previousCodePointOffset(input, position)) ?? -1 : -1;
    const after = position < input.length ? input.codePointAt(position) ?? -1 : -1;
    const boundary = isWord(before) !== isWord(after);
    return kind === 'word_boundary' ? boundary : !boundary;
  }

  private matchFrom(input: string, start: number, requiredEnd: number | undefined): boolean {
    let position = start;
    let current = this.epsilonClosure(new Set([this.nfa.startState]), input, position);
    if (this.accepts(current) && (requiredEnd === undefined || position === requiredEnd)) return true;
    while (position < input.length) {
      if (requiredEnd !== undefined && position >= requiredEnd) return false;
      const codePoint = input.codePointAt(position);
      if (codePoint === undefined) break;
      const next = new Set<NFAStateId>();
      for (const stateId of current) {
        const state = this.nfa.states[stateId];
        if (state === undefined) continue;
        for (const transition of state.transitions) {
          if (transition.type === 'range' && codePoint >= transition.start && codePoint <= transition.end) {
            next.add(transition.to);
          }
        }
      }
      position += codePoint > 0xffff ? 2 : 1;
      current = this.epsilonClosure(next, input, position);
      if (this.accepts(current) && (requiredEnd === undefined || position === requiredEnd)) return true;
      if (current.size === 0) return false;
    }
    return requiredEnd === undefined && this.accepts(current);
  }

  private accepts(states: ReadonlySet<NFAStateId>): boolean {
    for (const state of states) if (this.nfa.acceptStates.has(state)) return true;
    return false;
  }

  private acceptingRuleId(states: ReadonlySet<NFAStateId>): string | undefined {
    for (const state of states) {
      if (!this.nfa.acceptStates.has(state)) continue;
      const ruleId = this.nfa.states[state]?.ruleId;
      if (ruleId !== undefined) return ruleId;
    }
    return undefined;
  }

  public match(input: string): boolean {
    return this.test(input);
  }

  public test(input: string): boolean {
    const wordCount = Math.ceil(this.nfa.states.length / 32);
    let current: Uint32Array<ArrayBufferLike> = new Uint32Array(wordCount);
    setBit(current, this.nfa.startState);
    let position = 0;
    current = this.closeBits(current, input, position);

    while (position < input.length) {
      const codePoint = input.codePointAt(position);
      if (codePoint === undefined) break;
      const next = new Uint32Array(wordCount);
      for (let stateId = 0; stateId < this.nfa.states.length; stateId++) {
        if (!hasBit(current, stateId)) continue;
        const state = this.nfa.states[stateId];
        if (state === undefined) continue;
        for (const transition of state.transitions) {
          if (transition.type === 'range' && codePoint >= transition.start && codePoint <= transition.end) {
            setBit(next, transition.to);
          } else if (transition.type === 'char' && codePoint === transition.codePoint) {
            setBit(next, transition.to);
          }
        }
      }
      position += codePoint > 0xffff ? 2 : 1;
      current = this.closeBits(next, input, position);
      if (isEmptyBits(current)) return false;
    }
    for (const stateId of this.nfa.acceptStates) if (hasBit(current, stateId)) return true;
    return false;
  }

  private closeBits(bits: Uint32Array, input: string, position: number): Uint32Array {
    const states = new Set<NFAStateId>();
    for (let stateId = 0; stateId < this.nfa.states.length; stateId++) {
      if (hasBit(bits, stateId)) states.add(stateId);
    }
    const closed = this.epsilonClosure(states, input, position);
    const result = new Uint32Array(bits.length);
    for (const stateId of closed) setBit(result, stateId);
    return result;
  }

  public search(input: string): { readonly start: number; readonly end: number; readonly ruleId?: string } | null {
    for (const start of codePointOffsets(input, input.length)) {
      let position = start;
      let current = this.epsilonClosure(new Set([this.nfa.startState]), input, position);
      const firstRuleId = this.acceptingRuleId(current);
      if (this.accepts(current)) {
        return { start, end: position, ...(firstRuleId === undefined ? {} : { ruleId: firstRuleId }) };
      }
      while (position < input.length) {
        const codePoint = input.codePointAt(position);
        if (codePoint === undefined) break;
        const next = new Set<NFAStateId>();
        for (const stateId of current) {
          const state = this.nfa.states[stateId];
          if (state === undefined) continue;
          for (const transition of state.transitions) {
            if (transition.type === 'range' && codePoint >= transition.start && codePoint <= transition.end) {
              next.add(transition.to);
            }
          }
        }
        position += codePoint > 0xffff ? 2 : 1;
        current = this.epsilonClosure(next, input, position);
        const ruleId = this.acceptingRuleId(current);
        if (this.accepts(current)) {
          return { start, end: position, ...(ruleId === undefined ? {} : { ruleId }) };
        }
        if (current.size === 0) break;
      }
    }
    return null;
  }
}

function setBit(bits: Uint32Array, stateId: number): void {
  const word = Math.floor(stateId / 32);
  const current = bits[word];
  if (current !== undefined) bits[word] = current | (1 << (stateId % 32));
}

function hasBit(bits: Uint32Array, stateId: number): boolean {
  const word = bits[Math.floor(stateId / 32)] ?? 0;
  return (word & (1 << (stateId % 32))) !== 0;
}

function isEmptyBits(bits: Uint32Array): boolean {
  for (const word of bits) if (word !== 0) return false;
  return true;
}

export function combineNFAs(nfas: readonly NFA[]): NFA {
  const states: NFAState[] = [];
  const acceptStates = new Set<NFAStateId>();
  const offsets: number[] = [];
  let offset = 0;

  for (const nfa of nfas) {
    offsets.push(offset);
    for (const state of nfa.states) {
      const transitions = state.transitions.map((transition): NFATransition => {
        const to = transition.to + offset;
        switch (transition.type) {
          case 'epsilon':
            return { type: 'epsilon', to };
          case 'char':
            return { type: 'char', to, codePoint: transition.codePoint };
          case 'range':
            return { type: 'range', to, start: transition.start, end: transition.end };
          case 'minterm':
            return { type: 'minterm', to, mintermId: transition.mintermId };
          case 'anchor':
            return { type: 'anchor', to, kind: transition.kind };
        }
      });
      states.push({
        id: state.id + offset,
        transitions,
        isAccept: state.isAccept,
        ...(state.ruleId === undefined ? {} : { ruleId: state.ruleId }),
      });
      if (nfa.acceptStates.has(state.id)) acceptStates.add(state.id + offset);
    }
    offset += nfa.states.length;
  }

  const startState = states.length;
  const transitions: NFATransition[] = nfas.map((nfa, index) => ({
    type: 'epsilon',
    to: nfa.startState + (offsets[index] ?? 0),
  }));
  states.push({ id: startState, transitions, isAccept: false });
  const combined: NFA = { startState, states, acceptStates };
  const combinedGates = new Map<NFAStateId, Map<NFAStateId, LookaroundGate>>();
  nfas.forEach((nfa, index) => {
    const stateOffset = offsets[index] ?? 0;
    for (const [from, outgoing] of LOOKAROUND_GATES.get(nfa) ?? []) {
      let shifted = combinedGates.get(from + stateOffset);
      if (shifted === undefined) {
        shifted = new Map();
        combinedGates.set(from + stateOffset, shifted);
      }
      for (const [to, gate] of outgoing) shifted.set(to + stateOffset, gate);
    }
  });
  LOOKAROUND_GATES.set(combined, combinedGates);
  return combined;
}

function isWord(codePoint: number): boolean {
  return (
    (codePoint >= 0x30 && codePoint <= 0x39) ||
    (codePoint >= 0x41 && codePoint <= 0x5a) ||
    (codePoint >= 0x61 && codePoint <= 0x7a) ||
    codePoint === 0x5f
  );
}

function previousCodePointOffset(value: string, offset: number): number {
  const previous = offset - 1;
  if (previous <= 0) return 0;
  const low = value.charCodeAt(previous);
  const high = value.charCodeAt(previous - 1);
  return low >= 0xdc00 && low <= 0xdfff && high >= 0xd800 && high <= 0xdbff ? previous - 1 : previous;
}

function codePointOffsets(value: string, max: number): number[] {
  const offsets: number[] = [];
  for (let offset = 0; offset <= max; ) {
    offsets.push(offset);
    if (offset === max) break;
    const codePoint = value.codePointAt(offset);
    if (codePoint === undefined) break;
    offset += codePoint > 0xffff ? 2 : 1;
  }
  return offsets;
}

export function compileNFA(ast: RegexAstNode, ruleId?: string, partition?: MintermPartition): NFA {
  return new ThompsonCompiler(partition).compile(ast, ruleId);
}
