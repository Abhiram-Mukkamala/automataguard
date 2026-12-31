/**
 * @file hopcroft.ts
 * @description Hopcroft DFA minimization and symmetric-difference equivalence prover.
 * Determinizes both ASTs under a unified minterm partition, minimizes each DFA,
 * then runs an exhaustive product-DFA BFS to find shortest language differences.
 * Soundness: state-cap or BFS-cap exhaustion returns UNVERIFIABLE, never equivalent.
 * Zero native RegExp usage.
 */

import type {
  ASTNode,
  HopcroftEquivalenceProof,
  MintermPartition,
  NFA,
} from '../types.ts';
import type { BuiltMintermPartition } from './minterms.ts';
import { compileNFA } from './nfa.ts';
import { computeMinterms } from './minterms.ts';

export interface EquivalenceProofResult extends HopcroftEquivalenceProof {
  readonly counterexample?: string;
  readonly explanation: string;
}

interface CompleteDFA {
  readonly start: number;
  readonly accept: readonly boolean[];
  readonly transitions: readonly (readonly number[])[];
  readonly alphabetSize: number;
}

interface MinimizedDFA {
  readonly start: number;
  readonly accept: readonly boolean[];
  readonly transitions: readonly (readonly number[])[];
  readonly stateCount: number;
}

interface ProductNode {
  readonly s1: number;
  readonly s2: number;
  readonly key: string;
}

const MAX_DFA_STATES = 4096;
const MAX_PRODUCT_BFS_STATES = 50_000;

function sampleCodePoints(partition: BuiltMintermPartition): number[] {
  const cps = new Array<number>(partition.classCount).fill(0x21);
  const seen = new Set<number>();
  for (const minterm of partition.minterms) {
    const first = minterm.ranges[0];
    if (first !== undefined && minterm.id >= 0 && minterm.id < cps.length) {
      cps[minterm.id] = first.start;
      seen.add(minterm.id);
    }
  }
  for (let id = 0; id < cps.length; id++) {
    if (!seen.has(id)) cps[id] = 0x21;
  }
  return cps;
}

function epsilonClosure(nfa: NFA, seeds: Iterable<number>): number[] {
  const closure = new Set<number>();
  const stack: number[] = [];
  for (const seed of seeds) {
    if (!closure.has(seed)) {
      closure.add(seed);
      stack.push(seed);
    }
  }
  while (stack.length > 0) {
    const id = stack.pop();
    if (id === undefined) continue;
    const state = nfa.states[id];
    if (state === undefined) continue;
    for (const transition of state.transitions) {
      if (transition.type !== 'epsilon' && transition.type !== 'anchor') continue;
      if (!closure.has(transition.to)) {
        closure.add(transition.to);
        stack.push(transition.to);
      }
    }
  }
  return Array.from(closure).sort((a, b) => a - b);
}

function determinize(
  nfa: NFA,
  partition: MintermPartition,
  sampleCps: readonly number[],
  stateCap: number,
): CompleteDFA | null {
  const alphabetSize = partition.classCount;
  const startSet = epsilonClosure(nfa, [nfa.startState]);
  const stateSets: number[][] = [startSet];
  const stateMap = new Map<string, number>([[startSet.join(','), 0]]);
  const transitions: number[][] = [];
  const accept: boolean[] = [];
  let cursor = 0;

  while (cursor < stateSets.length) {
    const current = stateSets[cursor];
    cursor++;
    if (current === undefined) continue;
    let isAccept = false;
    for (const stateId of current) {
      if (nfa.acceptStates.has(stateId)) {
        isAccept = true;
        break;
      }
    }
    accept.push(isAccept);
    const row: number[] = [];
    for (let m = 0; m < alphabetSize; m++) {
      const cp = sampleCps[m];
      if (cp === undefined) {
        row.push(-1);
        continue;
      }
      const mintermId = partition.classify(cp);
      const moved: number[] = [];
      for (const stateId of current) {
        const state = nfa.states[stateId];
        if (state === undefined) continue;
        for (const transition of state.transitions) {
          if (transition.type === 'range') {
            if (cp >= transition.start && cp <= transition.end) moved.push(transition.to);
          } else if (transition.type === 'char') {
            if (transition.codePoint === cp) moved.push(transition.to);
          } else if (transition.type === 'minterm') {
            if (transition.mintermId === mintermId) moved.push(transition.to);
          }
        }
      }
      if (moved.length === 0) {
        row.push(-1);
        continue;
      }
      const nextSet = epsilonClosure(nfa, moved);
      const key = nextSet.join(',');
      let nextId = stateMap.get(key);
      if (nextId === undefined) {
        if (stateSets.length >= stateCap) return null;
        nextId = stateSets.length;
        stateMap.set(key, nextId);
        stateSets.push(nextSet);
      }
      row.push(nextId);
    }
    transitions.push(row);
  }

  let sink = -1;
  let needsSink = false;
  for (const row of transitions) {
    if (row.includes(-1)) {
      needsSink = true;
      break;
    }
  }
  if (needsSink) {
    if (stateSets.length >= stateCap) return null;
    sink = stateSets.length;
    accept.push(false);
    transitions.push(new Array<number>(alphabetSize).fill(sink));
  }
  for (const row of transitions) {
    for (let m = 0; m < row.length; m++) {
      if (row[m] === -1) row[m] = sink;
    }
  }
  return {
    start: 0,
    accept,
    transitions,
    alphabetSize,
  };
}

function minimizeDFA(dfa: CompleteDFA): MinimizedDFA {
  const n = dfa.accept.length;
  const k = dfa.alphabetSize;
  const accepting = new Set<number>();
  const nonAccepting = new Set<number>();
  for (let state = 0; state < n; state++) {
    if (dfa.accept[state] === true) accepting.add(state);
    else nonAccepting.add(state);
  }

  const blocks: Set<number>[] = [];
  const initialBlocks: Set<number>[] = [];
  if (accepting.size > 0) initialBlocks.push(accepting);
  if (nonAccepting.size > 0) initialBlocks.push(nonAccepting);
  const blockOf = new Array<number>(n).fill(-1);
  for (const block of initialBlocks) {
    const id = blocks.length;
    blocks.push(block);
    for (const state of block) blockOf[state] = id;
  }

  const queue: number[] = [];
  const queued = new Set<number>();
  for (let id = 0; id < blocks.length; id++) {
    queue.push(id);
    queued.add(id);
  }

  const predecessors: number[][][] = [];
  for (let sym = 0; sym < k; sym++) {
    const byTarget: number[][] = Array.from({ length: n }, () => []);
    for (let state = 0; state < n; state++) {
      const target = dfa.transitions[state]?.[sym];
      if (target !== undefined && target >= 0 && target < n) {
        const bucket = byTarget[target];
        if (bucket !== undefined) bucket.push(state);
      }
    }
    predecessors.push(byTarget);
  }

  let cursor = 0;
  while (cursor < queue.length) {
    const splitterId = queue[cursor];
    cursor++;
    if (splitterId === undefined) continue;
    queued.delete(splitterId);
    const splitterSet = blocks[splitterId];
    if (splitterSet === undefined || splitterSet.size === 0) continue;
    const splitterStates = Array.from(splitterSet);

    for (let sym = 0; sym < k; sym++) {
      const predMap = predecessors[sym];
      if (predMap === undefined) continue;
      const preimage = new Set<number>();
      for (const state of splitterStates) {
        const preds = predMap[state];
        if (preds === undefined) continue;
        for (const pred of preds) preimage.add(pred);
      }
      if (preimage.size === 0) continue;

      const affected = new Set<number>();
      for (const state of preimage) {
        const blockId = blockOf[state];
        if (blockId !== undefined && blockId >= 0) affected.add(blockId);
      }

      for (const blockId of affected) {
        const block = blocks[blockId];
        if (block === undefined) continue;
        const intersection: number[] = [];
        const remainder: number[] = [];
        for (const state of block) {
          if (preimage.has(state)) intersection.push(state);
          else remainder.push(state);
        }
        if (intersection.length === 0 || remainder.length === 0) continue;

        block.clear();
        for (const state of remainder) block.add(state);
        const newId = blocks.length;
        blocks.push(new Set<number>(intersection));
        for (const state of intersection) blockOf[state] = newId;

        if (queued.has(blockId)) {
          queued.add(newId);
          queue.push(newId);
        } else if (intersection.length <= remainder.length) {
          queued.add(newId);
          queue.push(newId);
        } else {
          queued.add(blockId);
          queue.push(blockId);
        }
      }
    }
  }

  const stateCount = blocks.length;
  const start = blockOf[dfa.start] ?? 0;
  const accept = new Array<boolean>(stateCount).fill(false);
  const transitions: number[][] = [];
  for (let blockId = 0; blockId < stateCount; blockId++) {
    const block = blocks[blockId];
    const representative = block?.values().next().value;
    if (representative === undefined) {
      accept[blockId] = false;
      transitions.push(new Array<number>(k).fill(blockId));
      continue;
    }
    accept[blockId] = dfa.accept[representative] === true;
    const row: number[] = [];
    const originalRow = dfa.transitions[representative];
    for (let sym = 0; sym < k; sym++) {
      const target = originalRow?.[sym];
      row.push(target === undefined ? blockId : (blockOf[target] ?? blockId));
    }
    transitions.push(row);
  }
  return { start, accept, transitions, stateCount };
}

export class HopcroftEquivalenceProver {
  public prove(ast1: ASTNode, ast2: ASTNode): EquivalenceProofResult {
    const startedAt = performance.now();
    const jointAst: ASTNode = { kind: 'alt', branches: [ast1, ast2] };
    const partition = computeMinterms(jointAst);
    const sampleCps = sampleCodePoints(partition);
    const sampleChars = sampleCps.map((cp) => String.fromCodePoint(cp));

    const dfa1 = determinize(compileNFA(ast1), partition, sampleCps, MAX_DFA_STATES);
    const dfa2 = determinize(compileNFA(ast2), partition, sampleCps, MAX_DFA_STATES);

    if (dfa1 === null || dfa2 === null) {
      const durationMs = performance.now() - startedAt;
      const originalStates = dfa1 === null ? 0 : minimizeDFA(dfa1).stateCount;
      const repairedStates = dfa2 === null ? 0 : minimizeDFA(dfa2).stateCount;
      return {
        equivalent: false,
        relation: 'UNVERIFIABLE',
        originalMinimalStates: originalStates,
        repairedMinimalStates: repairedStates,
        onlyInOriginalWitness: null,
        onlyInRepairedWitness: null,
        durationMs,
        explanation: `UNVERIFIABLE: determinization exceeded the ${MAX_DFA_STATES}-state DFA cap.`,
      };
    }

    const min1 = minimizeDFA(dfa1);
    const min2 = minimizeDFA(dfa2);
    return this.productBfs(min1, min2, sampleChars, startedAt);
  }

  private productBfs(
    dfa1: MinimizedDFA,
    dfa2: MinimizedDFA,
    sampleChars: readonly string[],
    startedAt: number,
  ): EquivalenceProofResult {
    const alphabetSize = dfa1.transitions[0]?.length ?? 0;
    const startKey = `${dfa1.start},${dfa2.start}`;
    const parents = new Map<string, { readonly from: string; readonly char: string } | null>([
      [startKey, null],
    ]);
    const queue: ProductNode[] = [{ s1: dfa1.start, s2: dfa2.start, key: startKey }];
    let cursor = 0;
    let onlyInOriginal: string | null = null;
    let onlyInRepaired: string | null = null;
    let capped = false;

    while (cursor < queue.length) {
      const current = queue[cursor];
      cursor++;
      if (current === undefined) continue;
      const acc1 = dfa1.accept[current.s1] === true;
      const acc2 = dfa2.accept[current.s2] === true;
      if (acc1 && !acc2 && onlyInOriginal === null) {
        onlyInOriginal = reconstructWord(current.key, parents);
      } else if (!acc1 && acc2 && onlyInRepaired === null) {
        onlyInRepaired = reconstructWord(current.key, parents);
      }
      if (onlyInOriginal !== null && onlyInRepaired !== null) break;

      for (let sym = 0; sym < alphabetSize; sym++) {
        const target1 = dfa1.transitions[current.s1]?.[sym];
        const target2 = dfa2.transitions[current.s2]?.[sym];
        if (target1 === undefined || target2 === undefined) continue;
        const key = `${target1},${target2}`;
        if (parents.has(key)) continue;
        if (parents.size >= MAX_PRODUCT_BFS_STATES) {
          capped = true;
          break;
        }
        const ch = sampleChars[sym] ?? '';
        parents.set(key, { from: current.key, char: ch });
        queue.push({ s1: target1, s2: target2, key });
      }
      if (capped) break;
    }

    const durationMs = performance.now() - startedAt;
    if (capped) {
      return {
        equivalent: false,
        relation: 'UNVERIFIABLE',
        originalMinimalStates: dfa1.stateCount,
        repairedMinimalStates: dfa2.stateCount,
        onlyInOriginalWitness: onlyInOriginal,
        onlyInRepairedWitness: onlyInRepaired,
        durationMs,
        explanation: `UNVERIFIABLE: product-DFA BFS reached the ${MAX_PRODUCT_BFS_STATES}-state cap before queue exhaustion.`,
      };
    }

    if (onlyInOriginal === null && onlyInRepaired === null) {
      return {
        equivalent: true,
        relation: 'EXACT_EQUIVALENT',
        originalMinimalStates: dfa1.stateCount,
        repairedMinimalStates: dfa2.stateCount,
        onlyInOriginalWitness: null,
        onlyInRepairedWitness: null,
        durationMs,
        explanation: 'Hopcroft symmetric-difference proof verified: L(D1 XOR D2) is empty; languages are identical.',
      };
    }

    let relation: HopcroftEquivalenceProof['relation'];
    let explanation: string;
    if (onlyInOriginal !== null && onlyInRepaired === null) {
      relation = 'STRICT_SUPERSET';
      explanation = `Strict superset: original accepts "${onlyInOriginal}" not accepted by repaired.`;
    } else if (onlyInRepaired !== null && onlyInOriginal === null) {
      relation = 'STRICT_SUBSET';
      explanation = `Strict subset: repaired accepts "${onlyInRepaired}" not accepted by original.`;
    } else {
      relation = 'INCOMPARABLE';
      explanation = `Incomparable: original-only witness "${onlyInOriginal ?? ''}" and repaired-only witness "${onlyInRepaired ?? ''}".`;
    }
    const counterexample = onlyInOriginal ?? onlyInRepaired ?? undefined;
    return {
      equivalent: false,
      relation,
      originalMinimalStates: dfa1.stateCount,
      repairedMinimalStates: dfa2.stateCount,
      onlyInOriginalWitness: onlyInOriginal,
      onlyInRepairedWitness: onlyInRepaired,
      durationMs,
      counterexample,
      explanation,
    };
  }
}

function reconstructWord(
  key: string,
  parents: ReadonlyMap<string, { readonly from: string; readonly char: string } | null>,
): string {
  const chars: string[] = [];
  let current = key;
  while (true) {
    const parent = parents.get(current);
    if (parent === undefined || parent === null) break;
    chars.push(parent.char);
    current = parent.from;
  }
  chars.reverse();
  return chars.join('');
}

export function proveEquivalence(ast1: ASTNode, ast2: ASTNode): EquivalenceProofResult {
  return new HopcroftEquivalenceProver().prove(ast1, ast2);
}
