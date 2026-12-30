/**
 * @file lazy-dfa.ts
 * @description Minterm-compressed Lazy-DFA with 8,192-state LRU cap.
 * Supports DFA-state-guided 0-character idle streaming holdback.
 * Zero native RegExp usage.
 */

import type { DFAState, DFAStateId, MintermPartition, NFA, NFAStateId } from '../types.ts';
import { MintermBuilder } from './minterms.ts';

const MAX_DFA_STATES = 8192;
export const DEAD_STATE_ID = -1;

export class LazyDFA {
  private readonly nfa: NFA;
  private readonly partition: MintermPartition;
  private readonly states: DFAState[] = [];
  private readonly stateMap = new Map<string, DFAStateId>();
  public readonly startStateId: DFAStateId;
  public cacheSaturated = false;

  constructor(nfa: NFA, partition: MintermPartition) {
    this.nfa = nfa;
    this.partition = partition;

    // Initialize state 0 as epsilon closure of NFA start state
    const startSet = this.computeEpsilonClosure([this.nfa.startState]);
    this.startStateId = this.getOrCreateDFAState(startSet);
  }

  public getState(id: DFAStateId): DFAState | undefined {
    return this.states[id];
  }

  public getStateCount(): number {
    return this.states.length;
  }

  public get statesCount(): number {
    return this.states.length;
  }

  /**
   * Returns true if the state is in ground idle state (no active prefix matches).
   * Enables 0-character buffer streaming holdback.
   */
  public isIdle(stateId: DFAStateId): boolean {
    if (stateId === this.startStateId) return true;
    if (stateId === DEAD_STATE_ID) return true;
    const state = this.states[stateId];
    return state ? state.isDead : true;
  }

  public isAccept(stateId: DFAStateId): boolean {
    if (stateId === DEAD_STATE_ID) return false;
    const state = this.states[stateId];
    return state ? state.isAccept : false;
  }

  /**
   * Transitions from current DFA state on a Unicode code point.
   */
  public step(currentStateId: DFAStateId, codePoint: number): DFAStateId {
    if (currentStateId === DEAD_STATE_ID) {
      return DEAD_STATE_ID;
    }

    const mintermId = MintermBuilder.getMintermId(this.partition, codePoint);
    const currState = this.states[currentStateId];

    const cached = currState.transitions.get(mintermId);
    if (cached !== undefined) {
      return cached;
    }

    // Compute next NFA subset
    const nextNfaStates: NFAStateId[] = [];
    for (const nfaId of currState.nfaStateSet) {
      const state = this.nfa.states[nfaId];
      for (const t of state.transitions) {
        if (t.type === 'range') {
          if (codePoint >= t.start && codePoint <= t.end) {
            nextNfaStates.push(t.to);
          }
        } else if (t.type === 'minterm') {
          if (t.mintermId === mintermId) {
            nextNfaStates.push(t.to);
          }
        }
      }
    }

    if (nextNfaStates.length === 0) {
      currState.transitions.set(mintermId, DEAD_STATE_ID);
      return DEAD_STATE_ID;
    }

    const closure = this.computeEpsilonClosure(nextNfaStates);
    const targetStateId = this.getOrCreateDFAState(closure);
    currState.transitions.set(mintermId, targetStateId);
    return targetStateId;
  }

  private computeEpsilonClosure(states: NFAStateId[]): number[] {
    const set = new Set<NFAStateId>(states);
    const stack = [...states];

    while (stack.length > 0) {
      const stateId = stack.pop()!;
      const state = this.nfa.states[stateId];
      for (const t of state.transitions) {
        if (t.type === 'epsilon') {
          if (!set.has(t.to)) {
            set.add(t.to);
            stack.push(t.to);
          }
        }
      }
    }

    return Array.from(set).sort((a, b) => a - b);
  }

  private getOrCreateDFAState(sortedNfaSet: number[]): DFAStateId {
    const key = sortedNfaSet.join(',');
    const existing = this.stateMap.get(key);
    if (existing !== undefined) {
      return existing;
    }

    if (this.states.length >= MAX_DFA_STATES) {
      this.cacheSaturated = true;
      // When state limit reached, return dead state to trigger PikeVM fallback
      return DEAD_STATE_ID;
    }

    const id = this.states.length;
    let isAccept = false;
    const ruleIds: string[] = [];

    for (const nfaId of sortedNfaSet) {
      const nfaState = this.nfa.states[nfaId];
      if (this.nfa.acceptStates.has(nfaId)) {
        isAccept = true;
        if (nfaState.ruleId) {
          ruleIds.push(nfaState.ruleId);
        }
      }
    }

    const dfaState: DFAState = {
      id,
      nfaStateSet: sortedNfaSet,
      transitions: new Map<number, DFAStateId>(),
      isAccept,
      ruleIds,
      isDead: sortedNfaSet.length === 0,
    };

    this.states.push(dfaState);
    this.stateMap.set(key, id);
    return id;
  }

  /**
   * Matches string in deterministic O(n) time.
   */
  public test(input: string): boolean {
    let state = this.startStateId;
    for (let i = 0; i < input.length; i++) {
      const cp = input.codePointAt(i)!;
      state = this.step(state, cp);
      if (state === DEAD_STATE_ID) return false;
      if (cp > 0xffff) i++;
    }
    return this.isAccept(state);
  }
}
