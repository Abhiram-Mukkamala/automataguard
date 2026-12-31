/**
 * @file lazy-dfa.ts
 * @description Minterm-compressed Lazy-DFA with bounded state caching (8,192-state cap;
 * saturation returns DEAD_STATE_ID so callers fall back to zero-backtracking PikeVM).
 * Supports DFA-state-guided 0-character idle streaming holdback.
 * Zero native RegExp usage.
 */

import type { DFAState, DFAStateId, MintermPartition, NFA, NFAStateId } from '../types.ts';

const MAX_DFA_STATES = 8192;
export const DEAD_STATE_ID = -1;

export class LazyDFA {
  private readonly nfa: NFA;
  private readonly partition: MintermPartition;
  private readonly states: DFAState[] = [];
  private readonly stateMap = new Map<string, DFAStateId>();
  public readonly startStateId: DFAStateId;
  public cacheSaturated = false;

  constructor(
    nfa: NFA,
    partition: MintermPartition,
    private readonly maxStates = MAX_DFA_STATES,
  ) {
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
    if (stateId === DEAD_STATE_ID) return true;
    const state = this.states[stateId];
    if (state === undefined) return true;
    return state.isDead || stateId === this.startStateId;
  }

  public isIdleState(stateId: DFAStateId): boolean {
    return this.isIdle(stateId);
  }

  public isAccept(stateId: DFAStateId): boolean {
    if (stateId === DEAD_STATE_ID) return false;
    const state = this.states[stateId];
    return state ? state.isAccept : false;
  }

  public hasOutgoingTransitions(stateId: DFAStateId): boolean {
    const state = this.states[stateId];
    if (state === undefined || stateId === DEAD_STATE_ID) return false;
    for (const nfaId of state.nfaStateSet) {
      const nfaState = this.nfa.states[nfaId];
      if (nfaState !== undefined && nfaState.transitions.length > 0) return true;
    }
    return false;
  }

  public activeRuleIds(stateId: DFAStateId): readonly string[] {
    const state = this.states[stateId];
    if (state === undefined || stateId === DEAD_STATE_ID) return [];
    const rules = new Set<string>();
    for (const nfaId of state.nfaStateSet) {
      const ruleId = this.nfa.states[nfaId]?.ruleId;
      if (ruleId !== undefined) rules.add(ruleId);
    }
    return [...rules];
  }

  /**
   * Transitions from current DFA state on a Unicode code point.
   */
  public step(currentStateId: DFAStateId, codePoint: number): DFAStateId {
    if (currentStateId === DEAD_STATE_ID) {
      return DEAD_STATE_ID;
    }

    const mintermId = this.partition.classify(codePoint);
    const currState = this.states[currentStateId];
    if (currState === undefined) return DEAD_STATE_ID;

    const cached = currState.transitions.get(mintermId);
    if (cached !== undefined) {
      return cached;
    }

    // Compute next NFA subset
    const nextNfaStates: NFAStateId[] = [];
    for (const nfaId of currState.nfaStateSet) {
      const state = this.nfa.states[nfaId];
      for (const t of state.transitions) {
        if (t.type === 'char') {
          if (t.codePoint === codePoint) nextNfaStates.push(t.to);
        } else if (t.type === 'range') {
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

  public stepByte(stateId: DFAStateId, codePoint: number): DFAStateId {
    return this.step(stateId, codePoint);
  }

  private computeEpsilonClosure(states: NFAStateId[]): number[] {
    const set = new Set<NFAStateId>(states);
    const stack = [...states];

    while (stack.length > 0) {
      const stateId = stack.pop();
      if (stateId === undefined) continue;
      const state = this.nfa.states[stateId];
      if (state === undefined) continue;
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

    if (this.states.length >= Math.max(1, Math.min(MAX_DFA_STATES, this.maxStates))) {
      this.cacheSaturated = true;
      // When state limit reached, return dead state to trigger PikeVM fallback
      return DEAD_STATE_ID;
    }

    const id = this.states.length;
    let isAccept = false;
    const ruleIds: string[] = [];

    for (const nfaId of sortedNfaSet) {
      const nfaState = this.nfa.states[nfaId];
      if (nfaState === undefined) continue;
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
      const cp = input.codePointAt(i);
      if (cp === undefined) break;
      state = this.step(state, cp);
      if (state === DEAD_STATE_ID) return false;
      if (cp > 0xffff) i++;
    }
    return this.isAccept(state);
  }
}
