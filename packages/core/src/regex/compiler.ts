/** Compile patterns to a bounded minterm Lazy-DFA with PikeVM fallback. */

import type {
  CompileOptions,
  CompiledAutomaton,
  EngineTelemetry,
  MatchSpan,
  NFA,
  RuleDefinition,
} from '../types.ts';
import { parseRegex } from './parser.ts';
import { computeMinterms } from './minterms.ts';
import { combineNFAs, compileNFA, hasNfaAssertions, PikeVM } from './nfa.ts';
import { DEAD_STATE_ID, LazyDFA } from './lazy-dfa.ts';

export interface StepperAutomaton extends CompiledAutomaton {
  readonly startStateId: number;
  stepByte(stateId: number, codePoint: number): number;
  isIdleState(stateId: number): boolean;
  isAcceptingState(stateId: number): boolean;
  hasOutgoingTransitions(stateId: number): boolean;
  activeRuleIds(stateId: number): readonly string[];
  acceptedRuleIds(stateId: number): readonly string[];
}

export class AutomatonCompileError extends Error {
  constructor(readonly pattern: string, readonly diagnostic: string) {
    super(diagnostic);
    this.name = 'AutomatonCompileError';
  }
}

function parseOrThrow(pattern: string, options: CompileOptions | undefined) {
  const result = parseRegex(pattern, options);
  if (!result.ok) {
    throw new AutomatonCompileError(
      pattern,
      `${result.error.code} at ${result.error.offset}: ${result.error.message}`,
    );
  }
  return result.ast;
}

function telemetry(
  engineUsed: EngineTelemetry['engineUsed'],
  dfaStatesMaterialized: number,
  mintermCount: number,
  transitionsExecuted: number,
  startTime: number,
): EngineTelemetry {
  return {
    engineUsed,
    dfaStatesMaterialized,
    mintermCount,
    transitionsExecuted,
    durationMs: performance.now() - startTime,
  };
}

export function compileAutomaton(
  pattern: string,
  ruleId = 'CUSTOM_RULE',
  options?: CompileOptions,
): StepperAutomaton {
  const ast = parseOrThrow(pattern, options);
  const partition = computeMinterms(ast);
  const nfa = compileNFA(ast, ruleId, partition);
  return createCompiled(pattern, ruleId, nfa, partition, options?.maxDfaStates ?? 8192);
}

export function compileCombinedAutomaton(
  rules: readonly RuleDefinition[],
  options?: CompileOptions,
): StepperAutomaton {
  const entries = rules.map((rule) => ({ rule, ast: parseOrThrow(rule.pattern, options) }));
  const combinedAst = entries.length === 0
    ? { kind: 'empty' as const }
    : { kind: 'alt' as const, branches: entries.map((entry) => entry.ast) };
  const partition = computeMinterms(combinedAst);
  const branches = entries.map(({ rule, ast }) => compileNFA(ast, rule.id, partition));
  const nfa = combineNFAs(branches);
  const pattern = entries.map(({ rule }) => `(?:${rule.pattern})`).join('|');
  return createCompiled(pattern, 'COMBINED', nfa, partition, options?.maxDfaStates ?? 8192);
}

function createCompiled(
  pattern: string,
  ruleId: string,
  nfa: NFA,
  partition: ReturnType<typeof computeMinterms>,
  requestedMaxStates: number,
): StepperAutomaton {
  const maxStates = Number.isSafeInteger(requestedMaxStates)
    ? Math.max(1, Math.min(8192, requestedMaxStates))
    : 8192;
  const dfa = new LazyDFA(nfa, partition, maxStates);
  const pikeVm = new PikeVM(nfa);
  const assertionFallback = hasNfaAssertions(nfa);

  const result: StepperAutomaton = {
    pattern,
    ruleId,
    mintermCount: partition.classCount,
    nfaStateCount: nfa.states.length,
    startStateId: dfa.startStateId,

    stepByte(stateId, codePoint) {
      return dfa.stepByte(stateId, codePoint);
    },

    isIdleState(stateId) {
      return dfa.isIdleState(stateId);
    },

    isAcceptingState(stateId) {
      return dfa.isAccept(stateId);
    },

    hasOutgoingTransitions(stateId) {
      return dfa.hasOutgoingTransitions(stateId);
    },

    activeRuleIds(stateId) {
      return dfa.activeRuleIds(stateId);
    },

    acceptedRuleIds(stateId) {
      return dfa.getState(stateId)?.ruleIds ?? [];
    },

    test(input) {
      const startTime = performance.now();
      if (assertionFallback) {
        const matched = pikeVm.test(input);
        return {
          matched,
          telemetry: telemetry('pike-vm-fallback', 0, partition.classCount, input.length, startTime),
        };
      }
      let state = dfa.startStateId;
      let transitions = 0;
      for (let index = 0; index < input.length; index++) {
        const codePoint = input.codePointAt(index);
        if (codePoint === undefined) break;
        state = dfa.stepByte(state, codePoint);
        transitions++;
        if (codePoint > 0xffff) index++;
        if (dfa.cacheSaturated) {
          return {
            matched: pikeVm.test(input),
            telemetry: telemetry('pike-vm-fallback', dfa.getStateCount(), partition.classCount, transitions, startTime),
          };
        }
        if (state === DEAD_STATE_ID) {
          return {
            matched: false,
            telemetry: telemetry('lazy-dfa', dfa.getStateCount(), partition.classCount, transitions, startTime),
          };
        }
      }
      return {
        matched: dfa.isAccept(state),
        telemetry: telemetry('lazy-dfa', dfa.getStateCount(), partition.classCount, transitions, startTime),
      };
    },

    matchAll(input) {
      const startTime = performance.now();
      const matches: MatchSpan[] = [];
      let searchOffset = 0;
      let transitions = 0;
      while (searchOffset <= input.length) {
        const remaining = input.slice(searchOffset);
        const span = pikeVm.search(remaining);
        if (span === null) break;
        const start = searchOffset + span.start;
        const end = searchOffset + span.end;
        matches.push({ start, end, text: input.slice(start, end), ruleId: span.ruleId ?? ruleId });
        transitions += Math.max(1, end - start);
        if (end > start) {
          searchOffset = end;
        } else if (end < input.length) {
          const cp = input.codePointAt(end);
          searchOffset = end + (cp !== undefined && cp > 0xffff ? 2 : 1);
        } else {
          break;
        }
      }
      const engine = assertionFallback || dfa.cacheSaturated ? 'pike-vm-fallback' : 'lazy-dfa';
      return {
        matches,
        telemetry: telemetry(engine, dfa.getStateCount(), partition.classCount, transitions, startTime),
      };
    },
  };
  return result;
}
