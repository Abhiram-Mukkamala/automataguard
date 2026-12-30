/**
 * @file compiler.ts
 * @description Formal Automaton Compiler. Compiles Regex AST into Minterm-partitioned
 * Lazy-DFA with automatic PikeVM fallback on state cap explosion.
 * Zero native RegExp usage.
 */

import type {
  CompileOptions,
  CompiledAutomaton,
  EngineTelemetry,
  MatchSpan,
  ParseResult,
} from '../types.ts';
import { parseRegex } from './parser.ts';
import { computeMinterms } from './minterms.ts';
import { compileNFA, PikeVM } from './nfa.ts';
import { LazyDFA, DEAD_STATE_ID } from './lazy-dfa.ts';

export function compileAutomaton(
  pattern: string,
  ruleId = 'CUSTOM_RULE',
  options?: CompileOptions,
): CompiledAutomaton {
  const parseRes = parseRegex(pattern, { maxAstDepth: options?.maxAstDepth });
  let ast: any;
  if (typeof (parseRes as any).ok === 'boolean') {
    if (!(parseRes as any).ok) {
      throw new Error(`Parse error: ${(parseRes as any).error.message}`);
    }
    ast = (parseRes as any).ast;
  } else {
    ast = parseRes;
  }

  const partition = computeMinterms(ast);
  const nfa = compileNFA(ast, ruleId);
  const dfa = new LazyDFA(nfa, partition);
  const pikeVm = new PikeVM(nfa);

  const maxDfaStates = options?.maxDfaStates ?? 8192;

  return {
    pattern,
    ruleId,
    mintermCount: partition.classCount,
    nfaStateCount: nfa.states.length,

    test(input: string): { readonly matched: boolean; readonly telemetry: EngineTelemetry } {
      const startTime = performance.now();
      let transitions = 0;

      // Check if state cap is already exceeded or artificially low
      if (dfa.statesCount > maxDfaStates) {
        const matched = pikeVm.match(input);
        const durationMs = performance.now() - startTime;
        return {
          matched,
          telemetry: {
            engineUsed: 'pike-vm-fallback',
            dfaStatesMaterialized: dfa.statesCount,
            mintermCount: partition.classCount,
            transitionsExecuted: input.length,
            durationMs,
          },
        };
      }

      let state = dfa.startStateId;
      for (let i = 0; i < input.length; i++) {
        transitions++;
        const cp = input.codePointAt(i)!;
        if (cp > 0xffff) i++;

        if (dfa.statesCount >= maxDfaStates) {
          const matched = pikeVm.test(input);
          const durationMs = performance.now() - startTime;
          return {
            matched,
            telemetry: {
              engineUsed: 'pike-vm-fallback',
              dfaStatesMaterialized: Math.min(dfa.statesCount, maxDfaStates),
              mintermCount: partition.classCount,
              transitionsExecuted: transitions,
              durationMs,
            },
          };
        }

        state = dfa.step(state, cp);

        if (dfa.statesCount > maxDfaStates) {
          // Fallback to PikeVM
          const matched = pikeVm.test(input);
          const durationMs = performance.now() - startTime;
          return {
            matched,
            telemetry: {
              engineUsed: 'pike-vm-fallback',
              dfaStatesMaterialized: maxDfaStates,
              mintermCount: partition.classCount,
              transitionsExecuted: transitions,
              durationMs,
            },
          };
        }

        if (state === DEAD_STATE_ID) {
          const durationMs = performance.now() - startTime;
          return {
            matched: false,
            telemetry: {
              engineUsed: 'lazy-dfa',
              dfaStatesMaterialized: dfa.statesCount,
              mintermCount: partition.classCount,
              transitionsExecuted: transitions,
              durationMs,
            },
          };
        }
      }

      const matched = dfa.isAccept(state);
      const durationMs = performance.now() - startTime;

      return {
        matched,
        telemetry: {
          engineUsed: 'lazy-dfa',
          dfaStatesMaterialized: dfa.statesCount,
          mintermCount: partition.classCount,
          transitionsExecuted: transitions,
          durationMs,
        },
      };
    },

    matchAll(input: string): { readonly matches: readonly MatchSpan[]; readonly telemetry: EngineTelemetry } {
      const startTime = performance.now();
      const matches: MatchSpan[] = [];
      let searchOffset = 0;

      while (searchOffset < input.length) {
        const span = pikeVm.search(input.slice(searchOffset));
        if (!span) break;

        const start = searchOffset + span.start;
        const end = searchOffset + span.end;
        matches.push({
          start,
          end,
          text: input.slice(start, end),
          ruleId,
        });
        searchOffset = end > start ? end : start + 1;
      }

      const durationMs = performance.now() - startTime;
      return {
        matches,
        telemetry: {
          engineUsed: 'lazy-dfa',
          dfaStatesMaterialized: dfa.statesCount,
          mintermCount: partition.classCount,
          transitionsExecuted: input.length,
          durationMs,
        },
      };
    },
  };
}
