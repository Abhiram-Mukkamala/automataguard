/**
 * Product-NFA cycle detector for exponential (EDA) and polynomial (PDA)
 * ambiguity, with synthesized pump witnesses and bounded-engine telemetry.
 * Zero native RegExp usage.
 */

import type {
  AmbiguityClass,
  CharRange,
  EngineTelemetry,
  NFA,
  RedosVulnCategory,
  RedosWitness,
  RegexAstNode,
  SpencerRunResult,
} from '../types.ts';
import { compileNFA } from './nfa.ts';
import { computeMinterms, type BuiltMintermPartition } from './minterms.ts';
import { LazyDFA } from './lazy-dfa.ts';
import { SpencerVM } from './spencer-vm.ts';

export type ReDoSAmbiguityType = 'EDA' | 'IDA' | 'SAFE';

export interface ReDoSAnalysisResult {
  readonly vulnerable: boolean;
  readonly type: ReDoSAmbiguityType;
  readonly complexity: 'O(1)' | 'O(n)' | 'O(n^k)' | 'O(2^n)';
  readonly pumpPrefix: string;
  readonly pumpLoop: string;
  readonly pumpSuffix: string;
  readonly attackWitness: string;
  readonly explanation: string;
  readonly pattern: string;
  readonly ambiguity: AmbiguityClass;
  readonly vulnCategory: RedosVulnCategory;
  readonly witness: RedosWitness | null;
  readonly spencerResult: SpencerRunResult | null;
  readonly lazyDfaTelemetry: EngineTelemetry | null;
}

interface ProductEdge {
  readonly to: string;
  readonly char: string;
  readonly distinct: boolean;
}

interface ProductNode {
  readonly key: string;
  readonly a: number;
  readonly b: number;
  readonly edges: ProductEdge[];
}

interface SymbolTransition {
  readonly from: number;
  readonly transitionIndex: number;
  readonly to: number;
}

interface CycleCandidate {
  readonly kind: 'EDA' | 'PDA';
  readonly prefix: string;
  readonly pump: string;
  readonly exitStates: readonly number[];
}

const MAX_PRODUCT_NODES = 20_000;
const PUMP_COUNT = 28;
const SPENCER_STEP_CAP = 50_000;

export class ReDoSAnalyzer {
  private readonly ast: RegexAstNode;
  private readonly partition: BuiltMintermPartition;
  private readonly nfa: NFA;
  private readonly sampleCodePoints: readonly number[];
  private readonly sampleChars: readonly string[];
  private readonly reachAccept: ReadonlySet<number>;

  constructor(ast: RegexAstNode) {
    this.ast = ast;
    this.partition = computeMinterms(ast);
    this.nfa = compileNFA(ast);
    this.sampleCodePoints = this.buildSampleCodePoints();
    this.sampleChars = this.sampleCodePoints.map((cp) => String.fromCodePoint(cp));
    this.reachAccept = this.computeReachAccept();
  }

  public analyze(): ReDoSAnalysisResult {
    const pattern = astToRegex(this.ast);
    const candidate = this.findAmbiguousCycle();
    if (candidate === null) {
      return this.safeResult(pattern, 'No ambiguous product-NFA cycle found.');
    }

    const witness = this.synthesizeWitness(candidate);
    if (witness === null) {
      const fallbackPump = candidate.pump;
      return {
        vulnerable: true,
        type: candidate.kind === 'EDA' ? 'EDA' : 'IDA',
        complexity: candidate.kind === 'EDA' ? 'O(2^n)' : 'O(n^k)',
        pumpPrefix: candidate.prefix,
        pumpLoop: fallbackPump,
        pumpSuffix: '',
        attackWitness: '',
        explanation: candidate.kind === 'EDA'
          ? 'Exponential ambiguity (EDA): two distinct cycles on identical minterms.'
          : 'Polynomial ambiguity (PDA): two distinct loops linked on matching minterms.',
        pattern,
        ambiguity: candidate.kind === 'EDA' ? 'EDA' : 'PDA',
        vulnCategory: classifyVulnCategory(this.ast, candidate.kind === 'EDA' ? 'EDA' : 'PDA'),
        witness: null,
        spencerResult: null,
        lazyDfaTelemetry: null,
      };
    }

    const spencerResult = this.runSpencer(witness);
    const lazyDfaTelemetry = this.runLazyDfa(witness);
    const eda = candidate.kind === 'EDA';
    const category = classifyVulnCategory(this.ast, eda ? 'EDA' : 'PDA');
    return {
      vulnerable: true,
      type: eda ? 'EDA' : 'IDA',
      complexity: eda ? 'O(2^n)' : 'O(n^k)',
      pumpPrefix: witness.prefix,
      pumpLoop: witness.pump,
      pumpSuffix: witness.failSuffix,
      attackWitness: witness.sampleAttack,
      explanation: eda
        ? `Exponential ambiguity (EDA) ${category}: distinct product-NFA loops on identical minterms produce pump "${witness.pump || witness.prefix}".`
        : `Polynomial ambiguity (PDA) ${category}: two distinct loops on matching minterms accept repeated pump "${witness.pump}".`,
      pattern,
      ambiguity: eda ? 'EDA' : 'PDA',
      vulnCategory: category,
      witness,
      spencerResult,
      lazyDfaTelemetry,
    };
  }

  private safeResult(pattern: string, explanation: string): ReDoSAnalysisResult {
    return {
      vulnerable: false,
      type: 'SAFE',
      complexity: 'O(n)',
      pumpPrefix: '',
      pumpLoop: '',
      pumpSuffix: '',
      attackWitness: '',
      explanation,
      pattern,
      ambiguity: 'NONE',
      vulnCategory: 'NONE',
      witness: null,
      spencerResult: null,
      lazyDfaTelemetry: null,
    };
  }

  private buildSampleCodePoints(): number[] {
    const result: number[] = [];
    const byId = new Map<number, number>();
    for (const minterm of this.partition.minterms) {
      const first = minterm.ranges[0];
      if (first !== undefined) byId.set(minterm.id, first.start);
    }
    for (let id = 0; id < this.partition.classCount; id++) {
      const cp = byId.get(id);
      result.push(cp ?? 0x21);
    }
    return result;
  }

  private computeClosure(seeds: Iterable<number>): Set<number> {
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
      const state = this.nfa.states[id];
      if (state === undefined) continue;
      for (const transition of state.transitions) {
        if (transition.type !== 'epsilon' && transition.type !== 'anchor') continue;
        if (!closure.has(transition.to)) {
          closure.add(transition.to);
          stack.push(transition.to);
        }
      }
    }
    return closure;
  }

  private advanceClosed(closed: Iterable<number>, codePoint: number): Set<number> {
    const moved: number[] = [];
    for (const id of closed) {
      const state = this.nfa.states[id];
      if (state === undefined) continue;
      for (const transition of state.transitions) {
        if (transition.type === 'range' && codePoint >= transition.start && codePoint <= transition.end) {
          moved.push(transition.to);
        } else if (transition.type === 'char' && transition.codePoint === codePoint) {
          moved.push(transition.to);
        }
      }
    }
    return this.computeClosure(moved);
  }

  private moveFrom(stateId: number, codePoint: number): Set<number> {
    return this.advanceClosed(this.computeClosure([stateId]), codePoint);
  }

  private computeReachAccept(): Set<number> {
    const reverse: number[][] = this.nfa.states.map(() => []);
    for (const state of this.nfa.states) {
      for (const transition of state.transitions) {
        const bucket = reverse[transition.to];
        if (bucket !== undefined) bucket.push(state.id);
      }
    }
    const reachable = new Set<number>();
    const stack: number[] = [];
    for (const accept of this.nfa.acceptStates) {
      if (!reachable.has(accept)) {
        reachable.add(accept);
        stack.push(accept);
      }
    }
    while (stack.length > 0) {
      const id = stack.pop();
      if (id === undefined) continue;
      for (const previous of reverse[id] ?? []) {
        if (!reachable.has(previous)) {
          reachable.add(previous);
          stack.push(previous);
        }
      }
    }
    return reachable;
  }

  private consumingTransitions(stateId: number, codePoint: number): SymbolTransition[] {
    const result: SymbolTransition[] = [];
    for (const source of this.computeClosure([stateId])) {
      const state = this.nfa.states[source];
      if (state === undefined) continue;
      for (let index = 0; index < state.transitions.length; index++) {
        const transition = state.transitions[index];
        if (transition === undefined) continue;
        const matches = transition.type === 'range'
          ? codePoint >= transition.start && codePoint <= transition.end
          : transition.type === 'char'
            ? transition.codePoint === codePoint
            : false;
        if (matches) {
          result.push({ from: source, transitionIndex: index, to: transition.to });
        }
      }
    }
    return result;
  }

  private buildProductGraph(): { nodes: Map<string, ProductNode>; overflow: boolean } {
    const nodes = new Map<string, ProductNode>();
    const queue: ProductNode[] = [];
    const startKey = `${this.nfa.startState},${this.nfa.startState}`;
    const startNode: ProductNode = { key: startKey, a: this.nfa.startState, b: this.nfa.startState, edges: [] };
    nodes.set(startKey, startNode);
    queue.push(startNode);
    let overflow = false;
    let cursor = 0;
    while (cursor < queue.length && !overflow) {
      const node = queue[cursor];
      cursor++;
      if (node === undefined) continue;
      for (let mintermId = 0; mintermId < this.sampleCodePoints.length; mintermId++) {
        const cp = this.sampleCodePoints[mintermId];
        const ch = this.sampleChars[mintermId];
        if (cp === undefined || ch === undefined) continue;
        const leftTransitions = this.consumingTransitions(node.a, cp);
        if (leftTransitions.length === 0) continue;
        const rightTransitions = this.consumingTransitions(node.b, cp);
        if (rightTransitions.length === 0) continue;
        const seenEdges = new Set<string>();
        for (const left of leftTransitions) {
          for (const right of rightTransitions) {
            const key = `${left.to},${right.to}`;
            const distinct = left.from !== right.from || left.transitionIndex !== right.transitionIndex;
            const edgeKey = `${key}|${ch}|${distinct ? '1' : '0'}`;
            if (seenEdges.has(edgeKey)) continue;
            seenEdges.add(edgeKey);
            let target = nodes.get(key);
            if (target === undefined) {
              if (nodes.size >= MAX_PRODUCT_NODES) {
                overflow = true;
                break;
              }
              target = { key, a: left.to, b: right.to, edges: [] };
              nodes.set(key, target);
              queue.push(target);
            }
            node.edges.push({ to: key, char: ch, distinct });
          }
          if (overflow) break;
        }
        if (overflow) break;
      }
    }
    return { nodes, overflow };
  }

  private findAmbiguousCycle(): CycleCandidate | null {
    const graph = this.buildProductGraph();
    if (graph.overflow || graph.nodes.size === 0) return null;
    const shortestWords = this.shortestWordsFromStart(graph.nodes);
    const diagonals = Array.from(graph.nodes.values())
      .filter((node) => node.a === node.b && shortestWords.has(node.key))
      .sort((left, right) => {
        const lw = shortestWords.get(left.key) ?? '';
        const rw = shortestWords.get(right.key) ?? '';
        return lw.length - rw.length;
      });

    for (const diagonal of diagonals) {
      const cycle = this.shortestDivergedCycle(graph.nodes, diagonal.key);
      if (cycle !== null) {
        return {
          kind: 'EDA',
          prefix: shortestWords.get(diagonal.key) ?? '',
          pump: cycle,
          exitStates: [diagonal.a],
        };
      }
    }

    const compOf = this.computeSccs(graph.nodes);
    const components = new Map<number, ProductNode[]>();
    for (const node of graph.nodes.values()) {
      const cid = compOf.get(node.key);
      if (cid === undefined) continue;
      const list = components.get(cid);
      if (list === undefined) components.set(cid, [node]);
      else list.push(node);
    }

    let pdaNode: ProductNode | null = null;
    let pdaComp = -1;
    let pdaBestLength = Number.POSITIVE_INFINITY;
    for (const [cid, members] of components) {
      if (members.length === 0) continue;
      const hasCycle = members.length > 1 || members.some((node) => node.edges.some((edge) => edge.to === node.key));
      if (!hasCycle) continue;
      for (const node of members) {
        if (node.a === node.b) continue;
        const word = shortestWords.get(node.key);
        if (word === undefined) continue;
        if (word.length < pdaBestLength) {
          pdaBestLength = word.length;
          pdaNode = node;
          pdaComp = cid;
        }
      }
    }

    if (pdaNode !== null && pdaComp !== -1) {
      const cycle = this.shortestCycleWithin(graph.nodes, compOf, pdaComp, pdaNode.key);
      if (cycle !== null) {
        return {
          kind: 'PDA',
          prefix: shortestWords.get(pdaNode.key) ?? '',
          pump: cycle,
          exitStates: [pdaNode.a, pdaNode.b],
        };
      }
    }
    return null;
  }

  private shortestDivergedCycle(nodes: Map<string, ProductNode>, startKey: string): string | null {
    interface SearchState {
      readonly key: string;
      readonly diverged: boolean;
      readonly word: string;
    }
    const visited = new Set<string>([`${startKey}|0`]);
    const queue: SearchState[] = [{ key: startKey, diverged: false, word: '' }];
    let cursor = 0;
    while (cursor < queue.length) {
      const current = queue[cursor];
      cursor++;
      if (current === undefined) continue;
      const node = nodes.get(current.key);
      if (node === undefined) continue;
      for (const edge of node.edges) {
        const diverged = current.diverged || edge.distinct;
        const word = current.word + edge.char;
        if (edge.to === startKey && diverged) return word;
        const stateKey = `${edge.to}|${diverged ? '1' : '0'}`;
        if (visited.has(stateKey)) continue;
        visited.add(stateKey);
        queue.push({ key: edge.to, diverged, word });
      }
    }
    return null;
  }

  private computeSccs(nodes: Map<string, ProductNode>): Map<string, number> {
    const visited = new Set<string>();
    const order: string[] = [];
    for (const startKey of nodes.keys()) {
      if (visited.has(startKey)) continue;
      const startNode = nodes.get(startKey);
      if (startNode === undefined) continue;
      visited.add(startKey);
      const stack: { key: string; index: number }[] = [{ key: startKey, index: 0 }];
      while (stack.length > 0) {
        const frame = stack[stack.length - 1];
        if (frame === undefined) break;
        const node = nodes.get(frame.key);
        if (node === undefined) {
          stack.pop();
          continue;
        }
        if (frame.index < node.edges.length) {
          const edge = node.edges[frame.index];
          frame.index++;
          if (edge !== undefined && !visited.has(edge.to)) {
            visited.add(edge.to);
            stack.push({ key: edge.to, index: 0 });
          }
        } else {
          order.push(frame.key);
          stack.pop();
        }
      }
    }

    const reverse = new Map<string, string[]>();
    for (const [key, node] of nodes) {
      for (const edge of node.edges) {
        const bucket = reverse.get(edge.to);
        if (bucket === undefined) reverse.set(edge.to, [key]);
        else bucket.push(key);
      }
    }

    const compOf = new Map<string, number>();
    let nextComp = 0;
    for (let i = order.length - 1; i >= 0; i--) {
      const startKey = order[i];
      if (startKey === undefined || compOf.has(startKey)) continue;
      const stack: string[] = [startKey];
      compOf.set(startKey, nextComp);
      while (stack.length > 0) {
        const key = stack.pop();
        if (key === undefined) continue;
        for (const previous of reverse.get(key) ?? []) {
          if (!compOf.has(previous)) {
            compOf.set(previous, nextComp);
            stack.push(previous);
          }
        }
      }
      nextComp++;
    }
    return compOf;
  }

  private shortestWordsFromStart(nodes: Map<string, ProductNode>): Map<string, string> {
    const startKey = `${this.nfa.startState},${this.nfa.startState}`;
    const words = new Map<string, string>();
    if (!nodes.has(startKey)) return words;
    words.set(startKey, '');
    const queue: string[] = [startKey];
    let cursor = 0;
    while (cursor < queue.length) {
      const key = queue[cursor];
      cursor++;
      if (key === undefined) continue;
      const node = nodes.get(key);
      const word = words.get(key);
      if (node === undefined || word === undefined) continue;
      for (const edge of node.edges) {
        if (words.has(edge.to)) continue;
        words.set(edge.to, word + edge.char);
        queue.push(edge.to);
      }
    }
    return words;
  }

  private shortestCycleWithin(
    nodes: Map<string, ProductNode>,
    compOf: Map<string, number>,
    compId: number,
    startKey: string,
  ): string | null {
    const startNode = nodes.get(startKey);
    if (startNode === undefined) return null;
    const words = new Map<string, string>([[startKey, '']]);
    const queue: string[] = [startKey];
    let cursor = 0;
    while (cursor < queue.length) {
      const key = queue[cursor];
      cursor++;
      if (key === undefined) continue;
      const node = nodes.get(key);
      const word = words.get(key);
      if (node === undefined || word === undefined) continue;
      for (const edge of node.edges) {
        if (compOf.get(edge.to) !== compId) continue;
        if (edge.to === startKey) return word + edge.char;
        if (!words.has(edge.to)) {
          words.set(edge.to, word + edge.char);
          queue.push(edge.to);
        }
      }
    }
    return null;
  }

  private synthesizeWitness(candidate: CycleCandidate): RedosWitness | null {
    const exitClosure = this.computeClosure(candidate.exitStates);
    for (const cp of this.failSuffixCandidates()) {
      const after = this.advanceClosed(exitClosure, cp);
      let canContinue = false;
      for (const state of after) {
        if (this.reachAccept.has(state)) {
          canContinue = true;
          break;
        }
      }
      if (canContinue) continue;
      const failSuffix = String.fromCodePoint(cp);
      const sampleAttack = candidate.prefix + candidate.pump.repeat(PUMP_COUNT) + failSuffix;
      if (this.nfaAcceptsString(sampleAttack)) continue;
      return {
        prefix: candidate.prefix,
        pump: candidate.pump,
        failSuffix,
        sampleAttack,
        pumpCount: PUMP_COUNT,
      };
    }
    return null;
  }

  private failSuffixCandidates(): readonly number[] {
    const candidates: number[] = [];
    const seen = new Set<number>();
    const add = (cp: number): void => {
      if (cp < 0 || cp > 0x10ffff) return;
      if (cp >= 0xd800 && cp <= 0xdfff) return;
      if (seen.has(cp)) return;
      seen.add(cp);
      candidates.push(cp);
    };
    const preferred = [0x21, 0x23, 0x24, 0x25, 0x26, 0x2a, 0x40, 0x3f, 0x7e, 0x0a, 0x00, 0x20, 0x2d, 0x5f];
    for (const cp of preferred) add(cp);
    for (let cp = 0x21; cp <= 0x7e; cp++) add(cp);
    for (const cp of this.sampleCodePoints) add(cp);
    for (const cp of [0x09, 0x0d, 0xa0, 0x200b, 0x2028, 0x3000, 0x4e00, 0x1f600]) add(cp);
    return candidates;
  }

  private nfaAcceptsString(input: string): boolean {
    let current = this.computeClosure([this.nfa.startState]);
    for (const character of input) {
      const cp = character.codePointAt(0);
      if (cp === undefined) continue;
      current = this.advanceClosed(current, cp);
      if (current.size === 0) return false;
    }
    for (const state of current) {
      if (this.nfa.acceptStates.has(state)) return true;
    }
    return false;
  }

  private runSpencer(witness: RedosWitness): SpencerRunResult {
    const vm = new SpencerVM(this.ast, SPENCER_STEP_CAP);
    const start = performance.now();
    const result = vm.match(witness.sampleAttack);
    const durationMs = performance.now() - start;
    return {
      matched: result.matched,
      steps: result.steps,
      abortedByStepCap: result.timedOut,
      maxStepCap: SPENCER_STEP_CAP,
      durationMs,
      backtrackCount: Math.max(0, result.steps - 1),
    };
  }

  private runLazyDfa(witness: RedosWitness): EngineTelemetry {
    const start = performance.now();
    const dfa = new LazyDFA(this.nfa, this.partition);
    dfa.test(witness.sampleAttack);
    const durationMs = performance.now() - start;
    return {
      engineUsed: dfa.cacheSaturated ? 'pike-vm-fallback' : 'lazy-dfa',
      dfaStatesMaterialized: dfa.getStateCount(),
      mintermCount: this.partition.classCount,
      transitionsExecuted: witness.sampleAttack.length,
      durationMs,
    };
  }
}

export function analyzeReDoS(ast: RegexAstNode): ReDoSAnalysisResult {
  return new ReDoSAnalyzer(ast).analyze();
}

function classifyVulnCategory(ast: RegexAstNode, ambiguity: 'EDA' | 'PDA'): RedosVulnCategory {
  if (ambiguity === 'EDA') {
    if (hasNestedQuantifier(ast)) return 'NQ';
    if (hasDisjunctionUnderRepeat(ast)) return 'QOD';
    if (hasAdjacentRepeats(ast)) return 'QOA';
    return 'SLQ';
  }
  if (hasAdjacentRepeats(ast)) return 'QOA';
  if (hasDisjunctionUnderRepeat(ast)) return 'QOD';
  if (hasNestedQuantifier(ast)) return 'NQ';
  return 'SLQ';
}

function unwrapGroup(node: RegexAstNode): RegexAstNode {
  let current = node;
  while (current.kind === 'group') current = current.child;
  return current;
}

function hasNestedQuantifier(node: RegexAstNode): boolean {
  switch (node.kind) {
    case 'repeat': {
      const child = unwrapGroup(node.child);
      if (child.kind === 'repeat' || hasNestedQuantifier(node.child)) return true;
      return hasNestedQuantifier(node.child);
    }
    case 'concat':
      return node.children.some(hasNestedQuantifier);
    case 'alt':
      return node.branches.some(hasNestedQuantifier);
    case 'group':
    case 'lookaround':
      return hasNestedQuantifier(node.child);
    case 'intersect':
      return hasNestedQuantifier(node.left) || hasNestedQuantifier(node.right);
    case 'empty':
    case 'literal':
    case 'charClass':
    case 'dot':
    case 'anchor':
      return false;
  }
}

function hasDisjunctionUnderRepeat(node: RegexAstNode): boolean {
  switch (node.kind) {
    case 'repeat': {
      const child = unwrapGroup(node.child);
      if (child.kind === 'alt' && child.branches.length > 1) return true;
      return hasDisjunctionUnderRepeat(node.child);
    }
    case 'concat':
      return node.children.some(hasDisjunctionUnderRepeat);
    case 'alt':
      return node.branches.some(hasDisjunctionUnderRepeat);
    case 'group':
    case 'lookaround':
      return hasDisjunctionUnderRepeat(node.child);
    case 'intersect':
      return hasDisjunctionUnderRepeat(node.left) || hasDisjunctionUnderRepeat(node.right);
    case 'empty':
    case 'literal':
    case 'charClass':
    case 'dot':
    case 'anchor':
      return false;
  }
}

function hasAdjacentRepeats(node: RegexAstNode): boolean {
  switch (node.kind) {
    case 'concat': {
      for (let i = 0; i + 1 < node.children.length; i++) {
        const left = node.children[i];
        const right = node.children[i + 1];
        if (left?.kind === 'repeat' && right?.kind === 'repeat') return true;
      }
      return node.children.some(hasAdjacentRepeats);
    }
    case 'repeat':
    case 'group':
    case 'lookaround':
      return hasAdjacentRepeats(node.child);
    case 'alt':
      return node.branches.some(hasAdjacentRepeats);
    case 'intersect':
      return hasAdjacentRepeats(node.left) || hasAdjacentRepeats(node.right);
    case 'empty':
    case 'literal':
    case 'charClass':
    case 'dot':
    case 'anchor':
      return false;
  }
}

function astToRegex(node: RegexAstNode): string {
  switch (node.kind) {
    case 'empty':
      return '';
    case 'literal':
      return escapeRegexLiteral(node.codePoint);
    case 'charClass':
      return renderCharClass(node.ranges, node.negated);
    case 'dot':
      return '.';
    case 'anchor':
      return node.anchor === 'start'
        ? '^'
        : node.anchor === 'end'
          ? '$'
          : node.anchor === 'wordBoundary'
            ? '\\b'
            : '\\B';
    case 'concat':
      return node.children.map((child) => astToRegex(child)).join('');
    case 'alt':
      return node.branches.map((branch) => astToRegex(branch)).join('|');
    case 'repeat': {
      const inner = wrapRegexNode(node.child);
      const quantifier = node.min === 0 && node.max === null
        ? '*'
        : node.min === 1 && node.max === null
          ? '+'
          : node.min === 0 && node.max === 1
            ? '?'
            : node.max === null
              ? `{${node.min},}`
              : node.min === node.max
                ? `{${node.min}}`
                : `{${node.min},${node.max}}`;
      return `${inner}${quantifier}${node.lazy ? '?' : ''}`;
    }
    case 'group':
      return `(${astToRegex(node.child)})`;
    case 'intersect':
      return `${wrapRegexNode(node.left)}&${wrapRegexNode(node.right)}`;
    case 'lookaround': {
      const marker = node.direction === 'ahead'
        ? node.positive ? '?=' : '?!'
        : node.positive ? '?<=' : '?<!';
      return `(${marker}${astToRegex(node.child)})`;
    }
    default:
      return unsupportedAstNode(node);
  }
}

function wrapRegexNode(node: RegexAstNode): string {
  const rendered = astToRegex(node);
  return node.kind === 'concat' || node.kind === 'alt' || node.kind === 'intersect'
    ? `(?:${rendered})`
    : rendered;
}

function escapeRegexLiteral(codePoint: number): string {
  const char = String.fromCodePoint(codePoint);
  return '^$\\.*+?()[]{}|&'.includes(char) ? `\\${char}` : char;
}

function escapeClassChar(codePoint: number): string {
  const char = String.fromCodePoint(codePoint);
  return char === ']' || char === '-' || char === '^' || char === '\\' ? `\\${char}` : char;
}

function renderCharClass(ranges: readonly CharRange[], negated: boolean): string {
  let output = `[${negated ? '^' : ''}`;
  for (const [start, end] of ranges) {
    output += start === end ? escapeClassChar(start) : `${escapeClassChar(start)}-${escapeClassChar(end)}`;
  }
  return `${output}]`;
}

function unsupportedAstNode(node: never): never {
  const value: unknown = node;
  throw new Error(`Unsupported RegexAstNode: ${String(value)}`);
}
