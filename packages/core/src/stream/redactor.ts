/** Zero-idle streaming redactor driven by the combined ruleset Lazy-DFA. */

import type {
  ChecksumValidationResult,
  DetectionFinding,
  EntityType,
  GuardBoundary,
  RedactionMode,
  RuleDefinition,
  StreamChunkResult,
  StreamRedactorConfig,
} from '../types.ts';
import { Allowlist } from '../detectors/allowlist.ts';
import { BUILTIN_AUTOMATON, BUILTIN_RULES } from '../detectors/ruleset.ts';
import { compileCombinedAutomaton, type StepperAutomaton } from '../regex/compiler.ts';
import { DEAD_STATE_ID } from '../regex/lazy-dfa.ts';

export interface RedactionEvent {
  readonly ruleId: string;
  readonly ruleName: string;
  readonly token: string;
  readonly originalValue: string;
  readonly start: number;
  readonly end: number;
}

export interface StreamRedactorOptions extends Partial<StreamRedactorConfig> {
  readonly rules?: readonly RuleDefinition[];
  readonly tokenPrefix?: string;
  readonly policyId?: string;
}

interface AcceptedCandidate {
  readonly rule: RuleDefinition;
  readonly end: number;
}

interface ActiveCandidate {
  readonly start: number;
  text: string;
  state: number;
  lastAccept?: AcceptedCandidate;
}

interface InternalResult {
  readonly emitted: string;
  readonly redactions: readonly RedactionEvent[];
  readonly findings: readonly DetectionFinding[];
  readonly refused: boolean;
  readonly refuseReason?: string;
}

export interface ExtendedStreamChunkResult extends StreamChunkResult {
  readonly output: string;
  readonly redactions: readonly RedactionEvent[];
}

export function createStreamRedactor(config?: StreamRedactorConfig): StreamRedactor {
  return new StreamRedactor(config);
}

export class StreamRedactor {
  private readonly rules: readonly RuleDefinition[];
  private readonly automaton: StepperAutomaton;
  private readonly boundary: GuardBoundary;
  private readonly defaultMode: RedactionMode;
  private readonly modeByEntity: Partial<Record<EntityType, RedactionMode>>;
  private readonly maxHoldback: number;
  private readonly contextWindow: number;
  private readonly tokenPrefix: string;
  private readonly entityByRule = new Map<string, EntityType>();
  private readonly tokenCounters = new Map<string, number>();
  private readonly sessionVault = new Map<string, string>();

  private activeCandidate: ActiveCandidate | undefined;
  private inputOffset = 0;
  private emittedContext = '';

  constructor(options?: StreamRedactorOptions) {
    const builtIn = options?.rules ?? BUILTIN_RULES;
    const customRules = options?.customRules ?? [];
    const customDefinitions: RuleDefinition[] = customRules.map((rule) => ({
      id: rule.ruleId,
      name: rule.ruleId,
      pattern: rule.pattern,
      confidence: 'high',
      category: rule.entityType,
    }));
    this.rules = [...builtIn, ...customDefinitions];
    for (const rule of builtIn) this.entityByRule.set(rule.id, entityTypeForRule(rule));
    for (const rule of customRules) this.entityByRule.set(rule.ruleId, rule.entityType);
    this.automaton = this.rules === BUILTIN_RULES
      ? BUILTIN_AUTOMATON
      : compileCombinedAutomaton(this.rules, { caseInsensitive: false });
    this.boundary = options?.boundary ?? 'input';
    this.defaultMode = options?.defaultMode ?? 'placeholder';
    this.modeByEntity = options?.modeByEntity ?? {};
    this.maxHoldback = boundedInteger(options?.maxActiveHoldbackChars, 4096, 0, 4096);
    this.contextWindow = boundedInteger(options?.leftContextWindowChars, 96, 0, 96);
    this.tokenPrefix = options?.tokenPrefix ?? '';
  }

  public get leftContext(): string {
    return this.emittedContext;
  }

  public getBufferedLength(): number {
    return this.activeCandidate?.text.length ?? 0;
  }

  public processChunk(chunk: string): { readonly output: string; readonly redactions: readonly RedactionEvent[] } {
    const result = this.processText(chunk);
    return { output: result.emitted, redactions: result.redactions };
  }

  public push(chunk: string): ExtendedStreamChunkResult {
    const startTime = performance.now();
    const result = this.processText(chunk);
    return {
      emitted: result.emitted,
      output: result.emitted,
      redactions: result.redactions,
      findings: result.findings,
      shadowAlerts: [],
      refused: result.refused,
      ...(result.refuseReason === undefined ? {} : { refuseReason: result.refuseReason }),
      metrics: {
        chunkBytes: new TextEncoder().encode(chunk).byteLength,
        emittedChars: result.emitted.length,
        heldChars: this.getBufferedLength(),
        dfaStateIdle: this.activeCandidate === undefined,
        durationMs: performance.now() - startTime,
      },
    };
  }

  public flush(): ExtendedStreamChunkResult {
    const startTime = performance.now();
    let emitted = '';
    let refused = false;
    let refuseReason: string | undefined;
    const redactions: RedactionEvent[] = [];
    const findings: DetectionFinding[] = [];

    while (this.activeCandidate !== undefined) {
      const candidate = this.activeCandidate;
      this.activeCandidate = undefined;
      if (candidate.lastAccept !== undefined) {
        const acceptedValue = candidate.text.slice(0, candidate.lastAccept.end);
        const result = this.redact(candidate.lastAccept.rule, acceptedValue, candidate.start);
        emitted += result.emitted;
        redactions.push(...result.redactions);
        findings.push(...result.findings);
        refused ||= result.refused;
        refuseReason ??= result.refuseReason;
        const rest = candidate.text.slice(candidate.lastAccept.end);
        if (rest.length > 0) {
          const replay = this.processText(rest);
          emitted += replay.emitted;
          redactions.push(...replay.redactions);
          findings.push(...replay.findings);
          refused ||= replay.refused;
          refuseReason ??= replay.refuseReason;
        }
      } else {
        emitted += candidate.text;
        this.inputOffset += candidate.text.length;
        this.rememberContext(candidate.text);
      }
    }

    return {
      emitted,
      output: emitted,
      redactions,
      findings,
      shadowAlerts: [],
      refused,
      ...(refuseReason === undefined ? {} : { refuseReason }),
      metrics: {
        chunkBytes: 0,
        emittedChars: emitted.length,
        heldChars: 0,
        dfaStateIdle: true,
        durationMs: performance.now() - startTime,
      },
    };
  }

  public getVaultEntry(token: string): string | undefined {
    return this.sessionVault.get(token);
  }

  public getVault(): ReadonlyMap<string, string> {
    return new Map(this.sessionVault);
  }

  private processText(chunk: string): InternalResult {
    const output: string[] = [];
    const redactions: RedactionEvent[] = [];
    const findings: DetectionFinding[] = [];
    let refused = false;
    let refuseReason: string | undefined;
    const segments = chunk.length === 0 ? [] : [chunk];

    while (segments.length > 0) {
      const segment = segments.pop();
      if (segment === undefined) break;
      let cursor = 0;
      while (cursor < segment.length) {
        const codePoint = segment.codePointAt(cursor);
        if (codePoint === undefined) break;
        const width = codePoint > 0xffff ? 2 : 1;
        const character = segment.slice(cursor, cursor + width);

        if (this.activeCandidate === undefined) {
          const state = this.automaton.stepByte(this.automaton.startStateId, codePoint);
          if (this.isActiveState(state)) {
            const candidate: ActiveCandidate = { start: this.inputOffset, text: character, state };
            const accepted = this.acceptedCandidate(state, character);
            if (accepted !== undefined && this.shouldCommitAccept(state, accepted.rule)) {
              const result = this.redact(accepted.rule, character, candidate.start);
              output.push(result.emitted);
              redactions.push(...result.redactions);
              findings.push(...result.findings);
              refused ||= result.refused;
              refuseReason ??= result.refuseReason;
            } else {
              if (accepted !== undefined) candidate.lastAccept = accepted;
              this.activeCandidate = candidate;
            }
            cursor += width;
            const overflow = this.drainOverflow(output);
            refused ||= overflow;
            if (overflow) refuseReason = 'Active candidate exceeded the holdback limit';
          } else {
            output.push(character);
            this.inputOffset += width;
            this.rememberContext(character);
            cursor += width;
          }
          continue;
        }

        const candidate = this.activeCandidate;
        const nextState = this.automaton.stepByte(candidate.state, codePoint);
        if (!this.isActiveState(nextState)) {
          this.activeCandidate = undefined;
          const resolved = this.resolveCandidate(candidate, output, redactions, findings);
          refused ||= resolved.refused ?? false;
          refuseReason ??= resolved.refuseReason;
          segments.push(segment.slice(cursor + width));
          segments.push(resolved.replay + character);
          break;
        }

        candidate.text += character;
        candidate.state = nextState;
        const accepted = this.acceptedCandidate(nextState, candidate.text);
        if (accepted !== undefined) {
          if (this.shouldCommitAccept(nextState, accepted.rule)) {
            this.activeCandidate = undefined;
            const result = this.redact(accepted.rule, candidate.text.slice(0, accepted.end), candidate.start);
            output.push(result.emitted);
            redactions.push(...result.redactions);
            findings.push(...result.findings);
            refused ||= result.refused;
            refuseReason ??= result.refuseReason;
          } else {
            candidate.lastAccept = accepted;
          }
        }
        cursor += width;
        const overflow = this.drainOverflow(output);
        refused ||= overflow;
        if (overflow) refuseReason = 'Active candidate exceeded the holdback limit';
      }
    }

    return {
      emitted: output.join(''),
      redactions,
      findings,
      refused,
      ...(refuseReason === undefined ? {} : { refuseReason }),
    };
  }

  private resolveCandidate(
    candidate: ActiveCandidate,
    output: string[],
    redactions: RedactionEvent[],
    findings: DetectionFinding[],
  ): { readonly replay: string; readonly refused?: boolean; readonly refuseReason?: string } {
    if (candidate.lastAccept !== undefined) {
      const accepted = candidate.lastAccept;
      const result = this.redact(accepted.rule, candidate.text.slice(0, accepted.end), candidate.start);
      output.push(result.emitted);
      redactions.push(...result.redactions);
      findings.push(...result.findings);
      return {
        replay: candidate.text.slice(accepted.end),
        refused: result.refused,
        ...(result.refuseReason === undefined ? {} : { refuseReason: result.refuseReason }),
      };
    }
    const firstWidth = firstCodePointWidth(candidate.text);
    const safe = candidate.text.slice(0, firstWidth);
    output.push(safe);
    this.inputOffset += firstWidth;
    this.rememberContext(safe);
    return { replay: candidate.text.slice(firstWidth) };
  }

  private acceptedCandidate(state: number, text: string): AcceptedCandidate | undefined {
    if (!this.automaton.isAcceptingState(state)) return undefined;
    for (const ruleId of this.automaton.acceptedRuleIds(state)) {
      const rule = this.rules.find((item) => item.id === ruleId);
      if (rule === undefined || Allowlist.isAllowlisted(text)) continue;
      if (rule.validator !== undefined && !validatorPassed(rule.validator(text))) continue;
      return { rule, end: text.length };
    }
    return undefined;
  }

  private isActiveState(state: number): boolean {
    return state !== DEAD_STATE_ID && !this.automaton.isIdleState(state);
  }

  private shouldCommitAccept(state: number, rule: RuleDefinition): boolean {
    return rule.validator !== undefined || !this.automaton.hasOutgoingTransitions(state);
  }

  private drainOverflow(output: string[]): boolean {
    const candidate = this.activeCandidate;
    if (candidate === undefined || candidate.text.length <= this.maxHoldback) return false;
    output.push('[REDACTION_OVERFLOW]');
    this.inputOffset += candidate.text.length;
    this.rememberContext('[REDACTION_OVERFLOW]');
    this.activeCandidate = undefined;
    return true;
  }

  private redact(rule: RuleDefinition, value: string, start: number): InternalResult {
    const entityType = this.entityByRule.get(rule.id) ?? entityTypeForRule(rule);
    const count = (this.tokenCounters.get(rule.id) ?? 0) + 1;
    this.tokenCounters.set(rule.id, count);
    const token = `[${this.tokenPrefix}${rule.id}_${count}]`;
    const mode = this.modeByEntity[entityType] ?? this.defaultMode;
    const emitted = redactionText(mode, entityType, token);
    const event: RedactionEvent = {
      ruleId: rule.id,
      ruleName: rule.name,
      token,
      originalValue: value,
      start,
      end: start + value.length,
    };
    this.sessionVault.set(token, value);
    this.inputOffset += value.length;
    this.rememberContext(emitted);
    const finding: DetectionFinding = {
      ruleId: rule.id,
      entityType,
      origStart: event.start,
      origEnd: event.end,
      detectorTier: 'tier0-dfa',
      encodingDepth: 0,
      confidence: rule.confidence === 'high' ? 0.99 : rule.confidence === 'medium' ? 0.85 : 0.7,
      tokenId: token,
    };
    return {
      emitted,
      redactions: [event],
      findings: [finding],
      refused: mode === 'fail_closed_refuse',
      ...(mode === 'fail_closed_refuse' ? { refuseReason: `Blocked ${entityType} at ${this.boundary}` } : {}),
    };
  }

  private rememberContext(value: string): void {
    if (this.contextWindow === 0) {
      this.emittedContext = '';
      return;
    }
    this.emittedContext = (this.emittedContext + value).slice(-this.contextWindow);
  }
}

function validatorPassed(result: boolean | ChecksumValidationResult): boolean {
  return typeof result === 'boolean' ? result : result.valid;
}

function boundedInteger(value: number | undefined, fallback: number, min: number, max: number): number {
  if (value === undefined || !Number.isFinite(value)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(value)));
}

function firstCodePointWidth(value: string): number {
  const codePoint = value.codePointAt(0);
  return codePoint !== undefined && codePoint > 0xffff ? 2 : Math.min(1, value.length);
}

function entityTypeForRule(rule: RuleDefinition): EntityType {
  if (rule.id.includes('AADHAAR')) return rule.id.includes('VID') ? 'AADHAAR_VID' : 'AADHAAR';
  if (rule.id.includes('GSTIN')) return 'GSTIN';
  if (rule.id.includes('PAN')) return 'PAN';
  if (rule.id.includes('IFSC')) return 'IFSC';
  if (rule.id.includes('UPI')) return 'UPI_VPA';
  if (rule.id.includes('IBAN')) return 'IBAN';
  if (rule.id.includes('CARD') || rule.id.includes('PAYMENT')) return 'CREDIT_CARD';
  if (rule.id.includes('EMAIL')) return 'EMAIL';
  if (rule.category === 'secret' || rule.id.includes('KEY') || rule.id.includes('TOKEN')) return 'API_KEY';
  if (rule.category === 'india_kyc') return 'CUSTOM_RULE';
  return 'CUSTOM_RULE';
}

function redactionText(mode: RedactionMode, entityType: EntityType, token: string): string {
  if (mode === 'placeholder') return token;
  if (mode === 'synthetic_decoy') return `[SYNTHETIC_${entityType}]`;
  if (mode === 'blinded_digest') return `[BLINDED_${entityType}]`;
  return '[REDACTION_REFUSED]';
}
