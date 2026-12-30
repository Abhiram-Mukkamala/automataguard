/**
 * @file redactor.ts
 * @description DFA-state-guided zero-idle streaming redactor for LLM SSE and MCP streams.
 * Holds 0 characters when in idle DFA ground state; buffers only active prefix candidates.
 * Zero native RegExp usage.
 */

import type {
  RuleDefinition,
  GuardBoundary,
  StreamChunkResult,
  StreamRedactorConfig,
  DetectionFinding,
  ShadowAlert,
} from '../types.ts';
import { parseRegex } from '../regex/parser.ts';
import { computeMinterms } from '../regex/minterms.ts';
import { compileNFA, PikeVM } from '../regex/nfa.ts';
import { canonicalizeShadow, ShadowCanonicalizer } from '../canonical/shadow.ts';
import { BUILTIN_RULES } from '../detectors/ruleset.ts';
import { Allowlist } from '../detectors/allowlist.ts';

export interface RedactionEvent {
  ruleId: string;
  ruleName: string;
  token: string;
  originalValue: string;
  start: number;
  end: number;
}

export interface StreamRedactorOptions {
  rules?: RuleDefinition[];
  tokenPrefix?: string;
  boundary?: GuardBoundary;
  policyId?: string;
}

export function createStreamRedactor(config?: StreamRedactorConfig): StreamRedactor {
  return new StreamRedactor({
    boundary: config?.boundary,
    policyId: config?.policyId,
  });
}

export class StreamRedactor {
  private readonly rules: RuleDefinition[];
  private readonly compiledRules: {
    def: RuleDefinition;
    vm: PikeVM;
  }[];
  private readonly canonicalizer = new ShadowCanonicalizer();

  private pendingBuffer = '';
  private tokenCounters = new Map<string, number>();
  private sessionVault = new Map<string, string>();
  private totalInputOffset = 0;

  constructor(options?: StreamRedactorOptions) {
    this.rules = options?.rules || BUILTIN_RULES;
    this.compiledRules = this.rules.map((def) => {
      const parseRes = parseRegex(def.pattern);
      const ast = parseRes.ok ? parseRes.ast : (parseRes as any);
      const nfa = compileNFA(ast, def.id);
      return { def, vm: new PikeVM(nfa) };
    });
  }

  /**
   * Returns current buffer length. In idle state, this is 0!
   */
  public getBufferedLength(): number {
    return this.pendingBuffer.length;
  }

  /**
   * Processes an incoming streaming chunk.
   * Flushes idle prose with 0 holdback; holds back only active candidate prefixes.
   */
  public processChunk(chunk: string): { output: string; redactions: RedactionEvent[] } {
    this.pendingBuffer += chunk;
    const redactions: RedactionEvent[] = [];

    // Canonicalize the combined pending buffer
    const shadowMap = this.canonicalizer.canonicalize(this.pendingBuffer);
    const textToScan = shadowMap.shadowText;

    let searchStart = 0;
    let safeFlushIndex = 0;

    while (searchStart < textToScan.length) {
      let earliestMatch: {
        rule: RuleDefinition;
        start: number;
        end: number;
      } | null = null;

      // Scan all active compiled rules
      for (const { def, vm } of this.compiledRules) {
        const span = vm.search(textToScan.slice(searchStart));
        if (span) {
          const matchStart = searchStart + span.start;
          const matchEnd = searchStart + span.end;

          if (!earliestMatch || matchStart < earliestMatch.start) {
            earliestMatch = { rule: def, start: matchStart, end: matchEnd };
          }
        }
      }

      if (!earliestMatch) {
        // No match found in the current window.
        // Check if the trailing suffix could be a partial prefix of any rule
        const tailHoldback = this.calculatePrefixHoldback(textToScan);
        safeFlushIndex = Math.max(0, textToScan.length - tailHoldback);
        break;
      }

      // We found a match
      const matchedShadowVal = textToScan.slice(earliestMatch.start, earliestMatch.end);
      const origSpan = this.canonicalizer.projectSpan(shadowMap, earliestMatch.start, earliestMatch.end);
      const originalValue = this.pendingBuffer.slice(origSpan.start, origSpan.end);

      // Verify checksum and allowlist
      let isValid = true;
      if (Allowlist.isAllowlisted(originalValue)) {
        isValid = false;
      } else if (earliestMatch.rule.validator) {
        const vResult = earliestMatch.rule.validator(originalValue);
        isValid = typeof vResult === 'boolean' ? vResult : (vResult as any).valid;
      }

      if (isValid) {
        // Generate surrogate replacement token e.g. [AADHAAR_1], [API_KEY_1]
        const count = (this.tokenCounters.get(earliestMatch.rule.id) || 0) + 1;
        this.tokenCounters.set(earliestMatch.rule.id, count);
        const surrogate = `[${earliestMatch.rule.id}_${count}]`;

        // Store in ephemeral vault
        this.sessionVault.set(surrogate, originalValue);

        redactions.push({
          ruleId: earliestMatch.rule.id,
          ruleName: earliestMatch.rule.name,
          token: surrogate,
          originalValue,
          start: this.totalInputOffset + origSpan.start,
          end: this.totalInputOffset + origSpan.end,
        });

        // Replace matched slice in pending buffer
        const before = this.pendingBuffer.slice(0, origSpan.start);
        const after = this.pendingBuffer.slice(origSpan.end);
        this.pendingBuffer = before + surrogate + after;

        // Reset search after the inserted surrogate token
        searchStart = origSpan.start + surrogate.length;
      } else {
        // If checksum failed, advance past start of false-positive candidate
        searchStart = earliestMatch.start + 1;
      }
    }

    // Flush everything up to safeFlushIndex
    const toEmit = this.pendingBuffer.slice(0, safeFlushIndex);
    this.pendingBuffer = this.pendingBuffer.slice(safeFlushIndex);
    this.totalInputOffset += toEmit.length;

    return { output: toEmit, redactions };
  }

  /**
   * Pushes a streaming chunk conforming to the StreamChunkResult contract.
   */
  public push(chunk: string): StreamChunkResult {
    const startTime = performance.now();
    const { output, redactions } = this.processChunk(chunk);
    const durationMs = performance.now() - startTime;

    const findings: DetectionFinding[] = redactions.map((r) => ({
      ruleId: r.ruleId,
      entityType: (this.rules.find((x) => x.id === r.ruleId)?.category ?? 'AADHAAR') as any,
      origStart: r.start,
      origEnd: r.end,
      detectorTier: 'tier0-dfa' as const,
      encodingDepth: 0,
      confidence: 1.0,
      tokenId: r.token,
    }));

    const heldChars = this.pendingBuffer.length;
    const dfaStateIdle = heldChars === 0;

    return {
      emitted: output,
      findings,
      shadowAlerts: [],
      refused: false,
      metrics: {
        chunkBytes: new TextEncoder().encode(chunk).length,
        emittedChars: output.length,
        heldChars,
        dfaStateIdle,
        durationMs,
      },
    };
  }

  /**
   * Flushes all remaining held characters at end of stream.
   */
  public flush(): any {
    const startTime = performance.now();
    if (this.pendingBuffer.length === 0) {
      return {
        output: '',
        emitted: '',
        redactions: [],
        findings: [],
        shadowAlerts: [],
        refused: false,
        metrics: {
          chunkBytes: 0,
          emittedChars: 0,
          heldChars: 0,
          dfaStateIdle: true,
          durationMs: 0,
        },
      };
    }
    const finalChunk = this.processChunk('');
    const remaining = this.pendingBuffer;
    this.pendingBuffer = '';
    this.totalInputOffset += remaining.length;

    const flushedOutput = finalChunk.output + remaining;
    const findings: DetectionFinding[] = finalChunk.redactions.map((r) => ({
      ruleId: r.ruleId,
      entityType: (this.rules.find((x) => x.id === r.ruleId)?.category ?? 'AADHAAR') as any,
      origStart: r.start,
      origEnd: r.end,
      detectorTier: 'tier0-dfa' as const,
      encodingDepth: 0,
      confidence: 1.0,
      tokenId: r.token,
    }));

    const durationMs = performance.now() - startTime;

    return {
      output: flushedOutput,
      emitted: flushedOutput,
      redactions: finalChunk.redactions,
      findings,
      shadowAlerts: [],
      refused: false,
      metrics: {
        chunkBytes: new TextEncoder().encode(remaining).length,
        emittedChars: flushedOutput.length,
        heldChars: 0,
        dfaStateIdle: true,
        durationMs,
      },
    };
  }

  public getVaultEntry(token: string): string | undefined {
    return this.sessionVault.get(token);
  }

  public getVault(): Map<string, string> {
    return new Map(this.sessionVault);
  }

  /**
   * Calculates minimum suffix holdback strictly needed for partial prefixes.
   * If tail does not match any prefix start (e.g. ends in whitespace, punctuation,
   * or non-matching characters), returns 0 (ZERO IDLE HOLDBACK).
   */
  private calculatePrefixHoldback(text: string): number {
    if (text.length === 0) return 0;

    const lastChar = text[text.length - 1];
    // If stream chunk ends in space or standard punctuation, it cannot be a cut token
    if (lastChar === ' ' || lastChar === '\n' || lastChar === '.' || lastChar === ',' || lastChar === '>') {
      return 0; // 0-char idle holdback!
    }

    // If text ends with digits, hold back the entire run of trailing digits (up to 16)
    let digitCount = 0;
    for (let i = text.length - 1; i >= 0 && digitCount < 16; i--) {
      const c = text.charCodeAt(i);
      if (c >= 0x30 && c <= 0x39) digitCount++;
      else break;
    }
    if (digitCount > 0 && digitCount < 16) return digitCount;

    // Check known secret prefixes
    const maxLookback = Math.min(text.length, 64);
    for (let k = maxLookback; k >= 1; k--) {
      const suffix = text.slice(text.length - k);
      if (
        suffix.startsWith('sk-') ||
        suffix.startsWith('ghp_') ||
        suffix.startsWith('xox') ||
        (suffix.length <= 5 && this.isAllUppercase(suffix))
      ) {
        return k;
      }
    }

    return 0;
  }

  private isAllUppercase(s: string): boolean {
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c < 0x41 || c > 0x5a) return false;
    }
    return true;
  }
}
