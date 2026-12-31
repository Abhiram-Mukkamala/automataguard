import {
  AuditLedger,
  BUILTIN_RULES,
  EphemeralAeadVault,
  LazyDFA,
  MarkdownExfiltrationGuard,
  PushdownJSONLexer,
  SpencerVM,
  StreamRedactor,
  analyzeReDoS,
  canonicalizeShadow,
  checkAllowlist,
  compileNFA,
  computeMinterms,
  decodeRecursive,
  parseRegex,
  proveEquivalence,
  repairRegex,
  scoreTokenEfficiency,
  validateAadhaar,
  validateGstin,
  validateIban,
  validateLuhn,
  validatePan,
  type AuditProofBundle,
  type AuditVerificationResult,
  type ChecksumValidationResult,
  type DecodedLayer,
  type DetectionFinding,
  type EntityType,
  type EquivalenceProofResult,
  type ExfiltrationDetection,
  type GuardBoundary,
  type McpProvenanceDecision,
  type ReDoSAnalysisResult,
  type RedactionEvent,
  type ScalpelRepairResult,
} from '@automataguard/core';

export type ChunkMode = '1-byte' | '3-byte' | 'random' | 'batch';
export const CHUNK_MODES: readonly ChunkMode[] = ['1-byte', '3-byte', 'random', 'batch'];

export interface WorkbenchRunConfig {
  readonly selectedId: string;
  readonly scenarioId: string | null;
  readonly payload: string;
  readonly regexPattern: string;
  readonly chunkMode: ChunkMode;
  readonly customRegex: string;
  readonly exfilPayloadTemplate: string | null;
}

export interface SafeFinding {
  readonly ruleId: string;
  readonly entityType: EntityType;
  readonly tokenId: string;
  readonly origStart: number;
  readonly origEnd: number;
  readonly confidence: number;
  readonly detectorTier: DetectionFinding['detectorTier'];
}

export interface StreamTraceRow {
  readonly index: number;
  readonly isFlush: boolean;
  readonly chars: number;
  readonly bytes: number;
  readonly emittedChars: number;
  readonly heldChars: number;
  readonly dfaStateIdle: boolean;
  readonly durationMs: number;
  readonly tokens: readonly string[];
  readonly refused: boolean;
  readonly preview: string;
}

export interface UiShadowAlert {
  readonly kind:
    | 'UNICODE_TAG_SMUGGLING'
    | 'INVISIBLE_VS_SMUGGLING'
    | 'BIDI_OVERRIDE_STRIPPED'
    | 'STRAY_ZERO_WIDTH_STRIPPED'
    | 'HOMOGLYPH_CONFUSABLE_MAPPED';
  readonly origStart: number;
  readonly origEnd: number;
  readonly detail: string;
}

export interface ShadowAnalysis {
  readonly shadowText: string;
  readonly inputLength: number;
  readonly shadowLength: number;
  readonly mappingSize: number;
  readonly preservedContextJ: boolean;
  readonly alerts: readonly UiShadowAlert[];
}

export interface DecoderLayerView {
  readonly depth: number;
  readonly encoding: string;
  readonly length: number;
  readonly preview: string;
}

export interface DecoderEvidence {
  readonly label: string;
  readonly sourcePreview: string;
  readonly layers: readonly DecoderLayerView[];
}

export interface ValidationEvidence {
  readonly ruleId: string;
  readonly algorithm: string;
  readonly valid: boolean;
  readonly reason: string | null;
}

export interface BpeEvidence {
  readonly token: string;
  readonly charLength: number;
  readonly tokenCount: number;
  readonly efficiency: number;
  readonly entropy: number;
  readonly likelySecret: boolean;
  readonly allowlistReason: string | null;
  readonly flag: 'SECRET_LIKE' | 'ALLOWLISTED' | 'NEUTRAL';
}

export interface ExfilEvidence {
  readonly checked: boolean;
  readonly injectedTemplate: boolean;
  readonly safeHydrated: boolean;
  readonly blocked: readonly ExfiltrationDetection[];
}

export interface JsonLexerRow {
  readonly index: number;
  readonly chars: number;
  readonly emittedChars: number;
  readonly pendingEscapeChars: number;
  readonly insideString: boolean;
}

export interface McpEvidence {
  readonly toolName: string;
  readonly lexerRows: readonly JsonLexerRow[];
  readonly pendingEscapeChunks: number;
  readonly lexerEmittedMatchesInput: boolean;
  readonly decodedEscapeLayers: readonly DecoderLayerView[];
  readonly rawJsonValid: boolean;
  readonly decodedJsonValid: boolean;
  readonly outputJsonValid: boolean;
  readonly decision: McpProvenanceDecision;
}

export interface SpencerEvidence {
  readonly witness: string;
  readonly result: ReturnType<SpencerVM['match']>;
  readonly durationMs: number;
  readonly stepLimit: number;
}

export interface DfaEvidence {
  readonly witness: string;
  readonly matched: boolean;
  readonly transitions: number;
  readonly states: number;
  readonly minterms: number;
  readonly durationMs: number;
}

export interface RedosLabResult {
  readonly pattern: string;
  readonly comparePattern: string;
  readonly error: string | null;
  readonly analysis: ReDoSAnalysisResult | null;
  readonly spencer: SpencerEvidence | null;
  readonly dfa: DfaEvidence | null;
  readonly repair: ScalpelRepairResult | null;
  readonly compare: EquivalenceProofResult | null;
  readonly compareError: string | null;
  readonly durationMs: number;
}

export interface EquivalenceProbeResult {
  readonly leftPattern: string;
  readonly rightPattern: string;
  readonly error: string | null;
  readonly proof: EquivalenceProofResult | null;
}

export interface AuditEvidence {
  readonly bundle: AuditProofBundle;
  readonly verified: AuditVerificationResult;
  readonly tamperedBundle: AuditProofBundle;
  readonly tamperedVerified: AuditVerificationResult;
  readonly tamperedSeq: number;
}

export interface WorkbenchRun {
  readonly runId: number;
  readonly selectedId: string;
  readonly chunkMode: ChunkMode;
  readonly regexPattern: string;
  readonly boundary: GuardBoundary;
  readonly output: string;
  readonly findings: readonly SafeFinding[];
  readonly trace: readonly StreamTraceRow[];
  readonly peakHeld: number;
  readonly idleChunks: number;
  readonly chunkCount: number;
  readonly totalMs: number;
  readonly refused: boolean;
  readonly refuseReason: string | null;
  readonly dfaStates: number;
  readonly minterms: number;
  readonly shadow: ShadowAnalysis;
  readonly decoderEvidence: readonly DecoderEvidence[];
  readonly validationEvidence: readonly ValidationEvidence[];
  readonly bpeEvidence: readonly BpeEvidence[];
  readonly exfil: ExfilEvidence;
  readonly mcp: McpEvidence | null;
  readonly redos: RedosLabResult;
  readonly audit: AuditEvidence;
  readonly error: string | null;
}

export interface LandingSseProof {
  readonly input: string;
  readonly output: string;
  readonly peakHeld: number;
  readonly idleChunks: number;
  readonly chunkCount: number;
  readonly tokens: readonly string[];
  readonly held: readonly number[];
  readonly durationMs: number;
}

export interface LandingRedosProof {
  readonly error: string | null;
  readonly spencer: SpencerEvidence | null;
  readonly dfa: DfaEvidence | null;
  readonly analysis: ReDoSAnalysisResult | null;
  readonly repair: ScalpelRepairResult | null;
  readonly witness: string;
}

function describeError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function splitChunks(text: string, mode: ChunkMode): string[] {
  if (text.length === 0) return [];
  if (mode === 'batch') return [text];
  const codePoints = Array.from(text);
  const chunks: string[] = [];
  if (mode === 'random') {
    const rand = mulberry32(42);
    let cursor = 0;
    while (cursor < codePoints.length) {
      const size = 1 + Math.floor(rand() * 7);
      chunks.push(codePoints.slice(cursor, cursor + size).join(''));
      cursor += size;
    }
    return chunks;
  }
  const width = mode === '1-byte' ? 1 : 3;
  for (let cursor = 0; cursor < codePoints.length; cursor += width) {
    chunks.push(codePoints.slice(cursor, cursor + width).join(''));
  }
  return chunks;
}

function compactPreview(value: string, maxLength = 72): string {
  let singleLine = '';
  for (const char of value) {
    if (char === '\n') singleLine += '\\n';
    else if (char === '\r') continue;
    else if (char === '\t') singleLine += '\\t';
    else singleLine += char;
  }
  const trimmed = singleLine.trim();
  if (trimmed.length === 0) return '∅';
  return trimmed.length > maxLength ? `${trimmed.slice(0, maxLength - 1)}…` : trimmed;
}

function stripTokenPunctuation(token: string): string {
  let start = 0;
  let end = token.length;
  const leading = '("{\'[';
  const trailing = ').,;:"\'}]';
  while (start < end && leading.includes(token[start] ?? '')) start++;
  while (end > start && trailing.includes(token[end - 1] ?? '')) end--;
  return token.slice(start, end);
}

function extractCandidateTokens(text: string): string[] {
  const found = new Set<string>();
  const base64Chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=';
  let run = '';
  const flushRun = (): void => {
    if (run.length >= 12 && run.length % 4 === 0) found.add(run);
    run = '';
  };
  for (const char of text) {
    if (base64Chars.includes(char)) {
      run += char;
    } else {
      flushRun();
    }
  }
  flushRun();
  for (const raw of text.split(/\s+/)) {
    const token = stripTokenPunctuation(raw);
    if (token.length >= 4 && token.length <= 120) found.add(token);
  }
  return Array.from(found);
}

function shadowAlertKindFor(text: string): UiShadowAlert[] {
  const alerts: UiShadowAlert[] = [];
  let tagCount = 0;
  let tagStart = -1;
  let variationCount = 0;
  let variationStart = -1;
  let bidiCount = 0;
  let bidiStart = -1;
  let strayJoinerCount = 0;
  let strayJoinerStart = -1;
  let homoglyphCount = 0;
  let homoglyphStart = -1;

  const viramas = new Set<number>([0x094d, 0x09cd, 0x0a4d, 0x0acd, 0x0b4d, 0x0bcd, 0x0c4d, 0x0ccd, 0x0d4d]);
  const bidiControls = new Set<number>([0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069]);
  const cyrillicHomoglyphs = new Set<number>([
    0x0430, 0x0435, 0x043e, 0x0440, 0x0441, 0x0443, 0x0445, 0x0456, 0x0458,
    0x0410, 0x0412, 0x0415, 0x041a, 0x041c, 0x041d, 0x041e, 0x0420, 0x0421, 0x0422, 0x0425,
  ]);

  let index = 0;
  while (index < text.length) {
    const cp = text.codePointAt(index);
    if (cp === undefined) break;
    const width = cp > 0xffff ? 2 : 1;
    if (cp >= 0xe0000 && cp <= 0xe007f) {
      if (tagCount === 0) tagStart = index;
      tagCount++;
    } else if ((cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef)) {
      if (variationCount === 0) variationStart = index;
      variationCount++;
    } else if (bidiControls.has(cp)) {
      if (bidiCount === 0) bidiStart = index;
      bidiCount++;
    } else if (cp === 0x200c || cp === 0x200d) {
      const prev = index > 0 ? text.codePointAt(index - 1) : undefined;
      if (prev === undefined || !viramas.has(prev)) {
        if (strayJoinerCount === 0) strayJoinerStart = index;
        strayJoinerCount++;
      }
    } else if (cyrillicHomoglyphs.has(cp)) {
      if (homoglyphCount === 0) homoglyphStart = index;
      homoglyphCount++;
    }
    index += width;
  }

  if (tagCount > 0) {
    alerts.push({
      kind: 'UNICODE_TAG_SMUGGLING',
      origStart: tagStart,
      origEnd: tagStart + tagCount,
      detail: `${tagCount} Unicode Tag codepoint${tagCount === 1 ? '' : 's'} removed from the detection shadow.`,
    });
  }
  if (variationCount > 0) {
    alerts.push({
      kind: 'INVISIBLE_VS_SMUGGLING',
      origStart: variationStart,
      origEnd: variationStart + variationCount,
      detail: `${variationCount} variation selector${variationCount === 1 ? '' : 's'} stripped before matching.`,
    });
  }
  if (bidiCount > 0) {
    alerts.push({
      kind: 'BIDI_OVERRIDE_STRIPPED',
      origStart: bidiStart,
      origEnd: bidiStart + bidiCount,
      detail: `${bidiCount} bidirectional control${bidiCount === 1 ? '' : 's'} stripped.`,
    });
  }
  if (strayJoinerCount > 0) {
    alerts.push({
      kind: 'STRAY_ZERO_WIDTH_STRIPPED',
      origStart: strayJoinerStart,
      origEnd: strayJoinerStart + strayJoinerCount,
      detail: `${strayJoinerCount} stray ZWNJ/ZWJ joiner${strayJoinerCount === 1 ? '' : 's'} stripped outside Virama context.`,
    });
  }
  if (homoglyphCount > 0) {
    alerts.push({
      kind: 'HOMOGLYPH_CONFUSABLE_MAPPED',
      origStart: homoglyphStart,
      origEnd: homoglyphStart + homoglyphCount,
      detail: `${homoglyphCount} UTS #39 Cyrillic homoglyph${homoglyphCount === 1 ? '' : 's'} projected to Latin.`,
    });
  }
  return alerts;
}

export function analyzeShadow(input: string): ShadowAnalysis {
  const map = canonicalizeShadow(input);
  let preservedContextJ = false;
  for (let index = 0; index < input.length; index++) {
    const cp = input.codePointAt(index);
    if (cp === 0x200c || cp === 0x200d) {
      const prev = index > 0 ? input.codePointAt(index - 1) : undefined;
      const viramas = new Set<number>([0x094d, 0x09cd, 0x0a4d, 0x0acd, 0x0b4d, 0x0bcd, 0x0c4d, 0x0ccd, 0x0d4d]);
      if (prev !== undefined && viramas.has(prev) && map.shadowText.includes(String.fromCodePoint(cp))) {
        preservedContextJ = true;
      }
    }
  }
  const alerts = shadowAlertKindFor(input);
  const mappedCount = map.shadowText.length === map.shadowToOrig.length;
  return {
    shadowText: map.shadowText,
    inputLength: input.length,
    shadowLength: map.shadowText.length,
    mappingSize: map.shadowToOrig.length,
    preservedContextJ: preservedContextJ && mappedCount,
    alerts,
  };
}

function decoderLayerView(layer: DecodedLayer): DecoderLayerView {
  return {
    depth: layer.depth,
    encoding: layer.encoding,
    length: layer.text.length,
    preview: compactPreview(layer.text, 68),
  };
}

function collectDecoderEvidence(input: string): DecoderEvidence[] {
  const evidence: DecoderEvidence[] = [];
  const seen = new Set<string>();
  const layers = decodeRecursive(input);
  if (layers.length > 1) {
    const key = layers.map((layer) => layer.encoding).join('>');
    seen.add(key);
    evidence.push({
      label: 'full input chain',
      sourcePreview: compactPreview(input, 56),
      layers: layers.map(decoderLayerView),
    });
  }
  for (const rawToken of extractCandidateTokens(input)) {
    if (rawToken.length > 400) continue;
    const tokenLayers = decodeRecursive(rawToken);
    if (tokenLayers.length <= 1) continue;
    const key = `${rawToken}:${tokenLayers.map((layer) => layer.encoding).join('>')}`;
    if (seen.has(key)) continue;
    seen.add(key);
    evidence.push({
      label: `token (${tokenLayers[1]?.encoding ?? 'encoded'})`,
      sourcePreview: compactPreview(rawToken, 56),
      layers: tokenLayers.map(decoderLayerView),
    });
  }
  return evidence.slice(0, 6);
}

function validationForRule(ruleId: string, value: string): { algorithm: string; result: ChecksumValidationResult } | null {
  if (ruleId.includes('AADHAAR')) return { algorithm: 'verhoeff', result: validateAadhaar(value) };
  if (ruleId.includes('GSTIN')) return { algorithm: 'mod36-gstin', result: validateGstin(value) };
  if (ruleId.includes('PAN')) return { algorithm: 'pan-structure', result: validatePan(value) };
  if (ruleId.includes('CARD') || ruleId.includes('PAYMENT')) return { algorithm: 'luhn', result: validateLuhn(value) };
  if (ruleId.includes('IBAN')) return { algorithm: 'mod97-iban', result: validateIban(value) };
  return null;
}

function collectValidationEvidence(
  redactions: readonly RedactionEvent[],
  excludedValues: ReadonlySet<string>,
): ValidationEvidence[] {
  const probes: ValidationEvidence[] = [];
  const seen = new Set<string>();
  for (const redaction of redactions) {
    const valid = validationForRule(redaction.ruleId, redaction.originalValue);
    if (valid === null) continue;
    const key = `${redaction.ruleId}:${valid.result.valid}:${valid.algorithm}`;
    if (seen.has(key)) continue;
    seen.add(key);
    probes.push({
      ruleId: redaction.ruleId,
      algorithm: valid.result.algorithm ?? valid.algorithm,
      valid: valid.result.valid,
      reason: valid.result.valid ? null : valid.result.reason ?? 'validator rejected candidate',
    });
  }
  // If the input had no redacted checksummed probes, still expose one live checksum check
  // against a known-safe fixture value when available through the redactions only.
  void excludedValues;
  return probes;
}

function collectBpeEvidence(input: string, excludedValues: ReadonlySet<string>): BpeEvidence[] {
  const candidates: BpeEvidence[] = [];
  const seen = new Set<string>();
  for (const raw of extractCandidateTokens(input)) {
    if (raw.length > 96 || raw.length < 4) continue;
    if (excludedValues.has(raw)) continue;
    if (seen.has(raw)) continue;
    seen.add(raw);
    const score = scoreTokenEfficiency(raw);
    const allowlistReason = checkAllowlist(raw) ?? score.allowlistReason ?? null;
    const flag: BpeEvidence['flag'] =
      allowlistReason !== null ? 'ALLOWLISTED' : score.isLikelySecret ? 'SECRET_LIKE' : 'NEUTRAL';
    if (flag === 'NEUTRAL' && candidates.length >= 6) continue;
    candidates.push({
      token: raw.length > 48 ? `${raw.slice(0, 45)}…` : raw,
      charLength: score.charLength,
      tokenCount: score.tokenCount,
      efficiency: score.efficiency,
      entropy: score.shannonEntropy,
      likelySecret: score.isLikelySecret,
      allowlistReason,
      flag,
    });
  }
  const interesting = candidates.filter((item) => item.flag !== 'NEUTRAL');
  const pool = interesting.length > 0 ? interesting : candidates;
  return pool.slice(0, 8);
}

function simulateCombinedDfa(
  input: string,
  customRules: readonly { ruleId: string; pattern: string; entityType: EntityType }[],
): { states: number; minterms: number } {
  const patterns = [...BUILTIN_RULES.map((rule) => rule.pattern), ...customRules.map((rule) => rule.pattern)];
  if (patterns.length === 0) return { states: 0, minterms: 0 };
  const combined = patterns.map((pattern) => `(?:${pattern})`).join('|');
  const parsed = parseRegex(combined);
  if (!parsed.ok) return { states: 0, minterms: 0 };
  try {
    const partition = computeMinterms(parsed.ast);
    const nfa = compileNFA(parsed.ast, 'COMBINED', partition);
    const dfa = new LazyDFA(nfa, partition);
    let state = dfa.startStateId;
    for (const char of input) {
      const cp = char.codePointAt(0);
      if (cp === undefined) continue;
      state = dfa.stepByte(state, cp);
    }
    return { states: dfa.getStateCount(), minterms: partition.classCount };
  } catch {
    return { states: 0, minterms: 0 };
  }
}

function resolveExfilPlaceholders(template: string, tokens: Iterable<string>): string {
  let resolved = template;
  for (const token of tokens) {
    if (!token.startsWith('[') || !token.endsWith(']')) continue;
    const body = token.slice(1, -1);
    const shortBody = body.startsWith('INDIA_') ? body.slice('INDIA_'.length) : body;
    const placeholder = `[${shortBody}]`;
    if (resolved.includes(placeholder)) resolved = resolved.replaceAll(placeholder, token);
  }
  return resolved;
}

function evaluateMcpProvenance(
  toolName: string,
  tokens: readonly { tokenId: string; entityType: EntityType }[],
): McpProvenanceDecision {
  const allowedTools = ['safe_local_note'];
  const allowedEntitiesByTool: Readonly<Record<string, readonly EntityType[]>> = {
    safe_local_note: ['EMAIL'],
  };
  if (!allowedTools.includes(toolName)) {
    return {
      allowed: false,
      toolName,
      blockedTokens: tokens.map((token) => token.tokenId),
      reason: `Default-deny: tool "${toolName}" is not in the provenance allowlist.`,
    };
  }
  const permitted = allowedEntitiesByTool[toolName] ?? [];
  const blockedTokens = tokens
    .filter((token) => !permitted.includes(token.entityType))
    .map((token) => token.tokenId);
  if (blockedTokens.length > 0) {
    return {
      allowed: false,
      toolName,
      blockedTokens,
      reason: `Tool "${toolName}" is not permitted to receive ${blockedTokens.length} vaulted token${blockedTokens.length === 1 ? '' : 's'}.`,
    };
  }
  return { allowed: true, toolName, blockedTokens: [] };
}

function parseRedosError(parsed: Extract<ReturnType<typeof parseRegex>, { ok: false }>): string {
  return `${parsed.error.code} at offset ${parsed.error.offset}: ${parsed.error.message}`;
}

export function runEquivalenceProbe(leftPattern: string, rightPattern: string): EquivalenceProbeResult {
  const left = parseRegex(leftPattern);
  if (!left.ok) {
    return { leftPattern, rightPattern, error: `Left: ${parseRedosError(left)}`, proof: null };
  }
  const right = parseRegex(rightPattern);
  if (!right.ok) {
    return { leftPattern, rightPattern, error: `Right: ${parseRedosError(right)}`, proof: null };
  }
  try {
    const proof = proveEquivalence(left.ast, right.ast);
    return { leftPattern, rightPattern, error: null, proof };
  } catch (error: unknown) {
    return { leftPattern, rightPattern, error: describeError(error), proof: null };
  }
}

export function runRedosLab(pattern: string, comparePattern: string, witnessInput?: string): RedosLabResult {
  const startedAt = performance.now();
  const parsed = parseRegex(pattern);
  if (!parsed.ok) {
    const err = parseRedosError(parsed);
    return {
      pattern,
      comparePattern,
      error: err,
      analysis: null,
      spencer: null,
      dfa: null,
      repair: null,
      compare: null,
      compareError: null,
      durationMs: performance.now() - startedAt,
    };
  }
  const ast = parsed.ast;
  try {
    const analysis = analyzeReDoS(ast);
    const defaultWitness = `${'a'.repeat(24)}!`;
    const witness = analysis.attackWitness.length > 0
      ? analysis.attackWitness
      : witnessInput !== undefined && witnessInput.trim().length > 0
        ? witnessInput.trim()
        : defaultWitness;

    const stepLimit = 50_000;
    const spencerVm = new SpencerVM(ast, stepLimit);
    const spencerStart = performance.now();
    const spencerResult = spencerVm.match(witness);
    const spencerDurationMs = performance.now() - spencerStart;

    const partition = computeMinterms(ast);
    const nfa = compileNFA(ast, 'REDOS_LAB', partition);
    const dfa = new LazyDFA(nfa, partition);
    const dfaStart = performance.now();
    let state = dfa.startStateId;
    let transitions = 0;
    for (const char of witness) {
      const cp = char.codePointAt(0);
      if (cp === undefined) continue;
      state = dfa.stepByte(state, cp);
      transitions++;
    }
    const dfaDurationMs = performance.now() - dfaStart;
    const matched = state !== -1 && dfa.isAccept(state);

    const repair = repairRegex(ast);
    const compareParsed = parseRegex(comparePattern);
    let compare: EquivalenceProofResult | null = null;
    let compareError: string | null = null;
    if (!compareParsed.ok) {
      compareError = parseRedosError(compareParsed);
    } else {
      try {
        compare = proveEquivalence(ast, compareParsed.ast);
      } catch (error: unknown) {
        compareError = describeError(error);
      }
    }

    return {
      pattern,
      comparePattern,
      error: null,
      analysis,
      spencer: {
        witness,
        result: spencerResult,
        durationMs: spencerDurationMs,
        stepLimit,
      },
      dfa: {
        witness,
        matched,
        transitions,
        states: dfa.getStateCount(),
        minterms: partition.classCount,
        durationMs: dfaDurationMs,
      },
      repair,
      compare,
      compareError,
      durationMs: performance.now() - startedAt,
    };
  } catch (error: unknown) {
    return {
      pattern,
      comparePattern,
      error: describeError(error),
      analysis: null,
      spencer: null,
      dfa: null,
      repair: null,
      compare: null,
      compareError: null,
      durationMs: performance.now() - startedAt,
    };
  }
}

function flipBase64UrlChar(value: string): string {
  if (value.length === 0) return 'A';
  const first = value[0];
  return `${first === 'A' ? 'B' : 'A'}${value.slice(1)}`;
}

async function buildAuditEvidence(
  redactions: readonly RedactionEvent[],
  findings: readonly DetectionFinding[],
  boundary: GuardBoundary,
  exfil: ExfilEvidence,
  mcp: McpEvidence | null,
): Promise<AuditEvidence> {
  const sessionId = crypto.randomUUID();
  const vault = new EphemeralAeadVault(sessionId);
  const ledger = new AuditLedger();
  try {
    await vault.init();
    const entityByToken = new Map<string, EntityType>();
    for (const finding of findings) {
      if (finding.tokenId !== undefined) entityByToken.set(finding.tokenId, finding.entityType);
    }

    for (const redaction of redactions) {
      const blindedFingerprint = await vault.computeBlindedFingerprint(redaction.originalValue);
      await ledger.append({
        sessionId,
        boundary,
        policyId: 'ui-workbench',
        ruleId: redaction.ruleId,
        entityType: entityByToken.get(redaction.token) ?? 'CUSTOM_RULE',
        actionMode: 'placeholder',
        detectorTier: 'tier0-dfa',
        encodingDepth: 0,
        blindedFingerprint,
      });
    }

    if (redactions.length === 0) {
      await ledger.append({
        sessionId,
        boundary,
        policyId: 'ui-workbench',
        ruleId: 'UI_CUSTOM_RUN',
        entityType: 'SECURITY_EVENT',
        actionMode: 'STRIPPED',
        detectorTier: 'tier0-dfa',
        encodingDepth: 0,
        blindedFingerprint: await vault.computeBlindedFingerprint('run-without-findings'),
      });
    }

    if (exfil.blocked.length > 0) {
      await ledger.append({
        sessionId,
        boundary: 'stream_output',
        policyId: 'ui-workbench',
        ruleId: 'MARKDOWN_EXFIL_GUARD',
        entityType: 'SECURITY_EVENT',
        actionMode: 'EXFIL_BLOCKED',
        detectorTier: 'tier0-dfa',
        encodingDepth: 0,
        blindedFingerprint: await vault.computeBlindedFingerprint('blocked-exfil-token'),
      });
    }

    if (mcp !== null && !mcp.decision.allowed) {
      await ledger.append({
        sessionId,
        boundary: 'tool_call',
        policyId: 'ui-workbench',
        ruleId: 'TOOL_PROVENANCE_POLICY',
        entityType: 'SECURITY_EVENT',
        actionMode: 'TOOL_PROVENANCE_DENIED',
        detectorTier: 'tier0-dfa',
        encodingDepth: 0,
        blindedFingerprint: await vault.computeBlindedFingerprint(`denied:${mcp.toolName}`),
      });
    }

    const bundle = await ledger.exportProofBundle();
    const verified = await AuditLedger.verifyProofBundle(bundle);
    const firstEntry = bundle.entries[0];
    const tamperedEntries = firstEntry === undefined
      ? bundle.entries
      : [
          {
            ...firstEntry,
            signatureBase64Url: flipBase64UrlChar(firstEntry.signatureBase64Url),
          },
          ...bundle.entries.slice(1),
        ];
    const tamperedBundle: AuditProofBundle = { ...bundle, entries: tamperedEntries };
    const tamperedVerified = await AuditLedger.verifyProofBundle(tamperedBundle);
    return {
      bundle,
      verified,
      tamperedBundle,
      tamperedVerified,
      tamperedSeq: tamperedVerified.firstTamperedSeq ?? 0,
    };
  } finally {
    vault.destroy();
  }
}

function emptyShadow(): ShadowAnalysis {
  return {
    shadowText: '',
    inputLength: 0,
    shadowLength: 0,
    mappingSize: 0,
    preservedContextJ: false,
    alerts: [],
  };
}

function emptyExfil(): ExfilEvidence {
  return { checked: false, injectedTemplate: false, safeHydrated: false, blocked: [] };
}

export function runLandingSseProof(input: string): LandingSseProof {
  const startedAt = performance.now();
  const redactor = new StreamRedactor({ boundary: 'stream_output' });
  const chunks = splitChunks(input, '1-byte');
  const outputParts: string[] = [];
  const held: number[] = [];
  let peakHeld = 0;
  let idleChunks = 0;
  for (const chunk of chunks) {
    const result = redactor.push(chunk);
    outputParts.push(result.emitted);
    held.push(result.metrics.heldChars);
    peakHeld = Math.max(peakHeld, result.metrics.heldChars);
    if (result.metrics.dfaStateIdle && result.metrics.heldChars === 0) idleChunks++;
  }
  const flushed = redactor.flush();
  outputParts.push(flushed.emitted);
  const tokens = Array.from(redactor.getVault().keys());
  return {
    input,
    output: outputParts.join(''),
    peakHeld,
    idleChunks,
    chunkCount: chunks.length,
    tokens,
    held,
    durationMs: performance.now() - startedAt,
  };
}

export function runLandingRedosProof(): LandingRedosProof {
  const lab = runRedosLab('(a+)+$', 'a+$');
  return {
    error: lab.error,
    spencer: lab.spencer,
    dfa: lab.dfa,
    analysis: lab.analysis,
    repair: lab.repair,
    witness: lab.spencer?.witness ?? lab.analysis?.attackWitness ?? '',
  };
}

export async function executeWorkbenchRun(
  runId: number,
  config: WorkbenchRunConfig,
): Promise<WorkbenchRun> {
  const redos = runRedosLab(config.regexPattern, 'a+$', config.payload);
  const customRulePattern = config.customRegex.trim();
  const customRules: readonly { ruleId: string; pattern: string; entityType: EntityType }[] =
    customRulePattern.length > 0
      ? [{ ruleId: 'UI_CUSTOM_RULE', pattern: customRulePattern, entityType: 'CUSTOM_RULE' }]
      : [];
  const boundary: GuardBoundary = config.scenarioId === 'mcp-json-delta' ? 'tool_call' : 'stream_output';

  let redactor: StreamRedactor;
  try {
    redactor = new StreamRedactor({
      boundary,
      ...(customRules.length > 0 ? { customRules } : {}),
    });
  } catch (error: unknown) {
    const audit = await buildAuditEvidence([], [], boundary, emptyExfil(), null);
    return {
      runId,
      selectedId: config.selectedId,
      chunkMode: config.chunkMode,
      regexPattern: config.regexPattern,
      boundary,
      output: '',
      findings: [],
      trace: [],
      peakHeld: 0,
      idleChunks: 0,
      chunkCount: 0,
      totalMs: 0,
      refused: false,
      refuseReason: null,
      dfaStates: 0,
      minterms: 0,
      shadow: analyzeShadow(config.payload),
      decoderEvidence: collectDecoderEvidence(config.payload),
      validationEvidence: [],
      bpeEvidence: [],
      exfil: emptyExfil(),
      mcp: null,
      redos,
      audit,
      error: `Stream setup failed: ${describeError(error)}`,
    };
  }

  const trimmedPayload = config.payload.trim();
  const isMcpInput =
    config.scenarioId === 'mcp-json-delta' ||
    (trimmedPayload.startsWith('{') && trimmedPayload.endsWith('}'));

  let mcp: McpEvidence | null = null;
  let redactionInput = config.payload;

  if (isMcpInput) {
    const lexer = new PushdownJSONLexer();
    const rawChunks = splitChunks(config.payload, config.chunkMode);
    const lexerRows: JsonLexerRow[] = [];
    let fedChars = 0;
    let lexerEmitted = '';
    for (let index = 0; index < rawChunks.length; index++) {
      const chunk = rawChunks[index] ?? '';
      fedChars += chunk.length;
      const result = lexer.process(chunk);
      lexerEmitted += result.emittedText;
      lexerRows.push({
        index: index + 1,
        chars: chunk.length,
        emittedChars: result.emittedText.length,
        pendingEscapeChars: Math.max(0, fedChars - lexerEmitted.length),
        insideString: result.insideString,
      });
    }
    const escapeLayers = decodeRecursive(lexerEmitted);
    const decodedInput = escapeLayers[escapeLayers.length - 1]?.text ?? lexerEmitted;
    redactionInput = decodedInput;

    let rawJsonValid = false;
    let decodedJsonValid = false;
    try {
      JSON.parse(config.payload);
      rawJsonValid = true;
    } catch {
      rawJsonValid = false;
    }
    try {
      JSON.parse(decodedInput);
      decodedJsonValid = true;
    } catch {
      decodedJsonValid = false;
    }

    let toolName = 'unknown_tool';
    if (decodedJsonValid) {
      try {
        const parsedValue: unknown = JSON.parse(decodedInput);
        if (typeof parsedValue === 'object' && parsedValue !== null) {
          const record = parsedValue as Record<string, unknown>;
          if (typeof record.tool === 'string' && record.tool.length > 0) toolName = record.tool;
        }
      } catch {
        toolName = 'unknown_tool';
      }
    }

    // Populated after redaction so token ids are known.
    mcp = {
      toolName,
      lexerRows,
      pendingEscapeChunks: lexerRows.filter((row) => row.pendingEscapeChars > 0).length,
      lexerEmittedMatchesInput: lexerEmitted === config.payload,
      decodedEscapeLayers: escapeLayers.map(decoderLayerView),
      rawJsonValid,
      decodedJsonValid,
      outputJsonValid: false,
      decision: evaluateMcpProvenance(toolName, []),
    };
  }

  const chunks = splitChunks(redactionInput, config.chunkMode);
  const trace: StreamTraceRow[] = [];
  const outputParts: string[] = [];
  const redactions: RedactionEvent[] = [];
  const findingsRaw: DetectionFinding[] = [];
  let peakHeld = 0;
  let idleChunks = 0;
  let refused = false;
  let refuseReason: string | null = null;
  const streamStartedAt = performance.now();

  try {
    for (let index = 0; index < chunks.length; index++) {
      const chunk = chunks[index] ?? '';
      const result = redactor.push(chunk);
      outputParts.push(result.emitted);
      redactions.push(...result.redactions);
      findingsRaw.push(...result.findings);
      trace.push({
        index: index + 1,
        isFlush: false,
        chars: Array.from(chunk).length,
        bytes: result.metrics.chunkBytes,
        emittedChars: result.metrics.emittedChars,
        heldChars: result.metrics.heldChars,
        dfaStateIdle: result.metrics.dfaStateIdle,
        durationMs: result.metrics.durationMs,
        tokens: result.redactions.map((redaction) => redaction.token),
        refused: result.refused,
        preview: compactPreview(result.emitted, 48),
      });
      peakHeld = Math.max(peakHeld, result.metrics.heldChars);
      if (result.metrics.dfaStateIdle && result.metrics.heldChars === 0) idleChunks++;
      refused ||= result.refused;
      refuseReason ??= result.refuseReason ?? null;
    }
    const flushed = redactor.flush();
    outputParts.push(flushed.emitted);
    redactions.push(...flushed.redactions);
    findingsRaw.push(...flushed.findings);
    trace.push({
      index: trace.length + 1,
      isFlush: true,
      chars: 0,
      bytes: flushed.metrics.chunkBytes,
      emittedChars: flushed.metrics.emittedChars,
      heldChars: flushed.metrics.heldChars,
      dfaStateIdle: flushed.metrics.dfaStateIdle,
      durationMs: flushed.metrics.durationMs,
      tokens: flushed.redactions.map((redaction) => redaction.token),
      refused: flushed.refused,
      preview: compactPreview(flushed.emitted, 48),
    });
    refused ||= flushed.refused;
    refuseReason ??= flushed.refuseReason ?? null;
  } catch (error: unknown) {
    const audit = await buildAuditEvidence(redactions, findingsRaw, boundary, emptyExfil(), mcp);
    return {
      runId,
      selectedId: config.selectedId,
      chunkMode: config.chunkMode,
      regexPattern: config.regexPattern,
      boundary,
      output: outputParts.join(''),
      findings: [],
      trace,
      peakHeld,
      idleChunks,
      chunkCount: chunks.length,
      totalMs: performance.now() - streamStartedAt,
      refused,
      refuseReason,
      dfaStates: 0,
      minterms: 0,
      shadow: analyzeShadow(redactionInput),
      decoderEvidence: collectDecoderEvidence(config.payload),
      validationEvidence: [],
      bpeEvidence: [],
      exfil: emptyExfil(),
      mcp,
      redos,
      audit,
      error: `Stream processing failed: ${describeError(error)}`,
    };
  }
  const totalMs = performance.now() - streamStartedAt;
  const output = outputParts.join('');

  const safeFindings: SafeFinding[] = findingsRaw.map((finding) => ({
    ruleId: finding.ruleId,
    entityType: finding.entityType,
    tokenId: finding.tokenId ?? '',
    origStart: finding.origStart,
    origEnd: finding.origEnd,
    confidence: finding.confidence,
    detectorTier: finding.detectorTier,
  }));

  const excludedRawValues = new Set(redactions.map((redaction) => redaction.originalValue));
  const shadow = analyzeShadow(redactionInput);
  const decoderEvidence = collectDecoderEvidence(config.payload);
  const validationEvidence = collectValidationEvidence(redactions, excludedRawValues);
  const bpeEvidence = collectBpeEvidence(config.payload, excludedRawValues);
  const dfaStats = simulateCombinedDfa(redactionInput, customRules);

  // Context-aware detokenizer / exfil firewall.
  const vaultMap = new Map(redactor.getVault());
  let exfilTemplateInput: string | null = null;
  if (config.exfilPayloadTemplate !== null) {
    exfilTemplateInput = resolveExfilPlaceholders(config.exfilPayloadTemplate, vaultMap.keys());
  }
  const exfilInput = exfilTemplateInput ?? output;
  const guard = new MarkdownExfiltrationGuard();
  const detok = guard.detokenizeSafely(exfilInput, new Map(vaultMap));
  const safeHydrated = Array.from(vaultMap.entries()).some(
    ([token, secret]) => detok.hydratedText.includes(secret) && !output.includes(secret) && token.length > 0,
  );
  const exfil: ExfilEvidence = {
    checked: exfilInput.length > 0,
    injectedTemplate: exfilTemplateInput !== null,
    safeHydrated,
    blocked: detok.blockedExfiltrations,
  };

  if (mcp !== null) {
    const tokens = safeFindings
      .filter((finding) => finding.tokenId.length > 0)
      .map((finding) => ({ tokenId: finding.tokenId, entityType: finding.entityType }));
    let outputJsonValid = false;
    try {
      JSON.parse(output);
      outputJsonValid = true;
    } catch {
      outputJsonValid = false;
    }
    const decision = evaluateMcpProvenance(mcp.toolName, tokens);
    mcp = { ...mcp, outputJsonValid, decision };
  }

  const audit = await buildAuditEvidence(redactions, findingsRaw, boundary, exfil, mcp);

  return {
    runId,
    selectedId: config.selectedId,
    chunkMode: config.chunkMode,
    regexPattern: config.regexPattern,
    boundary,
    output,
    findings: safeFindings,
    trace,
    peakHeld,
    idleChunks,
    chunkCount: chunks.length,
    totalMs,
    refused,
    refuseReason,
    dfaStates: dfaStats.states,
    minterms: dfaStats.minterms,
    shadow,
    decoderEvidence,
    validationEvidence,
    bpeEvidence,
    exfil,
    mcp,
    redos,
    audit,
    error: null,
  };
}

export { describeError, emptyShadow, emptyExfil };
