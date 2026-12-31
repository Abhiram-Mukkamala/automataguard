/**
 * AutomataGuard v2 — Frozen Core Type Contracts
 * Zero external dependencies. Shared across packages/core, worker, src/ui, and tests.
 */

/* ============================================================================
 * 1. REGEX AST, NFA, MINTERM LAZY-DFA & MATCHING
 * ========================================================================== */

export type CharRange = readonly [start: number, end: number]; // inclusive Unicode code points

export type RegexAstNode =
  | { readonly kind: 'empty' }
  | { readonly kind: 'literal'; readonly codePoint: number }
  | { readonly kind: 'charClass'; readonly ranges: readonly CharRange[]; readonly negated: boolean }
  | { readonly kind: 'dot' }
  | { readonly kind: 'anchor'; readonly anchor: 'start' | 'end' | 'wordBoundary' | 'nonWordBoundary' }
  | { readonly kind: 'concat'; readonly children: readonly RegexAstNode[] }
  | { readonly kind: 'alt'; readonly branches: readonly RegexAstNode[] }
  | {
      readonly kind: 'repeat';
      readonly child: RegexAstNode;
      readonly min: number;
      readonly max: number | null; // null = unbounded (*)
      readonly lazy: boolean;
    }
  | { readonly kind: 'group'; readonly child: RegexAstNode; readonly index?: number }
  | { readonly kind: 'intersect'; readonly left: RegexAstNode; readonly right: RegexAstNode }
  | {
      readonly kind: 'lookaround';
      readonly direction: 'ahead' | 'behind';
      readonly positive: boolean;
      readonly child: RegexAstNode;
    };

export interface ParseErrorDetail {
  readonly code:
    | 'BACKREFERENCE_UNSUPPORTED'
    | 'NESTED_LOOKAROUND_UNSUPPORTED'
    | 'AST_DEPTH_EXCEEDED'
    | 'SYNTAX_ERROR';
  readonly message: string;
  readonly offset: number;
}

export type ParseResult =
  | { readonly ok: true; readonly ast: RegexAstNode; readonly depth: number }
  | { readonly ok: false; readonly error: ParseErrorDetail };

export interface MintermPartition {
  /** Number of disjoint equivalence classes (alphabet size for DFA transitions). */
  readonly classCount: number;
  /** Sorted range boundaries for O(log k) binary lookup from codePoint -> mintermId. */
  readonly boundaries: Uint32Array;
  /** Maps segment index -> mintermId (0..classCount-1). */
  readonly classIds: Uint16Array;
  classify(codePoint: number): number;
}

export interface CompileOptions {
  readonly maxAstDepth?: number; // default: 64
  readonly maxDfaStates?: number; // default: 8192
  readonly caseInsensitive?: boolean;
}

export type NFAStateId = number;
export type DFAStateId = number;

export type NFATransition =
  | { readonly type: 'epsilon'; readonly to: NFAStateId }
  | { readonly type: 'char'; readonly to: NFAStateId; readonly codePoint: number }
  | { readonly type: 'range'; readonly to: NFAStateId; readonly start: number; readonly end: number }
  | { readonly type: 'minterm'; readonly to: NFAStateId; readonly mintermId: number }
  | {
      readonly type: 'anchor';
      readonly to: NFAStateId;
      readonly kind: 'start' | 'end' | 'word_boundary' | 'non_word_boundary';
    };

export interface NFAState {
  readonly id: NFAStateId;
  readonly transitions: NFATransition[];
  isAccept: boolean;
  ruleId?: string;
}

export interface NFA {
  readonly startState: NFAStateId;
  readonly states: NFAState[];
  readonly acceptStates: ReadonlySet<NFAStateId>;
}

export interface DFAState {
  readonly id: DFAStateId;
  readonly nfaStateSet: readonly NFAStateId[];
  readonly transitions: Map<number, DFAStateId>;
  readonly isAccept: boolean;
  readonly ruleIds: readonly string[];
  readonly isDead: boolean;
}

export interface MatchSpan {
  readonly start: number; // UTF-16 code unit offset (or code point offset when noted)
  readonly end: number;
  readonly text: string;
  readonly ruleId: string;
}

export interface EngineTelemetry {
  readonly engineUsed: 'lazy-dfa' | 'pike-vm-fallback';
  readonly dfaStatesMaterialized: number;
  readonly mintermCount: number;
  readonly transitionsExecuted: number;
  readonly durationMs: number;
}

export interface CompiledAutomaton {
  readonly pattern: string;
  readonly ruleId: string;
  readonly mintermCount: number;
  readonly nfaStateCount: number;
  matchAll(input: string): { readonly matches: readonly MatchSpan[]; readonly telemetry: EngineTelemetry };
  test(input: string): { readonly matched: boolean; readonly telemetry: EngineTelemetry };
}

/* ============================================================================
 * 2. REDOS PROOF LAB: SPENCER VM, IDA/EDA, SCALPEL REPAIR & HOPCROFT PROOF
 * ========================================================================== */

export type AmbiguityClass = 'NONE' | 'PDA' | 'EDA';

export type RedosVulnCategory = 'NQ' | 'QOD' | 'QOA' | 'SLQ' | 'NONE';

export interface SpencerRunResult {
  readonly matched: boolean;
  readonly steps: number;
  readonly abortedByStepCap: boolean;
  readonly maxStepCap: number;
  readonly durationMs: number;
  readonly backtrackCount: number;
}

export interface RedosWitness {
  readonly prefix: string;
  readonly pump: string;
  readonly failSuffix: string;
  readonly sampleAttack: string; // prefix + pump.repeat(k) + failSuffix
  readonly pumpCount: number;
}

export interface RedosDiagnostic {
  readonly pattern: string;
  readonly ambiguity: AmbiguityClass;
  readonly vulnCategory: RedosVulnCategory;
  readonly witness: RedosWitness | null;
  readonly spencerResult: SpencerRunResult | null;
  readonly lazyDfaTelemetry: EngineTelemetry | null;
  readonly explanation: string;
}

export interface HopcroftEquivalenceProof {
  readonly equivalent: boolean;
  readonly relation: 'EXACT_EQUIVALENT' | 'STRICT_SUBSET' | 'STRICT_SUPERSET' | 'INCOMPARABLE' | 'UNVERIFIABLE';
  readonly originalMinimalStates: number;
  readonly repairedMinimalStates: number;
  /** Shortest string accepted by original but rejected by repaired, if any. */
  readonly onlyInOriginalWitness: string | null;
  /** Shortest string accepted by repaired but rejected by original, if any. */
  readonly onlyInRepairedWitness: string | null;
  readonly durationMs: number;
}

export interface RepairResult {
  readonly originalPattern: string;
  readonly repairedPattern: string;
  readonly appliedRules: readonly RedosVulnCategory[];
  readonly repairedAmbiguity: AmbiguityClass;
  readonly proof: HopcroftEquivalenceProof;
}

/* ============================================================================
 * 3. ADVERSARIAL SHADOW CANONICALIZATION & RECURSIVE DECODING
 * ========================================================================== */

export type ShadowAlertKind =
  | 'UNICODE_TAG_SMUGGLING'
  | 'INVISIBLE_VS_SMUGGLING'
  | 'BIDI_OVERRIDE_STRIPPED'
  | 'STRAY_ZERO_WIDTH_STRIPPED'
  | 'HOMOGLYPH_CONFUSABLE_MAPPED'
  | 'DECODE_DEPTH_CAPPED'
  | 'DECODE_EXPANSION_CAPPED';

export interface ShadowAlert {
  readonly kind: ShadowAlertKind;
  readonly origStart: number;
  readonly origEnd: number;
  readonly detail: string;
}

export interface ShadowView {
  /** Untouched input string (or outbound-sanitized string when policy strips tags/stray joiners). */
  readonly original: string;
  /** Safe outbound text with RFC 5892 ContextJ preserved and malicious Tags/BiDi/stacked VS stripped. */
  readonly sanitizedOutbound: string;
  /** Normalized shadow string used exclusively for detection. */
  readonly shadow: string;
  /** Maps each UTF-16 index in `shadow` back to its originating UTF-16 index in `original`. */
  readonly shadowToOrig: Int32Array;
  readonly alerts: readonly ShadowAlert[];
  readonly fixedPointPasses: number;
}

export type EncodingScheme = 'base64' | 'base64url' | 'hex' | 'percent' | 'unicode-escape';

export interface DecodedSpan {
  readonly origStart: number;
  readonly origEnd: number;
  readonly decodedText: string;
  readonly encodingDepth: number;
  readonly schemeChain: readonly EncodingScheme[];
}

export interface DecodeBudget {
  readonly maxDepth?: number; // default: 3 (hard max: 5)
  readonly maxExpansionRatio?: number; // default: 4
  readonly maxDecodedBytes?: number; // default: 16384
}

/* ============================================================================
 * 4. VALIDATORS, BPE TOKEN EFFICIENCY, ALLOWLIST & TIER-1 CONTEXTUAL FUSION
 * ========================================================================== */

export type EntityType =
  | 'AADHAAR'
  | 'AADHAAR_VID'
  | 'PAN'
  | 'GSTIN'
  | 'UPI_VPA'
  | 'IFSC'
  | 'IN_MOBILE'
  | 'CREDIT_CARD'
  | 'IBAN'
  | 'US_SSN'
  | 'EMAIL'
  | 'API_KEY'
  | 'GENERIC_SECRET'
  | 'PERSON_NAME'
  | 'STREET_ADDRESS'
  | 'CUSTOM_RULE';

export type DetectorTier = 'tier0-dfa' | 'tier0-bpe' | 'tier1-context' | 'tier2-onnx';

export interface ChecksumValidationResult {
  readonly valid: boolean;
  readonly normalized: string;
  readonly algorithm: 'verhoeff' | 'mod36-gstin' | 'luhn' | 'mod97-iban' | 'pan-structure' | 'ssn-ssa';
  readonly reason?: string;
}

export interface BpeScoreResult {
  readonly input: string;
  readonly charLength: number;
  readonly tokenCount: number;
  readonly efficiency: number; // charLength / tokenCount
  readonly shannonEntropy: number; // exposed strictly for side-by-side comparison UI
  readonly isLikelySecret: boolean;
  readonly suppressedByAllowlist: boolean;
  readonly allowlistReason?: 'UUID' | 'GIT_SHA1' | 'SHA256_OR_SRI' | 'SEMVER' | 'EXAMPLE_KEY';
}

export interface DetectionFinding {
  readonly ruleId: string;
  readonly entityType: EntityType;
  readonly origStart: number;
  readonly origEnd: number;
  readonly detectorTier: DetectorTier;
  readonly encodingDepth: number;
  readonly confidence: number; // 0.0..1.0
  readonly tokenId?: string; // assigned after vaulting (e.g., "[AADHAAR_1]")
}

/* ============================================================================
 * 5. FIVE-BOUNDARY ZERO-IDLE STREAMING, MCP JSON LEXER & EXFIL FIREWALL
 * ========================================================================== */

export type GuardBoundary = 'input' | 'tool_call' | 'tool_output' | 'stream_output' | 'memory_write';

export type RedactionMode = 'placeholder' | 'synthetic_decoy' | 'blinded_digest' | 'fail_closed_refuse';

export interface StreamRedactorConfig {
  readonly boundary: GuardBoundary;
  readonly defaultMode?: RedactionMode;
  readonly modeByEntity?: Partial<Record<EntityType, RedactionMode>>;
  readonly keepCoarseGeo?: boolean; // default: true ({CITY, STATE, PIN_CODE})
  readonly maxActiveHoldbackChars?: number; // default: 4096
  readonly leftContextWindowChars?: number; // default: 96
  readonly customRules?: readonly { readonly ruleId: string; readonly pattern: string; readonly entityType: EntityType }[];
}

export interface StreamChunkMetrics {
  readonly chunkBytes: number;
  readonly emittedChars: number;
  /** MUST be 0 whenever the combined Lazy-DFA ends the chunk in its ground/idle state. */
  readonly heldChars: number;
  readonly dfaStateIdle: boolean;
  readonly durationMs: number;
}

export interface StreamChunkResult {
  readonly emitted: string;
  readonly findings: readonly DetectionFinding[];
  readonly shadowAlerts: readonly ShadowAlert[];
  readonly refused: boolean;
  readonly refuseReason?: string;
  readonly metrics: StreamChunkMetrics;
}

export type JsonLexerMode = 'OUTSIDE' | 'IN_KEY' | 'IN_STRING' | 'IN_ESCAPE' | 'IN_UNICODE_HEX';

export interface JsonDeltaResult {
  readonly emittedJsonDelta: string;
  readonly lexerMode: JsonLexerMode;
  readonly pendingEscapeChars: number;
  readonly findings: readonly DetectionFinding[];
  readonly validJsonSoFar: boolean;
}

export interface McpToolPolicy {
  readonly allowedTools: readonly string[];
  /** Entity types explicitly permitted to be hydrated into a given tool's arguments (default-deny). */
  readonly allowedEntitiesByTool?: Readonly<Record<string, readonly EntityType[]>>;
}

export interface McpProvenanceDecision {
  readonly allowed: boolean;
  readonly toolName: string;
  readonly blockedTokens: readonly string[];
  readonly reason?: string;
}

export interface ExfilAlert {
  readonly kind: 'EXFIL_BLOCKED';
  readonly context: 'markdown_image' | 'markdown_link' | 'markdown_ref_def' | 'html_attr';
  readonly tokenId: string;
  readonly rawUrlSnippet: string;
}

export interface DetokenizeResult {
  readonly output: string;
  readonly hydratedCount: number;
  readonly blockedExfils: readonly ExfilAlert[];
}

/* ============================================================================
 * 6. ZERO-COST AEAD VAULT, ED25519 HASH-CHAINED AUDIT LEDGER & SARIF 2.1.0
 * ========================================================================== */

export interface VaultEntryMeta {
  readonly tokenId: string; // e.g., "[AADHAAR_1]"
  readonly entityType: EntityType;
  readonly boundary: GuardBoundary;
  readonly mode: RedactionMode;
  readonly blindedFingerprint: string; // keyed HMAC-SHA-256 hex prefix (no raw PII)
  readonly createdAtMs: number;
}

export interface AuditEventPayload {
  readonly seq: number;
  readonly timestampIso: string;
  readonly sessionId: string;
  readonly boundary: GuardBoundary;
  readonly policyId: string;
  readonly ruleId: string;
  readonly entityType: EntityType | 'SECURITY_EVENT';
  readonly actionMode: RedactionMode | 'STRIPPED' | 'EXFIL_BLOCKED' | 'TOOL_PROVENANCE_DENIED';
  readonly detectorTier: DetectorTier;
  readonly encodingDepth: number;
  /** Keyed HMAC-SHA-256 blinded digest — NEVER raw PII. */
  readonly blindedFingerprint: string;
}

export interface SignedAuditEntry {
  readonly payload: AuditEventPayload;
  readonly prevHashHex: string; // 64-zero hex genesis hash for seq 0
  readonly entryHashHex: string; // SHA-256(prevHashHex || CanonicalJSON(payload))
  readonly signatureBase64Url: string; // Ed25519 signature over entryHashHex bytes
}

export interface AuditProofBundle {
  readonly version: 'automataguard-audit-v1';
  readonly algorithm: 'Ed25519';
  readonly publicKeyJwk: JsonWebKey;
  readonly entries: readonly SignedAuditEntry[];
}

export interface AuditVerificationResult {
  readonly valid: boolean;
  readonly verifiedCount: number;
  readonly firstTamperedSeq: number | null;
  readonly reason?: string;
}

export const SARIF_2_1_0_SCHEMA_URI =
  'https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json' as const;

export interface SarifLog {
  readonly $schema: typeof SARIF_2_1_0_SCHEMA_URI;
  readonly version: '2.1.0';
  readonly runs: readonly {
    readonly tool: {
      readonly driver: {
        readonly name: string;
        readonly version: string;
        readonly informationUri: string;
        readonly rules: readonly {
          readonly id: string;
          readonly shortDescription: { readonly text: string };
          readonly defaultConfiguration: { readonly level: 'error' | 'warning' | 'note' };
        }[];
      };
    };
    readonly results: readonly {
      readonly ruleId: string;
      readonly ruleIndex: number;
      readonly level: 'error' | 'warning' | 'note';
      readonly message: { readonly text: string };
      readonly locations: readonly {
        readonly physicalLocation: {
          readonly artifactLocation: { readonly uri: string };
          readonly region: {
            readonly startLine: number;
            readonly startColumn: number;
            readonly charOffset: number;
            readonly charLength: number;
          };
        };
      }[];
      readonly partialFingerprints: { readonly primaryBlindedHash: string };
    }[];
  }[];
}

/* ============================================================================
 * CONVENIENCE ALIASES & COMPATIBILITY
 * ========================================================================== */

export type ASTNode = RegexAstNode;

export interface ShadowMap {
  readonly shadowText: string;
  readonly shadowToOrig: readonly number[] | Int32Array;
}

export interface RuleDefinition {
  readonly id: string;
  readonly name: string;
  readonly pattern: string;
  readonly confidence: 'high' | 'medium' | 'low';
  readonly category: string;
  readonly validator?: (val: string) => boolean | ChecksumValidationResult;
}

export type Rule = RuleDefinition;

