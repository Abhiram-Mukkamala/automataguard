# AutomataGuard v2 — System Architecture

This document describes the deployment topology, formal compilation and proof pipeline, streaming state machines, resource ceilings, and test traceability. Paths and constants below are grounded in `packages/core/src/`, `packages/worker/src/index.ts`, and the checked-in tests.

**Trust-boundary note:** the browser vault and audit objects are ephemeral, but edge routes can receive raw input for redaction. The Worker also has an in-memory `globalLedger` for audit routes, so the edge plane is not strictly stateless. Raw values must never be logged or persisted.

---

## 1. Split-Plane Zero-Trust Deployment Topology

The client and edge planes are separated so local cryptographic custody can remain in browser RAM while HTTP routes provide health, deterministic streams, provider proxying, redaction, and audit export.

```mermaid
flowchart TB
    subgraph Client["Client Plane<br/>Browser SPA + Strict CSP"]
        UI["Overview + 3-Pane Workbench"]
        Core["@automataguard/core<br/>Composable Local APIs"]
        Vault["EphemeralAeadVault<br/>AES-256-GCM + AAD"]
        Guard["MarkdownExfiltrationGuard<br/>URL and HTML Context Checks"]
        Ledger["AuditLedger<br/>SHA-256 + Ed25519 Chain"]
    end
    subgraph Edge["Edge Plane<br/>Cloudflare Worker or Vercel Edge"]
        Health["GET /api/health"]
        SSE["GET /api/mock-sse<br/>chunk=1, 3, or random"]
        Proxy["POST /api/proxy?provider=..."]
        Allow["5-Provider Allowlist<br/>redirect: manual | 256 KiB Cap"]
        Worker["packages/worker/src/index.ts<br/>Routes + In-Memory globalLedger"]
    end
    subgraph Upstreams["Allowlisted Model Providers"]
        LLM["OpenAI / Anthropic / Gemini / OpenRouter"]
    end

    UI -->|"Local core execution"| Core
    UI -->|"HTTPS /api/*"| Proxy
    UI -->|"HTTPS /api/*"| SSE
    Health --> Worker
    Proxy --> Allow --> Worker
    SSE --> Worker
    Allow -->|"Hardcoded HTTPS Target"| LLM
    Worker -->|"Redacted Response or Audit Bundle"| UI
    Core -->|"Optional Local Custody"| Vault
    Core -->|"Optional Local Guard"| Guard
    Core -->|"Blinded Audit Events Only"| Ledger
```

The Worker mock stream reads the `chunk` query parameter. The Vercel `api/mock-sse.ts` adapter translates the public `chunkSize` parameter to `chunk` before calling the Worker.

---

## 2. Formal Automata Compilation & ReDoS Proof Pipeline

Native JavaScript `RegExp` is excluded from the core by [`scripts/verify-no-regexp.mjs`](../scripts/verify-no-regexp.mjs). The runtime matcher and the educational ReDoS tools have different scope and failure behavior.

```mermaid
flowchart LR
    Input["Pattern String"] --> Parse["parseRegex<br/>maxAstDepth = 64<br/>Reject Backrefs + Nested Lookarounds"]
    Parse -->|"ok: RegexAstNode"| Minterm["computeMinterms<br/>Disjoint Unicode Classes"]
    Parse -->|"parse failure"| Reject["ParseErrorDetail<br/>BACKREFERENCE_UNSUPPORTED<br/>NESTED_LOOKAROUND_UNSUPPORTED<br/>AST_DEPTH_EXCEEDED"]
    Minterm --> NFA["compileNFA<br/>Thompson Compiler"]
    NFA --> Lazy["LazyDFA<br/>MAX_DFA_STATES = 8,192"]
    Lazy -->|"cache saturated"| Pike["PikeVM<br/>Zero Backtracking<br/>O(mn) Worst Case"]
    Lazy -->|"fast path"| Match["DFA Scan<br/>One Code Point per Step"]
    Parse --> Spencer["SpencerVM<br/>SPENCER_STEP_CAP = 100,000<br/>Educational Step Counter"]
    Parse --> Analyzer["analyzeReDoS<br/>Product-NFA Ambiguity<br/>Product Graph Cap = 20,000"]
    Analyzer --> Repair["RegexScalpel<br/>NQ / QOD / QOA Repairs"]
    Repair --> Prove["proveEquivalence<br/>Hopcroft + Symmetric Difference<br/>4,096 DFA / 50,000 BFS Caps"]
    Prove --> Exact["EXACT_EQUIVALENT<br/>equivalent = true"]
    Prove --> Counter["Counterexample<br/>STRICT_SUBSET / STRICT_SUPERSET<br/>INCOMPARABLE"]
    Prove --> Unknown["UNVERIFIABLE<br/>equivalent = false<br/>Cap Exhausted Before Proof"]
```

The Spencer VM is an educational contrast, not the production matcher. It deliberately returns `false` for `lookaround` and `intersect` nodes. The runtime NFA/PikeVM path has separate assertion handling.

---

## 3. 1-Byte SSE Streaming & Markdown Exfiltration Defense Sequence

The core APIs are composable rather than hidden side-effect pipelines. This sequence shows an explicit caller wiring canonicalization, redaction, JSON framing, local vaulting, and exfiltration checks.

```mermaid
sequenceDiagram
    autonumber
    participant Caller as Browser / API Caller
    participant SSE as Mock SSE Endpoint
    participant Canon as ShadowCanonicalizer + RecursiveDecoder
    participant Redactor as StreamRedactor
    participant Lexer as PushdownJSONLexer
    participant Vault as EphemeralAeadVault
    participant Guard as MarkdownExfiltrationGuard
    participant UI as User / UI Surface

    Caller->>SSE: GET /api/mock-sse?chunk=1
    SSE-->>Caller: deterministic 1-byte chunks
    Caller->>Canon: optional canonicalizeShadow / decodeRecursive
    Canon-->>Caller: ShadowMap + offset projection / decoded layers
    Caller->>Redactor: push(one code point)
    Redactor->>Redactor: advance combined Lazy-DFA
    alt idle ground state
        Redactor-->>Caller: emit safe text, heldChars = 0
    else active candidate
        Redactor-->>Caller: retain candidate, cap = 4,096 chars
    end
    Caller->>Redactor: flush()
    Redactor-->>Caller: final emitted text, heldChars = 0
    Caller->>Lexer: process(JSON fragment)
    Lexer-->>Caller: emittedText + insideString
    Caller->>Vault: vault(token, raw) [local only]
    Vault-->>Caller: VaultEntryMeta + blinded fingerprint
    Caller->>Guard: detokenizeSafely(text, local token-to-raw map)
    alt token in Markdown URL or HTML attribute
        Guard-->>Caller: BLOCKED_EXFILTRATION marker + blockedExfiltrations
    else safe prose context
        Guard-->>Caller: hydratedText
    end
    Guard-->>UI: safe output or EXFIL_BLOCKED
```

---

## 4. Zero-Idle Holdback & Pushdown JSON Lexer State Machines

Diagram 4 contains two independent state-machine components in one `stateDiagram-v2` block. The redactor states describe candidate buffering; the lexer states describe the actual `ROOT`, `IN_STRING`, `IN_ESCAPE`, and `IN_UNICODE_HEX` implementation. `Json_ROOT` is the lexer's independent entry state.

```mermaid
stateDiagram-v2
    [*] --> Redactor_q0
    state "Zero-Idle q0<br/>heldChars = 0" as Redactor_q0
    state "Active Candidate<br/>q != q0, cap = 4,096 chars" as Redactor_active
    state "Validate Candidate<br/>checksum + allowlist" as Redactor_validate
    state "Overflow<br/>refused = true" as Redactor_overflow
    Redactor_q0 --> Redactor_q0: non-prefix / delimiter<br/>emit immediately
    Redactor_q0 --> Redactor_active: active rule prefix<br/>buffer candidate
    Redactor_active --> Redactor_active: prefix continues<br/>active cap = 4,096 chars
    Redactor_active --> Redactor_validate: accepted candidate + boundary
    Redactor_active --> Redactor_q0: dead transition<br/>flush or replay candidate
    Redactor_validate --> Redactor_q0: redact or emit original<br/>reset q0
    Redactor_active --> Redactor_overflow: active cap exceeded
    Redactor_overflow --> Redactor_q0: emit overflow marker<br/>reset
    state "Lexer ROOT<br/>independent entry" as Json_ROOT
    state "Lexer IN_STRING<br/>inside JSON string" as Json_IN_STRING
    state "Lexer IN_ESCAPE<br/>buffer escape" as Json_IN_ESCAPE
    state "Lexer IN_UNICODE_HEX<br/>four hex digits" as Json_IN_UNICODE_HEX
    Json_ROOT --> Json_IN_STRING: unescaped double quote
    Json_IN_STRING --> Json_IN_ESCAPE: backslash<br/>buffer escape
    Json_IN_STRING --> Json_ROOT: closing double quote
    Json_IN_ESCAPE --> Json_IN_UNICODE_HEX: u or U<br/>continue buffering
    Json_IN_ESCAPE --> Json_IN_STRING: other escape<br/>emit buffered escape
    Json_IN_UNICODE_HEX --> Json_IN_UNICODE_HEX: hex digits<br/>wait for four hex digits
    Json_IN_UNICODE_HEX --> Json_IN_STRING: escapeBuffer length = 6<br/>emit Unicode escape
```

---

## 5. Source-Verified Resource Ceilings & Failure Modes

| Subsystem | Source | Verified Constant / Limit | Failure-Mode Behavior |
| :--- | :--- | :--- | :--- |
| Regex parser | `packages/core/src/regex/parser.ts` | `maxAstDepth = 64`; rejects `\1`–`\9`, `\k<name>`, and nested lookarounds | `ParseResult.ok = false` with `AST_DEPTH_EXCEEDED`, `BACKREFERENCE_UNSUPPORTED`, or `NESTED_LOOKAROUND_UNSUPPORTED` |
| Runtime Lazy-DFA | `packages/core/src/regex/lazy-dfa.ts` | `MAX_DFA_STATES = 8,192`; `DEAD_STATE_ID = -1` | Cache saturation triggers the compiler's zero-backtracking PikeVM fallback; fallback worst case is `O(mn)` |
| Spencer simulator | `packages/core/src/regex/spencer-vm.ts` | Default `stepLimit = 100_000` (`SPENCER_STEP_CAP = 100,000` in this specification) | Sets `timedOut = true` and suppresses a match; lookaround/intersection are unsupported |
| Hopcroft prover | `packages/core/src/regex/hopcroft.ts` | `MAX_DFA_STATES = 4,096`; `MAX_PRODUCT_BFS_STATES = 50,000` | Returns `equivalent: false`, `relation: "UNVERIFIABLE"` instead of claiming equivalence |
| Recursive decoder | `packages/core/src/canonical/decoder.ts` | Depth `3`, expansion ratio `4x`, maximum decoded size `16,384` bytes | Stops adding decoded layers and returns the layers accepted so far |
| Stream holdback | `packages/core/src/stream/redactor.ts` | `0` chars idle; active candidate cap `4,096`; left context `96` | Overflow emits `[REDACTION_OVERFLOW]`, clears the candidate, and sets `refused = true` |
| Edge proxy | `packages/worker/src/index.ts` | Providers `mock-sse`, `openai`, `anthropic`, `gemini`, `openrouter`; `redirect: "manual"`; `256 * 1024` body bytes | Unknown provider returns HTTP 400; oversized body returns HTTP 413; upstream redirect is blocked |

Additional implementation bounds are documented in [`docs/SYSTEM_DESIGN.md`](./SYSTEM_DESIGN.md), including the NFA repeat/intersection caps and the ReDoS product-graph cap.

---

## 6. Module-to-Test Traceability

| Source Module | Exported API / Responsibility | Verifying Tests |
| :--- | :--- | :--- |
| [`parser.ts`](../packages/core/src/regex/parser.ts) | `parseRegex`; AST construction and static diagnostics | [`parser.test.ts`](../tests/core/parser.test.ts), [`automata.test.ts`](../tests/core/automata.test.ts) |
| [`minterms.ts`](../packages/core/src/regex/minterms.ts) | `MintermBuilder`, `computeMinterms`; Unicode equivalence classes | [`minterms.test.ts`](../tests/core/minterms.test.ts), [`automata.test.ts`](../tests/core/automata.test.ts) |
| [`nfa.ts`](../packages/core/src/regex/nfa.ts) | `ThompsonCompiler`, `PikeVM`, `compileNFA`, `combineNFAs` | [`nfa.test.ts`](../tests/core/nfa.test.ts), [`automata.test.ts`](../tests/core/automata.test.ts) |
| [`lazy-dfa.ts`](../packages/core/src/regex/lazy-dfa.ts) | `LazyDFA`, `DEAD_STATE_ID`; idle state and bounded subset construction | [`lazy-dfa.test.ts`](../tests/core/lazy-dfa.test.ts), [`zero-idle-boundary.test.ts`](../tests/core/zero-idle-boundary.test.ts) |
| [`spencer-vm.ts`](../packages/core/src/regex/spencer-vm.ts) | `SpencerVM`; educational step-counted backtracking | [`redos-and-proofs.test.ts`](../tests/core/redos-and-proofs.test.ts) |
| [`redos.ts`](../packages/core/src/regex/redos.ts) | `ReDoSAnalyzer`, `analyzeReDoS`; ambiguity and pump witnesses | [`redos-and-proofs.test.ts`](../tests/core/redos-and-proofs.test.ts), [`formal-proof-witnesses.test.ts`](../tests/witnesses/formal-proof-witnesses.test.ts) |
| [`repair.ts`](../packages/core/src/regex/repair.ts) | `RegexScalpel`, `repairRegex`; AST rewrites and re-proof | [`redos-and-proofs.test.ts`](../tests/core/redos-and-proofs.test.ts), [`formal-proof-witnesses.test.ts`](../tests/witnesses/formal-proof-witnesses.test.ts) |
| [`hopcroft.ts`](../packages/core/src/regex/hopcroft.ts) | `HopcroftEquivalenceProver`, `proveEquivalence`; symmetric-difference proof | [`redos-and-proofs.test.ts`](../tests/core/redos-and-proofs.test.ts), [`formal-proof-witnesses.test.ts`](../tests/witnesses/formal-proof-witnesses.test.ts) |
| [`shadow.ts`](../packages/core/src/canonical/shadow.ts), [`decoder.ts`](../packages/core/src/canonical/decoder.ts) | `ShadowCanonicalizer`, `canonicalizeShadow`, `RecursiveDecoder`, `decodeRecursive` | [`shadow-and-detectors.test.ts`](../tests/core/shadow-and-detectors.test.ts) |
| [`checksums.ts`](../packages/core/src/detectors/checksums.ts), [`bpe.ts`](../packages/core/src/detectors/bpe.ts), [`allowlist.ts`](../packages/core/src/detectors/allowlist.ts) | Mathematical validators, token-efficiency scoring, and structural suppression | [`validators-bpe.test.ts`](../tests/core/validators-bpe.test.ts), [`shadow-and-detectors.test.ts`](../tests/core/shadow-and-detectors.test.ts) |
| [`redactor.ts`](../packages/core/src/stream/redactor.ts), [`json-lexer.ts`](../packages/core/src/stream/json-lexer.ts), [`markdown-guard.ts`](../packages/core/src/stream/markdown-guard.ts) | Streaming redaction, JSON escape framing, and exfiltration blocking | [`stream-redactor.test.ts`](../tests/core/stream-redactor.test.ts), [`stream-and-guards.test.ts`](../tests/core/stream-and-guards.test.ts), [`zero-idle-boundary.test.ts`](../tests/core/zero-idle-boundary.test.ts) |
| [`aead.ts`](../packages/core/src/vault/aead.ts), [`audit.ts`](../packages/core/src/vault/audit.ts), [`exporter.ts`](../packages/core/src/sarif/exporter.ts) | Ephemeral AEAD custody, signed audit chain, and SARIF export | [`vault-and-audit.test.ts`](../tests/core/vault-and-audit.test.ts) |
| [`packages/worker/src/index.ts`](../packages/worker/src/index.ts) | Health, mock SSE, provider proxy, redaction, detokenization, and audit routes | [`worker.test.ts`](../tests/core/worker.test.ts) |
| Shared adversarial vectors | Deterministic fixture-driven split and validator checks | [`eval-40.json`](../tests/fixtures/eval-40.json), [`discriminating-witnesses.test.ts`](../tests/witnesses/discriminating-witnesses.test.ts) |

---

## 7. Why Not X? Architectural Tradeoffs

### Why not RE2 or Rust `regex` through WASM?

A black-box regex library does not expose the AST rewrites, live minterm/DFA state needed for this implementation's idle-state instrumentation, product-NFA ambiguity witnesses, or Hopcroft proof pipeline. Adding WASM also introduces a binary artifact and startup/integration boundary into a project whose core is intentionally zero-dependency TypeScript.

### Why not NIST Format-Preserving Encryption (FPE)?

FPE preserves a formatted representation; it does not by itself provide authenticated encryption, context-bound additional authenticated data, or the audit signature required here. AutomataGuard uses AES-256-GCM for authenticated encryption and a separate keyed HMAC-SHA-256 fingerprint for blinded duplicate detection. Check-digit validation remains a separate mathematical concern.

### Why defer browser ONNX NER?

A neural NER tier would add a model runtime, model artifacts, and a separate latency/footprint budget to the zero-dependency core. The implemented tier is deterministic and inspectable for structured identifiers and secrets; arbitrary unstructured free-text NER remains a deferred scope decision, not an implemented v2 feature.
