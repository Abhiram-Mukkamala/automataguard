# AutomataGuard v2 — Project Requirements and Truth Status

**Event:** KUG Pune Secret Santa Hackathon
**Category:** Open Innovation — Developer Security, Formal Automata, and AI Streaming DLP
**Document status:** source-grounded v2.0 cut-line

## 1. Status contract

This PRD uses explicit labels so a feature is not mistaken for a completed runtime capability:

- **Implemented & verified:** present in source and exercised by the repository’s Vitest suite or a documented executable check.
- **Implemented; scoped:** present, but with the stated input, integration, or parity limitation.
- **Deferred / non-goal:** intentionally not built in v2.0; a type name or fixture expectation is not evidence of implementation.
- **External research / unverified:** motivating background only; it is not a repository benchmark or a claim about a competitor’s current product.

The executable command reference is in [`USAGE.md`](./USAGE.md), and the per-file API contract is in [`TECHNICAL_REFERENCE.md`](./TECHNICAL_REFERENCE.md).

## 2. Problem statement

Untrusted patterns and streams cross the same two boundaries:

1. **Regex execution on a single-threaded runtime.** Backtracking engines can exhibit catastrophic behavior on adversarial patterns, while native regex use conflicts with this project’s zero-native-`RegExp` core invariant.
2. **Incremental sensitive-data handling.** A detector that only sees one chunk can miss a value split across stream boundaries. A fixed tail buffer can delay safe prose, and token restoration can create JSON or Markdown exfiltration paths.

AutomataGuard v2 explores a custom automaton engine, mathematical validators, incremental candidate buffering, and Web Crypto evidence artifacts. The problem statement is motivation; the implementation status is defined below.

## 3. Implemented & verified in v2.0

| Capability | Verified implementation | Executable evidence |
| --- | --- | --- |
| Regex AST and static rejection | [`parser.ts`](../packages/core/src/regex/parser.ts) parses the supported AST and returns `BACKREFERENCE_UNSUPPORTED`, `NESTED_LOOKAROUND_UNSUPPORTED`, `AST_DEPTH_EXCEEDED`, or `SYNTAX_ERROR` | [`automata.test.ts`](../tests/core/automata.test.ts), [`parser.test.ts`](../tests/core/parser.test.ts) |
| Unicode minterms, Thompson NFA, PikeVM, bounded Lazy-DFA | [`minterms.ts`](../packages/core/src/regex/minterms.ts), [`nfa.ts`](../packages/core/src/regex/nfa.ts), [`lazy-dfa.ts`](../packages/core/src/regex/lazy-dfa.ts), [`compiler.ts`](../packages/core/src/regex/compiler.ts) | [`minterms.test.ts`](../tests/core/minterms.test.ts), [`nfa.test.ts`](../tests/core/nfa.test.ts), [`lazy-dfa.test.ts`](../tests/core/lazy-dfa.test.ts), [`automata.test.ts`](../tests/core/automata.test.ts) |
| ReDoS demonstration, repair, and equivalence proofs | [`spencer-vm.ts`](../packages/core/src/regex/spencer-vm.ts), [`redos.ts`](../packages/core/src/regex/redos.ts), [`repair.ts`](../packages/core/src/regex/repair.ts), [`hopcroft.ts`](../packages/core/src/regex/hopcroft.ts) | [`redos-and-proofs.test.ts`](../tests/core/redos-and-proofs.test.ts), [`formal-proof-witnesses.test.ts`](../tests/witnesses/formal-proof-witnesses.test.ts) |
| Mathematical validators and suppression heuristics | Verhoeff, Mod-36 GSTIN, Luhn, Mod-97 IBAN, SSN/PAN structure, UUID/SHA/SRI/semver/example-key allowlist, and the heuristic morpheme/entropy scorer in [`checksums.ts`](../packages/core/src/detectors/checksums.ts), [`allowlist.ts`](../packages/core/src/detectors/allowlist.ts), and [`bpe.ts`](../packages/core/src/detectors/bpe.ts) | [`validators-bpe.test.ts`](../tests/core/validators-bpe.test.ts), [`shadow-and-detectors.test.ts`](../tests/core/shadow-and-detectors.test.ts), [`discriminating-witnesses.test.ts`](../tests/witnesses/discriminating-witnesses.test.ts) |
| Incremental redaction and protocol guards | [`redactor.ts`](../packages/core/src/stream/redactor.ts), [`json-lexer.ts`](../packages/core/src/stream/json-lexer.ts), and [`markdown-guard.ts`](../packages/core/src/stream/markdown-guard.ts) | [`stream-redactor.test.ts`](../tests/core/stream-redactor.test.ts), [`stream-and-guards.test.ts`](../tests/core/stream-and-guards.test.ts), [`zero-idle-boundary.test.ts`](../tests/core/zero-idle-boundary.test.ts) |
| Shadow projection and bounded decoding | [`shadow.ts`](../packages/core/src/canonical/shadow.ts) and [`decoder.ts`](../packages/core/src/canonical/decoder.ts), with the scope limits documented in the technical reference | [`shadow-and-detectors.test.ts`](../tests/core/shadow-and-detectors.test.ts) |
| Ephemeral AEAD, signed audit chain, and SARIF | [`aead.ts`](../packages/core/src/vault/aead.ts), [`audit.ts`](../packages/core/src/vault/audit.ts), and [`exporter.ts`](../packages/core/src/sarif/exporter.ts) | [`vault-and-audit.test.ts`](../tests/core/vault-and-audit.test.ts) |
| Worker routes and provider allowlist | [`packages/worker/src/index.ts`](../packages/worker/src/index.ts) implements health, mock SSE, hardcoded-provider proxying, redaction/detokenization/MCP helpers, and audit/SARIF routes; body cap is 256 KiB | [`worker.test.ts`](../tests/core/worker.test.ts) |
| Root verification and benchmark tooling | [`verify-no-regexp.mjs`](../scripts/verify-no-regexp.mjs) and [`bench.ts`](../scripts/bench.ts) | Commands in [`USAGE.md`](./USAGE.md#6-atomic-evaluator-verification-playbook) |

The current root baseline is **169 tests across 15 test files**. The recorded local benchmark reports **40/40** batch-versus-one-code-point output equality for [`eval-40.json`](../tests/fixtures/eval-40.json) and **0 characters held** for its safe-prose case. These are measured local results, not a universal detection guarantee or an edge-performance benchmark.

## 4. Implemented; scoped

### 4.1 Core engine

The public compiler uses a Lazy-DFA with an `8192`-state cap and a PikeVM fallback in `StepperAutomaton.test()`. Direct `LazyDFA.test()` does not perform that fallback, and there is no LRU eviction. `matchAll()` uses PikeVM search and has quadratic worst-case behavior; it is not a leftmost-longest JavaScript-regex compatibility layer. `caseInsensitive` is declared in `CompileOptions` but is not implemented.

The Spencer VM is intentionally an educational, step-counted backtracking simulator. It does not model lookaround or intersection nodes. ReDoS analysis and Hopcroft proofs have explicit caps and known assertion/anchor scope limitations; see [`TECHNICAL_REFERENCE.md`](./TECHNICAL_REFERENCE.md#2-regex-modules).

### 4.2 Detectors and fixtures

[`BUILTIN_RULES`](../packages/core/src/detectors/ruleset.ts) contains **16** rules. It does not contain dedicated `IN_MOBILE`, `US_SSN`, `GENERIC_SECRET`, or `AADHAAR_VID` rules. The BPE module is a heuristic morpheme/entropy scorer, not a trained 4096-entry BPE model, and there is no IIN issuer validation.

[`eval-40.json`](../tests/fixtures/eval-40.json) contains 40 cases. The TypeScript suite uses its M1 entries for chunk-invariance checks; its rich M2/M3 expectation fields are not all asserted. The formal-proof fixture is separately and directly asserted.

### 4.3 Streaming and evidence

The redactor has a `4096`-character active-candidate cap and a `96`-character context window. It does not integrate the canonicalizer, recursive decoder, or BPE scorer into its detection path, and its `shadowAlerts` field is currently empty. The JSON lexer is a framing helper, not a complete JSON parser or MCP provenance enforcer. The Markdown guard is not a full CommonMark parser.

The AEAD vault and audit ledger use Web Crypto primitives. The Worker’s ledger is module-global, `/v1/redact` currently stores the placeholder token as `blindedFingerprint`, and the redaction response includes `originalValue`. Callers must treat those responses and the ledger as sensitive implementation artifacts, not a completed multi-tenant privacy boundary.

### 4.4 Kotlin/JVM SDK

[`AutomataGuard.kt`](../sdk/kotlin/src/main/kotlin/dev/automataguard/AutomataGuard.kt) provides local validators, ContextJ sanitization, a limited prefix-buffering `redactStream`, and an HTTP/SSE helper. It does not implement the TypeScript DFA/BPE engine or secret/API-key detection. [`ConformanceTest.kt`](../sdk/kotlin/src/test/kotlin/dev/automataguard/ConformanceTest.kt) is present, but Kotlin compilation/execution was not verified in the documentation audit environment because `kotlinc` was unavailable. The optional Ktor example is likewise not a root CI-verified artifact.

## 5. Security and privacy controls: actual status

| Control | Status and boundary |
| --- | --- |
| No native `RegExp` in core | **Implemented & verified** by `npm run verify:no-regexp` across `packages/core/src`; it does not cover Kotlin, Worker, UI, or scripts |
| Hardcoded provider allowlist | **Implemented & verified** in the Worker; provider IDs are `openai`, `anthropic`, `gemini`, `openrouter`, plus local `mock-sse`; upstream fetches use `redirect: 'manual'` |
| Request body cap | **Implemented & verified** at `256 * 1024` bytes with `413` on overflow |
| SPA security headers | **Implemented in static assets** by [`src/ui/public/_headers`](../src/ui/public/_headers), including `img-src 'self' data:`, `nosniff`, and `DENY`; the Worker source does not set these headers itself |
| AES-GCM and Ed25519 primitives | **Implemented & verified** in the core vault/ledger tests; this is not a claim of persistent, authenticated, multi-tenant audit storage |
| Raw PII handling | **Scoped:** the Worker redaction response includes `originalValue`, and its ledger currently uses the placeholder token as `blindedFingerprint`. Do not describe every Worker audit field as an HMAC blinded fingerprint |

The Worker has no authentication/authorization layer and uses `Access-Control-Allow-Origin: *`. Production multi-tenant isolation, persistent audit retention, and authenticated proof-bundle access are post-hackathon hardening work.

## 6. Explicit non-goals / post-hackathon scope

The following are **not implemented** in v2.0 and must not be presented as shipped capabilities:

- **Tier 1 contextual fusion:** no honorific/lexicon/coreference runtime module; only the `tier1-context` type literal exists.
- **Tier 2 ONNX/Rampart/WebGPU:** intentionally deferred. No ONNX model, browser worker, or WebGPU canary is implemented; only the `tier2-onnx` type literal exists.
- **MCP default-deny token provenance:** `McpToolPolicy` and `McpProvenanceDecision` are type declarations, not an enforced runtime policy.
- **Complete Unicode contract:** full UTS #39 skeleton projection, BiDi stripping, `ShadowView`, and `ShadowAlert` production are not implemented. The current canonicalizer is a scoped shadow transform.
- **Configurable decode budget:** `DecodeBudget` is a contract declaration; the decoder has hardcoded depth/size constants and no Base64URL decoder.
- **HTTP 422 fail-closed framing:** the Worker does not implement the claimed 422 path. Its actual error statuses include `400`, `405`, `413`, `502`, and `404`.
- **Full fixture expectation enforcement:** the M2/M3 fields in `eval-40.json` are not a complete executable conformance suite.
- **Full Kotlin parity:** the SDK is a limited validator/streaming demonstration, not a complete port of the TypeScript engine.
- **Production tenancy and persistence:** authentication, session-isolated ledgers, durable audit storage, and authenticated proof-bundle access remain outside v2.0.

## 7. Success metrics and demo acceptance

Use only metrics that have a reproducible command:

- `npm test`: **169/169 tests passing across 15 files** in the recorded baseline.
- `npm run bench`: **40/40** fixture outputs identical between batch and one-code-point streaming; **0 chars** held in the measured safe-prose case.
- Recorded local benchmark values are preserved in [`README.md`](../README.md); they are not Cloudflare edge latency measurements.
- [`formal-proof-vectors.json`](../tests/fixtures/formal-proof-vectors.json) supplies 12 directly asserted ReDoS/repair/equivalence vectors.
- The live demo URL is `https://automataguard.wind-board.workers.dev`; live header and endpoint checks are commands in [`USAGE.md`](./USAGE.md#65-verify-live-csp-and-security-headers), not substitutes for the source-level tests.

## 8. External research boundary

Competitor names, market sizing, TTFT numbers, model sizes, and recall figures in earlier drafts were motivational research claims, not measurements performed by this repository. They are intentionally not used as acceptance evidence here. A reviewer should require a dated primary source before treating any such external claim as fact.
