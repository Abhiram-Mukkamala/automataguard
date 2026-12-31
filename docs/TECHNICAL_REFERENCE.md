# AutomataGuard v2 — Technical Reference

This document maps the exact exported structures of `packages/core/src/` as verified by the TypeScript typechecker and test suite.

## 1. Formal Automata Engine (`packages/core/src/regex/`)

- **`parser.ts` (`parseRegex`)**: Recursive-descent AST parser.
  - **Complexity:** $O(N)$.
  - **Constraints:** Default max AST depth 64 (`maxAstDepth`); explicitly rejects backreferences (`\1`) and nested lookarounds.
  - **Tests:** `tests/core/parser.test.ts`.

- **`minterms.ts` (`computeMinterms`)**: Computes disjoint Unicode code point equivalence classes.
  - **Complexity:** $O(\log k)$ classification per code point using binary search over $k$ boundaries.
  - **Tests:** `tests/core/minterms.test.ts`.

- **`nfa.ts` (`compileNFA`, `PikeVM`)**: Thompson NFA compiler and Pike VM execution.
  - **Complexity:** Construction $O(M)$. Execution $O(MN)$ where $M$ is AST node count, $N$ is string length.
  - **Tests:** `tests/core/nfa.test.ts`.

- **`lazy-dfa.ts` (`LazyDFA`)**: Subset construction DFA, materialized lazily.
  - **Complexity:** $O(N)$ linear time execution.
  - **Constraints:** Capped at 8,192 states (`MAX_DFA_STATES`), gracefully falls back to `PikeVM` upon saturation.
  - **Tests:** `tests/core/lazy-dfa.test.ts`.

- **`spencer-vm.ts` (`SpencerVM`)**: Educational backtracking VM that counts execution steps.
  - **Constraints:** Aborts at 100,000 steps (`SPENCER_STEP_CAP`). Does not support lookarounds or intersection.
  - **Tests:** `tests/core/redos-and-proofs.test.ts`.

- **`redos.ts` (`analyzeReDoS`)**: Product-NFA cycle detector for EDA and PDA ambiguity.
  - **Constraints:** Synthesizes a pump witness using BFS up to depth 500 (`MAX_BFS_DEPTH`).
  - **Tests:** `tests/core/redos-and-proofs.test.ts`.

- **`repair.ts` (`repairRegex`)**: Analyzes ReDoS-vulnerable AST and applies heuristic transformations (e.g. QOD, NQ).
  - **Tests:** `tests/core/redos-and-proofs.test.ts`.

- **`hopcroft.ts` (`proveEquivalence`)**: Hopcroft's algorithm for DFA minimization and symmetric-difference language comparison.
  - **Constraints:** Determinization capped at 4,096 states (`MAX_DFA_STATES`); product-DFA BFS capped at 50,000 states (`MAX_PRODUCT_BFS_STATES`). Cap exhaustion yields `equivalent: false` with an `UNVERIFIABLE` reason.
  - **Tests:** `tests/core/redos-and-proofs.test.ts`.

## 2. Canonicalizer and Decoders (`packages/core/src/canonical/`)

- **`shadow.ts` (`ShadowCanonicalizer`)**: Applies unicode skeleton normalization, ContextJ compliance, and Variation Selector stripping while tracking `shadowToOrig`.
  - **Constraints:** Max 5 passes (`MAX_PASSES`).
  - **Tests:** `tests/core/shadow-and-detectors.test.ts`.

- **`decoder.ts` (`RecursiveDecoder`)**: Unpacks hex, url-encoded, base64, and unicode escapes.
  - **Constraints:** Depth limit 3 (`MAX_DEPTH`), Expansion Ratio limit 4 (`MAX_EXPANSION_RATIO`), 16,384 bytes limit (`MAX_DECODED_BYTES`).
  - **Tests:** `tests/core/shadow-and-detectors.test.ts`.

## 3. Streaming and Parsers (`packages/core/src/stream/`)

- **`redactor.ts` (`StreamRedactor`)**: Maintains DFA prefix tracking for safe zero-idle holdback without blind trailing buffers.
  - **Tests:** `tests/core/stream-redactor.test.ts`.

- **`json-lexer.ts` (`StreamingJsonLexer`)**: Pushdown automata lexer for streaming JSON strings and structural keys.
  - **Tests:** `tests/core/stream-and-guards.test.ts`.

- **`markdown-guard.ts` (`MarkdownExfiltrationGuard`)**: Prevents token hydration if Context-Location is in Markdown URLs `[]()` or image SRCs `![]()`.
  - **Tests:** `tests/core/stream-and-guards.test.ts`.

## 4. Detectors (`packages/core/src/detectors/`)

- **`checksums.ts`**: Implements Luhn (Mod-10), Verhoeff ($D_5$), and custom alphanumeric Mod-36 (GSTIN).
- **`bpe.ts` (`BPEScorer`)**: Lexical token-efficiency scoring against an embedded vocabulary list.
- **`allowlist.ts`**: RegEx structural whitelisting for UUIDs, SRI, hex SHA256 hashes, etc.
- **Tests:** `tests/core/shadow-and-detectors.test.ts`, `tests/core/validators-bpe.test.ts`.

## 5. Audit & Vault (`packages/core/src/vault/`, `packages/core/src/sarif/`)

- **`aead.ts` (`EphemeralAeadVault`)**: WebCrypto AES-256-GCM.
- **`audit.ts` (`AuditLedger`)**: Ed25519 signature + SHA256 hash chaining sequence tracker.
- **`exporter.ts` (`SarifExporter`)**: OASIS SARIF 2.1.0 struct generator.
- **Tests:** `tests/core/vault-and-audit.test.ts`.

## 6. Gateway (`packages/worker/src/index.ts`)

- **Routes:** `/api/health`, `/api/mock-sse`, `/api/proxy`.
- **Constraints:** The proxy enforces a hardcoded 5-provider allowlist (`mock-sse`, `openai`, `anthropic`, `gemini`, `openrouter`). SSRF to arbitrary hosts returns 400 Bad Request. Max request body is 256KB.
- **Tests:** `tests/core/worker.test.ts`.
