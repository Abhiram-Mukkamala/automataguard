# AutomataGuard v2 — Atomic Algorithm System Design

This document details the exact mathematical formulas, algorithms, and logic rules implemented in the six core subsystems of the `@automataguard/core` library.

## 1. Formal Automata Engine (`packages/core/src/regex/`)

- **Recursive-Descent AST Parser:** 
  - Complexity: $O(N)$.
  - Constraints: Hard-capped to AST depth `64`. Rejects backreferences (`\1`) and nested lookarounds.
- **Minterm Partitioning:**
  - Code points are mapped into disjoint sets. Binary search classification is $O(\log k)$ over $k$ boundaries.
- **PikeVM & Lazy-DFA Construction:**
  - PikeVM guarantees $O(MN)$ matching.
  - Subset construction limits Lazy-DFA to `8,192` states. Upon cache saturation, engine drops to PikeVM.
- **Spencer VM:**
  - Backtracking simulator limited to `100,000` execution steps. Lookarounds and intersections are expressly omitted to focus strictly on IDA/EDA polynomial tracking.
- **Hopcroft Equivalence:**
  - Limits product-DFA state space to `4,096` states and BFS traversals to `50,000`. Exceeding caps safely returns `UNVERIFIABLE`.

## 2. Adversarial Canonicalizer (`packages/core/src/canonical/`)

- **Shadow Transform:**
  - Operates up to 5 iterative passes to strip invisible Unicode tags (`U+E0000–U+E007F`), non-essential Variation Selectors, and BiDi overrides.
  - Maintains `shadowToOrig` arrays to restore valid byte indices.
- **Recursive Decoder:**
  - Evaluates Hex, URL-encoded, Base64, and Unicode escapes.
  - Bounded by max depth `3`, expansion ratio `4x`, and output buffer limit `16,384` bytes.

## 3. Streaming State & Pushdown Lexer (`packages/core/src/stream/`)

- **Zero-Idle Stream Redactor:**
  - Flushes at DFA state $q === q_0$ keeping exactly `0` chars held in the idle buffer.
  - Mid-token split inputs retain active strings up to a `4,096`-char cap.
  - A `96`-character sliding ring buffer holds left context for lookbehinds.
- **JSON Lexer:**
  - Operates a pushdown automaton to safely frame JSON string literals. Splits `\uXXXX` across chunk boundaries seamlessly.

## 4. Mathematical Validators (`packages/core/src/detectors/`)

- **Checksums:** Verhoeff ($D_5$), weighted Mod-36 (GSTIN), Luhn (Mod-10) for PAN and CC logic, and ISO 7064 Mod-97 (IBAN).
- **BPE Scorer:** Lexical subword token entropy limits. Evaluates token efficiency to catch weak secrets (e.g. `mcjrx4`).
- **Allowlist:** Deterministic regex-structural whitelist suppressing match generation for UUIDs, SHA hashes, etc.

## 5. AEAD Vault & Cryptographic Ledger (`packages/core/src/vault/`, `packages/core/src/sarif/`)

```mermaid
flowchart LR
    A["Raw Finding"] --> B["AEAD Vault<br/>(AES-256-GCM)"]
    B --> C["Ed25519 Sign"]
    C --> D["SHA-256 Hash<br/>Chain"]
    D --> E["SARIF 2.1.0<br/>Ledger Export"]
```

- **AEAD Vault:** Ephemeral `AES-256-GCM` using Web Crypto. Bound per session/boundary.
- **Audit Ledger:** Every redaction transaction is logged via `Ed25519` signatures and chained together via `SHA-256`.
- **Exfiltration Guard:** Prevents any Markdown hydration (`![]()`) of Vault placeholders in the stream output.

## 6. Edge Proxy Architecture (`packages/worker/src/index.ts`)

- **Constraints:** Enforces a `256 KB` total HTTP request body limit.
- **SSRF Allowlist:** Rejects untrusted upstreams. Supports exactly 5 endpoints: `mock-sse`, `openai`, `anthropic`, `gemini`, `openrouter`. Follows `redirect: "manual"` only.
