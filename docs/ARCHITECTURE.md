# AutomataGuard v2 — Atomic System Design & Architecture

This document defines the exact runtime boundaries, formal invariants, data structures, complexity ceilings, and failure modes of AutomataGuard v2. Every claim maps directly to source modules under `packages/core/src/` and `packages/worker/src/` and is verified by `tests/`.

## 1. System Topology (Split-Plane, Zero-Trust Raw PII Boundary)

AutomataGuard separates **stateless sub-millisecond edge inspection** from **client-local cryptographic detokenization and formal analysis** so raw PII never persists on a server or crosses an unauthenticated network hop.

- **Client Plane (Cloudflare Static Assets + Strict CSP `_headers`):**
  - Editorial Overview (`/`) + 3-Pane Technical-Mono Workbench (`/workbench`) running live `@automataguard/core` in-browser.
  - Non-extractable Web Crypto `AES-256-GCM` ephemeral vault (AAD-bound per session/boundary), context-aware Markdown/URL exfiltration firewall (`EXFIL_BLOCKED`), and `SHA-256` + `Ed25519` tamper-evident audit ledger with OASIS SARIF 2.1.0 export.
- **Edge Plane (Cloudflare Worker — 25.30 KiB gzip):**
  - Routes: `/api/health`, `/api/mock-sse` (deterministic 1-byte / 3-byte / random split chaos streams), `/api/proxy` (hardcoded 5-provider allowlist: `mock-sse`, `openai`, `anthropic`, `gemini`, `openrouter`; `redirect: "manual"`; 256 KB body ceiling; zero arbitrary user URLs).
  - Runs the zero-dependency TypeScript core (`packages/core/src/`) with zero native `RegExp` enforced in CI (`scripts/verify-no-regexp.mjs`).

## 2. Five-Stage Atomic Core Pipeline

1. **Dual-View Adversarial Shadow Canonicalizer (`packages/core/src/canonical/`):**
   - Fixed-point Unicode Tag (`U+E0000–U+E007F`) & Variation Selector stripping (capped passes), BiDi override detection, **RFC 5892 ContextJ** preservation for Indic Virama + `U+200C`/`U+200D` (`क्‌ष`), UTS #39 confusable skeleton mapping, exact monotonic `shadowToOrig` index array, and bounded recursive decoding (`decoder.ts`: depth cap, expansion cap, byte cap; zero untrusted archive decompression).
2. **Formal Automata Engine (`packages/core/src/regex/`):**
   - Recursive-descent AST parser (`parser.ts`: statically rejects backreferences `\1`..`\9` / `\k<name>`, nested lookarounds, and excessive AST depth).
   - Disjoint Unicode minterm equivalence partitioning (`minterms.ts`: $O(\log k)$ binary classification).
   - Thompson NFA + linear $O(mn)$ PikeVM (`nfa.ts`) and bounded-state Minterm Lazy-DFA (`lazy-dfa.ts`: $O(n)$ execution with zero-backtracking PikeVM fallback).
   - ReDoS Proof Lab (`spencer-vm.ts`, `redos.ts`, `repair.ts`, `hopcroft.ts`): step-counted Spencer VM, product-NFA IDA/EDA ambiguity analyzer + BFS pump witness synthesizer, standard-ECMAScript RegexScalpel AST rewrites (`NQ`, `QOD`, `QOA`), and Hopcroft DFA minimization + symmetric-difference equivalence proof (soundness rule: never returns `equivalent: true` on state/BFS cap exhaustion).
3. **DFA-State-Guided Zero-Idle Streaming (`packages/core/src/stream/redactor.ts`):**
   - Flushes safe prose at every idle delimiter boundary ($q = q_0$) with **`heldChars === 0`** and `dfaStateIdle === true` (vs. blind 256-char buffers).
   - Buffers only active candidate prefixes across mid-token or 1-byte SSE splits (strictly case-sensitive on PAN, GSTIN, IFSC, Voter ID so lowercase English prose never enters KYC prefix states).
4. **Mathematical Validators, BPE Scorer & Allowlist (`packages/core/src/detectors/`):**
   - Verhoeff $D_5$, weighted base-36 Mod-36 GSTIN, Luhn Mod-10 + IIN, chunked ISO 7064 Mod-97 IBAN, SSA US-SSN rules (`checksums.ts`).
   - Longest-match subword BPE token-efficiency scorer (`bpe.ts`) catching short weak secrets (`mcjrx4`) missed by Shannon entropy while passing camelCase identifiers.
   - Deterministic structural allowlist (`allowlist.ts`) suppressing UUIDs, 40-char git SHAs, 64-char SHA-256/SRI hashes, and documented example credentials.
5. **Protocol Framing, Exfil Guard & Cryptographic Audit (`stream/`, `vault/`, `sarif/`):**
   - Pushdown streaming JSON/MCP lexer (`json-lexer.ts`) handling split `\uXXXX` escapes and RFC 8259 string re-escaping.
   - Context-aware Markdown/URL exfiltration firewall (`markdown-guard.ts`) blocking token hydration inside Markdown images/links and HTML attributes, reinforced by static CSP `img-src 'self' data:`.
   - Non-extractable `AES-256-GCM` vault (`vault/aead.ts`), `SHA-256` hash-chained `Ed25519` audit ledger (`vault/audit.ts`), and zero-PII OASIS SARIF 2.1.0 exporter (`sarif/exporter.ts`).

## 3. Explicit Architectural Tradeoffs (Why Not X?)

- **Why not wrap RE2 or Rust `regex` in WASM?** Neither exposes live intermediate DFA prefix states for 0-char idle holdback, neither runs interactive product-NFA IDA/EDA diagnosis + AST auto-repair + Hopcroft equivalence proofs, and WASM adds binary weight to a 25 KiB edge Worker.
- **Why ephemeral `AES-256-GCM` over NIST FPE?** NIST withdrew FF3/FF3-1 in Feb 2025, and FF1 lacks AEAD authentication and breaks Verhoeff/Luhn check digits.
- **Why defer client ONNX Tier 2 NER?** Neural NER models exceed Cloudflare Free 10 ms CPU / 128 MB RAM limits and show severe non-Latin recall drops; a formally verified deterministic core keeps latency sub-millisecond and boundaries transparent.
