# AutomataGuard v2

**A zero-runtime-dependency TypeScript formal-automata regex engine, ReDoS analysis and repair workbench, and streaming PII/secret guardrail for LLM and MCP pipelines.**

Built for the **KUG Pune Secret Santa Hackathon** (Open Innovation), following the `build-your-own-x` engineering ethos. Core pattern matching avoids native JavaScript `RegExp`; CI enforces this invariant.

> **Deployment:** Cloudflare Workers configuration is provided in [`wrangler.jsonc`](wrangler.jsonc). A live demo URL will be added after deployment.
>
> **Project research:** [`docs/PRD.md`](docs/PRD.md) · **Engineering plan:** [`PLAN.md`](PLAN.md) · **Security policy:** [`SECURITY.md`](SECURITY.md)

---

## Why AutomataGuard Exists

1. **Single-threaded ReDoS exposure:** Backtracking regex engines can stall on polynomial- or exponential-time patterns. AutomataGuard analyzes ambiguity and matches through bounded automata rather than using native regex for core matching.
2. **Streaming redaction gaps:** Per-chunk scanning can miss secrets split across 1-byte Server-Sent Events (SSE) chunks. Blind fixed-tail buffers can delay safe output; AutomataGuard uses active DFA state to keep holdback tied to candidate prefixes.
3. **Adversarial and protocol bypasses:** Invisible Unicode characters, split JSON escapes, and token hydration inside Markdown links/images or HTML attributes can evade naive filters. The canonicalizer also preserves configured Indic Virama joiners instead of indiscriminately stripping ZWNJ/ZWJ.

---

## What Is in `packages/core/`

Core is pure TypeScript with no runtime npm dependencies. Pattern compilation and matching use the custom automata implementation; `npm run verify:no-regexp` checks `packages/core/src/` for native regex usage.

- **Formal automata (`packages/core/src/regex/`):**
  - Recursive-descent regex AST parser with bounded parsing and rejection of non-regular backreferences.
  - Disjoint Unicode minterm partitioning, Thompson NFA, and a Lazy-DFA with an 8,192-state cap and PikeVM fallback when the cache saturates.
  - Step-counted Spencer VM, product-NFA ambiguity analysis, AST-based repair transformations, and Hopcroft DFA minimization with symmetric-difference equivalence checking. State/BFS caps report an unverifiable result rather than claiming equivalence.
- **Streaming and protocol guards (`packages/core/src/stream/`):**
  - DFA-guided streaming redaction that flushes at idle boundaries without a fixed trailing buffer.
  - Streaming JSON/MCP lexer that tracks split escapes and provides RFC 8259 string escaping.
  - Context-aware token detokenizer that blocks hydration inside Markdown image/link URLs and HTML tags.
- **Canonicalization and detectors (`packages/core/src/canonical/`, `packages/core/src/detectors/`):**
  - Unicode Tag and Variation Selector removal, selected homoglyph normalization, configured Virama-context ZWNJ/ZWJ preservation, and original-offset projection.
  - Recursive Base64, hex, percent, and Unicode-escape decoding bounded to depth 3, a 4x expansion ratio, and a 16,384-code-unit output limit.
  - India KYC, payment-card, IBAN, and secret rules with checksum validators; a heuristic morpheme-based token-efficiency/entropy scorer; and UUID, SHA digest, SRI, semver, and example-key allowlisting.
- **Vault, audit, and SARIF (`packages/core/src/vault/`, `packages/core/src/sarif/`):**
  - Ephemeral Web Crypto AES-256-GCM vault with a non-extractable encryption key and session/boundary-bound additional authenticated data.
  - SHA-256 hash-chained, Ed25519-signed audit ledger with signature verification and OASIS SARIF 2.1.0 export. Findings and audit exports use metadata and blinded identifiers rather than original values.

---

## Repository Layout

```text
├── docs/PRD.md                  # Project research, threat model, and requirements
├── PLAN.md                      # Architecture, invariants, and acceptance criteria
├── SECURITY.md                  # Security policy and reporting guidance
├── wrangler.jsonc               # Cloudflare Worker and SPA asset configuration
├── packages/
│   ├── core/                    # Zero-runtime-dependency TypeScript engine and guards
│   └── worker/                  # Cloudflare Worker API proxy
├── src/ui/                      # Three-pane technical workbench
├── scripts/verify-no-regexp.mjs # Core native-RegExp invariant check
└── tests/                       # Unit, evaluation, and witness tests
```

## Development

Requires Node.js 22 or later.

```sh
npm install
npm run dev
```

Available root scripts, as defined in `package.json`:

```sh
npm run typecheck
npm test
npm run verify:no-regexp
npm run build
npm run deploy
```

`npm run deploy` builds the Vite app and invokes `wrangler deploy`; configure Cloudflare credentials before using it.

**Current test baseline:** `npm test` — **169 tests passed across 15 test files**.
