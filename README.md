# AutomataGuard v2

[![CI](https://github.com/Abhiram-Mukkamala/automataguard/actions/workflows/ci.yml/badge.svg)](https://github.com/Abhiram-Mukkamala/automataguard/actions/workflows/ci.yml)
[![Zero Native RegExp](https://img.shields.io/badge/Zero%20Native%20RegExp-24%2F24%20core%20files-brightgreen)](./scripts/verify-no-regexp.mjs)
[![Tests](https://img.shields.io/badge/Tests-169%20passing-brightgreen)](./tests)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**A zero-runtime-dependency TypeScript formal-automata regex engine, ReDoS analysis and repair workbench, and streaming PII/secret guardrail for LLM and MCP pipelines.**

**AutomataGuard is built as a standalone formal-automata security engine.** Core pattern matching avoids native JavaScript `RegExp`; CI enforces this invariant.

> **Deployment:** Live Vercel edge deployment: [https://automataguard.vercel.app](https://automataguard.vercel.app) (Cloudflare Workers is also supported as a secondary edge target via `wrangler.jsonc`).

**Direct Links:** [docs/PRD.md](docs/PRD.md) · [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/SYSTEM_DESIGN.md](docs/SYSTEM_DESIGN.md) · [docs/TECHNICAL_REFERENCE.md](docs/TECHNICAL_REFERENCE.md) · [docs/USAGE.md](docs/USAGE.md) · [PLAN.md](PLAN.md) · [SECURITY.md](SECURITY.md)

---

## End-to-End Architecture

```mermaid
flowchart LR
    A["Raw Prompt /<br/>Streaming SSE"] --> B["Shadow<br/>Canonicalizer"]
    B --> C["Minterm<br/>Lazy-DFA"]
    C --> D["Checksums<br/>& BPE"]
    D --> E["Pushdown<br/>JSON Lexer"]
    E --> F["AEAD Vault<br/>+ Ed25519"]
    F --> G["Safe Output<br/>to LLM/Client"]
```

## What
- **Formal automata core:** recursive-descent AST parsing (max depth 64), Unicode minterms, Thompson NFA, PikeVM, and a bounded Lazy-DFA (8,192 states) with PikeVM fallback in `packages/core/src/regex/compiler.ts`.
- **ReDoS workbench:** step-counted Spencer VM (100,000 steps cap), product-NFA ambiguity analysis, AST repair, and Hopcroft equivalence proofs (4,096 state / 50,000 BFS fail-closed cap) in `packages/core/src/regex/`.
- **Streaming DLP building blocks:** incremental redaction (4,096-char active cap, 96-char context), JSON escape framing, Markdown/HTML exfiltration guarding, mathematical validators, allowlisting, and heuristic token scoring.
- **Evidence artifacts:** ephemeral AES-GCM vault, Ed25519 hash-chained audit ledger, and SARIF 2.1.0 export.
- **Deployable surfaces:** a Vercel/Cloudflare edge gateway, a browser workbench in `src/ui`, and a limited JDK 17 Kotlin SDK.

## Why
1. **ReDoS on single-threaded runtimes:** adversarial nested patterns can cause catastrophic backtracking; AutomataGuard provides an automaton-based matching path and an explicit ReDoS proof lab.
2. **Split-chunk leakage and blind buffering:** one-code-point streaming tests compare final output with batch scanning, while the redactor ties holdback to active candidates rather than a fixed 256-character tail, flushing immediately at `q === q0` with 0 idle holdback.
3. **Protocol and Unicode bypasses:** the repository includes scoped shadow canonicalization, bounded recursive decoding (depth 3, 16KB limit), JSON escape handling, ContextJ preservation, and Markdown/HTML token-hydration blocking.

## Where
| Area | Source of truth |
| --- | --- |
| Shared contracts and public barrel | [`packages/core/src/types.ts`](packages/core/src/types.ts), [`packages/core/src/index.ts`](packages/core/src/index.ts) |
| Regex engine and proofs | [`packages/core/src/regex/index.ts`](packages/core/src/regex/index.ts) |
| Canonicalization and detectors | [`packages/core/src/canonical/shadow.ts`](packages/core/src/canonical/shadow.ts), [`packages/core/src/detectors/checksums.ts`](packages/core/src/detectors/checksums.ts) |
| Streaming and protocol guards | [`packages/core/src/stream/json-lexer.ts`](packages/core/src/stream/json-lexer.ts), [`packages/core/src/stream/markdown-guard.ts`](packages/core/src/stream/markdown-guard.ts) |
| Worker gateway | [`packages/worker/src/index.ts`](packages/worker/src/index.ts) |
| Tests and frozen vectors | [`tests/core/automata.test.ts`](tests/core/automata.test.ts), [`tests/fixtures/eval-40.json`](tests/fixtures/eval-40.json) |
| UI and static security headers | [`src/ui/index.html`](src/ui/index.html), [`vercel.json`](vercel.json) |
| Kotlin SDK | [`sdk/kotlin/src/main/kotlin/dev/automataguard/AutomataGuard.kt`](sdk/kotlin/src/main/kotlin/dev/automataguard/AutomataGuard.kt) |

## How

### 60-Second Skeptical Evaluator Check
Run from the repository root:
```sh
npm run verify:no-regexp
npm test
npm run bench
```
Live smoke-test command:
```sh
node scripts/smoke-live.mjs https://automataguard.vercel.app
```

### Measured Benchmarks (Local Node Run)
| Benchmark | Result | p50 Latency | p95 Latency |
| :--- | :--- | ---: | ---: |
| Safe Prose Stream Holdback (14 delimiter chunks x 200 runs) | `0 chars` held (`q === q0` idle flush) | 0.351 ms | 0.688 ms |
| Adversarial ReDoS `(a+)+$` (n=31, Lazy-DFA) | Linear pass (0 catastrophic backtracks) | 0.059 ms | 0.201 ms |
| 1-Byte SSE Split Invariance (`eval-40.json`) | `40/40` byte-identical to batch | 1.760 ms | 4.107 ms |

## Honest Limitations
Tier 1 contextual fusion, Tier 2 ONNX/Rampart, MCP provenance enforcement, full Kotlin parity, and production multi-tenant audit isolation are **not implemented** in v2.0. The Worker gateway has no authentication layer and enforces a hardcoded 5-provider SSRF allowlist (`mock-sse`, `openai`, `anthropic`, `gemini`, `openrouter`). Read [`docs/PRD.md`](docs/PRD.md) and [`docs/TECHNICAL_REFERENCE.md`](docs/TECHNICAL_REFERENCE.md) before making security or compliance claims.

## Documentation Map
- [`docs/PRD.md`](docs/PRD.md) — problem, implemented/verified status, and explicit non-goals
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — execution graph, constants, data contracts, Worker routes, and trust boundaries
- [`docs/SYSTEM_DESIGN.md`](docs/SYSTEM_DESIGN.md) — atomic algorithm-level specification covering all 6 subsystems
- [`docs/TECHNICAL_REFERENCE.md`](docs/TECHNICAL_REFERENCE.md) — every core/Worker/SDK file’s APIs, algorithms, complexity, failures, and test links
- [`docs/USAGE.md`](docs/USAGE.md) — installation, imports, deployment, Kotlin, and the Atomic Evaluator Verification Playbook
- [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md) — 90-second recording cue sheet
- [`PLAN.md`](PLAN.md) — original engineering plan; source-grounded docs take precedence
- [`SECURITY.md`](SECURITY.md) — vulnerability reporting and security policy
- [`sdk/kotlin/README.md`](sdk/kotlin/README.md) — Kotlin conformance commands and SDK scope
