# AutomataGuard v2

[![CI](https://github.com/Abhiram-Mukkamala/automataguard/actions/workflows/ci.yml/badge.svg)](https://github.com/Abhiram-Mukkamala/automataguard/actions/workflows/ci.yml)
[![Zero Native RegExp](https://img.shields.io/badge/Zero%20Native%20RegExp-24%2F24%20core%20files-brightgreen)](#)
[![Tests](https://img.shields.io/badge/Tests-169%20passing-brightgreen)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**A zero-runtime-dependency TypeScript formal-automata regex engine, ReDoS analysis and repair workbench, and streaming PII/secret guardrail for LLM and MCP pipelines.**

Built for the **KUG Pune Secret Santa Hackathon**. Core pattern matching avoids native JavaScript `RegExp`; CI enforces this invariant.

> **Deployment:** Cloudflare Workers configuration is provided in [`wrangler.jsonc`](wrangler.jsonc). Live demo: [https://automataguard.wind-board.workers.dev](https://automataguard.wind-board.workers.dev)

**Direct Links:** [docs/PRD.md](docs/PRD.md) · [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/TECHNICAL_REFERENCE.md](docs/TECHNICAL_REFERENCE.md) · [docs/USAGE.md](docs/USAGE.md) · [PLAN.md](PLAN.md) · [SECURITY.md](SECURITY.md)

---

## What
- **Formal automata core:** recursive-descent AST parsing, Unicode minterms, Thompson NFA, PikeVM, and a bounded Lazy-DFA with PikeVM fallback in `packages/core/src/regex/compiler.ts`.
- **ReDoS workbench:** step-counted Spencer VM, product-NFA ambiguity analysis, AST repair, and Hopcroft equivalence proofs in `packages/core/src/regex/`.
- **Streaming DLP building blocks:** incremental redaction, JSON escape framing, Markdown/HTML exfiltration guarding, mathematical validators, allowlisting, and heuristic token scoring in `packages/core/src/stream/redactor.ts` and `packages/core/src/detectors/ruleset.ts`.
- **Evidence artifacts:** ephemeral AES-GCM vault, Ed25519 hash-chained audit ledger, and SARIF 2.1.0 export in `packages/core/src/vault/audit.ts` and `packages/core/src/sarif/exporter.ts`.
- **Deployable surfaces:** a Cloudflare Worker in `packages/worker/src/index.ts`, a browser workbench in `src/ui`, and a limited JDK 17 Kotlin SDK in `sdk/kotlin/README.md`.

## Why
1. **ReDoS on single-threaded runtimes:** adversarial nested patterns can cause catastrophic backtracking; AutomataGuard provides an automaton-based matching path and an explicit ReDoS proof lab.
2. **Split-chunk leakage and blind buffering:** one-code-point streaming tests compare final output with batch scanning, while the redactor ties holdback to active candidates rather than a fixed 256-character tail.
3. **Protocol and Unicode bypasses:** the repository includes scoped shadow canonicalization, bounded recursive decoding, JSON escape handling, ContextJ preservation, and Markdown/HTML token-hydration blocking.

## Where
| Area | Source of truth |
| --- | --- |
| Shared contracts and public barrel | [`packages/core/src/types.ts`](packages/core/src/types.ts), [`packages/core/src/index.ts`](packages/core/src/index.ts) |
| Regex engine and proofs | [`packages/core/src/regex/index.ts`](packages/core/src/regex/index.ts) |
| Canonicalization and detectors | [`packages/core/src/canonical/shadow.ts`](packages/core/src/canonical/shadow.ts), [`packages/core/src/detectors/checksums.ts`](packages/core/src/detectors/checksums.ts) |
| Streaming and protocol guards | [`packages/core/src/stream/json-lexer.ts`](packages/core/src/stream/json-lexer.ts), [`packages/core/src/stream/markdown-guard.ts`](packages/core/src/stream/markdown-guard.ts) |
| Worker gateway | [`packages/worker/src/index.ts`](packages/worker/src/index.ts), [`wrangler.jsonc`](wrangler.jsonc) |
| Tests and frozen vectors | [`tests/core/automata.test.ts`](tests/core/automata.test.ts), [`tests/fixtures/eval-40.json`](tests/fixtures/eval-40.json) |
| UI and static security headers | [`src/ui/index.html`](src/ui/index.html), [`src/ui/public/_headers`](src/ui/public/_headers) |
| Kotlin SDK | [`sdk/kotlin/src/main/kotlin/dev/automataguard/AutomataGuard.kt`](sdk/kotlin/src/main/kotlin/dev/automataguard/AutomataGuard.kt) |

## How

### 3-Command Skeptical Evaluator Check
Run from the repository root:
```sh
npm run verify:no-regexp
npm test
npm run bench
```
Live smoke-test command:
```sh
node scripts/smoke-live.mjs https://automataguard.wind-board.workers.dev
```

### Measured Benchmarks (Local Node Run)
| Benchmark | Result | p50 Latency | p95 Latency |
| :--- | :--- | ---: | ---: |
| Safe Prose Stream Holdback (14 delimiter chunks x 200 runs) | `0 chars` held (vs `256 chars` blind buffer) | 0.351 ms | 0.688 ms |
| Adversarial ReDoS `(a+)+$` (n=31, Lazy-DFA) | Linear pass (0 catastrophic backtracks) | 0.059 ms | 0.201 ms |
| 1-Byte SSE Split Invariance (`eval-40.json`) | `40/40` byte-identical to batch | 1.760 ms | 4.107 ms |

## Kotlin / JVM SDK (`sdk/kotlin/`)
A limited Kotlin/JVM implementation provides check-digit validators, streaming prefix buffering, a Ktor interceptor, and shared `eval-40.json` conformance tests. See [sdk/kotlin/README.md](sdk/kotlin/README.md) for details.

## Honest Limitations
Tier 1 contextual fusion, Tier 2 ONNX/Rampart, MCP provenance enforcement, full Kotlin parity, and production multi-tenant audit isolation are **not implemented** in v2.0. The Worker has no authentication layer and does not itself set the SPA CSP headers. Read [`docs/PRD.md`](docs/PRD.md) and [`docs/TECHNICAL_REFERENCE.md`](docs/TECHNICAL_REFERENCE.md) before making security or compliance claims.

## Documentation Map
- [`docs/PRD.md`](docs/PRD.md) — problem, implemented/verified status, and explicit non-goals
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — execution graph, constants, data contracts, Worker routes, and trust boundaries
- [`docs/TECHNICAL_REFERENCE.md`](docs/TECHNICAL_REFERENCE.md) — every core/Worker/SDK file’s APIs, algorithms, complexity, failures, and test links
- [`docs/USAGE.md`](docs/USAGE.md) — installation, imports, deployment, Kotlin, and the Atomic Evaluator Verification Playbook
- [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md) — 90-second recording cue sheet
- [`PLAN.md`](PLAN.md) — original engineering plan; source-grounded docs take precedence
- [`SECURITY.md`](SECURITY.md) — vulnerability reporting and security policy
- [`sdk/kotlin/README.md`](sdk/kotlin/README.md) — Kotlin conformance commands and SDK scope
