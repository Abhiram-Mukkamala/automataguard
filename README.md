# AutomataGuard v2

[![AutomataGuard CI](https://github.com/Abhiram-Mukkamala/automataguard/actions/workflows/ci.yml/badge.svg)](https://github.com/Abhiram-Mukkamala/automataguard/actions/workflows/ci.yml)
[![Zero Native RegExp](https://img.shields.io/badge/core%20RegExp-0%20verified%20in%20CI-157347)](./scripts/verify-no-regexp.mjs)
[![Tests](https://img.shields.io/badge/tests-169%20passing-157347)](./tests)
[![TypeScript](https://img.shields.io/badge/typecheck-0%20errors%20%7C%200%20any-0F52BA)](./packages/core/src)
[![License: MIT](https://img.shields.io/badge/license-MIT-0F52BA)](./LICENSE)

**A zero-dependency TypeScript formal-automata engine, ReDoS diagnosis and repair lab, and zero-idle streaming PII/secret guardrail for LLM and MCP pipelines.**

The core is hand-authored from scratch: **24/24 core source files are checked for zero native JavaScript `RegExp`**, with the check enforced in CI.

**Direct Links:** [Architecture](./docs/ARCHITECTURE.md) | [docs/SYSTEM_DESIGN.md](docs/SYSTEM_DESIGN.md) | [Technical Reference](./docs/TECHNICAL_REFERENCE.md) | [Usage & Evaluator Guide](./docs/USAGE.md) | [PRD](./docs/PRD.md) | [Security](./SECURITY.md) | [Plan](./PLAN.md)

- **Live Vercel URL:** `[LIVE_VERCEL_URL]` — replace this placeholder with the deployed Vercel URL. Edge targets are [`vercel.json`](./vercel.json) + `api/*.ts` for Vercel and [`wrangler.jsonc`](./wrangler.jsonc) for Cloudflare Workers.

---

## 60-Second Skeptical Evaluator Check

Do not take a claim on faith. From a clean checkout, run:

```bash
git clone https://github.com/Abhiram-Mukkamala/automataguard.git
cd automataguard
npm ci

npm run verify:no-regexp   # AST-scans all 24 core files; exits non-zero on native RegExp
npm run typecheck          # Strict TypeScript verification
npm test                   # 169 tests across 15 files, including negative-control witnesses
npm run bench              # Reproduces latency, idle holdback, and 40/40 split-invariance results
```

Expected recorded results: **169/169 tests**, **24/24 core files with zero native `RegExp`**, and the benchmark values below.

---

## What

AutomataGuard combines two related systems around `packages/core/src/`:

1. **Streaming DLP and protocol guardrails** for SSE and MCP JSON deltas: adversarial Unicode shadowing, bounded decoding, checksum validators, subword token-efficiency scoring, allowlists, a pushdown JSON lexer, Markdown/HTML exfiltration checks, an ephemeral AES-GCM vault, and an Ed25519 hash-chained audit ledger with SARIF 2.1.0 export.
2. **A ReDoS proof lab** that parses patterns into a typed AST, builds Thompson NFA and minterm Lazy-DFA representations, compares a step-counted Spencer VM with DFA execution, applies AST repairs, and checks language equivalence with bounded Hopcroft/product-DFA analysis.

The public entry point is [`packages/core/src/index.ts`](./packages/core/src/index.ts); the frozen shared contracts are in [`packages/core/src/types.ts`](./packages/core/src/types.ts).

## Why

| Failure mode | Why it matters | AutomataGuard response |
| :--- | :--- | :--- |
| Backtracking regex execution | Nested or overlapping quantifiers can cause catastrophic backtracking in a shared runtime. | Thompson NFA, minterm-compressed Lazy-DFA, and zero-backtracking PikeVM fallback; parser admission limits and static backreference rejection. |
| Chunk-local streaming scans | A secret split across SSE frames can evade a scanner that resets at every chunk. | `StreamRedactor` carries an active candidate across chunks and emits idle prose with `heldChars === 0`. |
| Unicode and encoding bypasses | Invisible tags, variation selectors, homoglyphs, and encoded wrappers can hide a candidate from a plain-text scan. | `ShadowCanonicalizer` and bounded `RecursiveDecoder` provide an explicit shadow/offset view without changing untouched source prose. |
| Exfiltration during hydration | Restoring a token inside a Markdown image URL or HTML attribute can cause a zero-click request. | `MarkdownExfiltrationGuard` blocks token hydration in those contexts and emits `EXFIL_BLOCKED` detections; strict CSP is defense in depth. |
| Entropy-only secret scoring | Raw Shannon entropy is not a reliable discriminator for short secrets and structured identifiers. | Greedy subword efficiency, structural validators, and deterministic allowlists provide separate signals. |

## Where

- **Browser client plane:** the built SPA in `dist/` can run the core and Web Crypto locally. Browser-local vault and audit objects are ephemeral; they are not a server-side database.
- **Edge plane:** [`vercel.json`](./vercel.json) + `api/*.ts` targets Vercel Edge Functions, while [`wrangler.jsonc`](./wrangler.jsonc) targets Cloudflare Workers. The Worker allowlist contains `mock-sse`, `openai`, `anthropic`, `gemini`, and `openrouter`, uses `redirect: "manual"`, and caps request bodies at 256 KiB.
- **Node / TypeScript:** [`@automataguard/core`](./packages/core/package.json) has no runtime npm dependencies and exports the APIs from `packages/core/src/index.ts`.
- **Kotlin / JVM:** [`sdk/kotlin/`](./sdk/kotlin/README.md) provides local validators, a streaming demonstration, an HTTP/SSE helper, and shared-fixture conformance tests.

## How

The following diagram shows the intended end-to-end composition. The core APIs are composable; callers decide when to invoke canonicalization, decoding, vaulting, auditing, and exfiltration checks.

```mermaid
flowchart LR
    subgraph Client["Client Plane (Browser SPA + Strict CSP)"]
        UI["Overview + 3-Pane Workbench"]
        Vault["AES-256-GCM Vault (Non-Extractable)"]
        Exfil["Markdown / HTML Exfil Firewall"]
        Audit["SHA-256 + Ed25519 Ledger -> SARIF 2.1.0"]
    end
    subgraph Edge["Core Pipeline (0 Deps, 0 Native RegExp)"]
        S1["1. Shadow Canonicalizer<br/>Tags/VS + ContextJ + Depth-3 Decode"]
        S2["2. Minterm Lazy-DFA<br/>8,192-State Cap + PikeVM Fallback"]
        S3["3. Validators + BPE + Allowlist<br/>Verhoeff D5, Mod-36, Luhn, Mod-97"]
        S4["4. Zero-Idle StreamRedactor<br/>q0 Reset -> 0 Held Chars"]
        S5["5. Pushdown JSON / MCP Lexer<br/>Split Unicode Escapes + RFC 8259"]
        S1 --> S2 --> S3 --> S4 --> S5
    end
    subgraph Proxy["Edge Proxy (/api/proxy)"]
        SSRF["5-Provider Allowlist<br/>redirect: manual | 256 KB Cap"]
    end
    UI -->|"SSE / MCP Stream"| SSRF --> S1
    S5 -->|"Redacted Stream"| Exfil
    Vault <-->|"AAD-Bound Local Hydrate"| Exfil
    Exfil -->|"EXFIL_BLOCKED or Safe Prose"| UI
    S5 -->|"Blinded HMAC Only"| Audit
```

## Measured Benchmarks

Recorded local results from [`scripts/bench.ts`](./scripts/bench.ts) using [`tests/fixtures/eval-40.json`](./tests/fixtures/eval-40.json). Reproduce them with `npm run bench`.

| Benchmark | Measured Result | p50 Latency | p95 Latency |
| :--- | :--- | ---: | ---: |
| Safe Prose Stream Holdback (14 delimiter chunks x 200 runs) | **`0 chars` held** (vs. `256 chars` blind buffer) | `0.351 ms` | `0.688 ms` |
| Adversarial ReDoS `(a+)+$` ($n=31$, Minterm Lazy-DFA) | **Linear pass** (0 catastrophic backtracks) | `0.059 ms` | `0.201 ms` |
| 1-Byte SSE Split Invariance (`eval-40.json`) | **`40/40` byte-identical** to batch scan | `1.760 ms` | `4.107 ms` |

Additional recorded gates: **169/169 tests across 15 files** and **24/24 core files with zero native `RegExp`**.

## Quickstart

### Local

```bash
npm ci
npm run dev
```

Use `npm run build` for a production SPA build and `npm test` for the complete Vitest suite.

### TypeScript / Node

```ts
import {
  StreamRedactor,
  parseRegex,
  analyzeReDoS,
  repairRegex,
  proveEquivalence,
} from './packages/core/src/index.ts';

const redactor = new StreamRedactor({ boundary: 'stream_output' });
for (const chunk of ['safe ', 'prose ', 'stream. ']) {
  const step = redactor.push(chunk);
  console.log(step.emitted, step.metrics.heldChars, step.metrics.dfaStateIdle);
}
console.log(redactor.flush().emitted);

function ast(pattern: string) {
  const result = parseRegex(pattern);
  if (!result.ok) throw new Error(result.error.message);
  return result.ast;
}

const attack = ast('(a+)+$');
console.log(analyzeReDoS(attack));
console.log(repairRegex(attack));
console.log(proveEquivalence(attack, ast('a{2,}$')));
```

The ReDoS and equivalence APIs accept `RegexAstNode` values, so parse a pattern first.

### Kotlin / JVM SDK

```kotlin
import dev.automataguard.AutomataGuardClient

val client = AutomataGuardClient()
val validation = client.validateGstin(System.getenv("EXAMPLE_GSTIN") ?: "")

for (chunk in client.redactStream(sequenceOf("safe ", "prose"))) {
    println("${chunk.emitted}|${chunk.heldChars}|${chunk.dfaStateIdle}")
}
```

See [`sdk/kotlin/README.md`](./sdk/kotlin/README.md) for JDK 17 compilation, the shared `eval-40.json` conformance check, and the optional Ktor example.

## Documentation Map

| Document | Purpose |
| :--- | :--- |
| [`docs/PRD.md`](./docs/PRD.md) | Product scope, threat model, and implemented versus deferred features |
| [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) | Split-plane topology, four Mermaid diagrams, resource ceilings, and test traceability |
| [`docs/SYSTEM_DESIGN.md`](./docs/SYSTEM_DESIGN.md) | Atomic algorithms, complexity bounds, formulas, and cryptographic custody |
| [`docs/TECHNICAL_REFERENCE.md`](./docs/TECHNICAL_REFERENCE.md) | File-by-file exported API reference |
| [`docs/USAGE.md`](./docs/USAGE.md) | Installation, deployment, SDK, and evaluator playbook |
| [`PLAN.md`](./PLAN.md) | Engineering plan and non-negotiable invariants |
| [`SECURITY.md`](./SECURITY.md) | Security boundaries and deployment guidance |
| [`docs/DEMO_SCRIPT.md`](./docs/DEMO_SCRIPT.md) | Recording cue sheet |

## Honest Limitations

- **Parser scope:** backreferences (`\1`–`\9`, `\k<name>`) and nested lookarounds are rejected statically. Non-nested lookarounds and intersection exist in the core AST/NFA, but the educational Spencer VM does not model them.
- **Bounded execution:** the runtime Lazy-DFA cap is 8,192 states; saturation or assertion handling can select PikeVM, whose worst-case running time is `O(mn)`, not exponential backtracking. `matchAll` uses the PikeVM search path.
- **Bounded proofs:** Hopcroft analysis caps each DFA at 4,096 states and product BFS at 50,000 states. Cap exhaustion returns `equivalent: false` with `UNVERIFIABLE`; it is not an equivalence proof.
- **Bounded decoding and streaming:** decoding stops at depth 3, 4x expansion, or 16,384 bytes. An active redactor candidate is capped at 4,096 characters; overflow emits `[REDACTION_OVERFLOW]` and marks the result refused.
- **Composable, not automatic:** `StreamRedactor` does not itself invoke the canonicalizer, decoder, encrypted vault, audit ledger, or Markdown guard. Its session map holds raw values for caller retrieval; use `EphemeralAeadVault` when encrypted local custody is required, and never log raw values.
- **Deterministic scope:** structured KYC, card, IBAN, and secret checks do not replace arbitrary free-text NER, IAM, or provider zero-retention controls. Browser ONNX NER is intentionally deferred.
- **Edge state:** the Worker includes an in-memory `globalLedger` for audit routes. Do not describe the deployment as stateless or assume raw input can never reach an edge route.

---

## License

MIT — see [`LICENSE`](./LICENSE).
