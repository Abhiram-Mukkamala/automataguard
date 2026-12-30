# AutomataGuard v2 — Engineering Plan (PLAN.md)

## 1. Problem Understanding & Hard Invariants

We are building a zero-dependency, formal-automata regex engine and split-plane streaming PII/secret guardrail deployable on Cloudflare Workers Free (10 ms CPU / 128 MB RAM cap).

**Non-Negotiable System Invariants:**
1. **Linear-Time Guarantee:** Every pattern evaluation inside `packages/core/` runs in $O(n)$ (Lazy-DFA) or $O(mn)$ (Thompson/PikeVM fallback on >8,192 DFA states). Native JS `RegExp` is banned inside `packages/core/`.
2. **Zero-Idle Streaming:** When the combined Lazy-DFA is in its ground state $q_0$, incoming bytes flush immediately with 0-character holdback. Holdback activates strictly on prefix transitions ($q \neq q_0$).
3. **Offset Fidelity:** Shadow canonicalization (Unicode Tag decoding, ContextJ filtering, UTS #39 confusable skeleton) never mutates the user's untouched prose; all redaction indices map via exact `shadowToOrig[]` projection.
4. **Protocol Integrity:** Restoring vaulted tokens inside streaming JSON/MCP `input_json_delta` strings always emits valid RFC 8259 escaped JSON; restoring tokens inside Markdown image/link URLs is always blocked.
5. **Cryptographic Non-Repudiation:** Every audit record is hash-chained with SHA-256 and signed via Web Crypto `Ed25519`, storing zero raw PII.

---

## 2. Architectural Approach & Module Map

```text
automataguard/
├── docs/PRD.md
├── PLAN.md
├── AGENTS.md
├── .gemini/settings.json
├── wrangler.jsonc
├── packages/core/
│   ├── AGENTS.md
│   └── src/
│       ├── types.ts              # Frozen shared contracts (zero imports)
│       ├── regex/
│       │   ├── parser.ts         # Recursive-descent AST parser (rejects \1)
│       │   ├── minterms.ts       # Disjoint character-class equivalence partitions
│       │   ├── nfa.ts            # Thompson NFA + PikeVM bit-vector fallback
│       │   ├── lazy-dfa.ts       # Minterm Lazy-DFA with 8,192-state LRU cap
│       │   ├── spencer-vm.ts     # Step-counted backtracking VM (for ReDoS race)
│       │   ├── redos.ts          # Product-NFA IDA/EDA detector + witness synth
│       │   ├── repair.ts         # RegexScalpel AST rewrites (NQ/QOD/QOA/SLQ)
│       │   └── hopcroft.ts       # Hopcroft minimization + symmetric-diff prover
│       ├── canonical/
│       │   ├── shadow.ts         # Fixed-point Tag/VS, RFC 5892 ContextJ, UTS #39
│       │   └── decoder.ts        # Bounded depth-3 Base64/Hex/percent/\uXXXX
│       ├── detectors/
│       │   ├── checksums.ts      # Verhoeff, Mod-36 GSTIN, Luhn, ISO 7064 Mod-97
│       │   ├── bpe.ts            # 4,096-entry subword token-efficiency scorer
│       │   ├── allowlist.ts      # UUID, git SHA-1/256, SRI, semver suppression
│       │   ├── ruleset.ts        # Built-in India KYC + Global + Secret rules
│       │   └── tier1-context.ts  # Indic/English cue scorer + bare-name coref
│       ├── stream/
│       │   ├── redactor.ts       # DFA-guided zero-idle streaming redactor
│       │   ├── json-lexer.ts     # Pushdown streaming JSON/MCP delta lexer
│       │   └── markdown-guard.ts # Context-aware detokenizer + exfil firewall
│       └── crypto/
│           ├── vault.ts          # Ephemeral AES-256-GCM AAD-bound vault
│           ├── ledger.ts         # SHA-256 + Ed25519 hash-chained audit ledger
│           └── sarif.ts          # OASIS SARIF 2.1.0 serializer
├── worker/
│   └── index.ts                  # Hardened Cloudflare Worker (/api/health, /api/proxy, /api/mock-sse)
├── src/ui/
│   ├── AGENTS.md                 # Unslop Technical-Mono workbench rules
│   └── ...                       # 3-pane workbench (4 mode tabs)
├── sdk/kotlin/
│   └── AutomataGuard.kt          # Thin zero-dep Ktor/JVM SDK + shared vector test
└── tests/
    ├── fixtures/eval-40.json     # Frozen 40-case adversarial + India KYC benchmark
    ├── core/                     # Unit + property-based 1,000-run chunk fuzz tests
    └── witnesses/                # Discriminating negative-control witness tests
```

---

## 3. Milestones & Execution Order

- **Phase 1: Formal Automata Core (`packages/core/src/regex/`)**
  - AST Parser (`parser.ts`) with rejection of `\1..\9`.
  - Minterm Equivalence Partitioner (`minterms.ts`).
  - Thompson NFA & PikeVM Execution (`nfa.ts`).
  - Lazy-DFA with 8,192 LRU Cache (`lazy-dfa.ts`).
  - ReDoS Diagnostics & Witness Synthesizer (`spencer-vm.ts`, `redos.ts`).
  - RegexScalpel Auto-Repair & Hopcroft Equivalence Prover (`repair.ts`, `hopcroft.ts`).
- **Phase 2: Shadow Canonicalization & Mathematical Validators**
  - Shadow Unicode/ContextJ/Skeleton Canonicalizer (`canonical/shadow.ts`, `decoder.ts`).
  - Checksums (Verhoeff, Mod-36, Luhn) & Allowlist (`detectors/checksums.ts`, `allowlist.ts`, `bpe.ts`).
  - Ruleset for India KYC + Global Secrets (`ruleset.ts`).
- **Phase 3: Zero-Idle Streaming & Protocol Lexing**
  - DFA-guided 0-idle Streaming Redactor (`stream/redactor.ts`).
  - Pushdown JSON/MCP Lexer (`stream/json-lexer.ts`).
  - Markdown Exfil Firewall & Detokenizer (`stream/markdown-guard.ts`).
- **Phase 4: Cryptographic Vault, Ledger & SARIF**
  - Ephemeral AES-256-GCM vault & Ed25519 audit log (`crypto/vault.ts`, `crypto/ledger.ts`, `crypto/sarif.ts`).
- **Phase 5: Cloudflare Worker, Kotlin SDK & Benchmark Suite**
  - Hardened Edge Worker (`worker/index.ts`).
  - Kotlin SDK (`sdk/kotlin/AutomataGuard.kt`).
  - Verification on `tests/fixtures/eval-40.json`.
