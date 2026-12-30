# packages/core — Formal Automata & Security Core Rules

1. **Zero external imports:** Only relative imports within `packages/core/src/` and standard ECMAScript / Web Crypto APIs.
2. **Strict TypeScript:** Zero `any`, zero `@ts-ignore`, zero unhandled non-null assertions.
3. **Static rejection of backreferences:** Parser MUST throw a structured diagnostic error on `\1`..`\9` or `\k<name>` instead of silently approximating or backtracking.
4. **Bounded compute & memory:**
   - Regex AST depth cap: `64`
   - Lazy-DFA transition cache cap: `8192` states (fall back to PikeVM bit-vector simulation, never Spencer backtracking)
   - Recursive decoder caps: max depth `3` (configurable max `5`), max expansion `4x`, max decoded span `16384` bytes
   - Streaming active candidate holdback ceiling: `4096` chars (fail-closed drain on overflow)
5. **Cryptographic rigor:**
   - `AES-256-GCM` keys MUST be generated with `extractable: false` and unique 96-bit CSPRNG IVs, with `AAD = sessionId|boundary|entityType|tokenId`.
   - `Ed25519` verification MUST use `crypto.subtle.verify` (never raw signature byte equality, to remain compatible with Safari randomized Ed25519 signatures).
   - SARIF 2.1.0 output MUST set `$schema` to `https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json` and `version: "2.1.0"`.
