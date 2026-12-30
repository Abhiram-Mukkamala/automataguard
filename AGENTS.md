# AutomataGuard v2 — Root Agent Operating Rules

Read `PLAN.md` and `packages/core/src/types.ts` before modifying any file.

## HARD PROHIBITIONS (ALL AGENTS)
1. **NO native JS `RegExp`** for pattern matching, scanning, or redaction inside `packages/core/`. All matching MUST execute through our custom Thompson NFA / Minterm Lazy-DFA.
2. **ZERO runtime npm dependencies** inside `packages/core/`. Use pure TypeScript and standard Web Crypto (`crypto.subtle`) only.
3. **NO blind fixed-tail buffering** (e.g., unconditionally holding 256 characters) in streaming redaction. Idle DFA state ($q_0$) MUST flush with 0-char holdback.
4. **NO unconditional stripping of `U+200C` (ZWNJ) or `U+200D` (ZWJ).** Preserve Indic Virama joiners per RFC 5892 ContextJ.
5. **NO arbitrary upstream URLs** in `worker/`. Hardcoded provider enum allowlist + `redirect: "manual"` only.
6. **NO raw PII** persisted to logs, localStorage, audit chains, or SARIF exports.
7. **FROZEN CONTRACT:** Treat `packages/core/src/types.ts` as read-only unless explicitly instructed to evolve the contract.

## DIRECTORY OWNERSHIP (DO NOT CROSS LANES)
- **Codex CLI:** `packages/core/**`, `worker/**`
- **Mistral Vibe CLI:** `tests/**`, `sdk/kotlin/**`
- **Gemini CLI:** `src/ui/**`, `docs/**`, `README.md`
- **VS Code Copilot:** Inline edits and pre-commit code/security reviews only.

## VERIFICATION BAR
- Every milestone MUST pass `npm run typecheck && npm test`.
- Include discriminating witness tests in `tests/witnesses/` proving checks fail on intentionally broken implementations.
