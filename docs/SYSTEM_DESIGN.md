# AutomataGuard v2 — Atomic Implementation Specification

This document specifies the six implemented subsystems at the source level: formal automata, ReDoS analysis and proofs, canonicalization/decoding, detectors, streaming/protocol handling, and cryptographic custody/audit. It distinguishes exported APIs from caller composition: `StreamRedactor` does not automatically invoke the canonicalizer, decoder, encrypted vault, audit ledger, or Markdown guard.

Notation: `p` is pattern length, `a` is AST size, `m` is NFA state count, `k` is minterm count, `n` is input length in code points unless stated otherwise, and `c` is chunk length in UTF-16 code units. Complexity bounds below describe the checked-in implementations, including their fallback paths.

---

## 1. Formal Automata Engine

### 1.1 Parser — `regex/parser.ts`

**Exports:** `parseRegex(pattern, options?)` returns `ParseResult`; the AST and error contracts come from `types.ts`.

The recursive-descent parser produces `RegexAstNode` values for literals, character classes, dot, anchors, concatenation, alternation, repetition, groups, lookaround, and intersection. It defaults to `maxAstDepth = 64` and statically rejects:

- numeric backreferences `\1`–`\9` and named backreferences `\k<name>` with `BACKREFERENCE_UNSUPPORTED`;
- nested lookarounds with `NESTED_LOOKAROUND_UNSUPPORTED`;
- excessive AST/group depth with `AST_DEPTH_EXCEEDED`.

**Complexity:** `O(p)` time and `O(p)` space for the parsed representation under the depth-bounded grammar. Parse failures return a discriminated `ParseResult` rather than throwing to the caller.

### 1.2 Unicode minterms — `regex/minterms.ts`

**Exports:** `MintermBuilder`, `computeMinterms(ast)`, `BuiltMintermPartition`, and `MintermPartition.classify(codePoint)`.

For every predicate range `[start, end]`, the builder adds `start` and `end + 1` to a sorted boundary set containing `0` and `0x110000`. Each elementary interval receives a bit signature describing which predicates contain a sample code point. Intervals with identical signatures receive the same minterm ID.

Classification binary-searches the sorted boundaries:

$$\operatorname{classify}(x)=\operatorname{classId}(\max\{b\in B:b\le x\}),\qquad O(\log |B|).$$

Invalid code points return class `0`. Class IDs are stored in a `Uint16Array`; construction throws `RangeError` if the class count exceeds the contract's `0xffff` limit.

**Complexity:** with `b` boundaries, `q` predicates, and at most `r` ranges per predicate, the straightforward builder has worst-case `O(a + b·q·r)` construction time and `O(b + q + k)` additional space. Classification is `O(log b)` time and `O(1)` extra space.

### 1.3 Thompson NFA, Lazy-DFA, and PikeVM — `regex/nfa.ts`, `regex/lazy-dfa.ts`, `regex/compiler.ts`

**Exports:** `ThompsonCompiler`, `compileNFA`, `combineNFAs`, `hasNfaAssertions`, `PikeVM`, `LazyDFA`, `DEAD_STATE_ID`, `compileAutomaton`, `compileCombinedAutomaton`, and `StepperAutomaton`.

Thompson compilation creates epsilon, range, minterm, anchor, and lookaround-gated transitions. Ordinary construction is `O(m + t)` in NFA states and transitions. Two explicit implementation caps are `MAX_REPEAT_COPIES = 4,096` and `MAX_INTERSECTION_STATES = 65,536`; exceeding either throws `RangeError` rather than allocating an unbounded product.

`LazyDFA` memoizes epsilon-closed NFA subsets. Its runtime cap is `MAX_DFA_STATES = 8,192`; when a new subset cannot be allocated, it sets `cacheSaturated` and returns `DEAD_STATE_ID = -1`. The compiler then uses PikeVM for matching. Assertion-bearing NFAs also select the PikeVM path.

- **Lazy fast path:** one input code point is consumed per step; with `S <= 8,192` materialized states, conservative storage is `O(S·(m + k))` for subset sets and transition maps. A step also pays minterm classification and inspection of the current subset's transitions.
- **PikeVM test:** worst-case `O(n·(m + t))` time for `n` input code points and `O(m)` bit-vector/state-set space, plus closure storage.
- **PikeVM search:** retries starts, so a single search has worst-case `O(n²·(m + t))` time. `matchAll` repeatedly invokes this search on remaining suffixes and therefore inherits repeated-search cost; it is not the lazy fast path.

`compileAutomaton` and `compileCombinedAutomaton` expose `test`, `matchAll`, and the stepper methods used by streaming callers.

---

## 2. ReDoS Diagnosis, Repair, and Equivalence Proofs

### 2.1 Educational Spencer VM — `regex/spencer-vm.ts`

**Exports:** `SpencerVM` and `SpencerMatchResult`.

`new SpencerVM(ast, stepLimit = 100_000)` evaluates an AST with explicit continuations and increments a step counter on every node evaluation. This is the specification's `SPENCER_STEP_CAP = 100,000` default. On reaching the limit it sets `timedOut = true` and returns `matched: false`; callers can inspect `steps` and `maxStackDepth`.

Nested repetition can make execution exponential in the input. The educational simulator intentionally returns `false` for `lookaround` and `intersect`; it is not the production matcher. Worst-case time is exponential, while call/continuation space is proportional to evaluation depth and the active input/continuation state.

### 2.2 Product-NFA analysis — `regex/redos.ts`

**Exports:** `ReDoSAnalyzer`, `analyzeReDoS(ast)`, `ReDoSAnalysisResult`, and `ReDoSAmbiguityType` (`EDA`, `IDA`, or `SAFE`).

The analyzer builds a bounded product graph over pairs of NFA states and sampled minterm representatives. It looks for diverged cycles (EDA) and off-diagonal cycles (PDA, reported through the public `IDA` result type), then synthesizes a prefix, pump, failing suffix, and repeated attack witness. Implementation constants are `MAX_PRODUCT_NODES = 20,000`, `PUMP_COUNT = 28`, and a separate internal Spencer comparison cap of `50,000` steps.

For `P` product nodes, `k` sampled minterms, and at most `t` transitions per NFA state, graph construction has a conservative `O(P·k·t²)` edge-pair bound and `O(P + E)` space, where `E` is the stored edge count. BFS witness construction is linear in the visited graph.

**Failure boundary:** product-graph overflow currently produces no candidate and can yield the analyzer's `SAFE` result. That is a bounded heuristic result, not a completeness proof that no ambiguity exists; consumers must inspect the explanation and caps rather than treating every `SAFE` result as a formal proof.

### 2.3 AST repair — `regex/repair.ts`

**Exports:** `RegexScalpel`, `repairRegex(ast)`, and `ScalpelRepairResult`.

`RegexScalpel` applies NQ (nested quantifier flattening), QOD (overlapping disjunction simplification), and QOA (adjacent-repeat merging) transformations to the AST. It serializes and reparses the repaired pattern, runs `analyzeReDoS` again, and calls `proveEquivalence` on the original and repaired ASTs. The result includes `repairedAst`, `repairedPattern`, `appliedRules`, `repairedAmbiguity`, and `proof`.

The transformation itself is `O(a)` apart from range normalization; total time is `O(a + analysis + proof)` with the bounds above. Unknown AST discriminants throw instead of being silently discarded.

### 2.4 Hopcroft/product-DFA proof — `regex/hopcroft.ts`

**Exports:** `HopcroftEquivalenceProver`, `proveEquivalence(ast1, ast2)`, and `EquivalenceProofResult`.

The prover builds a joint minterm partition, determinizes both NFAs with `MAX_DFA_STATES = 4,096`, minimizes the resulting DFAs, and searches their product for a symmetric-difference witness:

$$L(D_1 \oplus D_2)=(L(D_1)\cap\overline{L(D_2)})\cup(\overline{L(D_1)}\cap L(D_2)).$$

Product BFS has `MAX_PRODUCT_BFS_STATES = 50,000`. An empty difference proves `EXACT_EQUIVALENT`. A one-sided witness produces `STRICT_SUPERSET` or `STRICT_SUBSET`; witnesses in both directions produce `INCOMPARABLE`. If determinization or BFS reaches a cap before exhaustion, the result is fail-closed: `equivalent: false`, `relation: "UNVERIFIABLE"`, and no unsound equivalence claim.

For `S <= 4,096` DFA states and `k` minterms, determinization has a conservative `O(S·k·(m + t))` time and `O(S·(m + k))` space bound per DFA. The set-based minimization implementation has a conservative worst-case `O(k·S³)` refinement bound and `O(k·S)` predecessor storage. Product BFS is `O(P·k)` time and `O(P)` parent/queue space with `P <= 50,000`.

---

## 3. Shadow Canonicalization and Bounded Decoding

### 3.1 Shadow view — `canonical/shadow.ts`

**API:** `ShadowCanonicalizer`, `canonicalizeShadow(source)`; the returned `ShadowMap` contract is defined in `types.ts`.

The canonicalizer makes one left-to-right pass. It strips Unicode Tag characters, variation selectors, BOM, zero-width space, and soft hyphen; preserves ZWNJ/ZWJ only immediately after one of the listed Indic viramas; maps fullwidth ASCII, selected mathematical alphanumeric symbols, and a small explicit homoglyph table; and records `shadowToOrig` offsets for projection back to source spans.

This is **single-pass and table-driven**, not a fixed-point pass or a complete UTS #39 implementation. Untouched source text remains available through the original input and projection map.

**Complexity:** `O(n)` time and `O(n)` space for the shadow string and offset array. `projectSpan` is `O(1)` after the map is built; an empty map projects to `{ start: 0, end: 0 }`.

### 3.2 Recursive decoder — `canonical/decoder.ts`

**Exports:** `RecursiveDecoder`, `decodeRecursive(input)`, and `DecodedLayer`.

Each layer tries, in order, percent decoding, `\uXXXX`/`\UXXXX` decoding, strict even-length hex decoding, and likely Base64 decoding. The loop accepts at most `MAX_DECODE_DEPTH = 3` layers. A candidate is rejected when its text exceeds `input.length * MAX_EXPANSION_RATIO` (`4x`) or `MAX_DECODED_SIZE = 16,384` (documented as bytes; the guard currently compares JavaScript string `.length`).

The returned array always includes the depth-0 `none` layer. On a cap or unsuccessful decode it stops and returns the layers accepted so far; this API does not emit a separate decode-cap alert.

**Complexity:** at most three decoding passes, so `O(3·n) = O(n)` scanning time for a bounded input, with `O(3·n)` layer storage bounded by the expansion and size guards. Base64 and percent decoding additionally depend on platform decoder cost.

---

## 4. Mathematical Validators, Token Efficiency, and Allowlists

### 4.1 Checksums — `detectors/checksums.ts`

**Exports:** `validateAadhaar`, `validateAadhaarVid`/`validateVid`, `validateGstin`/`validateGSTIN`, `validateLuhn`, `validateIban`/`validateIBAN`, `validateUsSsn`/`validateSsn`, and `validatePan`.

The checksum validators normalize by trimming and removing spaces, hyphens, tabs, CR, and LF, then uppercasing where applicable. `validatePan` separately trims and applies its uppercase structural check. Validation is `O(L)` time for an input of length `L`, with `O(L)` normalized-string space and `O(1)` working state.

- **Verhoeff D5:** with `d_i` read from right to left,
  $$s_0=0,\qquad s_{i+1}=D[s_i][P[i\bmod 8][d_i]],\qquad \text{valid}\iff s_n=0.$$
  Aadhaar requires 12 digits and VID requires 16 digits; the first digit must be in `2`–`9`.
- **GSTIN Mod-36:** after structural checks, the first 14 base-36 digits use alternating factors `1, 2`. For each digit `x`, the implementation adds `floor(x·factor/36) + (x·factor mod 36)` to `sum`; the expected check is `(36 - (sum mod 36)) mod 36`, encoded as `0`–`9` or `A`–`Z`.
- **Luhn Mod-10:** starting from the rightmost digit, every second digit is doubled and reduced by `9` when greater than `9`; the total must satisfy `sum mod 10 = 0`. Length must be 13–19 digits.
- **IBAN Mod-97-10:** move the first four characters to the end, expand `A`–`Z` to `10`–`35`, and reduce in bounded chunks. The country-specific length table is checked first; validity requires remainder `1` modulo `97`.
- **US SSN:** nine digits only, area not `000` or `666` and below `900`, group not `00`, and serial not `0000`.
- **PAN:** ten characters with five uppercase letters, the permitted fourth-letter set `ABCFGHLJPT`, four digits, and a final uppercase letter.

### 4.2 Subword efficiency and entropy — `detectors/bpe.ts`

**Exports:** `scoreTokenEfficiency`, `scoreBpe`, `BPEScorer`, and `EntropyScore`.

This is a deterministic greedy morpheme tokenizer, not a trained BPE model. It repeatedly takes the longest listed morpheme at the current position, falling back to one Unicode code point. For a non-allowlisted value:

$$H(x)=-\sum_c p_c\log_2 p_c,\qquad p_c=\frac{\operatorname{count}(c)}{|x|},\qquad
\operatorname{efficiency}(x)=\frac{\operatorname{charLength}}{\operatorname{tokenCount}}.$$

`charLength` is JavaScript UTF-16 length. Allowlisted values use `tokenCount = max(1, ceil(charLength / 4))` and are marked `suppressedByAllowlist: true`, `isLikelySecret: false`.

The secret heuristic first rejects values shorter than six characters or containing whitespace. With `coverage = coveredChars / value.length` and `H` as Shannon entropy, it then applies these source thresholds:

- hex-shaped value of length at least 8 and `H >= 2.1` → likely secret;
- `coverage >= 0.82` with no digit or symbol → not likely secret;
- digit and letter present, `H >= 2.15`, and `coverage < 0.65` → likely secret;
- length at least 12, `H >= 3.0`, a digit or symbol present, and `coverage < 0.5` → likely secret.

It does not use a single raw-entropy cutoff. Greedy segmentation is `O(L·M)` worst-case time for maximum morpheme length `M` (a fixed table constant), with `O(L)` temporary string space; entropy is `O(L)` time.

### 4.3 Structural allowlist — `detectors/allowlist.ts`

**Exports:** `checkAllowlist`, `isAllowlisted`, `Allowlist`, and `AllowlistReason`.

The allowlist recognizes UUID-shaped values, 40- and 64-character hexadecimal digests, supported SRI strings, semantic versions (including prerelease/build identifiers), and the two documented example keys. It returns a reason such as `UUID`, `GIT_SHA1`, `SHA256_OR_SRI`, `SEMVER`, or `EXAMPLE_KEY`.

Checks are `O(L)` time with `O(1)` additional working state apart from temporary normalized/split strings.

---

## 5. Streaming, JSON/MCP Framing, and Exfiltration Defense

### 5.1 Zero-idle redactor — `stream/redactor.ts`

**Exports:** `StreamRedactor`, `createStreamRedactor`, `StreamRedactorOptions`, `ExtendedStreamChunkResult`, and `RedactionEvent`.

The redactor carries one `ActiveCandidate` across chunks. When no candidate is active, it steps the combined automaton from the start state; an idle/dead result emits the character immediately. An active candidate is retained only while its DFA state is non-idle. `push` returns `emitted`, `output`, `redactions`, `findings`, and metrics including `heldChars` and `dfaStateIdle`; `flush` drains the remaining candidate.

Defaults and bounds are:

- idle safe prose: `heldChars = 0` and `dfaStateIdle = true`;
- active candidate cap: `maxActiveHoldbackChars = 4,096` (clamped to `0..4096`);
- emitted left-context ring: `leftContextWindowChars = 96` (clamped to `0..96`).

If the cap is exceeded, the redactor emits `[REDACTION_OVERFLOW]`, clears the candidate, and sets `refused = true` with `Active candidate exceeded the holdback limit`.

For a chunk with `c` code points and transition cost `T`, processing is `O(c·T + replay)` time. Auxiliary space is `O(H + C + V)`, where `H <= 4,096`, `C <= 96`, and `V` is the number of session-vault entries. The redactor's own `sessionVault` is a plain `Map<token, raw>` for `getVault`/`getVaultEntry`; it is not the encrypted `EphemeralAeadVault` and has no entry-count cap.

### 5.2 Pushdown JSON lexer — `stream/json-lexer.ts`

**Exports:** `PushdownJSONLexer`, `JSONLexerState`, and `JSONLexerChunkResult`.

The actual states are `ROOT`, `IN_STRING`, `IN_ESCAPE`, and `IN_UNICODE_HEX`. A backslash enters `IN_ESCAPE`; `u` or `U` enters `IN_UNICODE_HEX`; the escape is emitted only after the buffer reaches six UTF-16 code units (`\u` plus four hex digits). Other escapes are emitted after the second character. `process(chunk)` returns `emittedText` and `insideString`; `escapeForJSONString(raw)` separately applies RFC 8259 escaping for quotes, backslashes, controls, and other U+0000–U+001F characters.

Processing is `O(c)` time and `O(c)` output space, with constant lexer state plus a bounded escape buffer (at most six code units for Unicode escapes). This class tracks framing; it is not a complete JSON validator or parser.

### 5.3 Markdown/HTML guard — `stream/markdown-guard.ts`

**Exports:** `MarkdownExfiltrationGuard` and `ExfiltrationDetection`.

`detokenizeSafely(text, vault)` scans Markdown image destinations, Markdown link destinations, and HTML tags. Tokens found in those URL/attribute contexts are replaced with `[BLOCKED_EXFILTRATION]` and returned in `blockedExfiltrations`; tokens in ordinary prose and link anchor text are hydrated from the supplied map.

The ordinary prose path is linear, but the implementation uses `indexOf` and repeated `replaceAll` scans. A conservative worst-case bound is `O(n²·(1 + v))` time for text length `n` and `v` vault entries, with `O(n + b)` output/block-list space for `b` detections. It is a context guard, not a full Markdown parser; strict CSP remains necessary as defense in depth.

---

## 6. Cryptographic Custody, Tamper-Evident Audit, and SARIF

### 6.1 Ephemeral AEAD vault — `vault/aead.ts`

**Exports:** `EphemeralAeadVault` and `StoredVaultItem`.

`init()` generates a non-extractable AES-256-GCM key and a non-extractable HMAC-SHA-256 signing key. `vault(tokenId, rawSecret, details)` generates a unique random 12-byte IV, encrypts with additional authenticated data

```text
sessionId | boundary | entityType | tokenId
```

and stores `{ meta, iv, ciphertext, additionalData }` in an in-memory map. `computeBlindedFingerprint` returns the first eight HMAC-SHA-256 bytes as 16 hexadecimal characters. `unvault` authenticates/decrypts and returns `null` on failure; `destroy()` clears the map, IV set, keys, and initialization state.

Web Crypto operations dominate latency. Storage is `O(v)` entries with ciphertext size proportional to each plaintext plus the GCM tag; there is no persistent vault or entry cap in this class.

### 6.2 Audit ledger — `vault/audit.ts`

**Exports:** `AuditLedger`.

`append(event)` assigns `seq` and `timestampIso`, sorts payload keys for canonical JSON, and computes

$$H_i=\operatorname{SHA-256}(\operatorname{prevHashHex}_i\parallel\operatorname{canonicalJSON}(payload_i)),\qquad
\operatorname{prevHashHex}_0=\texttt{0}^{64}.$$

It signs the hexadecimal `entryHashHex` with Ed25519 and stores a base64url signature. `exportProofBundle()` returns the public JWK and entries. `AuditLedger.verifyProofBundle(bundle)` checks sequence order, every previous-hash link, every recomputed SHA-256 hash, and every signature with `crypto.subtle.verify`; it reports `firstTamperedSeq` on failure.

For `e` entries and payload size `s`, append/verify work is `O(e·(s + signature cost))`, with `O(e)` entry storage. Callers must supply only blinded fingerprints and non-sensitive metadata; the ledger does not sanitize arbitrary caller fields.

### 6.3 SARIF exporter — `sarif/exporter.ts`

**Exports:** `SarifExporter` with `exportSarif`, `exportFindings`, and `exportAuditLedger`.

The exporter emits OASIS SARIF `2.1.0` logs. `exportSarif` normalizes finding/redaction inputs and uses `tokenId` as the partial fingerprint; `exportAuditLedger` emits audit event metadata and `blindedFingerprint`. Raw `originalValue` is not copied into the normalized SARIF finding. Export is `O(f)` time and space for `f` findings or entries.

### 6.4 Cryptographic custody and audit flow

```mermaid
flowchart LR
    Raw["Raw value<br/>caller memory only"] --> Vault["EphemeralAeadVault<br/>AES-256-GCM + AAD"]
    Vault -->|"Opaque token + ciphertext"| Stream["Redacted LLM / MCP Stream"]
    Stream --> Guard{"Markdown / HTML URL context?"}
    Guard -->|"Safe prose"| Hydrate["Local hydration"]
    Guard -->|"Blocked URL or attribute"| Block["EXFIL_BLOCKED"]
    Vault -->|"Keyed HMAC-SHA-256<br/>16-hex fingerprint only"| Fingerprint["Blinded Fingerprint"]
    Fingerprint --> Ledger["AuditLedger<br/>SHA-256 previous-hash chain"]
    Ledger --> Sign["Ed25519 signature<br/>over entryHashHex"]
    Sign --> Bundle["AuditProofBundle<br/>public JWK + signed entries"]
    Bundle --> Sarif["SarifExporter<br/>OASIS SARIF 2.1.0"]
```

No raw-value arrow enters the audit ledger or SARIF exporter. The redactor's separate raw session map and the encrypted vault are distinct APIs and must be treated accordingly by callers.

---

## Implementation Boundaries

- The core has zero runtime npm dependencies and uses standard Web Crypto for the cryptographic classes.
- Parser, DFA, decoder, redactor, and proof limits are explicit resource boundaries; exceeding a limit must not be interpreted as a successful proof or a safe decode.
- The ReDoS analyzer is bounded and can report `SAFE` after product-graph overflow; Hopcroft equivalence proofs fail closed with `UNVERIFIABLE` on their caps.
- Browser ONNX NER is not implemented in this core. Deterministic structured detection does not replace IAM, provider retention controls, or a full Markdown/CSP security boundary.
