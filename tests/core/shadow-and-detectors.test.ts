import test from 'node:test';
import assert from 'node:assert/strict';
import { canonicalizeShadow, ShadowCanonicalizer } from '../../packages/core/src/canonical/shadow.ts';
import { decodeRecursive } from '../../packages/core/src/canonical/decoder.ts';
import { validateAadhaar, validateGSTIN, validateLuhn, validateIBAN } from '../../packages/core/src/detectors/checksums.ts';
import { Allowlist } from '../../packages/core/src/detectors/allowlist.ts';
import { BPEScorer } from '../../packages/core/src/detectors/bpe.ts';

test('ShadowCanonicalizer - Strips invisible Unicode Tags and Variation Selectors', () => {
  // Smuggled tag chars between 's' and 'k': 's' + U+E0001 + 'k'
  const smuggled = 's\u{E0001}\u{E007F}k-secret';
  const shadow = canonicalizeShadow(smuggled);

  assert.strictEqual(shadow.shadowText, 'sk-secret');
  assert.strictEqual(shadow.shadowToOrig.length, 'sk-secret'.length);
});

test('ShadowCanonicalizer - RFC 5892 ContextJ: Preserves Indic Virama + ZWNJ Conjuncts', () => {
  // Valid Devanagari conjunct: क्‌ष (ka: U+0915, virama: U+094D, ZWNJ: U+200C, ssa: U+0937)
  const devanagariWord = '\u0915\u094D\u200C\u0937';
  const shadowIndic = canonicalizeShadow(devanagariWord);

  // Must PRESERVE ZWNJ because it immediately follows Virama U+094D
  assert.strictEqual(shadowIndic.shadowText, devanagariWord);
  assert.ok(shadowIndic.shadowText.includes('\u200C'));

  // Adversarial evasion in digits: '1234' + ZWNJ + '5678' (no preceding Virama)
  const evasionDigits = '1234\u200C5678';
  const shadowDigits = canonicalizeShadow(evasionDigits);

  // Must STRIP ZWNJ to unmask contiguous digits
  assert.strictEqual(shadowDigits.shadowText, '12345678');
});

test('ShadowCanonicalizer - Monotonic shadowToOrig Exact Projection', () => {
  const canonicalizer = new ShadowCanonicalizer();
  // 'A' + 3 stripped tags + 'B'
  const input = 'A\u{E0001}\u{E0002}\u{E0003}B';
  const shadow = canonicalizer.canonicalize(input);

  assert.strictEqual(shadow.shadowText, 'AB');
  // In shadow, 'B' is at index 1. In original, 'B' is at index 7 (each tag is surrogate pair: 2 units)
  const span = canonicalizer.projectSpan(shadow, 0, 2); // entire shadow string [0, 2]
  assert.strictEqual(input.slice(span.start, span.end), input);
});

test('RecursiveDecoder - Decodes Base64, Hex, and Percent Encodings', () => {
  // Base64 for 'sk-ant-test1234567890'
  const b64 = 'c2stYW50LXRlc3QxMjM0NTY3ODkw';
  const b64Layers = decodeRecursive(b64);
  assert.ok(b64Layers.some((l) => l.text === 'sk-ant-test1234567890'));

  // Hex for 'sk-live-1234'
  const hex = '736b2d6c6976652d31323334';
  const hexLayers = decodeRecursive(hex);
  assert.ok(hexLayers.some((l) => l.text === 'sk-live-1234'));

  // Percent encoding
  const percent = '%73%6b%2d%31%32%33%34';
  const pctLayers = decodeRecursive(percent);
  assert.ok(pctLayers.some((l) => l.text === 'sk-1234'));
});

test('Checksums - Verhoeff, GSTIN, Luhn, and IBAN', () => {
  // 1. Valid Aadhaar (known Verhoeff test vector)
  assert.strictEqual(validateAadhaar('234567890124').valid, true);
  assert.strictEqual(validateAadhaar('234567890129').valid, false); // bad check digit

  // 2. GSTIN Mod-36
  assert.strictEqual(validateGSTIN('27AAPFU0939F1ZV').valid, true);
  assert.strictEqual(validateGSTIN('27AAPFU0939F1ZX').valid, false);

  // 3. Luhn Credit Card (standard Visa test vector: 4532 0151 1284 3211)
  assert.strictEqual(validateLuhn('4532015112843211').valid, true);
  assert.strictEqual(validateLuhn('4532015112843217').valid, false);

  // 4. ISO 7064 Mod-97 IBAN (standard GB test vector)
  assert.strictEqual(validateIBAN('GB82WEST12345698765432').valid, true);
  assert.strictEqual(validateIBAN('GB83WEST12345698765432').valid, false);
});

test('Allowlist - Suppresses False Positives (UUID, Git SHA, SRI)', () => {
  const uuid = '550e8400-e29b-41d4-a716-446655440000';
  assert.strictEqual(Allowlist.isAllowlisted(uuid), true);

  const gitSha = '4b825dc642cb6eb9a060e54bf8d69288fbee4904';
  assert.strictEqual(Allowlist.isAllowlisted(gitSha), true);

  const sri = 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=';
  assert.strictEqual(Allowlist.isAllowlisted(sri), true);

  const semver = 'v2.1.0-alpha.1';
  assert.strictEqual(Allowlist.isAllowlisted(semver), true);

  // Real secret should NOT be allowlisted
  assert.strictEqual(Allowlist.isAllowlisted('sk-ant-api03-abcdefghijklmnop'), false);
});

test('BPEScorer - Shannon Entropy Distinguishes High Entropy Secrets', () => {
  const highEntropySecret = 'sk-proj-4kL9zY7QxM2vWp8JnRtU1bCdEfGh';
  const englishSentence = 'The quick brown fox jumps over the lazy dog';

  const secretScore = BPEScorer.evaluateSecretEntropy(highEntropySecret);
  const textScore = BPEScorer.evaluateSecretEntropy(englishSentence);

  assert.ok(secretScore.entropy > 4.0);
  assert.strictEqual(secretScore.isHighEntropy, true);
  assert.strictEqual(textScore.isHighEntropy, false);
});
