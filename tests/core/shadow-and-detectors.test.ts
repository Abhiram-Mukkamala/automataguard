import { test, expect } from 'vitest';
import { canonicalizeShadow, ShadowCanonicalizer } from '../../packages/core/src/canonical/shadow.ts';
import { decodeRecursive } from '../../packages/core/src/canonical/decoder.ts';
import { validateAadhaar, validateGSTIN, validateLuhn, validateIBAN } from '../../packages/core/src/detectors/checksums.ts';
import { Allowlist } from '../../packages/core/src/detectors/allowlist.ts';
import { BPEScorer } from '../../packages/core/src/detectors/bpe.ts';

test('ShadowCanonicalizer - Strips invisible Unicode Tags and Variation Selectors', () => {
  const smuggled = 's\u{E0001}\u{E007F}k-secret';
  const shadow = canonicalizeShadow(smuggled);

  expect(shadow.shadowText).toBe('sk-secret');
  expect(shadow.shadowToOrig.length).toBe('sk-secret'.length);
});

test('ShadowCanonicalizer - RFC 5892 ContextJ: Preserves Indic Virama + ZWNJ Conjuncts', () => {
  const devanagariWord = '\u0915\u094D\u200C\u0937';
  const shadowIndic = canonicalizeShadow(devanagariWord);

  expect(shadowIndic.shadowText).toBe(devanagariWord);
  expect(shadowIndic.shadowText.includes('\u200C')).toBe(true);

  const evasionDigits = '1234\u200C5678';
  const shadowDigits = canonicalizeShadow(evasionDigits);

  expect(shadowDigits.shadowText).toBe('12345678');
});

test('ShadowCanonicalizer - Monotonic shadowToOrig Exact Projection', () => {
  const canonicalizer = new ShadowCanonicalizer();
  const input = 'A\u{E0001}\u{E0002}\u{E0003}B';
  const shadow = canonicalizer.canonicalize(input);

  expect(shadow.shadowText).toBe('AB');
  const span = canonicalizer.projectSpan(shadow, 0, 2);
  expect(input.slice(span.start, span.end)).toBe(input);
});

test('RecursiveDecoder - Decodes Base64, Hex, and Percent Encodings', () => {
  const b64 = 'c2stYW50LXRlc3QxMjM0NTY3ODkw';
  const b64Layers = decodeRecursive(b64);
  expect(b64Layers.some((l) => l.text === 'sk-ant-test1234567890')).toBe(true);

  const hex = '736b2d6c6976652d31323334';
  const hexLayers = decodeRecursive(hex);
  expect(hexLayers.some((l) => l.text === 'sk-live-1234')).toBe(true);

  const percent = '%73%6b%2d%31%32%33%34';
  const pctLayers = decodeRecursive(percent);
  expect(pctLayers.some((l) => l.text === 'sk-1234')).toBe(true);
});

test('Checksums - Verhoeff, GSTIN, Luhn, and IBAN', () => {
  expect(validateAadhaar('234567890124').valid).toBe(true);
  expect(validateAadhaar('234567890129').valid).toBe(false);

  expect(validateGSTIN('27AAPFU0939F1ZV').valid).toBe(true);
  expect(validateGSTIN('27AAPFU0939F1ZX').valid).toBe(false);

  expect(validateLuhn('4532015112843211').valid).toBe(true);
  expect(validateLuhn('4532015112843217').valid).toBe(false);

  expect(validateIBAN('GB82WEST12345698765432').valid).toBe(true);
  expect(validateIBAN('GB83WEST12345698765432').valid).toBe(false);
});

test('Allowlist - Suppresses False Positives (UUID, Git SHA, SRI)', () => {
  const uuid = '550e8400-e29b-41d4-a716-446655440000';
  expect(Allowlist.isAllowlisted(uuid)).toBe(true);

  const gitSha = '4b825dc642cb6eb9a060e54bf8d69288fbee4904';
  expect(Allowlist.isAllowlisted(gitSha)).toBe(true);

  const sri = 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=';
  expect(Allowlist.isAllowlisted(sri)).toBe(true);

  const semver = 'v2.1.0-alpha.1';
  expect(Allowlist.isAllowlisted(semver)).toBe(true);

  expect(Allowlist.isAllowlisted('sk-ant-api03-abcdefghijklmnop')).toBe(false);
});

test('BPEScorer - Shannon Entropy Distinguishes High Entropy Secrets', () => {
  const highEntropySecret = 'sk-proj-4kL9zY7QxM2vWp8JnRtU1bCdEfGh';
  const englishSentence = 'The quick brown fox jumps over the lazy dog';

  const secretScore = BPEScorer.evaluateSecretEntropy(highEntropySecret);
  const textScore = BPEScorer.evaluateSecretEntropy(englishSentence);

  expect(secretScore.entropy).toBeGreaterThan(4.0);
  expect(secretScore.isHighEntropy).toBe(true);
  expect(textScore.isHighEntropy).toBe(false);
});
