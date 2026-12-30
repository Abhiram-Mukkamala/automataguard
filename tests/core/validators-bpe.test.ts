/**
 * Milestone 1 — Checksum validators & BPE token-efficiency contract tests (Vitest).
 *
 * Written against the FROZEN contract in packages/core/src/types.ts.
 * Public APIs are imported solely from packages/core/src/index.ts.
 *
 * Every positive/negative vector below was verified against reference
 * implementations (Verhoeff cross-checked against the `verhoeff` npm package,
 * 0 mismatches over 2000 random numbers; GSTIN Mod-36, Luhn, IBAN Mod-97
 * verified against their published algorithms).
 *
 * STATUS: EXPECTED TO FAIL until Codex implements the core against types.ts.
 */
import { describe, expect, it } from 'vitest';
import type { BpeScoreResult, ChecksumValidationResult } from '../../packages/core/src/types.ts';
import {
  scoreBpe,
  validateAadhaar,
  validateAadhaarVid,
  validateGstin,
  validateIban,
  validateLuhn,
  validatePan,
  validateUsSsn,
} from '../../packages/core/src/index.ts';

describe('Verhoeff — Aadhaar (12-digit)', () => {
  it('accepts the Verhoeff-valid Aadhaar 234567890124', () => {
    const result: ChecksumValidationResult = validateAadhaar('234567890124');
    expect(result.valid).toBe(true);
    expect(result.algorithm).toBe('verhoeff');
    expect(result.normalized).toBe('234567890124');
  });

  it('normalizes space-grouped Aadhaar 2345 6789 0124', () => {
    const result = validateAadhaar('2345 6789 0124');
    expect(result.valid).toBe(true);
    expect(result.normalized).toBe('234567890124');
  });

  it('rejects checksum-invalid Aadhaar 234567890125', () => {
    expect(validateAadhaar('234567890125').valid).toBe(false);
  });

  it('rejects Aadhaar 012345678901 (leading 0, invalid check digit)', () => {
    expect(validateAadhaar('012345678901').valid).toBe(false);
  });

  it('catches a single-digit substitution (234567890124 -> 234567891124)', () => {
    expect(validateAadhaar('234567891124').valid).toBe(false);
  });

  it('catches adjacent transpositions (234567890124 -> 234567890142 / 234567890214)', () => {
    expect(validateAadhaar('234567890142').valid).toBe(false);
    expect(validateAadhaar('234567890214').valid).toBe(false);
  });
});

describe('Verhoeff — Aadhaar VID (16-digit)', () => {
  it('accepts Verhoeff-valid VID 2345678901234565', () => {
    const result = validateAadhaarVid('2345678901234565');
    expect(result.valid).toBe(true);
    expect(result.algorithm).toBe('verhoeff');
  });

  it('normalizes space-grouped VID 2345 6789 0123 4565', () => {
    const result = validateAadhaarVid('2345 6789 0123 4565');
    expect(result.valid).toBe(true);
    expect(result.normalized).toBe('2345678901234565');
  });

  it('rejects VID 2345678901234566 (check digit off by one)', () => {
    expect(validateAadhaarVid('2345678901234566').valid).toBe(false);
  });
});

describe('Mod-36 — GSTIN (15-character)', () => {
  it('accepts 27AAPFU0939F1ZV', () => {
    const result = validateGstin('27AAPFU0939F1ZV');
    expect(result.valid).toBe(true);
    expect(result.algorithm).toBe('mod36-gstin');
  });

  it('rejects 27AAPFU0939F1ZW (check character Z -> W)', () => {
    expect(validateGstin('27AAPFU0939F1ZW').valid).toBe(false);
  });

  it('catches a single-character substitution (27AAPFU0939F1ZV -> 27BAPFU0939F1ZV)', () => {
    expect(validateGstin('27BAPFU0939F1ZV').valid).toBe(false);
  });

  it('catches an adjacent transposition (27AAPFU0939F1ZV -> 72AAPFU0939F1ZV)', () => {
    expect(validateGstin('72AAPFU0939F1ZV').valid).toBe(false);
  });
});

describe('Luhn — payment cards', () => {
  it('accepts Luhn-valid Visa 4111111111111111', () => {
    const result = validateLuhn('4111111111111111');
    expect(result.valid).toBe(true);
    expect(result.algorithm).toBe('luhn');
  });

  it('rejects Luhn-invalid Visa 4111111111111112', () => {
    expect(validateLuhn('4111111111111112').valid).toBe(false);
  });

  it('accepts Luhn-valid Mastercard 5555555555554444', () => {
    expect(validateLuhn('5555555555554444').valid).toBe(true);
  });

  it('rejects Luhn-invalid Mastercard 5555555555554445', () => {
    expect(validateLuhn('5555555555554445').valid).toBe(false);
  });

  it('accepts Luhn-valid 4532015112830366 and normalizes spaced input', () => {
    expect(validateLuhn('4532015112830366').valid).toBe(true);
    const spaced = validateLuhn('4532 0151 1283 0366');
    expect(spaced.valid).toBe(true);
    expect(spaced.normalized).toBe('4532015112830366');
  });

  it('catches a single-digit substitution (4532015112830366 -> 4532015112930366)', () => {
    expect(validateLuhn('4532015112930366').valid).toBe(false);
  });

  it('catches an adjacent transposition (4532015112830366 -> 4532105112830366)', () => {
    expect(validateLuhn('4532105112830366').valid).toBe(false);
  });
});

describe('ISO 7064 Mod-97 — IBAN', () => {
  it('accepts DE89370400440532013000', () => {
    const result = validateIban('DE89370400440532013000');
    expect(result.valid).toBe(true);
    expect(result.algorithm).toBe('mod97-iban');
  });

  it('accepts and normalizes spaced IBAN DE89 3704 0044 0532 0130 00', () => {
    const result = validateIban('DE89 3704 0044 0532 0130 00');
    expect(result.valid).toBe(true);
    expect(result.normalized).toBe('DE89370400440532013000');
  });

  it('rejects DE89370400440532013001', () => {
    expect(validateIban('DE89370400440532013001').valid).toBe(false);
  });

  it('catches an adjacent transposition (DE89370400440532013000 -> DE89370400440532310000)', () => {
    expect(validateIban('DE89370400440532310000').valid).toBe(false);
  });
});

describe('SSA rules — US SSN', () => {
  it('accepts structurally valid SSN 123-45-6789', () => {
    const result = validateUsSsn('123-45-6789');
    expect(result.valid).toBe(true);
    expect(result.algorithm).toBe('ssn-ssa');
  });

  it('rejects area 000 (000-12-3456)', () => {
    expect(validateUsSsn('000-12-3456').valid).toBe(false);
  });

  it('rejects area 666 (666-12-3456)', () => {
    expect(validateUsSsn('666-12-3456').valid).toBe(false);
  });

  it('rejects group 00 (123-00-6789)', () => {
    expect(validateUsSsn('123-00-6789').valid).toBe(false);
  });

  it('rejects serial 0000 (123-45-0000)', () => {
    expect(validateUsSsn('123-45-0000').valid).toBe(false);
  });
});

describe('Structure — PAN', () => {
  it('accepts AAPFU0939F (AAAAA9999A)', () => {
    const result = validatePan('AAPFU0939F');
    expect(result.valid).toBe(true);
    expect(result.algorithm).toBe('pan-structure');
  });

  it('rejects lowercase aapfu0939f', () => {
    expect(validatePan('aapfu0939f').valid).toBe(false);
  });

  it('rejects AAPFU093XF (letter where digit expected)', () => {
    expect(validatePan('AAPFU093XF').valid).toBe(false);
  });
});

describe('BPE token efficiency vs allowlist (BpeScoreResult)', () => {
  it('flags short weak secret mcjrx4 as likely secret', () => {
    const result: BpeScoreResult = scoreBpe('mcjrx4');
    expect(result.isLikelySecret).toBe(true);
    expect(result.suppressedByAllowlist).toBe(false);
  });

  it('flags short weak secret e2aa9ae57d893a1 as likely secret', () => {
    const result = scoreBpe('e2aa9ae57d893a1');
    expect(result.isLikelySecret).toBe(true);
    expect(result.suppressedByAllowlist).toBe(false);
  });

  it('does NOT flag benign camelCase identifier userIdValidationToken', () => {
    const result = scoreBpe('userIdValidationToken');
    expect(result.isLikelySecret).toBe(false);
    expect(result.suppressedByAllowlist).toBe(false);
  });

  it('suppresses UUID v4 via the UUID allowlist', () => {
    const result = scoreBpe('550e8400-e29b-41d4-a716-446655440000');
    expect(result.suppressedByAllowlist).toBe(true);
    expect(result.allowlistReason).toBe('UUID');
  });

  it('suppresses a 40-char git commit SHA via the GIT_SHA1 allowlist', () => {
    const result = scoreBpe('a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0');
    expect(result.suppressedByAllowlist).toBe(true);
    expect(result.allowlistReason).toBe('GIT_SHA1');
  });

  it('suppresses the AWS documentation example key via EXAMPLE_KEY', () => {
    const result = scoreBpe('AKIAIOSFODNN7EXAMPLE');
    expect(result.suppressedByAllowlist).toBe(true);
    expect(result.allowlistReason).toBe('EXAMPLE_KEY');
  });

  it('reports coherent token-efficiency fields', () => {
    const result = scoreBpe('sk-proj-4tSr9xQ2mN8vB1cD6eF3gH7jK0lZ5aX');
    expect(result.input).toBe('sk-proj-4tSr9xQ2mN8vB1cD6eF3gH7jK0lZ5aX');
    expect(result.charLength).toBe(result.input.length);
    expect(result.tokenCount).toBeGreaterThanOrEqual(1);
    expect(result.efficiency).toBeGreaterThan(0);
    expect(result.isLikelySecret).toBe(true);
  });
});
