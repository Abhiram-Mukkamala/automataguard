import type { ChecksumValidationResult } from '../types.ts';

const VERHOEFF_D: readonly (readonly number[])[] = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
  [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
  [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
  [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
  [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];

const VERHOEFF_P: readonly (readonly number[])[] = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
  [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
  [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
  [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

const IBAN_LENGTHS: Readonly<Record<string, number>> = {
  AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22, BH: 22,
  BI: 27, BR: 29, BY: 28, CH: 21, CR: 22, CY: 28, CZ: 24, DE: 22, DJ: 27,
  DK: 18, DO: 28, EE: 20, EG: 29, ES: 24, FI: 18, FK: 18, FO: 18, FR: 27,
  GB: 22, GE: 22, GI: 23, GL: 18, GR: 27, GT: 28, HN: 28, HR: 21, HU: 28,
  IE: 22, IL: 23, IQ: 23, IS: 26, IT: 27, JO: 30, KW: 30, KZ: 20, LB: 28,
  LC: 32, LI: 21, LT: 20, LU: 20, LV: 21, LY: 25, MC: 27, MD: 24, ME: 22,
  MK: 19, MN: 20, MR: 27, MT: 31, MU: 30, NI: 32, NL: 18, NO: 15, OM: 23,
  PK: 24, PL: 28, PS: 29, PT: 25, QA: 29, RO: 24, RS: 22, RU: 33, SA: 24,
  SC: 31, SD: 18, SE: 24, SI: 19, SK: 24, SM: 27, SO: 23, ST: 25, SV: 28,
  TL: 23, TN: 24, TR: 26, UA: 29, VA: 22, VG: 24, XK: 20, YE: 30,
};

function normalize(value: string): string {
  let normalized = '';
  for (const char of value.trim()) {
    if (char !== ' ' && char !== '-' && char !== '\t' && char !== '\r' && char !== '\n') {
      normalized += char.toUpperCase();
    }
  }
  return normalized;
}

function validation(
  valid: boolean,
  normalized: string,
  algorithm: ChecksumValidationResult['algorithm'],
  reason?: string,
): ChecksumValidationResult {
  if (reason === undefined) return { valid, normalized, algorithm };
  return { valid, normalized, algorithm, reason };
}

function isDigits(value: string, start: number, end: number): boolean {
  for (let i = start; i < end; i++) {
    const code = value.charCodeAt(i);
    if (code < 0x30 || code > 0x39) return false;
  }
  return true;
}

function isUpperAlpha(value: string, start: number, end: number): boolean {
  for (let i = start; i < end; i++) {
    const code = value.charCodeAt(i);
    if (code < 0x41 || code > 0x5a) return false;
  }
  return true;
}

function verhoeffValid(value: string): boolean {
  let state = 0;
  for (let index = 0; index < value.length; index++) {
    const digit = value.charCodeAt(value.length - 1 - index) - 0x30;
    if (digit < 0 || digit > 9) return false;
    const permutation = VERHOEFF_P[index % 8];
    if (permutation === undefined) return false;
    const permuted = permutation[digit];
    const row = VERHOEFF_D[state];
    if (permuted === undefined || row === undefined) return false;
    const next = row[permuted];
    if (next === undefined) return false;
    state = next;
  }
  return state === 0;
}

function startsWithAllowedAadhaarDigit(value: string): boolean {
  const first = value.charCodeAt(0);
  return first >= 0x32 && first <= 0x39;
}

export function validateAadhaar(input: string): ChecksumValidationResult {
  const value = normalize(input);
  const valid = value.length === 12 && startsWithAllowedAadhaarDigit(value) && verhoeffValid(value);
  return validation(valid, value, 'verhoeff', valid ? undefined : 'Aadhaar format or Verhoeff check digit is invalid');
}

export function validateAadhaarVid(input: string): ChecksumValidationResult {
  const value = normalize(input);
  const valid = value.length === 16 && startsWithAllowedAadhaarDigit(value) && verhoeffValid(value);
  return validation(valid, value, 'verhoeff', valid ? undefined : 'Aadhaar VID format or Verhoeff check digit is invalid');
}

function base36Value(char: string): number {
  const code = char.charCodeAt(0);
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x41 && code <= 0x5a) return code - 0x41 + 10;
  return -1;
}

function gstinStructureValid(value: string): boolean {
  if (value.length !== 15 || !isDigits(value, 0, 2) || !isUpperAlpha(value, 2, 7)) return false;
  const state = Number(value.slice(0, 2));
  if (!((state >= 1 && state <= 38) || value.slice(0, 2) === '97' || value.slice(0, 2) === '99')) return false;
  if (!'ABCFGHLJPT'.includes(value[5] ?? '')) return false;
  if (!isUpperAlpha(value, 6, 7) || !isDigits(value, 7, 11) || value.slice(7, 11) === '0000') return false;
  if (!isUpperAlpha(value, 11, 12)) return false;
  const entity = value.charCodeAt(12);
  const entityIsDigit = entity >= 0x31 && entity <= 0x39;
  const entityIsAlpha = entity >= 0x41 && entity <= 0x5a;
  return (entityIsDigit || entityIsAlpha) && value[13] === 'Z' && base36Value(value[14] ?? '') >= 0;
}

export function validateGstin(input: string): ChecksumValidationResult {
  const value = normalize(input);
  if (!gstinStructureValid(value)) {
    return validation(false, value, 'mod36-gstin', 'GSTIN structure is invalid');
  }
  let sum = 0;
  let factor = 1;
  for (let index = 0; index < 14; index++) {
    const char = value[index] ?? '';
    const digit = base36Value(char);
    if (digit < 0) return validation(false, value, 'mod36-gstin', 'GSTIN contains an invalid character');
    const product = digit * factor;
    sum += Math.floor(product / 36) + (product % 36);
    factor = factor === 1 ? 2 : 1;
  }
  const check = (36 - (sum % 36)) % 36;
  const expected = check < 10 ? String.fromCharCode(0x30 + check) : String.fromCharCode(0x41 + check - 10);
  const valid = value[14] === expected;
  return validation(valid, value, 'mod36-gstin', valid ? undefined : 'GSTIN Mod-36 check digit is invalid');
}

export const validateGSTIN = validateGstin;

export function validateLuhn(input: string): ChecksumValidationResult {
  const value = normalize(input);
  if (value.length < 13 || value.length > 19) {
    return validation(false, value, 'luhn', 'Card number must contain 13 to 19 digits');
  }
  let sum = 0;
  let double = false;
  for (let index = value.length - 1; index >= 0; index--) {
    const digit = value.charCodeAt(index) - 0x30;
    if (digit < 0 || digit > 9) return validation(false, value, 'luhn', 'Card number must contain digits only');
    let valueToAdd = digit;
    if (double) {
      valueToAdd *= 2;
      if (valueToAdd > 9) valueToAdd -= 9;
    }
    sum += valueToAdd;
    double = !double;
  }
  const valid = sum % 10 === 0;
  return validation(valid, value, 'luhn', valid ? undefined : 'Luhn check digit is invalid');
}

function ibanMod97(value: string): number | null {
  const rearranged = value.slice(4) + value.slice(0, 4);
  let remainder = 0;
  let chunkValue = 0;
  let chunkDigits = 0;
  const commitChunk = (): void => {
    if (chunkDigits === 0) return;
    let scale = 1;
    for (let i = 0; i < chunkDigits; i++) scale *= 10;
    remainder = (remainder * scale + chunkValue) % 97;
    chunkValue = 0;
    chunkDigits = 0;
  };

  for (const char of rearranged) {
    const code = char.charCodeAt(0);
    let expansion: number;
    let digitCount: number;
    if (code >= 0x30 && code <= 0x39) {
      expansion = code - 0x30;
      digitCount = 1;
    } else if (code >= 0x41 && code <= 0x5a) {
      expansion = code - 0x41 + 10;
      digitCount = 2;
    } else {
      return null;
    }
    if (chunkDigits + digitCount > 7) commitChunk();
    if (digitCount === 2) chunkValue = chunkValue * 100 + expansion;
    else chunkValue = chunkValue * 10 + expansion;
    chunkDigits += digitCount;
  }
  commitChunk();
  return remainder;
}

export function validateIban(input: string): ChecksumValidationResult {
  const value = normalize(input);
  const expectedLength = IBAN_LENGTHS[value.slice(0, 2)];
  if (expectedLength === undefined || value.length !== expectedLength) {
    return validation(false, value, 'mod97-iban', 'IBAN country code or length is invalid');
  }
  if (!isUpperAlpha(value, 0, 2) || !isDigits(value, 2, 4)) {
    return validation(false, value, 'mod97-iban', 'IBAN country code or check digits are invalid');
  }
  const remainder = ibanMod97(value);
  if (remainder === null) return validation(false, value, 'mod97-iban', 'IBAN contains non-alphanumeric characters');
  const valid = remainder === 1;
  return validation(valid, value, 'mod97-iban', valid ? undefined : 'IBAN Mod-97 remainder is not 1');
}

export const validateIBAN = validateIban;

export function validateUsSsn(input: string): ChecksumValidationResult {
  const value = normalize(input);
  const digitsOnly = value.length === 9 && isDigits(value, 0, value.length);
  if (!digitsOnly) return validation(false, value, 'ssn-ssa', 'SSN must contain nine digits');
  const area = Number(value.slice(0, 3));
  const valid = area !== 0 && area !== 666 && area < 900 && value.slice(3, 5) !== '00' && value.slice(5, 9) !== '0000';
  return validation(valid, value, 'ssn-ssa', valid ? undefined : 'SSN allocation rules are violated');
}

export const validateSsn = validateUsSsn;
export const validateVid = validateAadhaarVid;

export function validatePan(input: string): ChecksumValidationResult {
  const value = input.trim();
  const valid =
    value.length === 10 &&
    isUpperAlpha(value, 0, 5) &&
    'ABCFGHLJPT'.includes(value[3] ?? '') &&
    isDigits(value, 5, 9) &&
    isUpperAlpha(value, 9, 10);
  return validation(valid, value, 'pan-structure', valid ? undefined : 'PAN structure is invalid');
}
