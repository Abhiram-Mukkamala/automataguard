import type { BpeScoreResult } from '../types.ts';

export type AllowlistReason = NonNullable<BpeScoreResult['allowlistReason']>;

const EXAMPLE_KEYS: ReadonlySet<string> = new Set([
  'AKIAIOSFODNN7EXAMPLE',
  'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
]);

export function checkAllowlist(token: string): AllowlistReason | undefined {
  const value = token.trim();
  if (isUuid(value)) return 'UUID';
  if (isHexDigest(value, 40)) return 'GIT_SHA1';
  if (isHexDigest(value, 64)) return 'SHA256_OR_SRI';
  if (isSri(value)) return 'SHA256_OR_SRI';
  if (isSemver(value)) return 'SEMVER';
  if (EXAMPLE_KEYS.has(value)) return 'EXAMPLE_KEY';
  return undefined;
}

export function isAllowlisted(token: string): boolean {
  return checkAllowlist(token) !== undefined;
}

function isUuid(value: string): boolean {
  if (value.length !== 36) return false;
  for (let index = 0; index < value.length; index++) {
    const char = value[index];
    if (index === 8 || index === 13 || index === 18 || index === 23) {
      if (char !== '-') return false;
    } else if (char === undefined || hexValue(char) < 0) {
      return false;
    }
  }
  return true;
}

function isHexDigest(value: string, length: number): boolean {
  if (value.length !== length) return false;
  for (const char of value) if (hexValue(char) < 0) return false;
  return true;
}

function isSri(value: string): boolean {
  const separator = value.indexOf('-');
  if (separator < 0) return false;
  const algorithm = value.slice(0, separator);
  const digest = value.slice(separator + 1);
  const expectedLength = algorithm === 'sha256' ? 44 : algorithm === 'sha384' ? 64 : algorithm === 'sha512' ? 88 : 0;
  const expectedPadding = algorithm === 'sha256' ? 1 : algorithm === 'sha384' ? 0 : algorithm === 'sha512' ? 2 : -1;
  if (expectedLength === 0 || digest.length !== expectedLength) return false;
  let paddingStarted = false;
  let paddingCount = 0;
  for (const char of digest) {
    if (char === '=') {
      paddingStarted = true;
      paddingCount++;
    } else {
      if (paddingStarted || !isBase64Character(char)) return false;
    }
  }
  return paddingCount === expectedPadding;
}

function isBase64Character(char: string): boolean {
  const code = char.charCodeAt(0);
  return (
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    (code >= 0x30 && code <= 0x39) ||
    char === '+' ||
    char === '/'
  );
}

function isSemver(value: string): boolean {
  let text = value;
  if (text.startsWith('v') || text.startsWith('V')) text = text.slice(1);
  const plus = text.indexOf('+');
  const build = plus < 0 ? undefined : text.slice(plus + 1);
  if (plus >= 0) text = text.slice(0, plus);
  const dash = text.indexOf('-');
  const prerelease = dash < 0 ? undefined : text.slice(dash + 1);
  const core = dash < 0 ? text : text.slice(0, dash);
  const coreParts = core.split('.');
  if (coreParts.length !== 3 || !coreParts.every(isCanonicalNumericIdentifier)) return false;
  if (prerelease !== undefined && !isIdentifierList(prerelease, true)) return false;
  if (build !== undefined && !isIdentifierList(build, false)) return false;
  return true;
}

function isIdentifierList(value: string, disallowNumericLeadingZero: boolean): boolean {
  if (value.length === 0) return false;
  const identifiers = value.split('.');
  if (identifiers.some((identifier) => identifier.length === 0)) return false;
  for (const identifier of identifiers) {
    let numeric = true;
    for (const char of identifier) {
      const code = char.charCodeAt(0);
      const isDigit = code >= 0x30 && code <= 0x39;
      const isUpper = code >= 0x41 && code <= 0x5a;
      const isLower = code >= 0x61 && code <= 0x7a;
      if (!isDigit && !isUpper && !isLower && char !== '-') return false;
      if (!isDigit) numeric = false;
    }
    if (disallowNumericLeadingZero && numeric && identifier.length > 1 && identifier.startsWith('0')) return false;
  }
  return true;
}

function isCanonicalNumericIdentifier(value: string): boolean {
  if (value.length === 0 || (value.length > 1 && value.startsWith('0'))) return false;
  for (const char of value) {
    const code = char.charCodeAt(0);
    if (code < 0x30 || code > 0x39) return false;
  }
  return true;
}

function hexValue(char: string): number {
  const code = char.charCodeAt(0);
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x41 && code <= 0x46) return code - 0x41 + 10;
  if (code >= 0x61 && code <= 0x66) return code - 0x61 + 10;
  return -1;
}

export class Allowlist {
  public static isAllowlisted(token: string): boolean {
    return isAllowlisted(token);
  }

  public static isUUID(text: string): boolean {
    return isUuid(text);
  }

  public static isGitCommitSHA(text: string): boolean {
    return isHexDigest(text, 40) || isHexDigest(text, 64);
  }

  public static isSRIHash(text: string): boolean {
    return isSri(text);
  }

  public static isSemver(text: string): boolean {
    return isSemver(text);
  }
}
