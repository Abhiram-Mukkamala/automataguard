/**
 * @file allowlist.ts
 * @description Deterministic allowlist to suppress false positives:
 * - UUID v1-v5 (e.g. 550e8400-e29b-41d4-a716-446655440000)
 * - Git Commit SHAs (40-char SHA-1, 64-char SHA-256)
 * - Subresource Integrity (SRI) hashes (sha256-..., sha384-..., sha512-...)
 * - Semver Version tags (v1.2.3, 2.0.0-rc.1)
 * Zero native RegExp usage.
 */

export class Allowlist {
  /**
   * Returns true if the token is an allowlisted benign pattern that should NOT be redacted as a secret.
   */
  public static isAllowlisted(token: string): boolean {
    const trimmed = token.trim();

    if (this.isUUID(trimmed)) return true;
    if (this.isGitCommitSHA(trimmed)) return true;
    if (this.isSRIHash(trimmed)) return true;
    if (this.isSemver(trimmed)) return true;

    return false;
  }

  /**
   * 8-4-4-4-12 hex format (36 chars)
   */
  public static isUUID(text: string): boolean {
    if (text.length !== 36) return false;
    for (let i = 0; i < 36; i++) {
      if (i === 8 || i === 13 || i === 18 || i === 23) {
        if (text[i] !== '-') return false;
      } else {
        const c = text.charCodeAt(i);
        const isHex =
          (c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66) || (c >= 0x41 && c <= 0x46);
        if (!isHex) return false;
      }
    }
    return true;
  }

  /**
   * 40 hex chars (SHA-1) or 64 hex chars (SHA-256)
   */
  public static isGitCommitSHA(text: string): boolean {
    if (text.length !== 40 && text.length !== 64) return false;
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      const isHex =
        (c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66) || (c >= 0x41 && c <= 0x46);
      if (!isHex) return false;
    }
    return true;
  }

  /**
   * SRI hashes starting with sha256-, sha384-, sha512-
   */
  public static isSRIHash(text: string): boolean {
    if (!text.startsWith('sha256-') && !text.startsWith('sha384-') && !text.startsWith('sha512-')) {
      return false;
    }
    const b64Part = text.slice(text.indexOf('-') + 1);
    return b64Part.length >= 40 && b64Part.length <= 90;
  }

  /**
   * Simple semver e.g. v1.2.3 or 2.1.0-beta.1
   */
  public static isSemver(text: string): boolean {
    let s = text.startsWith('v') || text.startsWith('V') ? text.slice(1) : text;
    const parts = s.split('.');
    if (parts.length < 2 || parts.length > 4) return false;

    // First two parts must be purely numeric
    for (let i = 0; i < 2; i++) {
      if (parts[i].length === 0) return false;
      for (let j = 0; j < parts[i].length; j++) {
        const c = parts[i].charCodeAt(j);
        if (c < 0x30 || c > 0x39) return false;
      }
    }
    return true;
  }
}
