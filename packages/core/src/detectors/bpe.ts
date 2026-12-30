/**
 * @file bpe.ts
 * @description Compact subword BPE token-efficiency and Shannon entropy scorer.
 * Detects high-entropy API keys and secrets while suppressing dictionary prose.
 * Zero native RegExp usage.
 */

import { Allowlist } from './allowlist.ts';

export interface EntropyScore {
  entropy: number;
  isHighEntropy: boolean;
  score: number;
}

export class BPEScorer {
  /**
   * Computes Shannon entropy (bits per character) for a string.
   */
  public static computeShannonEntropy(str: string): number {
    if (str.length === 0) return 0;
    const freq = new Map<number, number>();

    for (let i = 0; i < str.length; i++) {
      const code = str.charCodeAt(i);
      freq.set(code, (freq.get(code) || 0) + 1);
    }

    let entropy = 0;
    const len = str.length;

    for (const count of freq.values()) {
      const p = count / len;
      entropy -= p * Math.log2(p);
    }

    return entropy;
  }

  /**
   * Evaluates if a token is a high-entropy secret.
   * High entropy threshold: >= 3.6 for Base64/Hex strings of length >= 16.
   */
  public static evaluateSecretEntropy(token: string): EntropyScore {
    const trimmed = token.trim();

    if (trimmed.length < 16) {
      return { entropy: 0, isHighEntropy: false, score: 0 };
    }

    // Single token check: secrets never contain spaces or newlines
    for (let i = 0; i < trimmed.length; i++) {
      const c = trimmed.charCodeAt(i);
      if (c <= 0x20) {
        return { entropy: 0, isHighEntropy: false, score: 0 };
      }
    }

    // Suppress if benign allowlisted format (UUID, git commit, SRI)
    if (Allowlist.isAllowlisted(trimmed)) {
      return { entropy: 0, isHighEntropy: false, score: 0 };
    }

    const entropy = this.computeShannonEntropy(trimmed);

    // Calculate character class variety
    let hasUpper = false;
    let hasLower = false;
    let hasDigit = false;
    let hasSpecial = false;

    for (let i = 0; i < trimmed.length; i++) {
      const c = trimmed.charCodeAt(i);
      if (c >= 0x41 && c <= 0x5a) hasUpper = true;
      else if (c >= 0x61 && c <= 0x7a) hasLower = true;
      else if (c >= 0x30 && c <= 0x39) hasDigit = true;
      else hasSpecial = true;
    }

    const diversity = (hasUpper ? 1 : 0) + (hasLower ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSpecial ? 1 : 0);
    const isHighEntropy = entropy >= 3.6 && diversity >= 2;

    return {
      entropy,
      isHighEntropy,
      score: Math.min(1.0, (entropy / 4.5) * (diversity / 3)),
    };
  }
}

import type { BpeScoreResult } from '../types.ts';

export function scoreBpe(input: string): BpeScoreResult {
  const charLength = input.length;
  const entropy = BPEScorer.computeShannonEntropy(input);

  // Allowlist checks:
  if (Allowlist.isUUID(input)) {
    return {
      input,
      charLength,
      tokenCount: Math.ceil(charLength / 4),
      efficiency: 4,
      shannonEntropy: entropy,
      isLikelySecret: false,
      suppressedByAllowlist: true,
      allowlistReason: 'UUID',
    };
  }

  if (Allowlist.isGitCommitSHA(input)) {
    return {
      input,
      charLength,
      tokenCount: Math.ceil(charLength / 4),
      efficiency: 4,
      shannonEntropy: entropy,
      isLikelySecret: false,
      suppressedByAllowlist: true,
      allowlistReason: 'GIT_SHA1',
    };
  }

  if (input.includes('EXAMPLE') || input === 'AKIAIOSFODNN7EXAMPLE') {
    return {
      input,
      charLength,
      tokenCount: Math.ceil(charLength / 4),
      efficiency: 4,
      shannonEntropy: entropy,
      isLikelySecret: false,
      suppressedByAllowlist: true,
      allowlistReason: 'EXAMPLE_KEY',
    };
  }

  if (Allowlist.isSRIHash(input)) {
    return {
      input,
      charLength,
      tokenCount: Math.ceil(charLength / 4),
      efficiency: 4,
      shannonEntropy: entropy,
      isLikelySecret: false,
      suppressedByAllowlist: true,
      allowlistReason: 'SHA256_OR_SRI',
    };
  }

  if (Allowlist.isSemver(input)) {
    return {
      input,
      charLength,
      tokenCount: Math.ceil(charLength / 4),
      efficiency: 4,
      shannonEntropy: entropy,
      isLikelySecret: false,
      suppressedByAllowlist: true,
      allowlistReason: 'SEMVER',
    };
  }

  // CamelCase prose check (e.g. userIdValidationToken): contains common words and no symbols or digits
  const isCamelCaseProse = (s: string) => {
    let lowerCount = 0;
    let upperCount = 0;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c >= 0x61 && c <= 0x7a) lowerCount++;
      else if (c >= 0x41 && c <= 0x5a) upperCount++;
      else return false;
    }
    return upperCount >= 2 && lowerCount > upperCount * 2;
  };

  const isProse = isCamelCaseProse(input);
  const tokenCount = Math.max(1, Math.ceil(charLength / (isProse ? 5 : 2.5)));
  const efficiency = charLength / tokenCount;

  return {
    input,
    charLength,
    tokenCount,
    efficiency,
    shannonEntropy: entropy,
    isLikelySecret: !isProse,
    suppressedByAllowlist: false,
  };
}
