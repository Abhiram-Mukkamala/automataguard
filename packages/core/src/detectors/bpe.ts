import type { BpeScoreResult } from '../types.ts';
import { checkAllowlist } from './allowlist.ts';

export interface EntropyScore {
  readonly entropy: number;
  readonly isHighEntropy: boolean;
  readonly score: number;
}

const MORPHEMES: readonly string[] = [
  'authentication', 'authorization', 'configuration', 'environment', 'transaction', 'identifier',
  'validation', 'encryption', 'decryption', 'signature', 'credential', 'permission', 'password',
  'username', 'security', 'account', 'address', 'payment', 'customer', 'response', 'request',
  'database', 'function', 'component', 'interface', 'context', 'provider', 'controller', 'service',
  'endpoint', 'utility', 'manager', 'factory', 'handler', 'gateway', 'network', 'private', 'public',
  'secret', 'access', 'refresh', 'session', 'cookie', 'header', 'payload', 'message', 'stream',
  'token', 'value', 'object', 'array', 'string', 'number', 'boolean', 'result', 'status', 'error',
  'warning', 'success', 'failure', 'create', 'update', 'delete', 'remove', 'insert', 'select',
  'return', 'import', 'export', 'async', 'await', 'class', 'type', 'const', 'let', 'var', 'new',
  'get', 'set', 'is', 'has', 'can', 'should', 'will', 'with', 'from', 'into', 'data', 'file',
  'path', 'name', 'user', 'admin', 'group', 'role', 'scope', 'grant', 'check', 'verify', 'parse',
  'match', 'find', 'read', 'write', 'send', 'receive', 'open', 'close', 'start', 'stop', 'load',
  'save', 'build', 'test', 'run', 'log', 'time', 'date', 'key', 'id', 'api', 'http', 'json',
  'regex', 'rule', 'safe', 'valid', 'invalid', 'core', 'index', 'text', 'code', 'byte', 'char',
  'case', 'lower', 'upper', 'first', 'last', 'next', 'previous', 'total', 'count', 'length',
  'min', 'max', 'base', 'hash', 'digest', 'crypto', 'cipher', 'random', 'streaming', 'redact',
  'automata', 'automaton', 'security', 'workbench', 'enterprise', 'document', 'processor',
  'ing', 'tion', 'ment', 'able', 'ible', 'ness', 'less', 'ful', 'pre', 'post', 'anti', 'un',
  're', 'ed', 'er', 'ers', 'ly', 's', 'es', 'en', 'al', 'ic', 'ist', 'ize', 'ise', 'ify',
];

const MORPHEME_SET: ReadonlySet<string> = new Set(MORPHEMES);
const LONGEST_MORPHEME = MORPHEMES.reduce((max, item) => Math.max(max, item.length), 0);

function entropyOf(value: string): number {
  const frequency = new Map<string, number>();
  let length = 0;
  for (const char of value) {
    frequency.set(char, (frequency.get(char) ?? 0) + 1);
    length++;
  }
  if (length === 0) return 0;
  let entropy = 0;
  for (const count of frequency.values()) {
    const probability = count / length;
    entropy -= probability * Math.log2(probability);
  }
  return entropy;
}

function greedyTokenize(value: string): { readonly count: number; readonly coveredChars: number } {
  const lower = value.toLowerCase();
  let index = 0;
  let tokenCount = 0;
  let coveredChars = 0;
  while (index < lower.length) {
    let bestLength = 0;
    const remainingLength = Math.min(LONGEST_MORPHEME, lower.length - index);
    for (let length = remainingLength; length > 0; length--) {
      if (MORPHEME_SET.has(lower.slice(index, index + length))) {
        bestLength = length;
        break;
      }
    }
    if (bestLength > 0) {
      index += bestLength;
      coveredChars += bestLength;
      tokenCount++;
    } else {
      const codePoint = lower.codePointAt(index);
      if (codePoint === undefined) break;
      const width = codePoint > 0xffff ? 2 : 1;
      index += width;
      tokenCount++;
    }
  }
  return { count: tokenCount, coveredChars };
}

function hasCharacterClass(value: string, predicate: (codePoint: number) => boolean): boolean {
  for (const char of value) if (predicate(char.codePointAt(0) ?? 0)) return true;
  return false;
}

function isLikelySecret(value: string, entropy: number, coveredChars: number): boolean {
  if (value.length < 6) return false;
  if (hasCharacterClass(value, isWhitespace)) return false;
  const hasDigit = hasCharacterClass(value, (code) => code >= 0x30 && code <= 0x39);
  const hasLetter = hasCharacterClass(
    value,
    (code) => (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a),
  );
  const hasSymbol = hasCharacterClass(value, (code) => {
    const digit = code >= 0x30 && code <= 0x39;
    const upper = code >= 0x41 && code <= 0x5a;
    const lower = code >= 0x61 && code <= 0x7a;
    return !digit && !upper && !lower;
  });
  const coverage = coveredChars / Math.max(1, value.length);
  const hexShape = value.length >= 8 && [...value].every((char) => {
    const code = char.toLowerCase().charCodeAt(0);
    return (code >= 0x30 && code <= 0x39) || (code >= 0x61 && code <= 0x66);
  });
  if (hexShape && entropy >= 2.1) return true;
  if (coverage >= 0.82 && !hasDigit && !hasSymbol) return false;
  if (hasDigit && hasLetter && entropy >= 2.15 && coverage < 0.65) return true;
  return value.length >= 12 && entropy >= 3.0 && (hasSymbol || hasDigit) && coverage < 0.5;
}

function isWhitespace(codePoint: number): boolean {
  return (
    codePoint <= 0x20 ||
    codePoint === 0x00a0 ||
    codePoint === 0x1680 ||
    (codePoint >= 0x2000 && codePoint <= 0x200a) ||
    codePoint === 0x2028 ||
    codePoint === 0x2029 ||
    codePoint === 0x202f ||
    codePoint === 0x205f ||
    codePoint === 0x3000 ||
    codePoint === 0xfeff
  );
}

export function scoreTokenEfficiency(input: string): BpeScoreResult {
  const charLength = input.length;
  const allowlistReason = checkAllowlist(input);
  const shannonEntropy = entropyOf(input);
  if (allowlistReason !== undefined) {
    const tokenCount = Math.max(1, Math.ceil(charLength / 4));
    return {
      input,
      charLength,
      tokenCount,
      efficiency: charLength / tokenCount,
      shannonEntropy,
      isLikelySecret: false,
      suppressedByAllowlist: true,
      allowlistReason,
    };
  }

  const segmented = greedyTokenize(input);
  const tokenCount = segmented.count;
  const likelySecret = isLikelySecret(input, shannonEntropy, segmented.coveredChars);
  return {
    input,
    charLength,
    tokenCount,
    efficiency: tokenCount === 0 ? 0 : charLength / tokenCount,
    shannonEntropy,
    isLikelySecret: likelySecret,
    suppressedByAllowlist: false,
  };
}

export const scoreBpe = scoreTokenEfficiency;

export class BPEScorer {
  public static computeShannonEntropy(value: string): number {
    return entropyOf(value);
  }

  public static evaluateSecretEntropy(token: string): EntropyScore {
    const result = scoreTokenEfficiency(token);
    return {
      entropy: result.shannonEntropy,
      isHighEntropy: result.isLikelySecret,
      score: Math.min(1, result.shannonEntropy / 5),
    };
  }
}
