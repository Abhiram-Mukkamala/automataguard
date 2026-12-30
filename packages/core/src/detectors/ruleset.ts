/**
 * @file ruleset.ts
 * @description Built-in DLP rules for India KYC, Global PII, and API Secrets.
 * Zero native RegExp usage.
 */

import type { RuleDefinition } from '../types.ts';
import { validateAadhaar, validateGSTIN, validateLuhn, validateIBAN } from './checksums.ts';

export const BUILTIN_RULES: RuleDefinition[] = [
  // --- INDIA KYC ---
  {
    id: 'INDIA_AADHAAR',
    name: 'Indian Aadhaar Number',
    pattern: '[2-9]\\d{3}\\s?\\d{4}\\s?\\d{4}',
    confidence: 'high',
    category: 'india_kyc',
    validator: validateAadhaar,
  },
  {
    id: 'INDIA_PAN',
    name: 'Indian Permanent Account Number (PAN)',
    pattern: '[A-Z]{5}\\d{4}[A-Z]',
    confidence: 'high',
    category: 'india_kyc',
    validator: (pan: string) => {
      const clean = pan.trim().toUpperCase();
      if (clean.length !== 10) return false;
      // 4th char is entity status: P (Individual), C (Company), H (HUF), F (Firm), etc.
      const fourth = clean[3];
      return 'PCHFABLTJG'.includes(fourth);
    },
  },
  {
    id: 'INDIA_GSTIN',
    name: 'Indian GSTIN',
    pattern: '\\d{2}[A-Z]{5}\\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]',
    confidence: 'high',
    category: 'india_kyc',
    validator: validateGSTIN,
  },
  {
    id: 'INDIA_PASSPORT',
    name: 'Indian Passport Number',
    pattern: '[A-PR-WYa-pr-wy][1-9]\\d{7}',
    confidence: 'medium',
    category: 'india_kyc',
  },
  {
    id: 'INDIA_VOTER_ID',
    name: 'Indian Voter ID (EPIC)',
    pattern: '[A-Z]{3}\\d{7}',
    confidence: 'medium',
    category: 'india_kyc',
  },

  // --- PAYMENT & FINANCIAL ---
  {
    id: 'PAYMENT_CARD',
    name: 'Payment Card (Visa/Mastercard/Amex/RuPay)',
    pattern: '(?:4\\d{12}(?:\\d{3})?|5[1-5]\\d{14}|3[47]\\d{13}|6(?:011|5\\d{2})\\d{12})',
    confidence: 'high',
    category: 'payment',
    validator: validateLuhn,
  },
  {
    id: 'GLOBAL_IBAN',
    name: 'International Bank Account Number (IBAN)',
    pattern: '[A-Z]{2}\\d{2}[A-Z0-9]{11,30}',
    confidence: 'high',
    category: 'payment',
    validator: validateIBAN,
  },

  // --- API SECRETS ---
  {
    id: 'OPENAI_API_KEY',
    name: 'OpenAI Secret API Key',
    pattern: 'sk-[a-zA-Z0-9]{20,}',
    confidence: 'high',
    category: 'secret',
  },
  {
    id: 'ANTHROPIC_API_KEY',
    name: 'Anthropic Secret API Key',
    pattern: 'sk-ant-[a-zA-Z0-9_-]{20,}',
    confidence: 'high',
    category: 'secret',
  },
  {
    id: 'AWS_ACCESS_KEY',
    name: 'AWS Access Key ID',
    pattern: '(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}',
    confidence: 'high',
    category: 'secret',
  },
  {
    id: 'GITHUB_PAT',
    name: 'GitHub Personal Access Token',
    pattern: '(?:ghp|gho|ghu|ghs|ghr)_[a-zA-Z0-9]{36}',
    confidence: 'high',
    category: 'secret',
  },
  {
    id: 'SLACK_TOKEN',
    name: 'Slack API Token',
    pattern: 'xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24,32}',
    confidence: 'high',
    category: 'secret',
  },

  // --- GLOBAL PII ---
  {
    id: 'EMAIL_ADDRESS',
    name: 'Email Address',
    pattern: '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}',
    confidence: 'high',
    category: 'pii',
  },
  {
    id: 'IPV4_ADDRESS',
    name: 'IPv4 Address',
    pattern: '(?:(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)',
    confidence: 'medium',
    category: 'network',
  },
];
