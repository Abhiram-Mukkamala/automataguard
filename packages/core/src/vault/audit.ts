/**
 * @file audit.ts
 * @description Ed25519 signed, hash-chained tamper-evident audit ledger.
 * Cryptographically guarantees non-repudiation and detects log tampering or reordering.
 * Zero external dependencies. Uses standard WebCrypto API.
 */

import type {
  AuditEventPayload,
  SignedAuditEntry,
  AuditProofBundle,
  AuditVerificationResult,
} from '../types.ts';

const GENESIS_HASH = '0'.repeat(64);

export class AuditLedger {
  private keyPair: CryptoKeyPair | null = null;
  private readonly entries: SignedAuditEntry[] = [];
  private currentHash = GENESIS_HASH;
  private seqCounter = 0;
  private initialized = false;

  public async init(existingKeyPair?: CryptoKeyPair): Promise<void> {
    if (this.initialized) return;

    if (existingKeyPair) {
      this.keyPair = existingKeyPair;
    } else {
      this.keyPair = (await crypto.subtle.generateKey(
        { name: 'Ed25519' },
        true, // exportable public key for proof bundle
        ['sign', 'verify'],
      )) as CryptoKeyPair;
    }

    this.initialized = true;
  }

  /**
   * Appends an audit event to the tamper-evident hash chain.
   */
  public async append(
    event: Omit<AuditEventPayload, 'seq' | 'timestampIso'>,
  ): Promise<SignedAuditEntry> {
    await this.init();

    const seq = this.seqCounter++;
    const timestampIso = new Date().toISOString();

    const payload: AuditEventPayload = {
      seq,
      timestampIso,
      ...event,
    };

    const prevHashHex = this.currentHash;

    // Deterministic canonical JSON serialization
    const canonicalJson = this.canonicalizePayload(payload);
    const enc = new TextEncoder();
    const hashBuffer = await crypto.subtle.digest(
      'SHA-256',
      enc.encode(prevHashHex + canonicalJson),
    );

    const entryHashHex = Array.from(new Uint8Array(hashBuffer))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');

    // Sign entry hash with Ed25519
    const sigBytes = await crypto.subtle.sign(
      { name: 'Ed25519' },
      this.requireKeyPair().privateKey,
      enc.encode(entryHashHex),
    );

    const signatureBase64Url = this.base64UrlEncode(new Uint8Array(sigBytes));

    const signedEntry: SignedAuditEntry = {
      payload,
      prevHashHex,
      entryHashHex,
      signatureBase64Url,
    };

    this.entries.push(signedEntry);
    this.currentHash = entryHashHex;

    return signedEntry;
  }

  /**
   * Exports an audit proof bundle with public key JWK for external verification.
   */
  public async exportProofBundle(): Promise<AuditProofBundle> {
    await this.init();
    const publicKeyJwk = await crypto.subtle.exportKey('jwk', this.requireKeyPair().publicKey);

    return {
      version: 'automataguard-audit-v1',
      algorithm: 'Ed25519',
      publicKeyJwk,
      entries: [...this.entries],
    };
  }

  /**
   * Mathematically verifies an audit proof bundle:
   * - Confirms genesis hash chaining
   * - Recomputes SHA-256 entry hashes
   * - Verifies Ed25519 signatures
   */
  public static async verifyProofBundle(bundle: AuditProofBundle): Promise<AuditVerificationResult> {
    try {
      const publicKey = await crypto.subtle.importKey(
        'jwk',
        bundle.publicKeyJwk,
        { name: 'Ed25519' },
        false,
        ['verify'],
      );

      const enc = new TextEncoder();
      let expectedPrevHash = GENESIS_HASH;

      for (let i = 0; i < bundle.entries.length; i++) {
        const entry = bundle.entries[i];

        // 1. Verify sequence order
        if (entry.payload.seq !== i) {
          return {
            valid: false,
            verifiedCount: i,
            firstTamperedSeq: i,
            reason: `Sequence break at entry ${i}: expected seq ${i}, found ${entry.payload.seq}`,
          };
        }

        // 2. Verify hash chain link
        if (entry.prevHashHex !== expectedPrevHash) {
          return {
            valid: false,
            verifiedCount: i,
            firstTamperedSeq: i,
            reason: `Broken hash chain at seq ${i}: prevHash does not match previous entryHash`,
          };
        }

        // 3. Recompute SHA-256 hash over prevHash + canonical JSON
        const canonicalJson = this.canonicalizePayloadStatic(entry.payload);
        const hashBuffer = await crypto.subtle.digest(
          'SHA-256',
          enc.encode(entry.prevHashHex + canonicalJson),
        );
        const recomputedHash = Array.from(new Uint8Array(hashBuffer))
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('');

        if (recomputedHash !== entry.entryHashHex) {
          return {
            valid: false,
            verifiedCount: i,
            firstTamperedSeq: i,
            reason: `Entry payload tampered at seq ${i}: hash mismatch`,
          };
        }

        // 4. Verify Ed25519 digital signature
        const sigBytes = this.base64UrlDecodeStatic(entry.signatureBase64Url);
        const sigValid = await crypto.subtle.verify(
          { name: 'Ed25519' },
          publicKey,
          new Uint8Array(sigBytes).buffer,
          enc.encode(entry.entryHashHex),
        );

        if (!sigValid) {
          return {
            valid: false,
            verifiedCount: i,
            firstTamperedSeq: i,
            reason: `Invalid Ed25519 cryptographic signature at seq ${i}`,
          };
        }

        expectedPrevHash = entry.entryHashHex;
      }

      return {
        valid: true,
        verifiedCount: bundle.entries.length,
        firstTamperedSeq: null,
      };
    } catch (err: unknown) {
      return {
        valid: false,
        verifiedCount: 0,
        firstTamperedSeq: 0,
        reason: `Audit bundle verification error: ${errorMessage(err)}`,
      };
    }
  }

  private canonicalizePayload(payload: AuditEventPayload): string {
    return AuditLedger.canonicalizePayloadStatic(payload);
  }

  private static canonicalizePayloadStatic(payload: AuditEventPayload): string {
    const sortedKeys = Object.keys(payload).sort() as (keyof AuditEventPayload)[];
    const obj: Record<string, string | number> = {};
    for (const key of sortedKeys) {
      obj[key] = payload[key];
    }
    return JSON.stringify(obj);
  }

  private base64UrlEncode(bytes: Uint8Array): string {
    return AuditLedger.base64UrlEncodeStatic(bytes);
  }

  private static base64UrlEncodeStatic(bytes: Uint8Array): string {
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
  }

  private static base64UrlDecodeStatic(b64url: string): Uint8Array {
    let base64 = b64url.replaceAll('-', '+').replaceAll('_', '/');
    while (base64.length % 4) {
      base64 += '=';
    }
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  private requireKeyPair(): CryptoKeyPair {
    if (this.keyPair === null) throw new Error('Audit signing keys were not initialized');
    return this.keyPair;
  }
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'unknown failure';
}
