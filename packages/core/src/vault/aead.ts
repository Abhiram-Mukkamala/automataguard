/**
 * @file aead.ts
 * @description Zero-cost ephemeral WebCrypto AES-GCM (256-bit) session vault
 * with keyed HMAC-SHA-256 blinded fingerprinting.
 * Zero external dependencies. Works across Cloudflare Workers and Node.js.
 */

import type { VaultEntryMeta, EntityType, GuardBoundary, RedactionMode } from '../types.ts';

export interface StoredVaultItem {
  meta: VaultEntryMeta;
  iv: Uint8Array<ArrayBuffer>;
  ciphertext: Uint8Array<ArrayBuffer>;
  additionalData: Uint8Array<ArrayBuffer>;
}

export class EphemeralAeadVault {
  private key: CryptoKey | null = null;
  private hmacKey: CryptoKey | null = null;
  private readonly store = new Map<string, StoredVaultItem>();
  private readonly usedIvs = new Set<string>();
  private initialized = false;

  constructor(private readonly sessionId = createSessionId()) {}

  public async init(): Promise<void> {
    if (this.initialized) return;

    // Generate ephemeral AES-GCM 256-bit encryption key
    this.key = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      false, // non-extractable from worker memory
      ['encrypt', 'decrypt'],
    );

    // Generate ephemeral HMAC-SHA-256 key for blinded fingerprints
    this.hmacKey = await crypto.subtle.generateKey(
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign'],
    );

    this.initialized = true;
  }

  /**
   * Generates a 16-hex blinded fingerprint for an entity value using HMAC-SHA-256.
   * Enables duplicate detection without storing or reflecting raw PII.
   */
  public async computeBlindedFingerprint(rawSecret: string): Promise<string> {
    await this.init();
    const hmacKey = this.hmacKey;
    if (hmacKey === null) throw new Error('HMAC key initialization failed');
    const enc = new TextEncoder();
    const signature = await crypto.subtle.sign('HMAC', hmacKey, enc.encode(rawSecret));
    const hashArray = Array.from(new Uint8Array(signature));
    // Return first 16 hex characters
    return hashArray
      .slice(0, 8)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }

  /**
   * Encrypts and stores a secret in the ephemeral vault under a surrogate tokenId.
   */
  public async vault(
    tokenId: string,
    rawSecret: string,
    details: {
      entityType: EntityType;
      boundary: GuardBoundary;
      mode?: RedactionMode;
    },
  ): Promise<VaultEntryMeta> {
    await this.init();
    const enc = new TextEncoder();
    const key = this.key;
    if (key === null) throw new Error('AES key initialization failed');
    const iv = this.generateUniqueIv();
    const additionalData = enc.encode(
      `${this.sessionId}|${details.boundary}|${details.entityType}|${tokenId}`,
    );

    const ciphertext = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData },
      key,
      enc.encode(rawSecret),
    );

    const blindedFingerprint = await this.computeBlindedFingerprint(rawSecret);

    const meta: VaultEntryMeta = {
      tokenId,
      entityType: details.entityType,
      boundary: details.boundary,
      mode: details.mode ?? 'placeholder',
      blindedFingerprint,
      createdAtMs: Date.now(),
    };

    this.store.set(tokenId, {
      meta,
      iv,
      ciphertext: new Uint8Array(ciphertext),
      additionalData,
    });

    return meta;
  }

  /**
   * Decrypts and retrieves a secret by surrogate tokenId.
   */
  public async unvault(tokenId: string): Promise<string | null> {
    await this.init();
    const item = this.store.get(tokenId);
    if (!item) return null;
    const key = this.key;
    if (key === null) return null;

    try {
      const decrypted = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: item.iv, additionalData: item.additionalData },
        key,
        item.ciphertext,
      );
      return new TextDecoder().decode(decrypted);
    } catch {
      return null;
    }
  }

  public getMeta(tokenId: string): VaultEntryMeta | undefined {
    return this.store.get(tokenId)?.meta;
  }

  public size(): number {
    return this.store.size;
  }

  /**
   * Wipes session vault immediately on lifecycle termination.
   */
  public destroy(): void {
    this.store.clear();
    this.usedIvs.clear();
    this.key = null;
    this.hmacKey = null;
    this.initialized = false;
  }

  private generateUniqueIv(): Uint8Array<ArrayBuffer> {
    for (;;) {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const key = Array.from(iv, (byte) => byte.toString(16).padStart(2, '0')).join('');
      if (this.usedIvs.has(key)) continue;
      this.usedIvs.add(key);
      return iv;
    }
  }
}

function createSessionId(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) => byte.toString(16).padStart(2, '0')).join('');
}
