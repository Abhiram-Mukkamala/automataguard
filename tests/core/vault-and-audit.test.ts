import test from 'node:test';
import assert from 'node:assert/strict';
import { EphemeralAeadVault } from '../../packages/core/src/vault/aead.ts';
import { AuditLedger } from '../../packages/core/src/vault/audit.ts';
import { SarifExporter } from '../../packages/core/src/sarif/exporter.ts';

test('EphemeralAeadVault - Encrypts, Decrypts, and Computes Blinded Fingerprints', async () => {
  const vault = new EphemeralAeadVault();

  // Vault a secret
  const meta = await vault.vault('[INDIA_AADHAAR_1]', '234567890124', {
    entityType: 'AADHAAR',
    boundary: 'input',
    mode: 'placeholder',
  });

  assert.strictEqual(meta.tokenId, '[INDIA_AADHAAR_1]');
  assert.strictEqual(meta.entityType, 'AADHAAR');
  assert.strictEqual(meta.blindedFingerprint.length, 16); // 16 hex chars

  // Decrypt
  const plaintext = await vault.unvault('[INDIA_AADHAAR_1]');
  assert.strictEqual(plaintext, '234567890124');

  // Blinded fingerprint is deterministic
  const fp2 = await vault.computeBlindedFingerprint('234567890124');
  assert.strictEqual(fp2, meta.blindedFingerprint);

  // Destroy wipes storage
  vault.destroy();
  assert.strictEqual(vault.size(), 0);
  const afterWipe = await vault.unvault('[INDIA_AADHAAR_1]');
  assert.strictEqual(afterWipe, null);
});

test('AuditLedger - Ed25519 Signed Hash Chain and Tamper Detection', async () => {
  const ledger = new AuditLedger();

  // 1. Append 3 events
  await ledger.append({
    sessionId: 'sess-100',
    boundary: 'input',
    policyId: 'strict-india-kyc',
    ruleId: 'INDIA_AADHAAR',
    entityType: 'AADHAAR',
    actionMode: 'placeholder',
    detectorTier: 'tier0-dfa',
    encodingDepth: 0,
    blindedFingerprint: 'a1b2c3d4e5f60718',
  });

  await ledger.append({
    sessionId: 'sess-100',
    boundary: 'tool_call',
    policyId: 'strict-india-kyc',
    ruleId: 'OPENAI_API_KEY',
    entityType: 'API_KEY',
    actionMode: 'synthetic_decoy',
    detectorTier: 'tier0-dfa',
    encodingDepth: 1,
    blindedFingerprint: 'f8e7d6c5b4a39281',
  });

  await ledger.append({
    sessionId: 'sess-100',
    boundary: 'stream_output',
    policyId: 'strict-india-kyc',
    ruleId: 'INDIA_PAN',
    entityType: 'PAN',
    actionMode: 'blinded_digest',
    detectorTier: 'tier0-dfa',
    encodingDepth: 0,
    blindedFingerprint: '1122334455667788',
  });

  const bundle = await ledger.exportProofBundle();
  assert.strictEqual(bundle.entries.length, 3);
  assert.strictEqual(bundle.entries[0].prevHashHex, '0'.repeat(64));
  assert.strictEqual(bundle.entries[1].prevHashHex, bundle.entries[0].entryHashHex);
  assert.strictEqual(bundle.entries[2].prevHashHex, bundle.entries[1].entryHashHex);

  // 2. Mathematical verification succeeds on valid log
  const verifyValid = await AuditLedger.verifyProofBundle(bundle);
  assert.strictEqual(verifyValid.valid, true);
  assert.strictEqual(verifyValid.verifiedCount, 3);
  assert.strictEqual(verifyValid.firstTamperedSeq, null);

  // 3. Tamper test: Adversary alters payload at sequence 1
  const tamperedBundle = JSON.parse(JSON.stringify(bundle));
  tamperedBundle.entries[1].payload.actionMode = 'STRIPPED'; // malicious alteration

  const verifyTampered = await AuditLedger.verifyProofBundle(tamperedBundle);
  assert.strictEqual(verifyTampered.valid, false);
  assert.strictEqual(verifyTampered.firstTamperedSeq, 1);
  assert.ok(verifyTampered.reason?.includes('tampered'));
});

test('SarifExporter - Produces Valid OASIS SARIF 2.1.0 Report', () => {
  const findings = [
    {
      ruleId: 'INDIA_AADHAAR',
      entityType: 'AADHAAR' as const,
      origStart: 12,
      origEnd: 24,
      detectorTier: 'tier0-dfa' as const,
      encodingDepth: 0,
      confidence: 1.0,
      tokenId: '[INDIA_AADHAAR_1]',
    },
  ];

  const sarif = SarifExporter.exportFindings(findings);
  assert.strictEqual(sarif.version, '2.1.0');
  assert.strictEqual(sarif.runs.length, 1);
  assert.strictEqual(sarif.runs[0].results.length, 1);
  assert.strictEqual(sarif.runs[0].results[0].ruleId, 'INDIA_AADHAAR');
  assert.strictEqual(sarif.runs[0].results[0].locations[0].physicalLocation.region.charOffset, 12);
});
