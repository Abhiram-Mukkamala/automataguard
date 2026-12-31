import { test, expect } from 'vitest';
import { EphemeralAeadVault } from '../../packages/core/src/vault/aead.ts';
import { AuditLedger } from '../../packages/core/src/vault/audit.ts';
import { SarifExporter } from '../../packages/core/src/sarif/exporter.ts';

test('EphemeralAeadVault - Encrypts, Decrypts, and Computes Blinded Fingerprints', async () => {
  const vault = new EphemeralAeadVault();

  const meta = await vault.vault('[INDIA_AADHAAR_1]', '234567890124', {
    entityType: 'AADHAAR',
    boundary: 'input',
    mode: 'placeholder',
  });

  expect(meta.tokenId).toBe('[INDIA_AADHAAR_1]');
  expect(meta.entityType).toBe('AADHAAR');
  expect(meta.blindedFingerprint.length).toBe(16);

  const plaintext = await vault.unvault('[INDIA_AADHAAR_1]');
  expect(plaintext).toBe('234567890124');

  const fp2 = await vault.computeBlindedFingerprint('234567890124');
  expect(fp2).toBe(meta.blindedFingerprint);

  vault.destroy();
  expect(vault.size()).toBe(0);
  const afterWipe = await vault.unvault('[INDIA_AADHAAR_1]');
  expect(afterWipe).toBeNull();
});

test('AuditLedger - Ed25519 Signed Hash Chain and Tamper Detection', async () => {
  const ledger = new AuditLedger();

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
  expect(bundle.entries.length).toBe(3);
  expect(bundle.entries[0].prevHashHex).toBe('0'.repeat(64));
  expect(bundle.entries[1].prevHashHex).toBe(bundle.entries[0].entryHashHex);
  expect(bundle.entries[2].prevHashHex).toBe(bundle.entries[1].entryHashHex);

  const verifyValid = await AuditLedger.verifyProofBundle(bundle);
  expect(verifyValid.valid).toBe(true);
  expect(verifyValid.verifiedCount).toBe(3);
  expect(verifyValid.firstTamperedSeq).toBeNull();

  const tamperedBundle = JSON.parse(JSON.stringify(bundle));
  tamperedBundle.entries[1].payload.actionMode = 'STRIPPED';

  const verifyTampered = await AuditLedger.verifyProofBundle(tamperedBundle);
  expect(verifyTampered.valid).toBe(false);
  expect(verifyTampered.firstTamperedSeq).toBe(1);
  expect(verifyTampered.reason).toContain('tampered');
});

test('SarifExporter - Produces Valid OASIS SARIF 2.1.0 Report', () => {
  const findings = [
    {
      ruleId: 'INDIA_AADHAAR',
      ruleName: 'Indian Aadhaar Number',
      token: '[INDIA_AADHAAR_1]',
      originalValue: '234567890124',
      start: 10,
      end: 22,
    },
  ];

  const sarifLog = SarifExporter.exportSarif(findings, {
    uri: 'prompt-input.txt',
    mimeType: 'text/plain',
  });

  expect(sarifLog.version).toBe('2.1.0');
  expect(sarifLog.$schema).toContain('sarif-schema-2.1.0.json');
  expect(sarifLog.runs.length).toBe(1);
  expect(sarifLog.runs[0].tool.driver.name).toBe('AutomataGuard');
  expect(sarifLog.runs[0].results.length).toBe(1);
  expect(sarifLog.runs[0].results[0].ruleId).toBe('INDIA_AADHAAR');
});
