/**
 * @file exporter.ts
 * @description OASIS SARIF 2.1.0 standard exporter for security findings and audit events.
 * Compatible with GitHub Advanced Security, GitLab Security Dashboard, and DefectDojo.
 * Zero external dependencies.
 */

import type { SarifLog, SARIF_2_1_0_SCHEMA_URI, DetectionFinding, EntityType, SignedAuditEntry } from '../types.ts';

interface RedactionEventInput {
  readonly ruleId: string;
  readonly ruleName: string;
  readonly token: string;
  readonly originalValue: string;
  readonly start: number;
  readonly end: number;
}

export class SarifExporter {
  public static exportSarif(
    findings: readonly (DetectionFinding | RedactionEventInput)[],
    options?: { uri?: string; mimeType?: string },
  ): SarifLog {
    return this.exportFindings(findings.map(normalizeFinding), options?.uri ?? 'prompt-input.txt');
  }

  public static exportFindings(
    findings: readonly DetectionFinding[],
    artifactUri = 'memory://session-stream',
  ): SarifLog {
    const rulesMap = new Map<string, { id: string; name: string }>();

    for (const f of findings) {
      if (!rulesMap.has(f.ruleId)) {
        rulesMap.set(f.ruleId, { id: f.ruleId, name: `${f.entityType} Detection Rule` });
      }
    }

    const rules = Array.from(rulesMap.values()).map((r) => ({
      id: r.id,
      shortDescription: { text: r.name },
      defaultConfiguration: { level: 'error' as const },
    }));

    const results = findings.map((f, idx) => ({
      ruleId: f.ruleId,
      ruleIndex: Array.from(rulesMap.keys()).indexOf(f.ruleId),
      level: 'error' as const,
      message: {
        text: `AutomataGuard detected ${f.entityType} entity via ${f.detectorTier} (confidence: ${f.confidence}).`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: artifactUri },
            region: {
              startLine: 1,
              startColumn: f.origStart + 1,
              charOffset: f.origStart,
              charLength: f.origEnd - f.origStart,
            },
          },
        },
      ],
      partialFingerprints: {
        primaryBlindedHash: f.tokenId || `finding-${idx}`,
      },
    }));

    return {
      $schema: 'https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'AutomataGuard',
              version: '2.0.0',
              informationUri: 'https://github.com/automataguard/core',
              rules,
            },
          },
          results,
        },
      ],
    };
  }

  public static exportAuditLedger(
    entries: readonly SignedAuditEntry[],
    artifactUri = 'audit://signed-session-log',
  ): SarifLog {
    const results = entries.map((e, idx) => ({
      ruleId: e.payload.ruleId,
      ruleIndex: 0,
      level: 'error' as const,
      message: {
        text: `Security event [${e.payload.actionMode}] for ${e.payload.entityType} on ${e.payload.boundary} boundary. Blinded: ${e.payload.blindedFingerprint}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: artifactUri },
            region: {
              startLine: 1,
              startColumn: e.payload.seq + 1,
              charOffset: e.payload.seq,
              charLength: 1,
            },
          },
        },
      ],
      partialFingerprints: {
        primaryBlindedHash: e.payload.blindedFingerprint,
      },
    }));

    return {
      $schema: 'https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'AutomataGuard Audit',
              version: '2.0.0',
              informationUri: 'https://github.com/automataguard/core',
              rules: [
                {
                  id: 'AUDIT_GUARD_EVENT',
                  shortDescription: { text: 'AutomataGuard DLP Audit Event' },
                  defaultConfiguration: { level: 'error' as const },
                },
              ],
            },
          },
          results,
        },
      ],
    };
  }
}

function normalizeFinding(finding: DetectionFinding | RedactionEventInput): DetectionFinding {
  if ('origStart' in finding) return finding;
  return {
    ruleId: finding.ruleId,
    entityType: entityTypeForRuleId(finding.ruleId),
    origStart: finding.start,
    origEnd: finding.end,
    detectorTier: 'tier0-dfa',
    encodingDepth: 0,
    confidence: 1,
    tokenId: finding.token,
  };
}

function entityTypeForRuleId(ruleId: string): EntityType {
  if (ruleId.includes('AADHAAR')) return ruleId.includes('VID') ? 'AADHAAR_VID' : 'AADHAAR';
  if (ruleId.includes('GSTIN')) return 'GSTIN';
  if (ruleId.includes('PAN')) return 'PAN';
  if (ruleId.includes('IBAN')) return 'IBAN';
  if (ruleId.includes('CARD') || ruleId.includes('PAYMENT')) return 'CREDIT_CARD';
  if (ruleId.includes('EMAIL')) return 'EMAIL';
  if (ruleId.includes('SSN')) return 'US_SSN';
  if (ruleId.includes('KEY') || ruleId.includes('TOKEN')) return 'API_KEY';
  return 'CUSTOM_RULE';
}
