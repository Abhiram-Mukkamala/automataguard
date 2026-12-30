/**
 * @file index.ts
 * @description AutomataGuard v2 Cloudflare Worker Edge Gateway.
 * Zero-idle streaming DLP reverse proxy for OpenAI, Anthropic, and MCP agents.
 */

import {
  StreamRedactor,
  MarkdownExfiltrationGuard,
  PushdownJSONLexer,
  EphemeralAeadVault,
  AuditLedger,
  SarifExporter,
  BUILTIN_RULES,
  canonicalizeShadow,
  decodeRecursive,
} from '../../core/src/index.ts';

// Ephemeral worker session ledger
const globalLedger = new AuditLedger();

export default {
  async fetch(request: Request, env: any, ctx: any): Promise<Response> {
    const url = new URL(request.url);

    // CORS preflight
    if (request.method === 'OPTIONS') {
      return new Response(null, {
        headers: {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type, Authorization, x-api-key',
        },
      });
    }

    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Content-Type': 'application/json',
    };

    // Health
    if (url.pathname === '/health' || url.pathname === '/') {
      return new Response(
        JSON.stringify({
          status: 'ok',
          service: 'AutomataGuard Gateway',
          version: '2.0.0',
          engine: 'Zero-Dependency Formal Automata (Lazy-DFA + Minterms)',
          activeRules: BUILTIN_RULES.length,
          zeroNativeRegExp: true,
        }),
        { headers: corsHeaders },
      );
    }

    // 1. Direct Redact
    if (url.pathname === '/v1/redact' && request.method === 'POST') {
      try {
        const body = (await request.json()) as { text?: string; sessionId?: string };
        const text = body.text || '';
        const sessionId = body.sessionId || 'session-' + Date.now();

        const redactor = new StreamRedactor();
        const { output: chunkOutput, redactions } = redactor.processChunk(text);
        const { output: flushOutput, redactions: flushRedactions } = redactor.flush();

        const allRedactions = [...redactions, ...flushRedactions];
        const redactedText = chunkOutput + flushOutput;

        // Log each finding to the Ed25519 audit ledger
        for (const r of allRedactions) {
          await globalLedger.append({
            sessionId,
            boundary: 'input',
            policyId: 'edge-gateway-default',
            ruleId: r.ruleId,
            entityType: 'AADHAAR',
            actionMode: 'placeholder',
            detectorTier: 'tier0-dfa',
            encodingDepth: 0,
            blindedFingerprint: r.token,
          });
        }

        return new Response(
          JSON.stringify({
            originalLength: text.length,
            redactedText,
            redactionsCount: allRedactions.length,
            redactions: allRedactions,
          }),
          { headers: corsHeaders },
        );
      } catch (err: any) {
        return new Response(JSON.stringify({ error: err.message }), { status: 400, headers: corsHeaders });
      }
    }

    // 2. Safe Detokenize with Markdown Exfiltration Guard
    if (url.pathname === '/v1/detokenize' && request.method === 'POST') {
      try {
        const body = (await request.json()) as {
          text: string;
          vault: Record<string, string>;
        };

        const vaultMap = new Map<string, string>(Object.entries(body.vault || {}));
        const guard = new MarkdownExfiltrationGuard();
        const result = guard.detokenizeSafely(body.text || '', vaultMap);

        return new Response(
          JSON.stringify({
            hydratedText: result.hydratedText,
            blockedExfiltrations: result.blockedExfiltrations,
          }),
          { headers: corsHeaders },
        );
      } catch (err: any) {
        return new Response(JSON.stringify({ error: err.message }), { status: 400, headers: corsHeaders });
      }
    }

    // 3. MCP JSON-RPC Tool Call Redactor
    if (url.pathname === '/v1/mcp/tool-call' && request.method === 'POST') {
      try {
        const body = (await request.json()) as {
          toolName: string;
          argumentsJson: string;
        };

        const lexer = new PushdownJSONLexer();
        const redactor = new StreamRedactor();

        // Process through pushdown lexer to protect JSON string escapes
        const lexResult = lexer.process(body.argumentsJson);
        const { output, redactions } = redactor.processChunk(lexResult.emittedText);
        const finalRedact = redactor.flush();

        const safeArgumentsJson = output + finalRedact.output;

        return new Response(
          JSON.stringify({
            toolName: body.toolName,
            safeArgumentsJson,
            redactions: [...redactions, ...finalRedact.redactions],
          }),
          { headers: corsHeaders },
        );
      } catch (err: any) {
        return new Response(JSON.stringify({ error: err.message }), { status: 400, headers: corsHeaders });
      }
    }

    // 4. Ed25519 Audit Chain Proof Bundle Export
    if (url.pathname === '/v1/audit/bundle' && request.method === 'GET') {
      const bundle = await globalLedger.exportProofBundle();
      return new Response(JSON.stringify(bundle, null, 2), { headers: corsHeaders });
    }

    // 5. OASIS SARIF 2.1.0 Export
    if (url.pathname === '/v1/audit/sarif' && request.method === 'GET') {
      const bundle = await globalLedger.exportProofBundle();
      const sarif = SarifExporter.exportAuditLedger(bundle.entries);
      return new Response(JSON.stringify(sarif, null, 2), { headers: corsHeaders });
    }

    return new Response(JSON.stringify({ error: 'Endpoint not found' }), {
      status: 404,
      headers: corsHeaders,
    });
  },
};
