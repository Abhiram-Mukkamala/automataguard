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

const MAX_BODY_BYTES = 256 * 1024;

const CORS_HEADERS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, x-api-key, anthropic-version, x-goog-api-key',
};

// Hardcoded provider allowlist — no arbitrary upstream URLs are ever accepted.
const PROVIDER_ENDPOINTS: Readonly<Record<string, string>> = {
  openai: 'https://api.openai.com/v1/chat/completions',
  anthropic: 'https://api.anthropic.com/v1/messages',
  gemini: 'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent',
  openrouter: 'https://openrouter.ai/api/v1/chat/completions',
};

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...CORS_HEADERS, 'Content-Type': 'application/json' },
  });
}

async function readBodyCapped(request: Request): Promise<string | null> {
  const declared = request.headers.get('content-length');
  if (declared !== null && Number(declared) > MAX_BODY_BYTES) return null;
  if (!request.body) return '';

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_BODY_BYTES) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function mockStreamPayload(format: string): string {
  if (format === 'mcp') {
    return [
      'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"type":"input_json_delta","partial_json":"{\\"aadhaar\\":\\"234567890124\\"}"}}\n\n',
      'event: message\ndata: {"jsonrpc":"2.0","id":2,"result":{"type":"input_json_delta","partial_json":"{\\"key\\":\\"sk-proj-9f8e7d6c5b4a3f2e1d0c9b8a\\"}"}}\n\n',
      'event: done\ndata: [DONE]\n\n',
    ].join('');
  }
  return [
    'data: {"choices":[{"delta":{"content":"Hello "}}]}\n\n',
    'data: {"choices":[{"delta":{"content":"Aadhaar 2345 6789 0124 "}}]}\n\n',
    'data: {"choices":[{"delta":{"content":"key sk-proj-9f8e7d6c5b4a3f2e1d0c9b8a"}}]}\n\n',
    'data: [DONE]\n\n',
  ].join('');
}

function mockChaosStream(url: URL): Response {
  const format = url.searchParams.get('format') === 'mcp' ? 'mcp' : 'sse';
  const chunkMode = url.searchParams.get('chunk') ?? '3';
  const seed = Number(url.searchParams.get('seed') ?? '42');
  const rand = mulberry32(Number.isFinite(seed) ? seed : 42);
  const payload = mockStreamPayload(format);
  const bytes = new TextEncoder().encode(payload);

  let offset = 0;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (offset >= bytes.length) {
        controller.close();
        return;
      }
      const size =
        chunkMode === '1' ? 1 : chunkMode === 'random' ? 1 + Math.floor(rand() * 7) : 3;
      const next = bytes.slice(offset, offset + size);
      offset += next.length;
      controller.enqueue(next);
    },
  });

  return new Response(stream, {
    status: 200,
    headers: {
      ...CORS_HEADERS,
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
    },
  });
}

export default {
  async fetch(request: Request, _env: unknown, _ctx: unknown): Promise<Response> {
    const url = new URL(request.url);

    // CORS preflight
    if (request.method === 'OPTIONS') {
      return new Response(null, { headers: CORS_HEADERS });
    }

    const corsHeaders = {
      ...CORS_HEADERS,
      'Content-Type': 'application/json',
    };

    // Health
    if (url.pathname === '/health' || url.pathname === '/api/health' || url.pathname === '/') {
      return jsonResponse({
        status: 'ok',
        service: 'AutomataGuard Gateway',
        version: '2.0.0',
        engine: 'Zero-Dependency Formal Automata (Lazy-DFA + Minterms)',
        activeRules: BUILTIN_RULES.length,
        zeroNativeRegExp: true,
        providers: ['mock-sse', ...Object.keys(PROVIDER_ENDPOINTS)],
      });
    }

    // Deterministic SSE / MCP chaos stream (1-byte, 3-byte, or seeded-random chunks)
    if (url.pathname === '/api/mock-sse' && request.method === 'GET') {
      return mockChaosStream(url);
    }

    // Hardened provider proxy: provider ID allowlist only, redirects blocked, 256 KB cap
    if (url.pathname === '/api/proxy') {
      if (request.method !== 'POST') {
        return jsonResponse({ error: 'Method not allowed' }, 405);
      }
      const provider = url.searchParams.get('provider') ?? '';
      if (provider !== 'mock-sse' && !Object.prototype.hasOwnProperty.call(PROVIDER_ENDPOINTS, provider)) {
        return jsonResponse({ error: 'Unknown provider' }, 400);
      }
      if (provider === 'mock-sse') {
        return mockChaosStream(url);
      }
      const rawBody = await readBodyCapped(request);
      if (rawBody === null) {
        return jsonResponse({ error: 'Request body exceeds 256 KB limit' }, 413);
      }
      const forwardHeaders = new Headers();
      for (const name of [
        'authorization',
        'x-api-key',
        'anthropic-version',
        'content-type',
        'x-goog-api-key',
      ]) {
        const value = request.headers.get(name);
        if (value !== null) forwardHeaders.set(name, value);
      }
      const target = PROVIDER_ENDPOINTS[provider];
      if (target === undefined) {
        return jsonResponse({ error: 'Unknown provider' }, 400);
      }
      try {
        const upstream = await fetch(target, {
          method: 'POST',
          headers: forwardHeaders,
          body: rawBody,
          redirect: 'manual',
        });
        if (upstream.status >= 300 && upstream.status < 400) {
          return jsonResponse({ error: 'Upstream redirect blocked' }, 502);
        }
        const headers = new Headers(CORS_HEADERS);
        const ct = upstream.headers.get('content-type');
        if (ct !== null) headers.set('Content-Type', ct);
        return new Response(upstream.body, { status: upstream.status, headers });
      } catch {
        return jsonResponse({ error: 'Upstream request failed' }, 502);
      }
    }

    // 1. Direct Redact
    if (url.pathname === '/v1/redact' && request.method === 'POST') {
      const rawBody = await readBodyCapped(request);
      if (rawBody === null) {
        return jsonResponse({ error: 'Request body exceeds 256 KB limit' }, 413);
      }
      try {
        const body = JSON.parse(rawBody) as { text?: string; sessionId?: string };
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
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : 'Invalid request';
        return new Response(JSON.stringify({ error: message }), { status: 400, headers: corsHeaders });
      }
    }

    // 2. Safe Detokenize with Markdown Exfiltration Guard
    if (url.pathname === '/v1/detokenize' && request.method === 'POST') {
      const rawBody = await readBodyCapped(request);
      if (rawBody === null) {
        return jsonResponse({ error: 'Request body exceeds 256 KB limit' }, 413);
      }
      try {
        const body = JSON.parse(rawBody) as {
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
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : 'Invalid request';
        return new Response(JSON.stringify({ error: message }), { status: 400, headers: corsHeaders });
      }
    }

    // 3. MCP JSON-RPC Tool Call Redactor
    if (url.pathname === '/v1/mcp/tool-call' && request.method === 'POST') {
      const rawBody = await readBodyCapped(request);
      if (rawBody === null) {
        return jsonResponse({ error: 'Request body exceeds 256 KB limit' }, 413);
      }
      try {
        const body = JSON.parse(rawBody) as {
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
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : 'Invalid request';
        return new Response(JSON.stringify({ error: message }), { status: 400, headers: corsHeaders });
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
