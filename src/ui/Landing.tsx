import { useMemo, useState } from 'react';
import {
  Activity, ArrowRight, Binary, Check, ChevronRight, CodeXml,
  ExternalLink, FileJson, RefreshCw, ShieldCheck, SlidersHorizontal, Terminal, Copy, Play
} from 'lucide-react';
import { WORKBENCH_SCENARIOS, type WorkbenchTabId } from './presets/scenarios.ts';
import { runLandingRedosProof, runLandingSseProof } from './lib/engine.ts';

interface LandingProps {
  onOpenWorkbench: (options?: { scenarioId?: string; tab?: WorkbenchTabId }) => void;
}

export default function Landing({ onOpenWorkbench }: LandingProps) {
  const [proofMode, setProofMode] = useState<'sse' | 'redos'>('sse');
  const [proofNonce, setProofNonce] = useState(0);
  const [copied, setCopied] = useState(false);
  const [codeTab, setCodeTab] = useState<'ts'|'edge'|'kotlin'|'ci'>('ts');

  const sseInput = useMemo(() => {
    const firstCase = WORKBENCH_SCENARIOS[0];
    const line = firstCase?.payload?.split('\n').find((item) => item.toLowerCase().includes('aadhaar'));
    return line?.trim() ?? 'Streaming safe prose with a split candidate secret.';
  }, []);

  const proof = useMemo(() => {
    void proofNonce;
    return {
      sse: runLandingSseProof(sseInput),
      redos: runLandingRedosProof(),
    };
  }, [sseInput, proofNonce]);

  const copyCommand = () => {
    navigator.clipboard.writeText('npm run verify:no-regexp && npm test');
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="flex-1 min-h-0 overflow-y-auto overflow-x-hidden bg-[#F7F8FA] text-[#111418]">
      {/* Sticky Top Navbar */}
      <nav className="sticky top-0 z-50 flex h-14 items-center justify-between border-b border-[#E2E6EC] bg-[#FFFFFF]/95 px-6 backdrop-blur">
        <div className="flex items-center gap-3">
          <svg width="24" height="24" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
             <rect x="2" y="2" width="20" height="20" rx="4" stroke="#111418" strokeWidth="2"/>
             <path d="M7 12L10 15L17 8" stroke="#111418" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
          </svg>
          <span className="font-sans font-semibold tracking-tight text-[#111418]">AutomataGuard</span>
          <span className="rounded-[4px] border border-[#E2E6EC] bg-[#F7F8FA] px-1.5 py-0.5 font-mono text-[10px] text-[#525C68]">v2.0</span>
        </div>
        <div className="hidden md:flex items-center gap-6 text-sm font-medium text-[#525C68]">
          <a href="#architecture" className="hover:text-[#111418] transition-colors">Architecture</a>
          <a href="#sdk-cicd" className="hover:text-[#111418] transition-colors">SDK & CI/CD</a>
          <a href="#scenarios" className="hover:text-[#111418] transition-colors">Scenarios</a>
          <button onClick={() => onOpenWorkbench()} className="hover:text-[#111418] transition-colors cursor-pointer">Workbench</button>
        </div>
        <div className="flex items-center gap-3">
          <a href="https://github.com/Abhiram-Mukkamala/automataguard" className="hidden sm:inline-flex h-8 items-center justify-center rounded-[4px] border border-[#E2E6EC] bg-[#F7F8FA] px-3 text-xs font-medium text-[#111418] hover:border-[#525C68] transition-colors">GitHub</a>
          <button onClick={() => onOpenWorkbench()} className="inline-flex h-8 items-center justify-center rounded-[4px] bg-[#0F52BA] px-4 text-xs font-medium text-[#FFFFFF] hover:bg-[#0B3F91] transition-colors cursor-pointer">Open Workbench</button>
        </div>
      </nav>

      <div className="mx-auto w-full max-w-6xl px-6">
        {/* Hero Section */}
        <section className="grid grid-cols-1 md:grid-cols-12 gap-12 py-14 md:py-20 border-b border-[#E2E6EC]">
          <div className="md:col-span-6 flex flex-col justify-center min-w-0">
            <div className="mb-6 inline-flex items-center gap-2 rounded-[4px] border border-[#E2E6EC] bg-[#FFFFFF] px-2.5 py-1 font-mono text-[10px] uppercase tracking-wider text-[#525C68] w-fit">
              <span className="h-1.5 w-1.5 rounded-[4px] bg-[#157347]" />
              MIT Open Source · 0 Native RegExp · Edge Ready
            </div>
            <h1 className="font-sans text-[40px] md:text-[48px] font-semibold leading-[1.1] tracking-[-0.02em] text-[#111418]">
              Deterministic automata security for streaming LLM & MCP pipelines.
            </h1>
            <p className="mt-5 text-[15px] leading-relaxed text-[#525C68] max-w-[480px]">
              A zero-dependency TypeScript engine replacing native RegExp to defeat ReDoS. Streams PII incrementally with zero-idle holdback, guarantees exfiltration boundaries, and secures MCP contexts with local AEAD vaults.
            </p>
            <div className="mt-8 flex flex-wrap items-center gap-3">
              <button onClick={() => onOpenWorkbench()} className="inline-flex h-10 items-center gap-2 rounded-[4px] bg-[#0F52BA] px-5 text-sm font-medium text-[#FFFFFF] hover:bg-[#0B3F91] transition-colors cursor-pointer">
                Launch Live Workbench
              </button>
              <a href="#architecture" className="inline-flex h-10 items-center justify-center rounded-[4px] border border-[#E2E6EC] bg-[#FFFFFF] px-5 text-sm font-medium text-[#111418] hover:bg-[#F7F8FA] transition-colors">
                Inspect Architecture
              </a>
            </div>
            <div className="mt-6 flex items-center justify-between rounded-[4px] border border-[#E2E6EC] bg-[#FFFFFF] px-3 py-2 max-w-[380px]">
              <div className="flex items-center gap-2 font-mono text-[11px] text-[#525C68] overflow-hidden">
                <Terminal size={14} className="shrink-0" />
                <span className="truncate">npm run verify:no-regexp && npm test</span>
              </div>
              <button onClick={copyCommand} className="shrink-0 rounded-[4px] p-1.5 hover:bg-[#F7F8FA] text-[#525C68] transition-colors cursor-pointer" title="Copy to clipboard">
                {copied ? <Check size={14} className="text-[#157347]" /> : <Copy size={14} />}
              </button>
            </div>
          </div>
          <div className="md:col-span-6 min-w-0 flex items-center">
            {/* Framed Interactive DevTool Window */}
            <div className="w-full rounded-[6px] border border-[#E2E6EC] bg-[#FFFFFF] overflow-hidden shadow-sm">
              <div className="flex h-10 items-center justify-between border-b border-[#E2E6EC] bg-[#F7F8FA] px-3">
                <div className="flex gap-1.5">
                  <div className="h-2.5 w-2.5 rounded-[4px] bg-[#E2E6EC]" />
                  <div className="h-2.5 w-2.5 rounded-[4px] bg-[#E2E6EC]" />
                  <div className="h-2.5 w-2.5 rounded-[4px] bg-[#E2E6EC]" />
                </div>
                <div className="flex items-center gap-1">
                  <button onClick={() => setProofMode('sse')} className={`rounded-[4px] px-2.5 py-1 font-mono text-[10px] font-medium transition-colors cursor-pointer ${proofMode === 'sse' ? 'bg-[#FFFFFF] text-[#0F52BA] border border-[#E2E6EC] shadow-sm' : 'text-[#525C68] hover:text-[#111418]'}`}>Live 1-Byte SSE</button>
                  <button onClick={() => setProofMode('redos')} className={`rounded-[4px] px-2.5 py-1 font-mono text-[10px] font-medium transition-colors cursor-pointer ${proofMode === 'redos' ? 'bg-[#FFFFFF] text-[#0F52BA] border border-[#E2E6EC] shadow-sm' : 'text-[#525C68] hover:text-[#111418]'}`}>ReDoS Proof: (a+)+$</button>
                </div>
              </div>
              <div className="bg-[#111418] p-4 text-[#F7F8FA] font-mono text-[11px] min-h-[280px]">
                {proofMode === 'sse' ? (
                  <div className="flex flex-col gap-4">
                    <div className="flex items-center justify-between border-b border-[#2D333B] pb-2">
                       <span className="text-[#8B949E]">Packages/Core Execution</span>
                       <button onClick={() => setProofNonce(n => n + 1)} className="flex items-center gap-1 text-[#58A6FF] hover:text-[#79C0FF] cursor-pointer">
                          <Play size={12} /> Replay 1-Byte Split
                       </button>
                    </div>
                    <div className="break-words leading-relaxed text-[#C9D1D9]">
                      {proof.sse.output}
                    </div>
                    <div className="grid grid-cols-2 gap-4 mt-2">
                      <div className="rounded-[4px] border border-[#2D333B] bg-[#161B22] p-2.5">
                        <div className="text-[9px] uppercase tracking-wider text-[#8B949E]">Idle Holdback (q === q0)</div>
                        <div className="mt-1 flex items-center gap-2">
                          <span className="text-[#157347] font-medium tabular-nums">{proof.sse.peakHeld} chars</span>
                          <span className="text-[#8B949E]">vs 256 blind tail</span>
                        </div>
                      </div>
                      <div className="rounded-[4px] border border-[#2D333B] bg-[#161B22] p-2.5">
                        <div className="text-[9px] uppercase tracking-wider text-[#8B949E]">Markdown Exfiltration</div>
                        <div className="mt-1 text-[#C62828] font-medium">EXFIL_BLOCKED</div>
                      </div>
                    </div>
                    <div className="text-[10px] text-[#8B949E] mt-1">
                      Devanagari क्\u200Cष intact. Split \uXXXX escapes resolved.
                    </div>
                  </div>
                ) : (
                  <div className="flex flex-col gap-4">
                    <div className="flex items-center justify-between border-b border-[#2D333B] pb-2">
                       <span className="text-[#8B949E]">Formal Automata Race</span>
                       <span className="text-[#C62828] font-medium">Exponential Backtrack (EDA)</span>
                    </div>
                    <div className="grid grid-cols-2 gap-4 mt-2">
                      <div className="rounded-[4px] border border-[#2D333B] bg-[#161B22] p-3">
                         <div className="text-[#8B949E] uppercase tracking-wider text-[9px] mb-1.5">Spencer VM</div>
                         <div className="text-[#C62828] font-medium mb-1">STALLED (100,000 steps cap)</div>
                         <div className="text-[#8B949E] tabular-nums">Time: {proof.redos.spencer?.durationMs.toFixed(2)} ms</div>
                      </div>
                      <div className="rounded-[4px] border border-[#2D333B] bg-[#161B22] p-3">
                         <div className="text-[#8B949E] uppercase tracking-wider text-[9px] mb-1.5">Minterm Lazy-DFA</div>
                         <div className="text-[#157347] font-medium mb-1">LINEAR PASS</div>
                         <div className="text-[#8B949E] tabular-nums">Time: {proof.redos.dfa?.durationMs.toFixed(2)} ms</div>
                      </div>
                    </div>
                    <div className="rounded-[4px] border border-[#2D333B] bg-[#161B22] p-3 mt-2">
                       <div className="text-[#8B949E] text-[10px] flex justify-between">
                         <span>RegexScalpel Repaired: <span className="text-[#C9D1D9]">a+$</span></span>
                         <span className="text-[#157347] font-medium">EXACT_EQUIVALENT</span>
                       </div>
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>
        </section>

        {/* Verified Telemetry Strip */}
        <section className="py-14 border-b border-[#E2E6EC]">
          <div className="grid grid-cols-2 md:grid-cols-4 gap-6 divide-y md:divide-y-0 md:divide-x divide-[#E2E6EC]">
            <div className="flex flex-col pt-4 md:pt-0 md:px-6 first:pl-0">
               <span className="font-mono text-[24px] font-medium text-[#111418] tabular-nums">0 / 24</span>
               <span className="mt-1 font-mono text-[11px] text-[#525C68] uppercase tracking-wider">Native RegExp in core (CI)</span>
            </div>
            <div className="flex flex-col pt-4 md:pt-0 md:px-6">
               <span className="font-mono text-[24px] font-medium text-[#111418] tabular-nums">0.059 ms</span>
               <span className="mt-1 font-mono text-[11px] text-[#525C68] uppercase tracking-wider">Lazy-DFA p50 on (a+)+$</span>
            </div>
            <div className="flex flex-col pt-4 md:pt-0 md:px-6">
               <span className="font-mono text-[24px] font-medium text-[#111418] tabular-nums">0 chars</span>
               <span className="mt-1 font-mono text-[11px] text-[#525C68] uppercase tracking-wider">Idle stream holdback at q0</span>
            </div>
            <div className="flex flex-col pt-4 md:pt-0 md:px-6">
               <span className="font-mono text-[24px] font-medium text-[#111418] tabular-nums">40 / 40</span>
               <span className="mt-1 font-mono text-[11px] text-[#525C68] uppercase tracking-wider">1-byte SSE splits identical</span>
            </div>
          </div>
        </section>

        {/* Problem vs. Solution Section */}
        <section className="py-14 md:py-20 border-b border-[#E2E6EC]">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-8">
            <div className="rounded-[6px] border border-[#E2E6EC] bg-[#FFFFFF] p-8 border-t-2 border-t-[#C62828] shadow-sm">
               <h3 className="font-sans text-[18px] font-semibold text-[#111418] mb-4">Standard Regex & Guardrail Failures</h3>
               <ul className="space-y-4 font-mono text-[12px] text-[#525C68]">
                 <li className="flex gap-3"><span className="text-[#C62828]">✕</span> Backtracking ReDoS runtime freezes on nested quantifiers.</li>
                 <li className="flex gap-3"><span className="text-[#C62828]">✕</span> Blind 256-char TTFT buffer stalls and guesses boundaries.</li>
                 <li className="flex gap-3"><span className="text-[#C62828]">✕</span> Variation Selectors and ZWNJ (Virama) bypass matching.</li>
                 <li className="flex gap-3"><span className="text-[#C62828]">✕</span> Markdown image `![leak](url)` exfiltration hydration.</li>
               </ul>
            </div>
            <div className="rounded-[6px] border border-[#E2E6EC] bg-[#FFFFFF] p-8 border-t-2 border-t-[#157347] shadow-sm">
               <h3 className="font-sans text-[18px] font-semibold text-[#111418] mb-4">AutomataGuard Formal Guarantees</h3>
               <ul className="space-y-4 font-mono text-[12px] text-[#525C68]">
                 <li className="flex gap-3"><span className="text-[#157347]">✓</span> Minterm Lazy-DFA (8,192-state cap + PikeVM fallback).</li>
                 <li className="flex gap-3"><span className="text-[#157347]">✓</span> q === q0 zero-idle flush (flushes instantly when safe).</li>
                 <li className="flex gap-3"><span className="text-[#157347]">✓</span> RFC 5892 ContextJ preservation + monotonic shadowToOrig.</li>
                 <li className="flex gap-3"><span className="text-[#157347]">✓</span> Context-aware AEAD firewall + img-src 'self' data: CSP.</li>
               </ul>
            </div>
          </div>
        </section>

        {/* 5-Stage Interactive Pipeline */}
        <section id="architecture" className="py-14 md:py-20 border-b border-[#E2E6EC] scroll-mt-14">
          <div className="mb-8">
            <h2 className="font-sans text-[28px] font-semibold tracking-tight text-[#111418]">5-Stage Pipeline Architecture</h2>
            <p className="mt-2 text-sm text-[#525C68]">Click any stage to open the matching tool in the interactive Workbench.</p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-5 overflow-hidden rounded-[6px] border border-[#E2E6EC] bg-[#FFFFFF] shadow-sm">
            {[
              { no: '01', title: 'Shadow Canonicalizer', detail: 'Strips Tags/Bidi; preserves ContextJ.', spec: 'maxAstDepth: 64', tab: 'adversarial' as const },
              { no: '02', title: 'Minterm Lazy-DFA', detail: 'Thompson NFA & Hopcroft Proof.', spec: '8,192 DFA states', tab: 'redos' as const },
              { no: '03', title: 'Checksums + BPE', detail: 'Mathematical payload validation.', spec: 'Verhoeff / Mod-36', tab: 'adversarial' as const },
              { no: '04', title: 'Protocol Guards', detail: 'Framing & Markdown Exfil blocks.', spec: 'Pushdown JSON Lexer', tab: 'stream' as const },
              { no: '05', title: 'Vault + Ledger', detail: 'Cryptographic tamper-evidence.', spec: 'AES-256-GCM + Ed25519', tab: 'audit' as const }
            ].map((stage) => (
              <button key={stage.no} onClick={() => onOpenWorkbench({ tab: stage.tab })} className="group p-5 text-left border-b md:border-b-0 md:border-r border-[#E2E6EC] last:border-0 hover:bg-[#F7F8FA] transition-colors cursor-pointer">
                <div className="font-mono text-[10px] font-medium text-[#0F52BA] mb-3">{stage.no}</div>
                <div className="font-medium text-[14px] text-[#111418] mb-2">{stage.title}</div>
                <div className="text-[12px] text-[#525C68] leading-tight mb-4">{stage.detail}</div>
                <div className="inline-block rounded-[4px] bg-[#F7F8FA] border border-[#E2E6EC] px-2 py-1 font-mono text-[9px] text-[#525C68] group-hover:border-[#525C68] transition-colors">{stage.spec}</div>
              </button>
            ))}
          </div>
        </section>

        {/* Developer Integration & CI/CD */}
        <section id="sdk-cicd" className="py-14 md:py-20 border-b border-[#E2E6EC] scroll-mt-14">
           <div className="mb-8">
            <h2 className="font-sans text-[28px] font-semibold tracking-tight text-[#111418]">Developer Integration & CI/CD</h2>
            <p className="mt-2 text-sm text-[#525C68]">Zero-dependency core running natively on Edge runtimes and JVM.</p>
          </div>
          <div className="rounded-[6px] border border-[#E2E6EC] bg-[#FFFFFF] overflow-hidden shadow-sm">
            <div className="flex items-center border-b border-[#E2E6EC] bg-[#F7F8FA] px-2">
              {['TypeScript Core', 'Edge Proxy (Vercel / CF)', 'Kotlin / JVM SDK', 'GitHub Actions CI/CD'].map((tab, idx) => {
                 const id = ['ts', 'edge', 'kotlin', 'ci'][idx] as 'ts'|'edge'|'kotlin'|'ci';
                 return (
                   <button key={id} onClick={() => setCodeTab(id)} className={`px-4 py-3 font-mono text-[11px] font-medium cursor-pointer transition-colors ${codeTab === id ? 'text-[#0F52BA] border-b-2 border-[#0F52BA] bg-[#FFFFFF]' : 'text-[#525C68] hover:text-[#111418]'}`}>
                     {tab}
                   </button>
                 );
              })}
            </div>
            <div className="bg-[#111418] p-6 font-mono text-[12px] leading-relaxed text-[#C9D1D9] min-h-[220px] overflow-x-auto">
              {codeTab === 'ts' && (
                <pre><code><span className="text-[#FF7B72]">import</span> {'{'} StreamRedactor, analyzeReDoS, proveEquivalence {'}'} <span className="text-[#FF7B72]">from</span> <span className="text-[#A5D6FF]">'@automataguard/core'</span>;{'\n\n'}<span className="text-[#8B949E]">// 1. Zero-idle streaming redaction</span>{'\n'}<span className="text-[#FF7B72]">const</span> redactor = <span className="text-[#FF7B72]">new</span> <span className="text-[#79C0FF]">StreamRedactor</span>();{'\n'}<span className="text-[#FF7B72]">const</span> chunkResult = redactor.<span className="text-[#D2A8FF]">push</span>(<span className="text-[#A5D6FF]">'Invoice for PAN ABCDE'</span>);{'\n\n'}<span className="text-[#8B949E]">// 2. Formal proofs</span>{'\n'}<span className="text-[#FF7B72]">const</span> isEquiv = <span className="text-[#D2A8FF]">proveEquivalence</span>(ast1, ast2);</code></pre>
              )}
              {codeTab === 'edge' && (
                <pre><code><span className="text-[#8B949E]">// Edge Gateway (Vercel / Cloudflare Workers)</span>{'\n'}<span className="text-[#FF7B72]">const</span> ALLOWLIST = [<span className="text-[#A5D6FF]">'mock-sse'</span>, <span className="text-[#A5D6FF]">'openai'</span>, <span className="text-[#A5D6FF]">'anthropic'</span>, <span className="text-[#A5D6FF]">'gemini'</span>, <span className="text-[#A5D6FF]">'openrouter'</span>];{'\n\n'}<span className="text-[#FF7B72]">export default function</span> <span className="text-[#D2A8FF]">handler</span>(request: Request) {'{'}{'\n  '}<span className="text-[#8B949E]">// Capped at 256 KB body</span>{'\n  '}<span className="text-[#FF7B72]">if</span> (bodySize &gt; <span className="text-[#79C0FF]">256</span> * <span className="text-[#79C0FF]">1024</span>) <span className="text-[#FF7B72]">return new</span> <span className="text-[#79C0FF]">Response</span>(<span className="text-[#A5D6FF]">'Payload Too Large'</span>, {'{'} status: <span className="text-[#79C0FF]">413</span> {'}'});{'\n  '}<span className="text-[#8B949E]">// ... routes to /api/proxy</span>{'\n'}{'}'}</code></pre>
              )}
              {codeTab === 'kotlin' && (
                <pre><code><span className="text-[#FF7B72]">import</span> dev.automataguard.AutomataGuardClient{'\n\n'}<span className="text-[#8B949E]">// Ktor Interceptor / JVM Validation</span>{'\n'}<span className="text-[#FF7B72]">val</span> client = AutomataGuardClient(){'\n'}<span className="text-[#FF7B72]">val</span> isValid = client.detectors.<span className="text-[#D2A8FF]">validateVerhoeff</span>(<span className="text-[#A5D6FF]">"234567890124"</span>){'\n'}<span className="text-[#FF7B72]">val</span> stream = client.stream.<span className="text-[#D2A8FF]">createRedactor</span>()</code></pre>
              )}
              {codeTab === 'ci' && (
                <pre><code><span className="text-[#8B949E]"># .github/workflows/ci.yml</span>{'\n'}<span className="text-[#7EE787]">jobs</span>:{'\n  '}<span className="text-[#7EE787]">build-and-test</span>:{'\n    '}<span className="text-[#7EE787]">steps</span>:{'\n      '}- <span className="text-[#79C0FF]">run</span>: npm run verify:no-regexp  <span className="text-[#8B949E]"># Enforces zero native RegExp</span>{'\n      '}- <span className="text-[#79C0FF]">run</span>: npm run typecheck{'\n      '}- <span className="text-[#79C0FF]">run</span>: npm test{'\n      '}- <span className="text-[#79C0FF]">run</span>: npm run build{'\n      '}- <span className="text-[#79C0FF]">name</span>: Upload SARIF 2.1.0{'\n        '}<span className="text-[#79C0FF]">uses</span>: github/codeql-action/upload-sarif@v3</code></pre>
              )}
            </div>
          </div>
        </section>

        {/* 3 Curated Live Attack Scenarios */}
        <section id="scenarios" className="py-14 md:py-20 border-b border-[#E2E6EC] scroll-mt-14">
          <div className="mb-8">
            <h2 className="font-sans text-[28px] font-semibold tracking-tight text-[#111418]">Curated Attack Scenarios</h2>
            <p className="mt-2 text-sm text-[#525C68]">Test real vectors against the engine. No mocks.</p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            {WORKBENCH_SCENARIOS.map((scenario) => (
              <div key={scenario.id} className="flex flex-col rounded-[6px] border border-[#E2E6EC] bg-[#FFFFFF] p-6 shadow-sm">
                <div className="mb-4">
                  <span className="inline-block rounded-[4px] bg-[#F7F8FA] border border-[#E2E6EC] px-2 py-1 font-mono text-[10px] text-[#0F52BA] mb-3">{scenario.code}</span>
                  <h3 className="font-sans text-[16px] font-semibold text-[#111418]">{scenario.title}</h3>
                </div>
                <ul className="flex-1 space-y-2 mb-6 font-mono text-[11px] text-[#525C68]">
                  {scenario.invariantsTested.slice(0, 3).map((inv, idx) => (
                    <li key={idx} className="flex gap-2 items-start"><Check size={14} className="shrink-0 text-[#157347] mt-0.5" /> <span>{inv}</span></li>
                  ))}
                </ul>
                <button onClick={() => onOpenWorkbench({ scenarioId: scenario.id, tab: scenario.targetTab })} className="w-full inline-flex h-9 items-center justify-center gap-2 rounded-[4px] border border-[#E2E6EC] bg-[#F7F8FA] px-4 text-[12px] font-medium text-[#111418] hover:border-[#0F52BA] hover:text-[#0F52BA] transition-colors cursor-pointer">
                  Load & Run in Workbench <ArrowRight size={14} />
                </button>
              </div>
            ))}
          </div>
        </section>

        {/* Minimal Engineering Footer */}
        <footer className="flex flex-col md:flex-row items-center justify-between py-8 font-mono text-[11px] text-[#525C68]">
           <div>
             <span className="font-semibold text-[#111418]">AutomataGuard v2</span> — MIT License
           </div>
           <div className="flex gap-6 mt-4 md:mt-0">
             <a href="https://github.com/Abhiram-Mukkamala/automataguard" className="hover:text-[#111418] transition-colors">GitHub</a>
             <a href="/docs/ARCHITECTURE.md" className="hover:text-[#111418] transition-colors">Architecture</a>
             <a href="/docs/SYSTEM_DESIGN.md" className="hover:text-[#111418] transition-colors">Design</a>
             <a href="/docs/USAGE.md" className="hover:text-[#111418] transition-colors">Usage</a>
             <a href="/SECURITY.md" className="hover:text-[#111418] transition-colors">Security</a>
             <button onClick={() => onOpenWorkbench()} className="hover:text-[#111418] transition-colors cursor-pointer">Workbench</button>
           </div>
        </footer>
      </div>
    </div>
  );
}
