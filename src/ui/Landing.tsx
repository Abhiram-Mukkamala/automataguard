import { useMemo, useState } from 'react';
import {
  Activity,
  ArrowRight,
  ArrowUpRight,
  Binary,
  Check,
  ChevronRight,
  CodeXml,
  ExternalLink,
  FileJson,
  RefreshCw,
  ShieldCheck,
  SlidersHorizontal,
} from 'lucide-react';
import { WORKBENCH_SCENARIOS, type WorkbenchTabId } from './presets/scenarios.ts';
import { runLandingRedosProof, runLandingSseProof } from './lib/engine.ts';

interface LandingProps {
  onOpenWorkbench: (options?: { scenarioId?: string; tab?: WorkbenchTabId }) => void;
}

type ProofMode = 'sse' | 'redos';

interface PipelineStage {
  readonly no: string;
  readonly title: string;
  readonly tech: string;
  readonly detail: string;
  readonly tab: WorkbenchTabId;
  readonly scenarioId: string;
}

const PIPELINE: readonly PipelineStage[] = [
  {
    no: '01',
    title: 'Shadow Canonicalizer',
    tech: 'canonical/shadow.ts',
    detail: 'Strips Unicode Tags, variation selectors and stray joiners; preserves RFC 5892 Indic ContextJ.',
    tab: 'adversarial',
    scenarioId: 'fintech-sse',
  },
  {
    no: '02',
    title: 'Minterm Lazy-DFA',
    tech: 'regex/engine',
    detail: 'Thompson NFA, disjoint minterm partition, Spencer race, Scalpel repair and Hopcroft proof.',
    tab: 'redos',
    scenarioId: 'redos-formal-proof',
  },
  {
    no: '03',
    title: 'Checksums + BPE',
    tech: 'detectors/*',
    detail: 'Verhoeff, GSTIN Mod-36, Luhn, subword token efficiency and allowlist suppression.',
    tab: 'adversarial',
    scenarioId: 'fintech-sse',
  },
  {
    no: '04',
    title: 'Protocol Guards',
    tech: 'stream/*',
    detail: 'Pushdown JSON/MCP lexer handles split escapes; detokenizer blocks URL exfiltration.',
    tab: 'stream',
    scenarioId: 'mcp-json-delta',
  },
  {
    no: '05',
    title: 'Vault + Ledger',
    tech: 'vault/* + sarif/*',
    detail: 'AES-256-GCM ephemeral vault, Ed25519 hash-chained audit trail and SARIF 2.1.0 export.',
    tab: 'audit',
    scenarioId: 'fintech-sse',
  },
];

const FOOTPRINT = [
  { value: '0', label: 'runtime npm deps in core' },
  { value: '0', label: 'native RegExp in core' },
  { value: '8,192', label: 'Lazy-DFA state cap' },
  { value: '10 ms / 128 MB', label: 'Cloudflare Worker target' },
  { value: 'AES-256-GCM + Ed25519', label: 'Web Crypto primitives' },
] as const;

const FAILURE_MODES = [
  {
    no: '01',
    failure: 'Backtracking blow-up',
    oldLabel: 'Native RegExp backtracking',
    oldText: 'Nested quantifiers create exponential copy cycles on (a+)+$; one crafted input stalls the worker.',
    newLabel: 'Minterm Lazy-DFA + PikeVM fallback',
    newText: 'Disjoint character-class minterms walk each input once; the 8,192-state cap falls back to bit-vector PikeVM.',
    evidence: 'O(n) transitions',
  },
  {
    no: '02',
    failure: 'Streaming blind spots',
    oldLabel: 'Fixed-tail buffering',
    oldText: 'A blind 256-char tail delays safe prose and still guesses how much candidate can span a chunk boundary.',
    newLabel: 'Zero-idle streaming redactor',
    newText: 'Holdback is tied to active DFA prefix state only; idle q0 flushes with 0 held characters.',
    evidence: 'heldChars = 0 at q0',
  },
  {
    no: '03',
    failure: 'Protocol + provenance bypass',
    oldLabel: 'Per-chunk regex + raw logs',
    oldText: 'Split \\uXXXX escapes, Markdown image URLs and unsigned logs let vaulted values leak out of band.',
    newLabel: 'Pushdown lexer + exfil firewall + Ed25519',
    newText: 'Lexer resolves split escapes, detokenizer blocks URL hydration, and hash-chained Ed25519 logs keep fingerprints only.',
    evidence: 'EXFIL_BLOCKED / tamper fail',
  },
] as const;

function compactProofText(value: string, maxLength = 120): string {
  if (value.length <= maxLength) return value;
  return `${value.slice(0, maxLength - 1)}…`;
}

export default function Landing({ onOpenWorkbench }: LandingProps) {
  const [proofMode, setProofMode] = useState<ProofMode>('sse');
  const [proofNonce, setProofNonce] = useState(0);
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

  const scrollToCases = (): void => {
    document.getElementById('sample-cases')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  return (
    <div className="flex-1 min-h-0 overflow-y-auto overflow-x-hidden bg-canvas">
      <div className="mx-auto w-full max-w-[1240px] px-6 pb-10">
        {/* Masthead: asymmetric 7/5 editorial split */}
        <section className="grid grid-cols-12 gap-8 border-b border-hairline pt-10 pb-10">
          <div className="col-span-12 lg:col-span-7 min-w-0">
            <div className="mb-5 flex items-center gap-3 font-mono text-[10px] uppercase tracking-[0.16em] text-muted">
              <span className="inline-block h-1.5 w-1.5 bg-cobalt" aria-hidden="true" />
              <span>Formal automata guardrail / v2.0</span>
            </div>
            <h1 className="max-w-[640px] font-sans text-[44px] font-semibold leading-[1.04] tracking-[-0.035em] text-primary xl:text-[52px]">
              Every byte checked.
              <br />
              Every claim proved.
            </h1>
            <p className="mt-5 max-w-[590px] text-[15px] leading-6 text-muted">
              A zero-dependency automata engine for streaming PII and secret redaction. Minterm Lazy-DFA matching,
              zero-character idle holdback, protocol-aware detokenization and Ed25519 audit chains — verified in the
              browser against the real core exports.
            </p>
            <div className="mt-7 flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={() => onOpenWorkbench({ scenarioId: WORKBENCH_SCENARIOS[0].id, tab: 'stream' })}
                className="inline-flex h-9 items-center gap-2 rounded-[2px] border border-cobalt bg-cobalt px-4 text-xs font-medium text-pane transition-colors hover:bg-primary hover:border-primary cursor-pointer"
              >
                Open Workbench
                <ArrowRight size={14} aria-hidden="true" />
              </button>
              <button
                type="button"
                onClick={scrollToCases}
                className="inline-flex h-9 items-center gap-2 rounded-[2px] border border-hairline bg-pane px-4 text-xs font-medium text-primary transition-colors hover:bg-canvas hover:border-muted cursor-pointer"
              >
                Inspect sample cases
                <ChevronRight size={14} aria-hidden="true" />
              </button>
              <span className="ml-1 font-mono text-[10px] text-muted">3 curated cases · editable traces</span>
            </div>
            <div className="mt-8 grid max-w-[560px] grid-cols-3 divide-x divide-hairline border-y border-hairline">
              <div className="py-2.5 pr-3">
                <div className="font-mono text-[10px] uppercase tracking-wider text-muted">Core runtime deps</div>
                <div className="mt-1 font-mono text-sm font-medium text-primary">0 npm</div>
              </div>
              <div className="px-3 py-2.5">
                <div className="font-mono text-[10px] uppercase tracking-wider text-muted">Native RegExp / core</div>
                <div className="mt-1 font-mono text-sm font-medium text-primary">0 calls</div>
              </div>
              <div className="pl-3 py-2.5">
                <div className="font-mono text-[10px] uppercase tracking-wider text-muted">Idle holdback</div>
                <div className="mt-1 font-mono text-sm font-medium text-primary">0 chars</div>
              </div>
            </div>
          </div>

          {/* Live mini-proof panel */}
          <aside className="col-span-12 lg:col-span-5 min-w-0">
            <div className="overflow-hidden rounded-[4px] border border-hairline bg-pane">
              <div className="flex h-10 items-center gap-2 border-b border-hairline bg-canvas px-3">
                <span className="font-mono text-[10px] font-medium uppercase tracking-[0.14em] text-muted">
                  Live proof
                </span>
                <div className="ml-auto flex items-center gap-1">
                  <button
                    type="button"
                    onClick={() => setProofMode('sse')}
                    className={`inline-flex h-6 items-center gap-1 rounded-[2px] border px-2 font-mono text-[10px] cursor-pointer transition-colors ${
                      proofMode === 'sse'
                        ? 'border-cobalt text-cobalt'
                        : 'border-transparent text-muted hover:text-primary'
                    }`}
                  >
                    <Activity size={14} aria-hidden="true" />
                    SSE holdback
                  </button>
                  <button
                    type="button"
                    onClick={() => setProofMode('redos')}
                    className={`inline-flex h-6 items-center gap-1 rounded-[2px] border px-2 font-mono text-[10px] cursor-pointer transition-colors ${
                      proofMode === 'redos'
                        ? 'border-cobalt text-cobalt'
                        : 'border-transparent text-muted hover:text-primary'
                    }`}
                  >
                    <Binary size={14} aria-hidden="true" />
                    (a+)+$ race
                  </button>
                  <button
                    type="button"
                    aria-label="Re-run live proof"
                    title="Re-run live proof"
                    onClick={() => setProofNonce((value) => value + 1)}
                    className="ml-0.5 inline-flex h-6 w-6 items-center justify-center rounded-[2px] border border-transparent text-muted hover:border-hairline hover:text-primary cursor-pointer"
                  >
                    <RefreshCw size={14} aria-hidden="true" />
                  </button>
                </div>
              </div>

              {proofMode === 'sse' ? (
                <div className="flex flex-col gap-3 p-3.5 font-mono text-[11px]">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[10px] uppercase tracking-wider text-muted">StreamRedactor · 1-byte chunks</span>
                    <span className="text-[10px] text-emerald">split-invariant</span>
                  </div>
                  <div className="rounded-[2px] border border-hairline bg-canvas px-2.5 py-2">
                    <div className="mb-1 text-[9px] uppercase tracking-wider text-muted">Redacted output</div>
                    <div className="break-words text-[11px] leading-5 text-primary">
                      {compactProofText(proof.sse.output, 160)}
                    </div>
                  </div>
                  <div className="grid grid-cols-3 gap-2">
                    <div className="min-w-0">
                      <div className="text-[9px] uppercase tracking-wider text-muted">Peak held</div>
                      <div className="mt-0.5 text-[13px] font-medium text-cobalt">{proof.sse.peakHeld} chars</div>
                    </div>
                    <div className="min-w-0">
                      <div className="text-[9px] uppercase tracking-wider text-muted">Idle flushes</div>
                      <div className="mt-0.5 text-[13px] font-medium text-emerald">
                        {proof.sse.idleChunks}/{proof.sse.chunkCount}
                      </div>
                    </div>
                    <div className="min-w-0">
                      <div className="text-[9px] uppercase tracking-wider text-muted">Vault tokens</div>
                      <div className="mt-0.5 truncate text-[13px] font-medium text-primary" title={proof.sse.tokens.join(', ')}>
                        {proof.sse.tokens.join(', ') || 'none'}
                      </div>
                    </div>
                  </div>
                  <div>
                    <div className="mb-1.5 flex items-center justify-between text-[9px] uppercase tracking-wider text-muted">
                      <span>heldChars per chunk</span>
                      <span className="flex items-center gap-2">
                        <span className="inline-flex items-center gap-1">
                          <span className="inline-block h-1.5 w-1.5 bg-cobalt" aria-hidden="true" />
                          active prefix
                        </span>
                        <span className="inline-flex items-center gap-1">
                          <span className="inline-block h-1.5 w-1.5 bg-emerald" aria-hidden="true" />
                          idle q0
                        </span>
                      </span>
                    </div>
                    <div className="flex h-10 items-end gap-[2px]" aria-label="Per-chunk heldChars trace">
                      {proof.sse.held.map((held, index) => (
                        <div
                          key={index}
                          title={`chunk ${index + 1}: heldChars=${held}`}
                          className={`min-w-[2px] max-w-[7px] flex-1 ${held > 0 ? 'bg-cobalt' : 'bg-emerald'}`}
                          style={{ height: held > 0 ? `${Math.min(38, 7 + held * 2.5)}px` : '2px' }}
                        />
                      ))}
                    </div>
                  </div>
                  <div className="flex items-center justify-between border-t border-hairline pt-2 text-[10px] text-muted">
                    <span>0-char holdback when dfaStateIdle=true</span>
                    <span>{proof.sse.durationMs.toFixed(2)} ms</span>
                  </div>
                </div>
              ) : (
                <div className="flex flex-col gap-3 p-3.5 font-mono text-[11px]">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[10px] uppercase tracking-wider text-muted">Witness race · step-capped</span>
                    <span className="text-[10px] text-crimson">
                      {proof.redos.analysis?.type ?? 'analysis'} · {proof.redos.analysis?.vulnCategory ?? '—'}
                    </span>
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <div className="min-w-0 rounded-[2px] border border-hairline bg-canvas p-2.5">
                      <div className="text-[9px] uppercase tracking-wider text-muted">Spencer VM</div>
                      <div className="mt-1.5 text-[12px] font-medium text-crimson">
                        {proof.redos.spencer?.result.timedOut ? 'TIMED OUT' : 'completed'}
                      </div>
                      <div className="mt-2 space-y-1 text-[10px] text-muted">
                        <div>
                          steps{' '}
                          <span className="text-primary">
                            {proof.redos.spencer ? proof.redos.spencer.result.steps.toLocaleString() : '—'}
                          </span>
                        </div>
                        <div>
                          ceiling{' '}
                          <span className="text-primary">
                            {proof.redos.spencer ? proof.redos.spencer.stepLimit.toLocaleString() : '—'}
                          </span>
                        </div>
                        <div>
                          time{' '}
                          <span className="text-primary">
                            {proof.redos.spencer ? `${proof.redos.spencer.durationMs.toFixed(2)} ms` : '—'}
                          </span>
                        </div>
                      </div>
                    </div>
                    <div className="min-w-0 rounded-[2px] border border-hairline bg-canvas p-2.5">
                      <div className="text-[9px] uppercase tracking-wider text-muted">Lazy-DFA</div>
                      <div className="mt-1.5 text-[12px] font-medium text-emerald">linear trace</div>
                      <div className="mt-2 space-y-1 text-[10px] text-muted">
                        <div>
                          transitions <span className="text-primary">{proof.redos.dfa?.transitions ?? '—'}</span>
                        </div>
                        <div>
                          DFA states <span className="text-primary">{proof.redos.dfa?.states ?? '—'}</span>
                        </div>
                        <div>
                          time{' '}
                          <span className="text-primary">
                            {proof.redos.dfa ? `${proof.redos.dfa.durationMs.toFixed(2)} ms` : '—'}
                          </span>
                        </div>
                      </div>
                    </div>
                  </div>
                  <div className="rounded-[2px] border border-hairline bg-canvas px-2.5 py-2">
                    <div className="mb-1 flex items-center justify-between text-[9px] uppercase tracking-wider text-muted">
                      <span>synthesized pump witness</span>
                      <span>pattern {proof.redos.repair?.originalPattern ?? '(a+)+$'}</span>
                    </div>
                    <div className="break-all text-[10px] leading-5 text-primary">
                      {compactProofText(proof.redos.witness || '(none)', 120)}
                    </div>
                  </div>
                  <div className="flex items-center justify-between gap-2 border-t border-hairline pt-2">
                    <span className="text-[10px] text-muted">
                      {proof.redos.repair?.proof.equivalent
                        ? `Repaired → ${proof.redos.repair.repairedPattern} · Hopcroft ${proof.redos.repair.proof.relation}`
                        : proof.redos.error ?? 'Run in workbench for repair proof'}
                    </span>
                    <button
                      type="button"
                      onClick={() => onOpenWorkbench({ scenarioId: 'redos-formal-proof', tab: 'redos' })}
                      className="inline-flex shrink-0 items-center gap-1 text-[10px] font-medium text-cobalt hover:text-primary cursor-pointer"
                    >
                      Proof Lab
                      <ArrowUpRight size={14} aria-hidden="true" />
                    </button>
                  </div>
                </div>
              )}
            </div>
            <div className="mt-2 flex items-center justify-between px-0.5 font-mono text-[9px] text-muted">
              <span>Executed in-browser against packages/core</span>
              <span>no mocks / no native RegExp</span>
            </div>
          </aside>
        </section>

        {/* Failure-mode matrix */}
        <section className="border-b border-hairline py-9">
          <div className="mb-4 flex flex-wrap items-end justify-between gap-2">
            <div>
              <div className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted">01 / Failure modes</div>
              <h2 className="mt-1.5 text-xl font-semibold tracking-[-0.02em] text-primary">
                Three places ordinary matching breaks.
              </h2>
            </div>
            <p className="font-mono text-[10px] text-muted">failure → mechanism → invariant</p>
          </div>
          <div className="overflow-hidden rounded-[4px] border border-hairline bg-pane">
            <table className="w-full table-fixed border-collapse text-left">
              <thead className="border-b border-hairline bg-canvas font-mono text-[10px] uppercase tracking-wider text-muted">
                <tr>
                  <th className="w-[20%] px-3 py-2.5 font-normal">Failure mode</th>
                  <th className="w-[27%] px-3 py-2.5 font-normal">Naive approach</th>
                  <th className="w-[37%] px-3 py-2.5 font-normal">AutomataGuard mechanism</th>
                  <th className="w-[16%] px-3 py-2.5 font-normal">Observable</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-hairline align-top">
                {FAILURE_MODES.map((row) => (
                  <tr key={row.no} className="hover:bg-canvas">
                    <td className="px-3 py-3">
                      <div className="font-mono text-[10px] text-muted">{row.no}</div>
                      <div className="mt-1 text-[12px] font-medium leading-5 text-primary">{row.failure}</div>
                    </td>
                    <td className="px-3 py-3">
                      <div className="font-mono text-[10px] text-muted">{row.oldLabel}</div>
                      <p className="mt-1 text-[11.5px] leading-5 text-muted">{row.oldText}</p>
                    </td>
                    <td className="px-3 py-3">
                      <div className="font-mono text-[10px] text-cobalt">{row.newLabel}</div>
                      <p className="mt-1 text-[11.5px] leading-5 text-primary">{row.newText}</p>
                    </td>
                    <td className="px-3 py-3">
                      <span className="font-mono text-[10px] leading-4 text-primary">{row.evidence}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* 5-stage clickable pipeline */}
        <section className="border-b border-hairline py-9">
          <div className="mb-4 flex flex-wrap items-end justify-between gap-2">
            <div>
              <div className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted">02 / Execution pipeline</div>
              <h2 className="mt-1.5 text-xl font-semibold tracking-[-0.02em] text-primary">
                Five stages. Each one opens in the workbench.
              </h2>
            </div>
            <p className="font-mono text-[10px] text-muted">click a stage to inspect live evidence</p>
          </div>
          <div className="grid grid-cols-5 overflow-hidden rounded-[4px] border border-hairline bg-pane">
            {PIPELINE.map((stage) => (
              <button
                key={stage.no}
                type="button"
                onClick={() => onOpenWorkbench({ scenarioId: stage.scenarioId, tab: stage.tab })}
                className="group min-w-0 border-r border-hairline p-3.5 text-left align-top transition-colors last:border-r-0 hover:bg-canvas cursor-pointer"
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono text-[10px] font-medium text-cobalt">{stage.no}</span>
                  <ChevronRight
                    size={14}
                    className="text-muted transition-colors group-hover:text-cobalt"
                    aria-hidden="true"
                  />
                </div>
                <div className="mt-2.5 text-[12px] font-medium leading-4 text-primary">{stage.title}</div>
                <div className="mt-1 break-all font-mono text-[9px] text-muted">{stage.tech}</div>
                <p className="mt-2 text-[10.5px] leading-4 text-muted">{stage.detail}</p>
              </button>
            ))}
          </div>
        </section>

        {/* Runtime footprint strip */}
        <section className="border-b border-hairline py-8">
          <div className="mb-3 font-mono text-[10px] uppercase tracking-[0.14em] text-muted">03 / Runtime footprint</div>
          <div className="grid grid-cols-5 overflow-hidden rounded-[2px] border border-hairline bg-pane">
            {FOOTPRINT.map((item) => (
              <div key={item.label} className="min-w-0 border-r border-hairline px-3.5 py-3 last:border-r-0">
                <div className="break-words font-mono text-[12px] font-medium text-primary">{item.value}</div>
                <div className="mt-1 text-[10px] leading-4 text-muted">{item.label}</div>
              </div>
            ))}
          </div>
        </section>

        {/* Sample-case launchers */}
        <section id="sample-cases" className="scroll-mt-4 py-9">
          <div className="mb-4 flex flex-wrap items-end justify-between gap-2">
            <div>
              <div className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted">04 / Sample cases</div>
              <h2 className="mt-1.5 text-xl font-semibold tracking-[-0.02em] text-primary">
                Open a live case in the workbench.
              </h2>
            </div>
            <p className="font-mono text-[10px] text-muted">fixtures from tests/fixtures/eval-40.json · real core calls</p>
          </div>
          <div className="grid grid-cols-3 overflow-hidden rounded-[4px] border border-hairline bg-pane">
            {WORKBENCH_SCENARIOS.map((scenario) => (
              <button
                key={scenario.id}
                type="button"
                onClick={() => onOpenWorkbench({ scenarioId: scenario.id, tab: scenario.targetTab })}
                className="group flex min-w-0 flex-col border-r border-hairline p-5 text-left transition-colors last:border-r-0 hover:bg-canvas cursor-pointer"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[10px] font-medium tracking-wider text-cobalt">{scenario.code}</span>
                  <span className="inline-flex items-center gap-1 font-mono text-[9px] text-muted">
                    {scenario.targetTab === 'redos' ? (
                      <Binary size={14} aria-hidden="true" />
                    ) : scenario.id === 'mcp-json-delta' ? (
                      <FileJson size={14} aria-hidden="true" />
                    ) : (
                      <Activity size={14} aria-hidden="true" />
                    )}
                    {scenario.chunkMode ?? 'batch'}
                  </span>
                </div>
                <h3 className="mt-3 text-[14px] font-semibold leading-5 text-primary">{scenario.title}</h3>
                <p className="mt-2 flex-1 text-[11.5px] leading-5 text-muted">{scenario.summary}</p>
                <div className="mt-4 flex items-center gap-2 border-t border-hairline pt-3 font-mono text-[10px] text-muted">
                  <SlidersHorizontal size={14} aria-hidden="true" />
                  <span>{scenario.invariantsTested.length} invariants tested</span>
                  <span className="ml-auto inline-flex items-center gap-1 font-medium text-cobalt group-hover:text-primary">
                    Open case
                    <ArrowUpRight size={14} aria-hidden="true" />
                  </span>
                </div>
              </button>
            ))}
          </div>
          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 font-mono text-[10px] text-muted">
            <span>Every case is editable before run. No hardcoded PII digits in UI files; KYC inputs load from eval-40.json.</span>
            <button
              type="button"
              onClick={() => onOpenWorkbench({ scenarioId: 'custom', tab: 'stream' })}
              className="inline-flex items-center gap-1 font-medium text-cobalt hover:text-primary cursor-pointer"
            >
              Or start with Custom Input
              <ArrowRight size={14} aria-hidden="true" />
            </button>
          </div>
        </section>

        <footer className="flex flex-wrap items-center justify-between gap-3 border-t border-hairline pt-5 font-mono text-[10px] text-muted">
          <div className="flex flex-wrap items-center gap-3">
            <span className="inline-flex items-center gap-1.5 text-primary">
              <ShieldCheck size={14} aria-hidden="true" />
              AutomataGuard v2
            </span>
            <span>KUG Pune Secret Santa Hackathon · Open Innovation</span>
          </div>
          <div className="flex items-center gap-3">
            <span className="inline-flex items-center gap-1">
              <Check size={14} aria-hidden="true" />
              no native RegExp in packages/core
            </span>
            <a
              href="https://github.com/Abhiram-Mukkamala/automataguard"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 text-primary underline decoration-hairline underline-offset-2 hover:text-cobalt"
            >
              <CodeXml size={14} aria-hidden="true" />
              GitHub
              <ExternalLink size={14} aria-hidden="true" />
            </a>
          </div>
        </footer>
      </div>
    </div>
  );
}
