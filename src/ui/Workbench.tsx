import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import {
  Activity,
  AlertTriangle,
  Binary,
  Braces,
  Check,
  CheckCircle2,
  ChevronRight,
  Download,
  FileJson,
  KeyRound,
  Loader2,
  Play,
  RotateCcw,
  ScanEye,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import { AuditLedger, SarifExporter, type AuditVerificationResult } from '@automataguard/core';
import {
  WORKBENCH_SCENARIOS,
  getScenarioById,
  type WorkbenchScenario,
  type WorkbenchTabId,
} from './presets/scenarios.ts';
import {
  CHUNK_MODES,
  describeError,
  executeWorkbenchRun,
  runEquivalenceProbe,
  type ChunkMode,
  type EquivalenceProbeResult,
  type McpEvidence,
  type WorkbenchRun,
} from './lib/engine.ts';

export interface WorkbenchLaunch {
  readonly scenarioId?: string;
  readonly tab?: WorkbenchTabId;
  readonly nonce: number;
}

interface WorkbenchProps {
  readonly launch: WorkbenchLaunch;
}

interface Draft {
  readonly selectedId: string;
  readonly scenarioId: string | null;
  readonly payload: string;
  readonly regexPattern: string;
  readonly customRegex: string;
  readonly chunkMode: ChunkMode;
  readonly exfilPayloadTemplate: string | null;
}

type Tone = 'neutral' | 'cobalt' | 'emerald' | 'crimson';
type IconComponent = typeof Activity;

interface AuditViewState {
  readonly mode: 'clean' | 'tampered';
  readonly result: AuditVerificationResult;
}

const PROBE_DEFAULT_LEFT = 'a+$';
const PROBE_DEFAULT_RIGHT = 'a{2,}$';

const CUSTOM_SAMPLE_PAYLOAD =
  'Ops handoff note for ops@example.org — rotate token tt_9f2c4a7b8d1e6053 before 18:00 IST.';

const CUSTOM_INVARIANTS: readonly string[] = [
  'Core Thompson NFA / Lazy-DFA only — zero native RegExp',
  'Idle DFA q0 flushes with 0 heldChars',
  'Vault tokens are ephemeral; audit stores blinded fingerprints only',
  'Ed25519 hash chain verified on every run',
];

const TABS: readonly { readonly id: WorkbenchTabId; readonly label: string; readonly icon: IconComponent }[] = [
  { id: 'stream', label: 'Live Stream & DFA', icon: Activity },
  { id: 'redos', label: 'ReDoS Proof Lab', icon: Binary },
  { id: 'adversarial', label: 'Shadow & Detectors', icon: ScanEye },
  { id: 'audit', label: 'Vault & Ledger', icon: KeyRound },
];

const SCENARIO_SHORT: Readonly<Record<string, string>> = {
  'fintech-sse': 'Fintech SSE + Exfil',
  'mcp-json-delta': 'MCP JSON Delta',
  'redos-formal-proof': 'ReDoS → Hopcroft',
};

const TONE_CLASS: Readonly<Record<Tone, string>> = {
  neutral: 'border-hairline bg-canvas text-muted',
  cobalt: 'border-cobalt bg-canvas text-cobalt',
  emerald: 'border-emerald bg-canvas text-emerald',
  crimson: 'border-crimson bg-canvas text-crimson',
};

function formatMs(value: number): string {
  return `${value.toFixed(2)} ms`;
}

function displayEmpty(value: string): string {
  return value.length === 0 ? '∅' : value;
}

function witnessLabel(value: string | null | undefined): string {
  if (value === null || value === undefined) return '∅';
  return JSON.stringify(value);
}

function relationTone(relation: string): Tone {
  if (relation === 'EXACT_EQUIVALENT') return 'emerald';
  if (relation === 'UNVERIFIABLE') return 'neutral';
  return 'crimson';
}

function scenarioShortTitle(scenario: WorkbenchScenario): string {
  return SCENARIO_SHORT[scenario.id] ?? scenario.title;
}

function chunkModeDescription(mode: ChunkMode): string {
  switch (mode) {
    case '1-byte':
      return 'One Unicode scalar per push() call — maximum split stress.';
    case '3-byte':
      return 'Three-scalar chunks split JSON \\uXXXX escapes across boundaries.';
    case 'random':
      return 'Deterministic 1–7 scalar chunks (seeded PRNG).';
    case 'batch':
      return 'Single full-buffer push followed by flush().';
  }
}

function sampleSeries(values: readonly number[], maxBars: number): { value: number; sourceIndex: number }[] {
  if (values.length <= maxBars) {
    return values.map((value, index) => ({ value, sourceIndex: index }));
  }
  const step = Math.ceil(values.length / maxBars);
  const sampled: { value: number; sourceIndex: number }[] = [];
  for (let index = 0; index < values.length; index += step) {
    const slice = values.slice(index, index + step);
    const peak = slice.reduce((max, value) => Math.max(max, value), 0);
    sampled.push({ value: peak, sourceIndex: index });
  }
  return sampled;
}

function resolveInitialLaunch(launch: WorkbenchLaunch): { draft: Draft; tab: WorkbenchTabId } {
  const first = WORKBENCH_SCENARIOS[0];
  if (launch.scenarioId === 'custom') {
    return { draft: draftForScenario(null), tab: launch.tab ?? 'stream' };
  }
  const scenario = launch.scenarioId === undefined ? undefined : getScenarioById(launch.scenarioId);
  if (scenario !== undefined) {
    return { draft: draftForScenario(scenario.id), tab: launch.tab ?? scenario.targetTab };
  }
  const fallback = first === undefined ? null : first.id;
  return {
    draft: draftForScenario(fallback),
    tab: launch.tab ?? first?.targetTab ?? 'stream',
  };
}

function draftForScenario(scenarioId: string | null): Draft {
  const scenario = scenarioId === null ? undefined : getScenarioById(scenarioId);
  if (scenario === undefined) {
    return {
      selectedId: 'custom',
      scenarioId: null,
      payload: CUSTOM_SAMPLE_PAYLOAD,
      regexPattern: '(a+)+$',
      customRegex: 'tt_[a-z0-9]+',
      chunkMode: '1-byte',
      exfilPayloadTemplate: null,
    };
  }
  return {
    selectedId: scenario.id,
    scenarioId: scenario.id,
    payload: scenario.payload ?? '',
    regexPattern: scenario.regexPattern ?? '(a+)+$',
    customRegex: '',
    chunkMode: scenario.chunkMode ?? 'batch',
    exfilPayloadTemplate: scenario.exfilPayload ?? null,
  };
}

function downloadJson(filename: string, data: unknown): void {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

function Badge({ children, tone = 'neutral' }: { readonly children: ReactNode; readonly tone?: Tone }) {
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-[2px] border px-1.5 py-0.5 font-mono text-[10px] leading-none ${TONE_CLASS[tone]}`}
    >
      {children}
    </span>
  );
}

function Metric({
  label,
  value,
  tone = 'default',
}: {
  readonly label: string;
  readonly value: ReactNode;
  readonly tone?: 'default' | 'cobalt' | 'emerald' | 'crimson';
}) {
  const toneClass =
    tone === 'cobalt'
      ? 'text-cobalt'
      : tone === 'emerald'
        ? 'text-emerald'
        : tone === 'crimson'
          ? 'text-crimson'
          : 'text-primary';
  return (
    <div className="min-w-0">
      <div className="font-mono text-[9px] uppercase tracking-wider text-muted">{label}</div>
      <div
        className={`mt-0.5 truncate font-mono text-[12px] font-medium ${toneClass}`}
        title={typeof value === 'string' ? value : undefined}
      >
        {value}
      </div>
    </div>
  );
}

function PanelSection({
  title,
  meta,
  icon: Icon,
  children,
}: {
  readonly title: string;
  readonly meta?: ReactNode;
  readonly icon?: IconComponent;
  readonly children: ReactNode;
}) {
  return (
    <section className="rounded-[3px] border border-hairline bg-pane">
      <div className="flex items-center justify-between gap-2 border-b border-hairline bg-canvas px-3 py-2">
        <div className="flex min-w-0 items-center gap-1.5">
          {Icon ? <Icon size={14} className="shrink-0 text-muted" aria-hidden="true" /> : null}
          <h3 className="truncate font-mono text-[10px] font-medium uppercase tracking-[0.12em] text-muted">
            {title}
          </h3>
        </div>
        {meta !== undefined ? <div className="shrink-0 font-mono text-[10px] text-muted">{meta}</div> : null}
      </div>
      <div className="p-3">{children}</div>
    </section>
  );
}

function EmptyLine({ text }: { readonly text: string }) {
  return <div className="mt-1.5 font-mono text-[10px] leading-4 text-muted">{text}</div>;
}

function HeldBars({ values }: { readonly values: readonly number[] }) {
  if (values.length === 0) {
    return <div className="font-mono text-[10px] text-muted">No chunk trace yet.</div>;
  }
  const sampled = sampleSeries(values, 96);
  const peak = values.reduce((max, value) => Math.max(max, value), 0);
  return (
    <div>
      <div className="flex h-10 items-end gap-[2px]" aria-label="heldChars by chunk">
        {sampled.map((item) => (
          <div
            key={item.sourceIndex}
            title={`chunk ${item.sourceIndex + 1}: heldChars=${item.value}`}
            className={`min-w-0 flex-1 rounded-[2px] ${item.value > 0 ? 'bg-cobalt' : 'bg-emerald'}`}
            style={{
              height:
                item.value > 0
                  ? `${Math.min(40, 8 + (item.value / Math.max(peak, 1)) * 32)}px`
                  : '2px',
            }}
          />
        ))}
      </div>
      {values.length > sampled.length ? (
        <div className="mt-1 font-mono text-[9px] text-muted">
          sampled peak per bucket · {sampled.length} of {values.length} chunks
        </div>
      ) : null}
    </div>
  );
}

function AuditStatus({ mode, result }: { readonly mode: 'clean' | 'tampered'; readonly result: AuditVerificationResult }) {
  const valid = result.valid;
  return (
    <div className={`rounded-[2px] border p-2.5 ${valid ? 'border-emerald' : 'border-crimson'} bg-pane`}>
      <div
        className={`flex items-center gap-1.5 font-mono text-[10px] font-medium uppercase tracking-wider ${
          valid ? 'text-emerald' : 'text-crimson'
        }`}
      >
        {valid ? (
          <CheckCircle2 size={14} aria-hidden="true" />
        ) : (
          <ShieldAlert size={14} aria-hidden="true" />
        )}
        {valid ? 'VERIFIED · Ed25519' : 'TAMPERED · Ed25519'}
      </div>
      <div className="mt-1.5 break-words font-mono text-[10px] leading-4 text-muted">
        {mode === 'tampered' ? 'tampered copy' : 'original bundle'} · verified {result.verifiedCount}{' '}
        {result.verifiedCount === 1 ? 'entry' : 'entries'}
        {result.firstTamperedSeq !== null ? ` · firstTamperedSeq=${result.firstTamperedSeq}` : ''}
      </div>
      {result.reason !== undefined ? (
        <div className="mt-1 break-words font-mono text-[10px] leading-4 text-primary">{result.reason}</div>
      ) : null}
    </div>
  );
}

function ActionButton({
  label,
  icon: Icon,
  onClick,
  disabled = false,
  danger = false,
}: {
  readonly label: string;
  readonly icon: IconComponent;
  readonly onClick: () => void;
  readonly disabled?: boolean;
  readonly danger?: boolean;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      className={`inline-flex h-7 items-center justify-center gap-1.5 rounded-[2px] border border-hairline bg-canvas px-2 font-mono text-[10px] text-primary transition-colors cursor-pointer disabled:cursor-not-allowed disabled:opacity-50 ${
        danger ? 'hover:border-crimson hover:text-crimson' : 'hover:border-muted hover:text-cobalt'
      }`}
    >
      <Icon size={14} className="shrink-0" aria-hidden="true" />
      {label}
    </button>
  );
}

export default function Workbench({ launch }: WorkbenchProps) {
  const initialRef = useRef<{ draft: Draft; tab: WorkbenchTabId } | null>(null);
  if (initialRef.current === null) initialRef.current = resolveInitialLaunch(launch);
  const initial = initialRef.current;

  const [draft, setDraft] = useState<Draft>(initial.draft);
  const [activeTab, setActiveTab] = useState<WorkbenchTabId>(initial.tab);
  const [run, setRun] = useState<WorkbenchRun | null>(null);
  const [running, setRunning] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);
  const [auditCheck, setAuditCheck] = useState<AuditViewState | null>(null);
  const [auditBusy, setAuditBusy] = useState(false);

  const [probeLeft, setProbeLeft] = useState(PROBE_DEFAULT_LEFT);
  const [probeRight, setProbeRight] = useState(PROBE_DEFAULT_RIGHT);
  const [probeResult, setProbeResult] = useState<EquivalenceProbeResult>(() =>
    runEquivalenceProbe(PROBE_DEFAULT_LEFT, PROBE_DEFAULT_RIGHT),
  );

  const requestSeq = useRef(0);
  const launchNonceRef = useRef(launch.nonce);

  const runWithDraft = useCallback(async (target: Draft): Promise<void> => {
    const requestId = ++requestSeq.current;
    setRunning(true);
    setRunError(null);
    try {
      const result = await executeWorkbenchRun(requestId, {
        selectedId: target.selectedId,
        scenarioId: target.scenarioId,
        payload: target.payload,
        regexPattern: target.regexPattern,
        chunkMode: target.chunkMode,
        customRegex: target.customRegex,
        exfilPayloadTemplate: target.exfilPayloadTemplate,
      });
      if (requestSeq.current !== requestId) return;
      setRun(result);
      setAuditCheck(null);
      setAuditBusy(false);
    } catch (error: unknown) {
      if (requestSeq.current === requestId) setRunError(describeError(error));
    } finally {
      if (requestSeq.current === requestId) setRunning(false);
    }
  }, []);

  useEffect(() => {
    const initialDraft = initialRef.current?.draft;
    if (initialDraft === undefined) return;
    void runWithDraft(initialDraft);
    return () => {
      requestSeq.current += 1;
    };
  }, [runWithDraft]);

  useEffect(() => {
    if (launch.nonce === launchNonceRef.current) return;
    launchNonceRef.current = launch.nonce;
    const next = resolveInitialLaunch(launch);
    setDraft(next.draft);
    setActiveTab(next.tab);
    void runWithDraft(next.draft);
  }, [launch, runWithDraft]);

  const currentScenario = draft.scenarioId === null ? undefined : getScenarioById(draft.scenarioId);
  const heldSeries = useMemo(() => (run === null ? [] : run.trace.map((row) => row.heldChars)), [run]);
  const auditView: AuditViewState | null =
    run === null ? null : auditCheck ?? { mode: 'clean', result: run.audit.verified };

  const setField = <K extends keyof Draft>(key: K, value: Draft[K]): void => {
    setDraft((prev) => ({ ...prev, [key]: value }));
  };

  const handleSelectScenario = (scenarioId: string | null): void => {
    const next = draftForScenario(scenarioId);
    const scenario = scenarioId === null ? undefined : getScenarioById(scenarioId);
    setDraft(next);
    setActiveTab(scenarioId === null ? 'stream' : scenario?.targetTab ?? 'stream');
    void runWithDraft(next);
  };

  const handleResetCase = (): void => {
    handleSelectScenario(draft.scenarioId);
  };

  const handleRunClick = (): void => {
    void runWithDraft(draft);
  };

  const handleRunProbe = (): void => {
    setProbeResult(runEquivalenceProbe(probeLeft, probeRight));
  };

  const handleTamperAudit = async (): Promise<void> => {
    if (run === null) return;
    const targetRunId = run.runId;
    setAuditBusy(true);
    try {
      const result = await AuditLedger.verifyProofBundle(run.audit.tamperedBundle);
      if (requestSeq.current === targetRunId) setAuditCheck({ mode: 'tampered', result });
    } catch (error: unknown) {
      if (requestSeq.current === targetRunId) {
        setAuditCheck({
          mode: 'tampered',
          result: {
            valid: false,
            verifiedCount: 0,
            firstTamperedSeq: run.audit.tamperedSeq,
            reason: describeError(error),
          },
        });
      }
    } finally {
      setAuditBusy(false);
    }
  };

  const handleResetAudit = async (): Promise<void> => {
    if (run === null) return;
    const targetRunId = run.runId;
    setAuditBusy(true);
    try {
      const result = await AuditLedger.verifyProofBundle(run.audit.bundle);
      if (requestSeq.current === targetRunId) setAuditCheck({ mode: 'clean', result });
    } catch (error: unknown) {
      if (requestSeq.current === targetRunId) {
        setAuditCheck({
          mode: 'clean',
          result: { valid: false, verifiedCount: 0, firstTamperedSeq: null, reason: describeError(error) },
        });
      }
    } finally {
      setAuditBusy(false);
    }
  };

  const handleExportSarif = (): void => {
    if (run === null) return;
    const sarif = SarifExporter.exportAuditLedger(run.audit.bundle.entries);
    downloadJson('automataguard-audit.sarif', sarif);
  };

  const handleExportBundle = (): void => {
    if (run === null) return;
    downloadJson('automataguard-proof-bundle.json', run.audit.bundle);
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden bg-canvas">
      {/* Scenario selector bar */}
      <div className="flex h-11 shrink-0 items-stretch overflow-x-auto border-b border-hairline bg-pane">
        <div className="flex shrink-0 items-center border-r border-hairline bg-canvas px-3 font-mono text-[10px] uppercase tracking-[0.12em] text-muted">
          Cases
        </div>
        {WORKBENCH_SCENARIOS.map((scenario) => {
          const active = draft.selectedId === scenario.id;
          return (
            <button
              key={scenario.id}
              type="button"
              onClick={() => handleSelectScenario(scenario.id)}
              title={`${scenario.code} · ${scenario.title}`}
              className={`flex min-w-0 max-w-[220px] shrink-0 items-center gap-2 border-r border-hairline px-3 text-left transition-colors cursor-pointer ${
                active
                  ? 'border-b-2 border-b-cobalt bg-canvas text-primary'
                  : 'text-muted hover:bg-canvas hover:text-primary'
              }`}
            >
              <span className={`shrink-0 font-mono text-[10px] font-medium ${active ? 'text-cobalt' : 'text-muted'}`}>
                {scenario.code}
              </span>
              <span className="truncate text-[11px] font-medium">{scenarioShortTitle(scenario)}</span>
            </button>
          );
        })}
        <button
          type="button"
          onClick={() => handleSelectScenario(null)}
          title="Custom Input · editable payload and custom regex"
          className={`flex shrink-0 items-center gap-2 border-r border-hairline px-3 text-left transition-colors cursor-pointer ${
            draft.selectedId === 'custom'
              ? 'border-b-2 border-b-cobalt bg-canvas text-primary'
              : 'text-muted hover:bg-canvas hover:text-primary'
          }`}
        >
          <span
            className={`font-mono text-[10px] font-medium ${
              draft.selectedId === 'custom' ? 'text-cobalt' : 'text-muted'
            }`}
          >
            CUSTOM
          </span>
          <span className="text-[11px] font-medium">Custom Input</span>
        </button>
        <div className="ml-auto flex shrink-0 items-center gap-2 px-3 font-mono text-[10px] text-muted">
          {running ? (
            <>
              <Loader2 size={14} className="animate-spin text-cobalt" aria-hidden="true" />
              <span className="text-cobalt">Running…</span>
            </>
          ) : run !== null ? (
            <span>
              run #{run.runId} · {formatMs(run.totalMs)}
            </span>
          ) : (
            <span>idle</span>
          )}
        </div>
      </div>

      <div className="flex min-h-0 flex-1 overflow-hidden">
        {/* Left pane: configuration */}
        <aside className="flex w-[284px] shrink-0 flex-col overflow-y-auto border-r border-hairline bg-pane">
          <div className="border-b border-hairline px-3 py-3">
            <div className="flex items-center justify-between gap-2">
              <h2 className="font-mono text-[10px] font-medium uppercase tracking-[0.12em] text-muted">
                Run configuration
              </h2>
              <Badge tone={draft.scenarioId === null ? 'neutral' : 'cobalt'}>
                {currentScenario?.code ?? 'CUSTOM'}
              </Badge>
            </div>
            <div className="mt-2 text-[12px] font-medium leading-4 text-primary">
              {currentScenario?.title ?? 'Custom Input'}
            </div>
            <p className="mt-1.5 text-[10.5px] leading-4 text-muted">
              {currentScenario?.summary ??
                'Edit any payload, attach a core-parser regex and run it through the full streaming, detector and audit pipeline.'}
            </p>
          </div>

          <div className="flex flex-col gap-3 border-b border-hairline px-3 py-3">
            <label className="block">
              <span className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider text-muted">
                <span>Payload</span>
                <span>{Array.from(draft.payload).length} chars</span>
              </span>
              <textarea
                value={draft.payload}
                onChange={(event) => setField('payload', event.target.value)}
                spellCheck={false}
                placeholder="Paste text, JSON or a synthetic secret…"
                className="mt-1.5 h-[128px] w-full resize-y rounded-[2px] border border-hairline bg-canvas p-2 font-mono text-[11px] leading-4 text-primary outline-none placeholder:text-muted focus:border-cobalt"
              />
            </label>

            {draft.exfilPayloadTemplate !== null ? (
              <div className="rounded-[2px] border border-hairline bg-canvas px-2.5 py-2">
                <div className="font-mono text-[9px] uppercase tracking-wider text-muted">Exfil firewall probe</div>
                <div className="mt-1 break-all font-mono text-[10px] leading-4 text-primary">
                  {draft.exfilPayloadTemplate}
                </div>
                <div className="mt-1 text-[10px] leading-4 text-muted">
                  Placeholders resolve against the vault before detokenizeSafely runs.
                </div>
              </div>
            ) : null}

            <label className="block">
              <span className="font-mono text-[10px] uppercase tracking-wider text-muted">
                Custom redaction regex
              </span>
              <input
                type="text"
                value={draft.customRegex}
                onChange={(event) => setField('customRegex', event.target.value)}
                spellCheck={false}
                placeholder="tt_[a-z0-9]+"
                className="mt-1.5 h-8 w-full rounded-[2px] border border-hairline bg-canvas px-2 font-mono text-[11px] text-primary outline-none placeholder:text-muted focus:border-cobalt"
              />
              <span className="mt-1 block text-[10px] leading-4 text-muted">
                Compiled by the core parser into StreamRedactor customRules.
              </span>
            </label>

            <label className="block">
              <span className="font-mono text-[10px] uppercase tracking-wider text-muted">
                ReDoS witness regex
              </span>
              <input
                type="text"
                value={draft.regexPattern}
                onChange={(event) => setField('regexPattern', event.target.value)}
                spellCheck={false}
                className="mt-1.5 h-8 w-full rounded-[2px] border border-hairline bg-canvas px-2 font-mono text-[11px] text-primary outline-none focus:border-cobalt"
              />
              <span className="mt-1 block text-[10px] leading-4 text-muted">
                Product-NFA analysis + Spencer VM vs Minterm Lazy-DFA race.
              </span>
            </label>

            <div>
              <div className="font-mono text-[10px] uppercase tracking-wider text-muted">Chunk split mode</div>
              <div className="mt-1.5 grid grid-cols-4 gap-1">
                {CHUNK_MODES.map((mode) => {
                  const active = draft.chunkMode === mode;
                  return (
                    <button
                      key={mode}
                      type="button"
                      onClick={() => setField('chunkMode', mode)}
                      className={`h-7 rounded-[2px] border font-mono text-[10px] transition-colors cursor-pointer ${
                        active
                          ? 'border-cobalt bg-cobalt text-pane'
                          : 'border-hairline bg-canvas text-muted hover:border-muted hover:text-primary'
                      }`}
                    >
                      {mode}
                    </button>
                  );
                })}
              </div>
              <p className="mt-1.5 text-[10px] leading-4 text-muted">{chunkModeDescription(draft.chunkMode)}</p>
            </div>
          </div>

          <div className="flex flex-col gap-2 border-b border-hairline px-3 py-3">
            <button
              type="button"
              onClick={handleRunClick}
              aria-busy={running}
              className="inline-flex h-9 w-full items-center justify-center gap-2 rounded-[2px] border border-cobalt bg-cobalt px-3 text-xs font-medium text-pane transition-colors hover:border-primary hover:bg-primary cursor-pointer"
            >
              <Play size={14} aria-hidden="true" />
              Run Sample Case
            </button>
            <button
              type="button"
              onClick={handleResetCase}
              className="inline-flex h-8 w-full items-center justify-center gap-2 rounded-[2px] border border-hairline bg-pane px-3 text-[11px] font-medium text-primary transition-colors hover:border-muted hover:bg-canvas cursor-pointer"
            >
              <RotateCcw size={14} aria-hidden="true" />
              Reset case inputs
            </button>
            {runError !== null ? (
              <div className="rounded-[2px] border border-crimson px-2 py-1.5 font-mono text-[10px] leading-4 text-crimson">
                {runError}
              </div>
            ) : null}
          </div>

          <div className="px-3 py-3">
            <div className="font-mono text-[10px] uppercase tracking-wider text-muted">Invariants tested</div>
            <ul className="mt-2 space-y-1.5">
              {(currentScenario?.invariantsTested ?? CUSTOM_INVARIANTS).map((item) => (
                <li key={item} className="flex gap-1.5 text-[10.5px] leading-4 text-muted">
                  <Check size={14} className="mt-0.5 shrink-0 text-emerald" aria-hidden="true" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </div>
        </aside>

        {/* Center pane: tabs + live evidence */}
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden bg-canvas">
          <div className="flex h-9 shrink-0 items-stretch overflow-x-auto border-b border-hairline bg-pane">
            {TABS.map((tab) => {
              const Icon = tab.icon;
              const active = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveTab(tab.id)}
                  className={`inline-flex min-w-0 shrink-0 items-center gap-1.5 border-r border-hairline px-3 text-[11px] font-medium transition-colors cursor-pointer ${
                    active
                      ? 'border-b-2 border-b-cobalt bg-canvas text-primary'
                      : 'text-muted hover:bg-canvas hover:text-primary'
                  }`}
                >
                  <Icon size={14} className={active ? 'shrink-0 text-cobalt' : 'shrink-0 text-muted'} aria-hidden="true" />
                  <span className="truncate">{tab.label}</span>
                </button>
              );
            })}
            <div className="ml-auto flex shrink-0 items-center px-3 font-mono text-[10px] text-muted">
              {run !== null ? `${run.findings.length} findings · ${run.chunkCount} chunks` : 'no run yet'}
            </div>
          </div>

          <div className="min-h-0 flex-1 overflow-y-auto overflow-x-hidden p-3.5">
            {run === null ? (
              <div className="flex min-h-[240px] flex-col items-center justify-center gap-2 rounded-[3px] border border-hairline bg-pane p-6 text-center">
                {running ? (
                  <Loader2 size={16} className="animate-spin text-cobalt" aria-hidden="true" />
                ) : (
                  <AlertTriangle size={16} className="text-muted" aria-hidden="true" />
                )}
                <div className="font-mono text-[11px] text-primary">
                  {running ? 'Running sample case against packages/core…' : 'No run loaded.'}
                </div>
                <div className="max-w-[360px] text-[11px] leading-5 text-muted">
                  Pick a curated case or edit the left pane and press Run Sample Case. Every view is backed by real
                  core exports executed in-browser.
                </div>
              </div>
            ) : (
              <>
                {run.error !== null ? (
                  <div className="mb-3 rounded-[2px] border border-crimson bg-pane px-3 py-2 font-mono text-[11px] leading-5 text-crimson">
                    {run.error}
                  </div>
                ) : null}
                {activeTab === 'stream' ? <StreamTab run={run} /> : null}
                {activeTab === 'redos' ? (
                  <RedosTab
                    run={run}
                    probeLeft={probeLeft}
                    probeRight={probeRight}
                    probeResult={probeResult}
                    onProbeLeftChange={setProbeLeft}
                    onProbeRightChange={setProbeRight}
                    onRunProbe={handleRunProbe}
                  />
                ) : null}
                {activeTab === 'adversarial' ? <AdversarialTab run={run} /> : null}
                {activeTab === 'audit' && auditView !== null ? (
                  <AuditTab
                    run={run}
                    auditView={auditView}
                    auditBusy={auditBusy || running}
                    onTamper={() => void handleTamperAudit()}
                    onReset={() => void handleResetAudit()}
                    onExportSarif={handleExportSarif}
                    onExportBundle={handleExportBundle}
                  />
                ) : null}
              </>
            )}
          </div>
        </main>

        {/* Right pane: evidence inspector */}
        <aside className="flex w-[316px] shrink-0 flex-col overflow-y-auto border-l border-hairline bg-pane">
          <div className="flex h-9 shrink-0 items-center justify-between gap-2 border-b border-hairline bg-canvas px-3">
            <h2 className="font-mono text-[10px] font-medium uppercase tracking-[0.12em] text-muted">
              Evidence inspector
            </h2>
            <span className="font-mono text-[10px] text-muted">{run === null ? '—' : `run #${run.runId}`}</span>
          </div>

          {run === null || auditView === null ? (
            <div className="p-3 font-mono text-[10px] leading-4 text-muted">
              Run a case to populate stream, shadow, exfil, Hopcroft and audit evidence.
            </div>
          ) : (
            <div className="flex flex-col gap-3 p-3">
              <div className="grid grid-cols-3 gap-2 rounded-[3px] border border-hairline bg-canvas p-2.5">
                <Metric
                  label="findings"
                  value={run.findings.length}
                  tone={run.findings.length > 0 ? 'cobalt' : 'default'}
                />
                <Metric label="peak held" value={`${run.peakHeld} ch`} tone="cobalt" />
                <Metric
                  label="idle flushes"
                  value={`${run.idleChunks}/${run.chunkCount}`}
                  tone="emerald"
                />
                <Metric label="DFA states" value={run.dfaStates} />
                <Metric
                  label="shadow alerts"
                  value={run.shadow.alerts.length}
                  tone={run.shadow.alerts.length > 0 ? 'crimson' : 'default'}
                />
                <Metric
                  label="exfil blocked"
                  value={run.exfil.blocked.length}
                  tone={run.exfil.blocked.length > 0 ? 'crimson' : 'default'}
                />
              </div>

              <div className="border-b border-hairline pb-3">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="flex items-center gap-1.5 font-mono text-[10px] font-medium uppercase tracking-[0.12em] text-muted">
                    <Activity size={14} aria-hidden="true" />
                    heldChars / chunk
                  </h3>
                  <span className="font-mono text-[10px] text-muted">{run.peakHeld} peak</span>
                </div>
                <div className="mt-2">
                  <HeldBars values={heldSeries} />
                </div>
                <div className="mt-1.5 flex items-center justify-between font-mono text-[9px] text-muted">
                  <span className="inline-flex items-center gap-1">
                    <span className="inline-block h-1.5 w-1.5 bg-cobalt" aria-hidden="true" />
                    active prefix
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <span className="inline-block h-1.5 w-1.5 bg-emerald" aria-hidden="true" />
                    q0 idle · 0 held
                  </span>
                </div>
              </div>

              <div className="border-b border-hairline pb-3">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="flex items-center gap-1.5 font-mono text-[10px] font-medium uppercase tracking-[0.12em] text-muted">
                    <ScanEye size={14} aria-hidden="true" />
                    Shadow alerts
                  </h3>
                  <Badge tone={run.shadow.alerts.length > 0 ? 'crimson' : 'emerald'}>
                    {run.shadow.alerts.length}
                  </Badge>
                </div>
                {run.shadow.alerts.length === 0 ? (
                  <div className="mt-2 font-mono text-[10px] text-muted">No canonicalization anomalies.</div>
                ) : (
                  <div className="mt-2 flex flex-col gap-1.5">
                    {run.shadow.alerts.map((alert, index) => (
                      <div
                        key={`${alert.kind}-${alert.origStart}-${index}`}
                        className="rounded-[2px] border border-hairline bg-canvas px-2 py-1.5"
                      >
                        <div className="flex items-center justify-between gap-2 font-mono text-[10px]">
                          <span className="truncate font-medium text-crimson" title={alert.kind}>
                            {alert.kind}
                          </span>
                          <span className="shrink-0 text-muted">
                            {alert.origStart}:{alert.origEnd}
                          </span>
                        </div>
                        <div className="mt-0.5 text-[10px] leading-4 text-muted">{alert.detail}</div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="border-b border-hairline pb-3">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="flex items-center gap-1.5 font-mono text-[10px] font-medium uppercase tracking-[0.12em] text-muted">
                    <ShieldAlert size={14} aria-hidden="true" />
                    Exfil firewall
                  </h3>
                  <Badge
                    tone={
                      run.exfil.blocked.length > 0
                        ? 'crimson'
                        : run.exfil.checked
                          ? 'emerald'
                          : 'neutral'
                    }
                  >
                    {run.exfil.checked ? `${run.exfil.blocked.length} blocked` : 'not checked'}
                  </Badge>
                </div>
                <div className="mt-2 flex flex-col gap-1.5 font-mono text-[10px]">
                  <div className="flex justify-between gap-2 text-muted">
                    <span>probe template</span>
                    <span className="text-right text-primary">
                      {run.exfil.injectedTemplate ? 'injected + token-resolved' : 'emitted output only'}
                    </span>
                  </div>
                  <div className="flex justify-between gap-2 text-muted">
                    <span>safe prose hydration</span>
                    <span className={run.exfil.safeHydrated ? 'text-emerald' : 'text-primary'}>
                      {run.exfil.safeHydrated ? 'hydrated' : 'not hydrated'}
                    </span>
                  </div>
                  {run.exfil.blocked.map((item, index) => (
                    <div
                      key={`${item.token}-${item.context}-${index}`}
                      className="rounded-[2px] border border-crimson bg-canvas px-2 py-1.5"
                    >
                      <div className="font-medium text-crimson">EXFIL_BLOCKED</div>
                      <div className="mt-0.5 break-all text-primary">
                        {item.token} · {item.context}
                      </div>
                    </div>
                  ))}
                </div>
                {run.mcp !== null ? (
                  <div className="mt-2 rounded-[2px] border border-hairline bg-canvas px-2 py-2 font-mono text-[10px]">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-muted">MCP tool</span>
                      <span className="truncate text-primary" title={run.mcp.toolName}>
                        {run.mcp.toolName}
                      </span>
                    </div>
                    <div className="mt-1.5">
                      <Badge tone={run.mcp.decision.allowed ? 'emerald' : 'crimson'}>
                        {run.mcp.decision.allowed ? 'TOOL_ALLOWED' : 'TOOL_PROVENANCE_DENIED'}
                      </Badge>
                    </div>
                    {run.mcp.decision.blockedTokens.length > 0 ? (
                      <div className="mt-1.5 break-all text-crimson">
                        {run.mcp.decision.blockedTokens.join(' ')}
                      </div>
                    ) : null}
                    {run.mcp.decision.reason !== undefined ? (
                      <div className="mt-1 text-[10px] leading-4 text-muted">{run.mcp.decision.reason}</div>
                    ) : null}
                  </div>
                ) : null}
              </div>

              <div className="border-b border-hairline pb-3">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="flex items-center gap-1.5 font-mono text-[10px] font-medium uppercase tracking-[0.12em] text-muted">
                    <Binary size={14} aria-hidden="true" />
                    Hopcroft witnesses
                  </h3>
                  <button
                    type="button"
                    onClick={() => setActiveTab('redos')}
                    className="inline-flex items-center gap-0.5 font-mono text-[10px] font-medium text-cobalt hover:text-primary cursor-pointer"
                  >
                    edit probe
                    <ChevronRight size={14} aria-hidden="true" />
                  </button>
                </div>
                <div className="mt-2 rounded-[2px] border border-hairline bg-canvas px-2 py-2 font-mono text-[10px]">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-primary">{probeResult.leftPattern}</span>
                    <span className="text-muted">vs</span>
                    <span className="text-primary">{probeResult.rightPattern}</span>
                  </div>
                  {probeResult.error !== null ? (
                    <div className="mt-1.5 break-words text-crimson">{probeResult.error}</div>
                  ) : probeResult.proof !== null ? (
                    <>
                      <div className="mt-1.5 flex flex-wrap items-center gap-2">
                        <Badge tone={relationTone(probeResult.proof.relation)}>
                          {probeResult.proof.relation}
                        </Badge>
                        <span className="text-muted">{formatMs(probeResult.proof.durationMs)}</span>
                      </div>
                      <div className="mt-1.5 space-y-1">
                        <div className="flex justify-between gap-2">
                          <span className="text-muted">only left</span>
                          <span className="break-all text-right text-primary">
                            {witnessLabel(probeResult.proof.onlyInOriginalWitness)}
                          </span>
                        </div>
                        <div className="flex justify-between gap-2">
                          <span className="text-muted">only right</span>
                          <span className="break-all text-right text-primary">
                            {witnessLabel(probeResult.proof.onlyInRepairedWitness)}
                          </span>
                        </div>
                        <div className="flex justify-between gap-2">
                          <span className="text-muted">minimal states</span>
                          <span className="text-primary">
                            {probeResult.proof.originalMinimalStates} / {probeResult.proof.repairedMinimalStates}
                          </span>
                        </div>
                      </div>
                    </>
                  ) : null}
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between gap-2">
                  <h3 className="flex items-center gap-1.5 font-mono text-[10px] font-medium uppercase tracking-[0.12em] text-muted">
                    <KeyRound size={14} aria-hidden="true" />
                    Ed25519 audit chain
                  </h3>
                  <Badge tone={auditView.result.valid ? 'emerald' : 'crimson'}>
                    {auditView.result.valid ? 'verified' : 'tampered'}
                  </Badge>
                </div>
                <div className="mt-2">
                  <AuditStatus mode={auditView.mode} result={auditView.result} />
                </div>
                <div className="mt-2 grid grid-cols-2 gap-1.5">
                  <ActionButton
                    label="Tamper signature"
                    icon={ShieldAlert}
                    onClick={() => void handleTamperAudit()}
                    disabled={auditBusy || running}
                    danger
                  />
                  <ActionButton
                    label="Reset verify"
                    icon={RotateCcw}
                    onClick={() => void handleResetAudit()}
                    disabled={auditBusy || running}
                  />
                  <ActionButton
                    label="Export SARIF"
                    icon={Download}
                    onClick={handleExportSarif}
                    disabled={auditBusy}
                  />
                  <ActionButton
                    label="Export bundle"
                    icon={Braces}
                    onClick={handleExportBundle}
                    disabled={auditBusy}
                  />
                </div>
                <div className="mt-1.5 font-mono text-[9px] leading-4 text-muted">
                  {auditBusy
                    ? 'calling crypto.subtle.verify…'
                    : 'Tamper flips one signature char; reset re-verifies the clean bundle.'}
                </div>
              </div>

              <div className="rounded-[2px] border border-hairline bg-canvas px-2 py-1.5 font-mono text-[9px] leading-4 text-muted">
                Traces, receipts and exports contain blinded fingerprints only. Ephemeral AEAD vault keys are destroyed
                after each run.
              </div>
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}

function McpPanel({ mcp }: { readonly mcp: McpEvidence }) {
  const decision = mcp.decision;
  return (
    <PanelSection title="Streaming JSON / MCP delta" meta={`tool ${mcp.toolName}`} icon={FileJson}>
      <div
        className={`rounded-[2px] border p-2.5 ${decision.allowed ? 'border-emerald' : 'border-crimson'}`}
      >
        <div
          className={`flex items-center gap-1.5 font-mono text-[10px] font-medium uppercase tracking-wider ${
            decision.allowed ? 'text-emerald' : 'text-crimson'
          }`}
        >
          {decision.allowed ? (
            <CheckCircle2 size={14} aria-hidden="true" />
          ) : (
            <ShieldAlert size={14} aria-hidden="true" />
          )}
          {decision.allowed ? 'TOOL_PROVENANCE_ALLOWED' : 'TOOL_PROVENANCE_DENIED'}
        </div>
        {decision.reason !== undefined ? (
          <div className="mt-1 break-words text-[11px] leading-4 text-primary">{decision.reason}</div>
        ) : null}
        {decision.blockedTokens.length > 0 ? (
          <div className="mt-1.5 break-all font-mono text-[10px] text-crimson">
            blocked tokens: {decision.blockedTokens.join(', ')}
          </div>
        ) : null}
      </div>

      <div className="mt-2.5 grid grid-cols-5 gap-2 rounded-[2px] border border-hairline bg-canvas p-2.5">
        <Metric
          label="raw JSON"
          value={mcp.rawJsonValid ? 'valid' : 'invalid'}
          tone={mcp.rawJsonValid ? 'emerald' : 'crimson'}
        />
        <Metric
          label="decoded JSON"
          value={mcp.decodedJsonValid ? 'valid' : 'invalid'}
          tone={mcp.decodedJsonValid ? 'emerald' : 'crimson'}
        />
        <Metric
          label="output JSON"
          value={mcp.outputJsonValid ? 'valid' : 'invalid'}
          tone={mcp.outputJsonValid ? 'emerald' : 'crimson'}
        />
        <Metric
          label="lexer round-trip"
          value={mcp.lexerEmittedMatchesInput ? 'exact' : 'drift'}
          tone={mcp.lexerEmittedMatchesInput ? 'emerald' : 'crimson'}
        />
        <Metric
          label="pending escape chunks"
          value={mcp.pendingEscapeChunks}
          tone={mcp.pendingEscapeChunks > 0 ? 'cobalt' : 'default'}
        />
      </div>

      {mcp.decodedEscapeLayers.length > 0 ? (
        <div className="mt-2.5">
          <div className="font-mono text-[9px] uppercase tracking-wider text-muted">Decoded escape layers</div>
          <div className="mt-1 flex flex-col gap-1">
            {mcp.decodedEscapeLayers.map((layer) => (
              <div key={layer.depth} className="flex min-w-0 items-baseline gap-2 font-mono text-[10px]">
                <span className="shrink-0 text-muted">d{layer.depth}</span>
                <span className="shrink-0 text-cobalt">{layer.encoding}</span>
                <span className="shrink-0 text-muted">{layer.length} chars</span>
                <span className="truncate text-muted" title={layer.preview}>
                  {layer.preview}
                </span>
              </div>
            ))}
          </div>
        </div>
      ) : null}

      <div className="mt-2.5 max-h-44 overflow-auto rounded-[2px] border border-hairline">
        <table className="w-full min-w-[420px] border-collapse text-left font-mono text-[10px]">
          <thead className="sticky top-0 z-10 bg-canvas text-muted">
            <tr>
              <th className="px-2 py-1.5 font-normal">#</th>
              <th className="px-2 py-1.5 font-normal">chars</th>
              <th className="px-2 py-1.5 font-normal">emitted</th>
              <th className="px-2 py-1.5 font-normal">pendingEscapeChars</th>
              <th className="px-2 py-1.5 font-normal">insideString</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-hairline">
            {mcp.lexerRows.map((row) => (
              <tr key={row.index} className={row.pendingEscapeChars > 0 ? 'bg-canvas' : ''}>
                <td className="px-2 py-1 text-muted">{row.index}</td>
                <td className="px-2 py-1">{row.chars}</td>
                <td className="px-2 py-1">{row.emittedChars}</td>
                <td
                  className={`px-2 py-1 font-medium ${
                    row.pendingEscapeChars > 0 ? 'text-crimson' : 'text-muted'
                  }`}
                >
                  {row.pendingEscapeChars}
                </td>
                <td className="px-2 py-1">{row.insideString ? 'true' : 'false'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </PanelSection>
  );
}

function StreamTab({ run }: { readonly run: WorkbenchRun }) {
  return (
    <div className="flex flex-col gap-3">
      <div className="grid grid-cols-6 gap-2 rounded-[3px] border border-hairline bg-pane p-3">
        <Metric label="chunks pushed" value={run.chunkCount} />
        <Metric label="peak heldChars" value={`${run.peakHeld} ch`} tone="cobalt" />
        <Metric label="idle flushes" value={run.idleChunks} tone="emerald" />
        <Metric label="DFA states" value={run.dfaStates} />
        <Metric label="minterms" value={run.minterms} />
        <Metric label="stream time" value={formatMs(run.totalMs)} />
      </div>

      <PanelSection
        title="Emitted stream output"
        meta={`${run.output.length} chars · boundary ${run.boundary}`}
        icon={Terminal}
      >
        {run.refused ? (
          <div className="mb-2 rounded-[2px] border border-crimson px-2 py-1.5 font-mono text-[10px] text-crimson">
            REFUSED · {run.refuseReason ?? 'fail-closed'}
          </div>
        ) : null}
        <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-words rounded-[2px] border border-hairline bg-canvas p-2.5 font-mono text-[11px] leading-5 text-primary">
          {run.output.length > 0 ? run.output : '∅'}
        </pre>
      </PanelSection>

      <PanelSection title="Redaction findings" meta={`${run.findings.length} detected · no raw values emitted`}>
        {run.findings.length === 0 ? (
          <EmptyLine text="No built-in or custom rule matched this payload." />
        ) : (
          <div className="overflow-x-auto rounded-[2px] border border-hairline">
            <table className="w-full min-w-[540px] border-collapse text-left font-mono text-[10px]">
              <thead className="bg-canvas text-muted">
                <tr>
                  <th className="px-2 py-1.5 font-normal">Rule</th>
                  <th className="px-2 py-1.5 font-normal">Entity</th>
                  <th className="px-2 py-1.5 font-normal">Token</th>
                  <th className="px-2 py-1.5 font-normal">Span</th>
                  <th className="px-2 py-1.5 font-normal">Confidence</th>
                  <th className="px-2 py-1.5 font-normal">Tier</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-hairline">
                {run.findings.map((finding, index) => (
                  <tr key={`${finding.ruleId}-${finding.origStart}-${index}`}>
                    <td className="break-all px-2 py-1.5 text-primary">{finding.ruleId}</td>
                    <td className="px-2 py-1.5 text-cobalt">{finding.entityType}</td>
                    <td className="px-2 py-1.5">{finding.tokenId.length > 0 ? finding.tokenId : '—'}</td>
                    <td className="whitespace-nowrap px-2 py-1.5 text-muted">
                      {finding.origStart}–{finding.origEnd}
                    </td>
                    <td className="px-2 py-1.5">{finding.confidence.toFixed(2)}</td>
                    <td className="whitespace-nowrap px-2 py-1.5 text-muted">{finding.detectorTier}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </PanelSection>

      {run.mcp !== null ? <McpPanel mcp={run.mcp} /> : null}

      <PanelSection
        title="Per-chunk stream trace"
        meta={`${run.trace.length} rows · heldChars from StreamChunkMetrics`}
        icon={Activity}
      >
        <div className="max-h-[300px] overflow-auto rounded-[2px] border border-hairline">
          <table className="w-full min-w-[620px] border-collapse text-left font-mono text-[10px]">
            <thead className="sticky top-0 z-10 bg-canvas text-muted">
              <tr>
                <th className="px-2 py-1.5 font-normal">#</th>
                <th className="px-2 py-1.5 font-normal">push</th>
                <th className="px-2 py-1.5 font-normal">chars</th>
                <th className="px-2 py-1.5 font-normal">bytes</th>
                <th className="px-2 py-1.5 font-normal">emitted</th>
                <th className="px-2 py-1.5 font-normal">heldChars</th>
                <th className="px-2 py-1.5 font-normal">DFA</th>
                <th className="px-2 py-1.5 font-normal">ms</th>
                <th className="px-2 py-1.5 font-normal">tokens</th>
                <th className="px-2 py-1.5 font-normal">preview</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-hairline">
              {run.trace.map((row) => (
                <tr key={row.index} className={row.isFlush ? 'bg-canvas' : 'hover:bg-canvas'}>
                  <td className="px-2 py-1 text-muted">{row.index}</td>
                  <td className="whitespace-nowrap px-2 py-1">
                    {row.isFlush ? <span className="text-cobalt">flush</span> : <span className="text-muted">push</span>}
                  </td>
                  <td className="px-2 py-1">{row.chars}</td>
                  <td className="px-2 py-1">{row.bytes}</td>
                  <td className="px-2 py-1">{row.emittedChars}</td>
                  <td
                    className={`px-2 py-1 font-medium ${
                      row.heldChars === 0 ? 'text-muted' : 'text-cobalt'
                    }`}
                  >
                    {row.heldChars}
                  </td>
                  <td className="whitespace-nowrap px-2 py-1">
                    {row.dfaStateIdle ? (
                      <span className="text-emerald">q0</span>
                    ) : (
                      <span className="text-cobalt">active</span>
                    )}
                  </td>
                  <td className="whitespace-nowrap px-2 py-1 text-muted">{row.durationMs.toFixed(3)}</td>
                  <td className="break-all px-2 py-1">
                    {row.tokens.length > 0 ? (
                      <span className="text-cobalt">{row.tokens.join(' ')}</span>
                    ) : (
                      <span className="text-muted">—</span>
                    )}
                  </td>
                  <td className="max-w-[190px] truncate px-2 py-1 text-muted" title={row.preview}>
                    {row.preview}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-3 font-mono text-[9px] text-muted">
          <span className="inline-flex items-center gap-1">
            <span className="inline-block h-1.5 w-1.5 bg-cobalt" aria-hidden="true" />
            heldChars &gt; 0 (active DFA prefix)
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="inline-block h-1.5 w-1.5 bg-emerald" aria-hidden="true" />
            q0 idle · 0 heldChars
          </span>
        </div>
      </PanelSection>
    </div>
  );
}

interface RedosTabProps {
  readonly run: WorkbenchRun;
  readonly probeLeft: string;
  readonly probeRight: string;
  readonly probeResult: EquivalenceProbeResult;
  readonly onProbeLeftChange: (value: string) => void;
  readonly onProbeRightChange: (value: string) => void;
  readonly onRunProbe: () => void;
}

function RedosTab({
  run,
  probeLeft,
  probeRight,
  probeResult,
  onProbeLeftChange,
  onProbeRightChange,
  onRunProbe,
}: RedosTabProps) {
  const lab = run.redos;
  return (
    <div className="flex flex-col gap-3">
      {lab.error !== null ? (
        <PanelSection title="ReDoS analysis error" meta={lab.pattern} icon={AlertTriangle}>
          <div className="break-words font-mono text-[11px] leading-5 text-crimson">{lab.error}</div>
        </PanelSection>
      ) : (
        <>
          <PanelSection
            title="Product-NFA ambiguity analysis"
            meta={`${formatMs(lab.durationMs)} total`}
            icon={Binary}
          >
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={lab.analysis?.vulnerable === true ? 'crimson' : 'emerald'}>
                {lab.analysis?.type ?? '—'}
              </Badge>
              <Badge tone="neutral">{lab.analysis?.vulnCategory ?? '—'}</Badge>
              <Badge tone="neutral">{lab.analysis?.complexity ?? '—'}</Badge>
              <Badge tone={lab.analysis?.ambiguity === 'NONE' ? 'emerald' : 'crimson'}>
                ambiguity {lab.analysis?.ambiguity ?? '—'}
              </Badge>
              <span className="break-all font-mono text-[10px] text-muted">pattern {lab.pattern}</span>
            </div>
            {lab.analysis !== null ? (
              <>
                <p className="mt-2 text-[11.5px] leading-5 text-primary">{lab.analysis.explanation}</p>
                <div className="mt-2.5 grid grid-cols-3 gap-2 rounded-[2px] border border-hairline bg-canvas p-2.5 font-mono text-[10px]">
                  <div className="min-w-0">
                    <div className="text-[9px] uppercase tracking-wider text-muted">pump prefix</div>
                    <div className="mt-0.5 break-all text-primary">{displayEmpty(lab.analysis.pumpPrefix)}</div>
                  </div>
                  <div className="min-w-0">
                    <div className="text-[9px] uppercase tracking-wider text-muted">pump loop</div>
                    <div className="mt-0.5 break-all text-primary">{displayEmpty(lab.analysis.pumpLoop)}</div>
                  </div>
                  <div className="min-w-0">
                    <div className="text-[9px] uppercase tracking-wider text-muted">pump suffix</div>
                    <div className="mt-0.5 break-all text-primary">{displayEmpty(lab.analysis.pumpSuffix)}</div>
                  </div>
                </div>
              </>
            ) : null}
          </PanelSection>

          <div className="grid grid-cols-2 gap-3">
            <PanelSection
              title="Spencer VM · backtracking race"
              meta={lab.spencer !== null ? formatMs(lab.spencer.durationMs) : '—'}
            >
              {lab.spencer !== null ? (
                <div className="flex flex-col gap-2 font-mono text-[10px]">
                  <div
                    className={`text-[12px] font-medium ${
                      lab.spencer.result.timedOut ? 'text-crimson' : 'text-emerald'
                    }`}
                  >
                    {lab.spencer.result.timedOut ? 'STEP CEILING HIT' : 'completed'}
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <Metric
                      label="steps"
                      value={lab.spencer.result.steps.toLocaleString()}
                      tone={lab.spencer.result.timedOut ? 'crimson' : 'default'}
                    />
                    <Metric label="step ceiling" value={lab.spencer.stepLimit.toLocaleString()} />
                    <Metric label="max stack" value={lab.spencer.result.maxStackDepth.toLocaleString()} />
                    <Metric label="duration" value={formatMs(lab.spencer.durationMs)} />
                  </div>
                  <div className="rounded-[2px] border border-hairline bg-canvas p-2">
                    <div className="text-[9px] uppercase tracking-wider text-muted">witness</div>
                    <div className="mt-0.5 break-all text-primary">{displayEmpty(lab.spencer.witness)}</div>
                  </div>
                </div>
              ) : (
                <EmptyLine text="No Spencer VM result." />
              )}
            </PanelSection>

            <PanelSection
              title="Minterm Lazy-DFA · linear trace"
              meta={lab.dfa !== null ? formatMs(lab.dfa.durationMs) : '—'}
            >
              {lab.dfa !== null ? (
                <div className="flex flex-col gap-2 font-mono text-[10px]">
                  <div className={`text-[12px] font-medium ${lab.dfa.matched ? 'text-emerald' : 'text-muted'}`}>
                    {lab.dfa.matched ? 'matched witness' : 'no full match'}
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <Metric label="transitions" value={lab.dfa.transitions} tone="cobalt" />
                    <Metric label="DFA states" value={lab.dfa.states} />
                    <Metric label="minterms" value={lab.dfa.minterms} />
                    <Metric label="duration" value={formatMs(lab.dfa.durationMs)} tone="emerald" />
                  </div>
                  <div className="rounded-[2px] border border-hairline bg-canvas p-2">
                    <div className="text-[9px] uppercase tracking-wider text-muted">witness</div>
                    <div className="mt-0.5 break-all text-primary">{displayEmpty(lab.dfa.witness)}</div>
                  </div>
                </div>
              ) : (
                <EmptyLine text="No Lazy-DFA result." />
              )}
            </PanelSection>
          </div>

          <PanelSection
            title="RegexScalpel repair + Hopcroft proof"
            meta={
              lab.repair !== null ? (
                <Badge tone={relationTone(lab.repair.proof.relation)}>{lab.repair.proof.relation}</Badge>
              ) : (
                '—'
              )
            }
          >
            {lab.repair !== null ? (
              <div className="flex flex-col gap-2.5">
                <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                  <span className="break-all text-muted">{lab.repair.originalPattern}</span>
                  <ChevronRight size={14} className="text-muted" aria-hidden="true" />
                  <span className="break-all font-medium text-cobalt">{lab.repair.repairedPattern}</span>
                  <Badge tone={lab.repair.repairedAmbiguity === 'NONE' ? 'emerald' : 'crimson'}>
                    {lab.repair.repairedAmbiguity}
                  </Badge>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  {lab.repair.appliedRules.length > 0 ? (
                    lab.repair.appliedRules.map((rule) => (
                      <Badge key={rule} tone="cobalt">
                        {rule}
                      </Badge>
                    ))
                  ) : (
                    <Badge tone="emerald">NO REWRITE</Badge>
                  )}
                </div>
                <div className="rounded-[2px] border border-hairline bg-canvas p-2.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge tone={relationTone(lab.repair.proof.relation)}>
                      {lab.repair.proof.relation}
                    </Badge>
                    <span className="font-mono text-[10px] text-muted">
                      minimal states {lab.repair.proof.originalMinimalStates} →{' '}
                      {lab.repair.proof.repairedMinimalStates}
                    </span>
                    <span className="font-mono text-[10px] text-muted">
                      {formatMs(lab.repair.proof.durationMs)}
                    </span>
                  </div>
                  <div className="mt-2 grid grid-cols-2 gap-2 font-mono text-[10px]">
                    <div className="min-w-0">
                      <span className="text-muted">only in original: </span>
                      <span className="break-all text-primary">
                        {witnessLabel(lab.repair.proof.onlyInOriginalWitness)}
                      </span>
                    </div>
                    <div className="min-w-0">
                      <span className="text-muted">only in repaired: </span>
                      <span className="break-all text-primary">
                        {witnessLabel(lab.repair.proof.onlyInRepairedWitness)}
                      </span>
                    </div>
                  </div>
                </div>
              </div>
            ) : (
              <EmptyLine text="No repair result." />
            )}
          </PanelSection>

          <PanelSection
            title="Pattern vs comparator"
            meta={`${lab.pattern} vs ${lab.comparePattern}`}
          >
            {lab.compareError !== null ? (
              <div className="font-mono text-[10px] leading-4 text-crimson">{lab.compareError}</div>
            ) : lab.compare !== null ? (
              <div className="flex flex-col gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone={relationTone(lab.compare.relation)}>{lab.compare.relation}</Badge>
                  <span className="font-mono text-[10px] text-muted">
                    equivalent: {lab.compare.equivalent ? 'true' : 'false'}
                  </span>
                  <span className="font-mono text-[10px] text-muted">
                    minimal states {lab.compare.originalMinimalStates} / {lab.compare.repairedMinimalStates}
                  </span>
                  <span className="font-mono text-[10px] text-muted">{formatMs(lab.compare.durationMs)}</span>
                </div>
                <p className="text-[11px] leading-4 text-primary">{lab.compare.explanation}</p>
                <div className="grid grid-cols-2 gap-2 font-mono text-[10px]">
                  <div className="min-w-0">
                    <span className="text-muted">only in {lab.pattern}: </span>
                    <span className="break-all text-primary">
                      {witnessLabel(lab.compare.onlyInOriginalWitness)}
                    </span>
                  </div>
                  <div className="min-w-0">
                    <span className="text-muted">only in {lab.comparePattern}: </span>
                    <span className="break-all text-primary">
                      {witnessLabel(lab.compare.onlyInRepairedWitness)}
                    </span>
                  </div>
                </div>
              </div>
            ) : (
              <EmptyLine text="No comparator proof." />
            )}
          </PanelSection>
        </>
      )}

      <PanelSection title="Hopcroft witness probe" meta="editable · defaults a+$ vs a{2,}$" icon={Braces}>
        <div className="flex flex-col gap-2">
          <div className="grid grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)_auto] items-center gap-1.5">
            <input
              aria-label="Left regex"
              type="text"
              value={probeLeft}
              onChange={(event) => onProbeLeftChange(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === 'Enter') onRunProbe();
              }}
              spellCheck={false}
              className="h-8 min-w-0 rounded-[2px] border border-hairline bg-canvas px-2 font-mono text-[11px] text-primary outline-none focus:border-cobalt"
            />
            <span className="font-mono text-[10px] text-muted">vs</span>
            <input
              aria-label="Right regex"
              type="text"
              value={probeRight}
              onChange={(event) => onProbeRightChange(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === 'Enter') onRunProbe();
              }}
              spellCheck={false}
              className="h-8 min-w-0 rounded-[2px] border border-hairline bg-canvas px-2 font-mono text-[11px] text-primary outline-none focus:border-cobalt"
            />
            <button
              type="button"
              onClick={onRunProbe}
              className="inline-flex h-8 items-center gap-1.5 rounded-[2px] border border-cobalt bg-cobalt px-2.5 text-[11px] font-medium text-pane transition-colors hover:border-primary hover:bg-primary cursor-pointer"
            >
              <Binary size={14} aria-hidden="true" />
              Prove
            </button>
          </div>
          {probeResult.error !== null ? (
            <div className="break-words font-mono text-[10px] leading-4 text-crimson">{probeResult.error}</div>
          ) : probeResult.proof !== null ? (
            <div className="rounded-[2px] border border-hairline bg-canvas p-2.5">
              <div className="flex flex-wrap items-center gap-2">
                <Badge tone={relationTone(probeResult.proof.relation)}>
                  {probeResult.proof.relation}
                </Badge>
                <span className="font-mono text-[10px] text-muted">
                  minimal states {probeResult.proof.originalMinimalStates} /{' '}
                  {probeResult.proof.repairedMinimalStates}
                </span>
                <span className="font-mono text-[10px] text-muted">
                  {formatMs(probeResult.proof.durationMs)}
                </span>
              </div>
              <p className="mt-1.5 text-[11px] leading-4 text-primary">{probeResult.proof.explanation}</p>
              <div className="mt-2 grid grid-cols-2 gap-2 font-mono text-[10px]">
                <div className="min-w-0">
                  <div className="text-[9px] uppercase tracking-wider text-muted">only in left</div>
                  <div className="mt-0.5 break-all text-primary">
                    {witnessLabel(probeResult.proof.onlyInOriginalWitness)}
                  </div>
                </div>
                <div className="min-w-0">
                  <div className="text-[9px] uppercase tracking-wider text-muted">only in right</div>
                  <div className="mt-0.5 break-all text-primary">
                    {witnessLabel(probeResult.proof.onlyInRepairedWitness)}
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <EmptyLine text="Enter two patterns and run the Hopcroft symmetric-difference proof." />
          )}
        </div>
      </PanelSection>
    </div>
  );
}

function AdversarialTab({ run }: { readonly run: WorkbenchRun }) {
  const shadow = run.shadow;
  return (
    <div className="flex flex-col gap-3">
      <PanelSection
        title="Shadow canonicalization"
        meta={`${shadow.inputLength} → ${shadow.shadowLength} chars · map ${shadow.mappingSize}`}
        icon={ScanEye}
      >
        <div className="grid grid-cols-4 gap-2">
          <Metric label="input chars" value={shadow.inputLength} />
          <Metric label="shadow chars" value={shadow.shadowLength} />
          <Metric label="mapping entries" value={shadow.mappingSize} />
          <Metric
            label="ContextJ preserved"
            value={shadow.preservedContextJ ? 'yes' : 'no'}
            tone={shadow.preservedContextJ ? 'emerald' : 'default'}
          />
        </div>
        <div className="mt-2.5 rounded-[2px] border border-hairline bg-canvas p-2">
          <div className="font-mono text-[9px] uppercase tracking-wider text-muted">Detection shadow preview</div>
          <div className="mt-1 max-h-24 overflow-auto whitespace-pre-wrap break-words font-mono text-[10px] leading-4 text-primary">
            {shadow.shadowText.length > 0 ? shadow.shadowText : '∅'}
          </div>
        </div>
        <div className="mt-2.5">
          <div className="font-mono text-[9px] uppercase tracking-wider text-muted">
            Shadow alerts ({shadow.alerts.length})
          </div>
          {shadow.alerts.length === 0 ? (
            <EmptyLine text="No Unicode tag, bidi, stray joiner or homoglyph anomalies." />
          ) : (
            <div className="mt-1 flex flex-col gap-1.5">
              {shadow.alerts.map((alert, index) => (
                <div
                  key={`${alert.kind}-${alert.origStart}-${index}`}
                  className="rounded-[2px] border border-hairline bg-canvas px-2 py-1.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[10px]">
                    <span className="font-medium text-crimson">{alert.kind}</span>
                    <span className="text-muted">
                      orig [{alert.origStart}:{alert.origEnd}]
                    </span>
                  </div>
                  <div className="mt-0.5 text-[10.5px] leading-4 text-muted">{alert.detail}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      </PanelSection>

      <PanelSection title="Recursive decoder evidence" meta={`${run.decoderEvidence.length} decoded chains`}>
        {run.decoderEvidence.length === 0 ? (
          <EmptyLine text="No payload or token decoded beyond depth 1." />
        ) : (
          <div className="flex flex-col gap-2">
            {run.decoderEvidence.map((item, index) => (
              <div key={`${item.label}-${index}`} className="rounded-[2px] border border-hairline bg-canvas p-2">
                <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[10px]">
                  <span className="text-cobalt">{item.label}</span>
                  <span className="min-w-0 truncate text-muted" title={item.sourcePreview}>
                    source: {item.sourcePreview}
                  </span>
                </div>
                <div className="mt-1.5 flex flex-col gap-1">
                  {item.layers.map((layer) => (
                    <div key={layer.depth} className="flex min-w-0 items-baseline gap-2 font-mono text-[10px]">
                      <span className="shrink-0 text-muted">d{layer.depth}</span>
                      <span className="shrink-0 text-primary">{layer.encoding}</span>
                      <span className="shrink-0 text-muted">{layer.length} chars</span>
                      <span className="truncate text-muted" title={layer.preview}>
                        {layer.preview}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}
      </PanelSection>

      <div className="grid grid-cols-2 gap-3">
        <PanelSection title="Checksum validators" meta={`${run.validationEvidence.length} probes`}>
          {run.validationEvidence.length === 0 ? (
            <EmptyLine text="No checksummed entity was redacted in this run." />
          ) : (
            <div className="overflow-x-auto rounded-[2px] border border-hairline">
              <table className="w-full min-w-[240px] border-collapse text-left font-mono text-[10px]">
                <thead className="bg-canvas text-muted">
                  <tr>
                    <th className="px-2 py-1.5 font-normal">Rule</th>
                    <th className="px-2 py-1.5 font-normal">Algo</th>
                    <th className="px-2 py-1.5 font-normal">Result</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-hairline">
                  {run.validationEvidence.map((item, index) => (
                    <tr key={`${item.ruleId}-${index}`}>
                      <td className="break-all px-2 py-1.5 text-primary">{item.ruleId}</td>
                      <td className="px-2 py-1.5 text-muted">{item.algorithm}</td>
                      <td className="px-2 py-1.5">
                        {item.valid ? (
                          <span className="text-emerald">valid</span>
                        ) : (
                          <span className="text-crimson">rejected</span>
                        )}
                        {item.reason !== null ? (
                          <span className="mt-0.5 block text-muted">{item.reason}</span>
                        ) : null}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </PanelSection>

        <PanelSection title="BPE + allowlist probes" meta={`${run.bpeEvidence.length} tokens`}>
          {run.bpeEvidence.length === 0 ? (
            <EmptyLine text="No candidate tokens." />
          ) : (
            <div className="overflow-x-auto rounded-[2px] border border-hairline">
              <table className="w-full border-collapse text-left font-mono text-[10px]">
                <thead className="bg-canvas text-muted">
                  <tr>
                    <th className="px-2 py-1.5 font-normal">Token</th>
                    <th className="px-2 py-1.5 font-normal">Eff</th>
                    <th className="px-2 py-1.5 font-normal">H</th>
                    <th className="px-2 py-1.5 font-normal">Flag</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-hairline">
                  {run.bpeEvidence.map((item, index) => (
                    <tr key={`${item.token}-${index}`}>
                      <td className="break-all px-2 py-1.5 text-primary">{item.token}</td>
                      <td className="whitespace-nowrap px-2 py-1.5">{item.efficiency.toFixed(2)}</td>
                      <td className="whitespace-nowrap px-2 py-1.5">{item.entropy.toFixed(2)}</td>
                      <td className="break-all px-2 py-1.5">
                        {item.flag === 'SECRET_LIKE' ? (
                          <span className="text-crimson">SECRET_LIKE</span>
                        ) : item.flag === 'ALLOWLISTED' ? (
                          <span className="text-emerald">
                            ALLOWLISTED{item.allowlistReason !== null ? `:${item.allowlistReason}` : ''}
                          </span>
                        ) : (
                          <span className="text-muted">NEUTRAL</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </PanelSection>
      </div>
    </div>
  );
}

interface AuditTabProps {
  readonly run: WorkbenchRun;
  readonly auditView: AuditViewState;
  readonly auditBusy: boolean;
  readonly onTamper: () => void;
  readonly onReset: () => void;
  readonly onExportSarif: () => void;
  readonly onExportBundle: () => void;
}

function AuditTab({
  run,
  auditView,
  auditBusy,
  onTamper,
  onReset,
  onExportSarif,
  onExportBundle,
}: AuditTabProps) {
  const bundle = run.audit.bundle;
  const publicKey = bundle.publicKeyJwk;
  const publicKeyCrv = typeof publicKey.crv === 'string' ? publicKey.crv : 'Ed25519';
  const publicKeyX = typeof publicKey.x === 'string' ? publicKey.x : '';
  const tamperedSeq = !auditView.result.valid ? auditView.result.firstTamperedSeq : null;

  return (
    <div className="flex flex-col gap-3">
      <PanelSection
        title="Ephemeral vault + audit chain"
        meta={`${bundle.entries.length} signed entries · ${bundle.algorithm}`}
        icon={KeyRound}
      >
        <div className="grid grid-cols-2 gap-3">
          <div className="flex min-w-0 flex-col gap-2">
            <AuditStatus mode={auditView.mode} result={auditView.result} />
            <div className="flex flex-wrap gap-1.5">
              <ActionButton
                label="Tamper signature"
                icon={ShieldAlert}
                onClick={onTamper}
                disabled={auditBusy}
                danger
              />
              <ActionButton label="Reset verify" icon={RotateCcw} onClick={onReset} disabled={auditBusy} />
              <ActionButton label="Export SARIF 2.1.0" icon={Download} onClick={onExportSarif} disabled={auditBusy} />
              <ActionButton label="Export proof bundle" icon={Braces} onClick={onExportBundle} disabled={auditBusy} />
            </div>
            <div className="font-mono text-[9px] leading-4 text-muted">
              {auditBusy
                ? 'verifying signature via crypto.subtle…'
                : 'Tamper flips one base64url signature character in entry seq 0.'}
            </div>
          </div>
          <div className="min-w-0 rounded-[2px] border border-hairline bg-canvas p-2.5 font-mono text-[10px]">
            <div className="flex justify-between gap-2">
              <span className="text-muted">version</span>
              <span className="truncate text-primary">{bundle.version}</span>
            </div>
            <div className="mt-1 flex justify-between gap-2">
              <span className="text-muted">algorithm</span>
              <span className="text-primary">{bundle.algorithm}</span>
            </div>
            <div className="mt-1 flex justify-between gap-2">
              <span className="text-muted">public key crv</span>
              <span className="text-primary">{publicKeyCrv}</span>
            </div>
            <div className="mt-1 flex justify-between gap-2">
              <span className="text-muted">public key x</span>
              <span className="truncate text-primary" title={publicKeyX}>
                {publicKeyX.length > 0 ? `${publicKeyX.slice(0, 18)}…` : '—'}
              </span>
            </div>
            <div className="mt-1 flex justify-between gap-2">
              <span className="text-muted">vault boundary</span>
              <span className="text-primary">{run.boundary}</span>
            </div>
            <div className="mt-1 flex justify-between gap-2">
              <span className="text-muted">stored raw PII</span>
              <span className="text-emerald">none · blinded only</span>
            </div>
            <div className="mt-2 border-t border-hairline pt-2 text-[9px] leading-4 text-muted">
              Ephemeral AES-256-GCM vault is destroyed at run end; the ledger stores blinded HMAC fingerprints and a
              SHA-256 hash chain signed with Ed25519.
            </div>
          </div>
        </div>
      </PanelSection>

      <PanelSection title="Signed audit entries" meta="no raw PII · blinded fingerprints only">
        {bundle.entries.length === 0 ? (
          <EmptyLine text="Bundle has no entries." />
        ) : (
          <div className="overflow-hidden rounded-[2px] border border-hairline">
            <table className="w-full table-fixed border-collapse text-left font-mono text-[10px]">
              <colgroup>
                <col className="w-[5%]" />
                <col className="w-[13%]" />
                <col className="w-[17%]" />
                <col className="w-[13%]" />
                <col className="w-[15%]" />
                <col className="w-[13%]" />
                <col className="w-[11%]" />
                <col className="w-[13%]" />
              </colgroup>
              <thead className="bg-canvas text-muted">
                <tr>
                  <th className="px-1.5 py-1.5 font-normal">Seq</th>
                  <th className="px-1.5 py-1.5 font-normal">Boundary</th>
                  <th className="px-1.5 py-1.5 font-normal">Rule</th>
                  <th className="px-1.5 py-1.5 font-normal">Entity</th>
                  <th className="px-1.5 py-1.5 font-normal">Action</th>
                  <th className="px-1.5 py-1.5 font-normal">Blinded fp</th>
                  <th className="px-1.5 py-1.5 font-normal">Entry hash</th>
                  <th className="px-1.5 py-1.5 font-normal">Signature</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-hairline">
                {bundle.entries.map((entry) => {
                  const highlighted = tamperedSeq === entry.payload.seq;
                  return (
                    <tr key={entry.payload.seq} className={highlighted ? 'bg-canvas' : ''}>
                      <td className={`px-1.5 py-1.5 ${highlighted ? 'font-medium text-crimson' : 'text-muted'}`}>
                        {entry.payload.seq}
                      </td>
                      <td className="truncate px-1.5 py-1.5 text-muted" title={entry.payload.boundary}>
                        {entry.payload.boundary}
                      </td>
                      <td className="break-all px-1.5 py-1.5 text-primary">{entry.payload.ruleId}</td>
                      <td
                        className="truncate px-1.5 py-1.5 text-primary"
                        title={entry.payload.entityType}
                      >
                        {entry.payload.entityType}
                      </td>
                      <td className="break-all px-1.5 py-1.5">
                        {entry.payload.actionMode === 'EXFIL_BLOCKED' ? (
                          <span className="text-crimson">EXFIL_BLOCKED</span>
                        ) : entry.payload.actionMode === 'TOOL_PROVENANCE_DENIED' ? (
                          <span className="text-crimson">TOOL_PROVENANCE_DENIED</span>
                        ) : (
                          <span className="text-primary">{entry.payload.actionMode}</span>
                        )}
                      </td>
                      <td
                        className="truncate px-1.5 py-1.5 text-muted"
                        title={entry.payload.blindedFingerprint}
                      >
                        {entry.payload.blindedFingerprint.slice(0, 10)}…
                      </td>
                      <td className="truncate px-1.5 py-1.5 text-muted" title={entry.entryHashHex}>
                        {entry.entryHashHex.slice(0, 8)}…
                      </td>
                      <td
                        className={`truncate px-1.5 py-1.5 ${
                          highlighted ? 'text-crimson' : 'text-muted'
                        }`}
                        title={entry.signatureBase64Url}
                      >
                        {entry.signatureBase64Url.slice(0, 10)}…
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        <div className="mt-2 font-mono text-[9px] leading-4 text-muted">
          Ed25519 verification calls crypto.subtle.verify, never raw signature byte equality. Tampered row highlights
          firstTamperedSeq when the bundle is invalid.
        </div>
      </PanelSection>
    </div>
  );
}
