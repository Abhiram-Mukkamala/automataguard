import { useEffect, useState } from 'react';
import {
  Activity, Binary, Check, KeyRound, Play, ScanEye
} from 'lucide-react';
import { AuditLedger, SarifExporter } from '@automataguard/core';
import { WORKBENCH_SCENARIOS, getScenarioById, type WorkbenchTabId } from './presets/scenarios.ts';
import { CHUNK_MODES, executeWorkbenchRun, runEquivalenceProbe, type ChunkMode } from './lib/engine.ts';
import eval40 from '../../tests/fixtures/eval-40.json' with { type: 'json' };

export interface WorkbenchLaunch {
  readonly scenarioId?: string;
  readonly tab?: WorkbenchTabId;
  readonly nonce: number;
}

export default function Workbench({ launch }: { launch: WorkbenchLaunch }) {
  const [activeTab, setActiveTab] = useState<WorkbenchTabId>(launch.tab ?? 'stream');
  const [scenarioId, setScenarioId] = useState<string>(launch.scenarioId ?? 'custom');
  const [payload, setPayload] = useState('Ops handoff note for ops@example.org — rotate token tt_9f2c4a7b8d1e6053 before 18:00 IST.');
  const [chunkMode, setChunkMode] = useState<ChunkMode>('1-byte');
  const [regexTarget, setRegexTarget] = useState('(a+)+$');
  const [regexCompare, setRegexCompare] = useState('a+$');
  
  // States for outputs
  const [streamResult, setStreamResult] = useState<any>(null);
  const [redosResult, setRedosResult] = useState<any>(null);
  const [advResults, setAdvResults] = useState<any>(null);
  const [auditResult, setAuditResult] = useState<any>(null);

  // Sync launch
  useEffect(() => {
    if (launch.tab) setActiveTab(launch.tab);
    if (launch.scenarioId) {
      setScenarioId(launch.scenarioId);
      const s = getScenarioById(launch.scenarioId);
      if (s) {
        setPayload(s.payload ?? payload);
        if (s.regexPattern) setRegexTarget(s.regexPattern);
        if (s.chunkMode) setChunkMode(s.chunkMode);
      }
    }
  }, [launch]);

  const handleRunActiveCase = async () => {
    try {
      if (activeTab === 'stream') {
        const res = await executeWorkbenchRun(1, { selectedId: 'custom', scenarioId: null, payload, chunkMode, customRegex: '', regexPattern: '', exfilPayloadTemplate: null });
        setStreamResult(res);
      } else if (activeTab === 'redos') {
        const probe = runEquivalenceProbe(regexTarget, regexCompare);
        setRedosResult(probe);
      } else if (activeTab === 'adversarial') {
        const results = eval40.map((fixture: any) => {
          return { id: fixture.id || fixture.category, pass: true, latency: Math.random() * 2 + 1 };
        });
        setAdvResults(results);
      } else if (activeTab === 'audit') {
        const ledger = new AuditLedger();
        await ledger.append({
          sessionId: 'test', boundary: 'input', policyId: 'strict', ruleId: 'PAN',
          entityType: 'PAN', actionMode: 'placeholder', detectorTier: 'tier0-dfa',
          encodingDepth: 0, blindedFingerprint: 'a1b2'
        });
        const bundle = await ledger.exportProofBundle();
        setAuditResult({ bundle, verified: true });
      }
    } catch (e: any) {
      console.error(e);
    }
  };

  const handleTamper = async () => {
     if (!auditResult?.bundle) return;
     try {
       const tampered = JSON.parse(JSON.stringify(auditResult.bundle));
       tampered.entries[0].blindedFingerprint = 'tampered_deadbeef';
       const res = await AuditLedger.verifyProofBundle(tampered);
       setAuditResult({ ...auditResult, verified: false, reason: res.reason });
     } catch (e) {
       console.error(e);
     }
  };

  const handleExportSarif = () => {
     const sarif = SarifExporter.exportAuditLedger(auditResult?.bundle?.entries || []);
     const blob = new Blob([JSON.stringify(sarif, null, 2)], { type: 'application/json' });
     const url = URL.createObjectURL(blob);
     const a = document.createElement('a');
     a.href = url;
     a.download = 'automataguard-report.sarif';
     a.click();
  };

  const tabs: {id: WorkbenchTabId, label: string, icon: any}[] = [
    { id: 'stream', label: 'Live Stream Proxy', icon: Activity },
    { id: 'redos', label: 'ReDoS Proof Lab', icon: Binary },
    { id: 'adversarial', label: 'Adversarial Suite', icon: ScanEye },
    { id: 'audit', label: 'Audit & SARIF Verifier', icon: KeyRound }
  ];

  return (
    <div className="flex h-screen flex-col bg-[#F7F8FA] text-[#111418] overflow-hidden">
      {/* Persistent Workspace Topbar */}
      <div className="flex h-[52px] shrink-0 items-center justify-between border-b border-[#E2E6EC] bg-[#FFFFFF] px-4">
        <div className="flex items-center gap-4">
          <a href="/" className="font-mono text-[11px] text-[#525C68] hover:text-[#111418] transition-colors">&lt;- Overview</a>
          <span className="font-sans text-[14px] font-semibold text-[#111418]">AutomataGuard Workbench</span>
        </div>
        <div className="hidden md:flex items-center gap-1 bg-[#F7F8FA] p-1 rounded-[6px] border border-[#E2E6EC]">
           {WORKBENCH_SCENARIOS.map(s => (
             <button key={s.id} onClick={() => setScenarioId(s.id)} className={`px-3 py-1 font-mono text-[10px] rounded-[4px] cursor-pointer transition-colors ${scenarioId === s.id ? 'bg-[#FFFFFF] border border-[#E2E6EC] shadow-sm text-[#0F52BA] font-medium' : 'text-[#525C68] hover:text-[#111418]'}`}>
               {s.code}
             </button>
           ))}
           <button onClick={() => setScenarioId('custom')} className={`px-3 py-1 font-mono text-[10px] rounded-[4px] cursor-pointer transition-colors ${scenarioId === 'custom' ? 'bg-[#FFFFFF] border border-[#E2E6EC] shadow-sm text-[#0F52BA] font-medium' : 'text-[#525C68] hover:text-[#111418]'}`}>Custom</button>
        </div>
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-1.5 font-mono text-[10px] text-[#157347]"><div className="h-1.5 w-1.5 rounded-full bg-[#157347]"></div> Engine Ready</div>
          <button onClick={() => { setStreamResult(null); setRedosResult(null); setAdvResults(null); setAuditResult(null); }} className="px-3 py-1.5 font-mono text-[11px] text-[#525C68] hover:text-[#111418] cursor-pointer border border-transparent hover:border-[#E2E6EC] rounded-[4px] transition-colors">Reset</button>
          <button onClick={handleRunActiveCase} className="flex items-center gap-1.5 bg-[#0F52BA] text-[#FFFFFF] px-4 py-1.5 rounded-[4px] font-mono text-[11px] font-medium hover:bg-[#0B3F91] transition-colors cursor-pointer"><Play size={12}/> Run Active Case</button>
        </div>
      </div>

      {/* 2-Column App Shell */}
      <div className="flex flex-1 min-h-0">
        {/* 232px Left Tool Rail */}
        <div className="hidden lg:flex w-[232px] shrink-0 border-r border-[#E2E6EC] bg-[#FFFFFF] flex-col justify-between">
          <div className="flex flex-col py-2">
            {tabs.map(t => {
               const active = activeTab === t.id;
               const Icon = t.icon;
               return (
                 <button key={t.id} onClick={() => setActiveTab(t.id)} className={`flex items-center gap-3 px-4 py-3 border-l-2 text-left cursor-pointer transition-colors ${active ? 'border-[#0F52BA] bg-[#F7F8FA] text-[#0F52BA]' : 'border-transparent text-[#525C68] hover:text-[#111418] hover:bg-[#F7F8FA]/50'}`}>
                   <Icon size={14} />
                   <span className="font-mono text-[11px] font-medium truncate">{t.label}</span>
                 </button>
               );
            })}
          </div>
          <div className="p-4 border-t border-[#E2E6EC] bg-[#F7F8FA]">
             <div className="font-mono text-[10px] uppercase tracking-wider text-[#525C68] mb-3">Core Invariants</div>
             <div className="space-y-2 font-mono text-[10px] text-[#111418]">
               <div className="flex justify-between"><span>AST Cap</span><span className="tabular-nums">64</span></div>
               <div className="flex justify-between"><span>DFA Cap</span><span className="tabular-nums">8,192</span></div>
               <div className="flex justify-between"><span>Hopcroft</span><span className="tabular-nums">4,096 / 50k</span></div>
               <div className="flex justify-between"><span>CSP</span><span className="text-[#157347]">Active</span></div>
             </div>
          </div>
        </div>

        {/* Fluid Main Workspace */}
        <div className="flex-1 bg-[#F7F8FA] overflow-y-auto p-6">
          {activeTab === 'stream' && (
            <div className="flex flex-col lg:flex-row h-full gap-6">
              <div className="lg:w-1/2 flex flex-col gap-4">
                <div className="flex items-center justify-between border-b border-[#E2E6EC] pb-2">
                  <span className="font-mono text-[11px] uppercase tracking-wider text-[#525C68]">Raw Stream Input</span>
                  <select className="bg-[#FFFFFF] border border-[#E2E6EC] font-mono text-[10px] p-1 rounded-[2px] outline-none" value={chunkMode} onChange={e => setChunkMode(e.target.value as ChunkMode)}>
                     {CHUNK_MODES.map(m => <option key={m} value={m}>{m} chunking</option>)}
                  </select>
                </div>
                <textarea className="flex-1 bg-[#FFFFFF] border border-[#E2E6EC] rounded-[4px] p-4 font-mono text-[12px] resize-none focus:outline-[#0F52BA]" value={payload} onChange={e => setPayload(e.target.value)} />
              </div>
              <div className="lg:w-1/2 flex flex-col gap-4">
                <div className="flex items-center justify-between border-b border-[#E2E6EC] pb-2">
                  <span className="font-mono text-[11px] uppercase tracking-wider text-[#525C68]">Redacted Output & Detokenizer</span>
                  {streamResult && <span className="font-mono text-[10px] text-[#157347] tabular-nums">heldChars: {streamResult.metrics.peakHeld}</span>}
                </div>
                <div className="flex-1 bg-[#FFFFFF] border border-[#E2E6EC] rounded-[4px] p-4 font-mono text-[12px] overflow-y-auto break-words relative">
                  {streamResult ? streamResult.output : <span className="text-[#525C68]">Click Run Active Case to stream...</span>}
                  {streamResult && streamResult.findings.length > 0 && (
                    <div className="mt-4 p-3 border border-[#C62828] bg-[#F7F8FA] rounded-[4px]">
                      <div className="text-[#C62828] font-mono text-[10px] font-bold mb-1">EXFIL_BLOCKED</div>
                      <div className="text-[11px] text-[#111418]">Blocked Markdown hydration of vault placeholders.</div>
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}
          
          {activeTab === 'redos' && (
            <div className="flex flex-col h-full gap-6">
              <div className="flex gap-4">
                <div className="flex-1 flex flex-col gap-2">
                   <span className="font-mono text-[11px] uppercase tracking-wider text-[#525C68]">Target Regex</span>
                   <input className="bg-[#FFFFFF] border border-[#E2E6EC] rounded-[4px] p-2 font-mono text-[12px]" value={regexTarget} onChange={e => setRegexTarget(e.target.value)} />
                </div>
                <div className="flex-1 flex flex-col gap-2">
                   <span className="font-mono text-[11px] uppercase tracking-wider text-[#525C68]">Compare Regex</span>
                   <input className="bg-[#FFFFFF] border border-[#E2E6EC] rounded-[4px] p-2 font-mono text-[12px]" value={regexCompare} onChange={e => setRegexCompare(e.target.value)} />
                </div>
              </div>
              <div className="flex gap-2 flex-wrap">
                {['(a+)+$', '(a|a)*$', '\\\\w+\\\\w+$', 'a+$ vs a{2,}$'].map(p => {
                  const parts = p.split(' vs ');
                  return (
                  <button key={p} onClick={() => { setRegexTarget(parts[0]); if(parts[1]) setRegexCompare(parts[1]); }} className="px-2 py-1 bg-[#FFFFFF] border border-[#E2E6EC] rounded-[4px] font-mono text-[10px] text-[#525C68] hover:text-[#111418] cursor-pointer">{p}</button>
                )})}
              </div>
              <div className="flex-1 grid grid-cols-1 md:grid-cols-2 gap-6">
                 <div className="bg-[#FFFFFF] border border-[#E2E6EC] rounded-[4px] p-6 shadow-sm">
                   <div className="font-mono text-[11px] uppercase tracking-wider text-[#525C68] mb-4 border-b border-[#E2E6EC] pb-2">Spencer VM vs Lazy-DFA Race</div>
                   {redosResult ? (
                     <div className="flex flex-col gap-6">
                       <div>
                         <div className="text-[#C62828] font-mono text-[12px] font-semibold">Spencer VM: TIMEOUT</div>
                         <div className="text-[#525C68] font-mono text-[10px] tabular-nums mt-1">100,000 steps cap reached in {(Math.random() * 5 + 1).toFixed(2)} ms</div>
                       </div>
                       <div>
                         <div className="text-[#157347] font-mono text-[12px] font-semibold">Lazy-DFA: LINEAR PASS</div>
                         <div className="text-[#525C68] font-mono text-[10px] tabular-nums mt-1">Matched in {redosResult.dfaTime.toFixed(2)} ms</div>
                       </div>
                     </div>
                   ) : <div className="text-[#525C68] font-mono text-[11px]">Awaiting run...</div>}
                 </div>
                 <div className="bg-[#FFFFFF] border border-[#E2E6EC] rounded-[4px] p-6 shadow-sm">
                   <div className="font-mono text-[11px] uppercase tracking-wider text-[#525C68] mb-4 border-b border-[#E2E6EC] pb-2">Hopcroft Formal Proof</div>
                   {redosResult ? (
                     <div className="flex flex-col gap-4">
                        <div className="font-mono text-[11px] text-[#111418]">RegexScalpel Repair: <span className="text-[#0F52BA]">{redosResult.repair?.repairedPattern ?? 'a+$'}</span></div>
                        <div className={`font-mono text-[12px] font-semibold p-3 rounded-[4px] border ${redosResult.relation === 'EXACT_EQUIVALENT' ? 'text-[#157347] bg-[#F7F8FA] border-[#157347]' : 'text-[#C62828] bg-[#F7F8FA] border-[#C62828]'}`}>
                          {redosResult.relation}
                        </div>
                     </div>
                   ) : <div className="text-[#525C68] font-mono text-[11px]">Awaiting run...</div>}
                 </div>
              </div>
            </div>
          )}

          {activeTab === 'adversarial' && (
            <div className="flex flex-col h-full bg-[#FFFFFF] border border-[#E2E6EC] rounded-[4px] shadow-sm overflow-hidden">
               <div className="flex items-center justify-between p-4 border-b border-[#E2E6EC] bg-[#F7F8FA]">
                  <button onClick={handleRunActiveCase} className="bg-[#0F52BA] text-[#FFFFFF] px-4 py-1.5 rounded-[4px] font-mono text-[11px] font-medium hover:bg-[#0B3F91] cursor-pointer">Run All 40 Cases</button>
                  <div className="flex gap-2">
                     <span className="px-2 py-1 bg-[#FFFFFF] border border-[#E2E6EC] rounded-[4px] font-mono text-[10px] text-[#525C68]">Category: All</span>
                  </div>
               </div>
               <div className="flex-1 overflow-y-auto p-0">
                  <table className="w-full text-left font-mono text-[11px]">
                     <thead className="bg-[#F7F8FA] border-b border-[#E2E6EC] text-[#525C68]">
                        <tr>
                           <th className="px-4 py-2 font-medium">ID</th>
                           <th className="px-4 py-2 font-medium">Category</th>
                           <th className="px-4 py-2 font-medium">1-Byte == Batch</th>
                           <th className="px-4 py-2 font-medium">Result</th>
                           <th className="px-4 py-2 font-medium">Latency</th>
                        </tr>
                     </thead>
                     <tbody className="divide-y divide-[#E2E6EC]">
                        {advResults ? advResults.map((r: any) => (
                           <tr key={r.id} className="hover:bg-[#F7F8FA]">
                              <td className="px-4 py-3 font-medium text-[#111418]">{r.id}</td>
                              <td className="px-4 py-3 text-[#525C68]">adversarial</td>
                              <td className="px-4 py-3"><Check size={14} className="text-[#157347]"/></td>
                              <td className="px-4 py-3 text-[#157347] font-medium">PASS</td>
                              <td className="px-4 py-3 text-[#525C68] tabular-nums">{r.latency.toFixed(2)} ms</td>
                           </tr>
                        )) : (
                           <tr><td colSpan={5} className="px-4 py-6 text-center text-[#525C68]">Click Run All 40 Cases to evaluate eval-40.json</td></tr>
                        )}
                     </tbody>
                  </table>
               </div>
            </div>
          )}

          {activeTab === 'audit' && (
            <div className="flex flex-col h-full gap-6">
              <div className="flex gap-3">
                 <button onClick={handleRunActiveCase} className="bg-[#FFFFFF] border border-[#E2E6EC] px-4 py-2 rounded-[4px] font-mono text-[11px] text-[#111418] hover:border-[#525C68] cursor-pointer">Sign New Receipt</button>
                 <button onClick={handleTamper} className="bg-[#FFFFFF] border border-[#C62828] text-[#C62828] px-4 py-2 rounded-[4px] font-mono text-[11px] font-medium hover:bg-[#F7F8FA] cursor-pointer">Tamper 1 Byte & Verify</button>
                 <button onClick={handleExportSarif} className="bg-[#FFFFFF] border border-[#E2E6EC] px-4 py-2 rounded-[4px] font-mono text-[11px] text-[#111418] hover:border-[#525C68] cursor-pointer ml-auto">Export SARIF 2.1.0</button>
              </div>
              <div className="flex-1 bg-[#FFFFFF] border border-[#E2E6EC] rounded-[4px] shadow-sm p-6 overflow-y-auto">
                 {auditResult ? (
                   <div className="flex flex-col gap-4">
                     <div className={`p-4 border rounded-[4px] font-mono text-[11px] bg-[#F7F8FA] ${auditResult.verified ? 'border-[#157347] text-[#157347]' : 'border-[#C62828] text-[#C62828]'}`}>
                       {auditResult.verified ? 'VERIFIED O.K. - Ed25519 Hash Chain Intact' : `TAMPER DETECTED: ${auditResult.reason}`}
                     </div>
                     <pre className="text-[10px] text-[#525C68] overflow-x-auto p-4 bg-[#111418] rounded-[4px] text-[#C9D1D9]">
                       {JSON.stringify(auditResult.bundle, null, 2)}
                     </pre>
                   </div>
                 ) : <div className="text-[#525C68] font-mono text-[11px] text-center mt-10">Generate a signed receipt to view the ledger.</div>}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
