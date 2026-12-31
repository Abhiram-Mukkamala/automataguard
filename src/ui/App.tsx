import { useCallback, useEffect, useState } from 'react';
import { CodeXml, ExternalLink } from 'lucide-react';
import Landing from './Landing.tsx';
import Workbench, { type WorkbenchLaunch } from './Workbench.tsx';
import {
  WORKBENCH_SCENARIOS,
  getScenarioById,
  type WorkbenchTabId,
} from './presets/scenarios.ts';

type AppView = 'landing' | 'workbench';

interface ParsedRoute {
  readonly view: AppView;
  readonly scenarioId?: string;
  readonly tab?: WorkbenchTabId;
}

interface OpenWorkbenchOptions {
  readonly scenarioId?: string;
  readonly tab?: WorkbenchTabId;
}

const GITHUB_URL = 'https://github.com/Abhiram-Mukkamala/automataguard';
const TAB_IDS: readonly WorkbenchTabId[] = ['stream', 'redos', 'adversarial', 'audit'];
const HEADER_PILLS = ['0 Native RegExp', 'Lazy-DFA', 'Cloudflare Edge'] as const;

function parseTab(value: string | null): WorkbenchTabId | undefined {
  if (value === null) return undefined;
  return TAB_IDS.find((tab) => tab === value);
}

function parseScenarioId(value: string | null): string | undefined {
  if (value === null || value.length === 0) return undefined;
  if (value === 'custom') return 'custom';
  return getScenarioById(value) === undefined ? undefined : value;
}

function parseHash(hash: string): { readonly view?: AppView; readonly params: URLSearchParams } {
  const raw = hash.startsWith('#') ? hash.slice(1) : hash;
  if (raw.startsWith('/workbench')) {
    const queryIndex = raw.indexOf('?');
    return {
      view: 'workbench',
      params: new URLSearchParams(queryIndex >= 0 ? raw.slice(queryIndex + 1) : ''),
    };
  }
  if (raw.startsWith('/')) {
    return { view: 'landing', params: new URLSearchParams() };
  }
  return { params: new URLSearchParams(raw) };
}

function readRoute(): ParsedRoute {
  const pathname = window.location.pathname.replace(/\/+$/, '') || '/';
  const search = new URLSearchParams(window.location.search);
  const hash = parseHash(window.location.hash);
  const view: AppView =
    pathname === '/workbench' || hash.view === 'workbench' ? 'workbench' : 'landing';
  if (view === 'landing') return { view };

  const scenarioId = parseScenarioId(
    hash.params.get('case') ?? hash.params.get('scenario') ?? search.get('case') ?? search.get('scenario'),
  );
  const tab = parseTab(hash.params.get('tab') ?? search.get('tab'));
  return { view, scenarioId, tab };
}

function buildWorkbenchUrl(scenarioId?: string, tab?: WorkbenchTabId): string {
  const params = new URLSearchParams();
  if (scenarioId !== undefined) params.set('case', scenarioId);
  if (tab !== undefined) params.set('tab', tab);
  const query = params.toString();
  return query.length === 0 ? '/workbench' : `/workbench#${query}`;
}

function defaultWorkbenchTarget(options?: OpenWorkbenchOptions): {
  scenarioId: string | undefined;
  tab: WorkbenchTabId;
} {
  const first = WORKBENCH_SCENARIOS[0];
  const scenarioId = options?.scenarioId ?? first?.id;
  const scenario = scenarioId === undefined || scenarioId === 'custom'
    ? undefined
    : getScenarioById(scenarioId);
  return {
    scenarioId,
    tab: options?.tab ?? scenario?.targetTab ?? 'stream',
  };
}

export default function App() {
  const [initialRoute] = useState<ParsedRoute>(() => readRoute());
  const [view, setView] = useState<AppView>(initialRoute.view);
  const [launch, setLaunch] = useState<WorkbenchLaunch>(() => ({
    scenarioId: initialRoute.scenarioId,
    tab: initialRoute.tab,
    nonce: 0,
  }));

  useEffect(() => {
    const syncFromLocation = (): void => {
      const next = readRoute();
      setView(next.view);
      if (next.view === 'workbench') {
        setLaunch((previous) => {
          if (previous.scenarioId === next.scenarioId && previous.tab === next.tab) {
            return previous;
          }
          return {
            scenarioId: next.scenarioId,
            tab: next.tab,
            nonce: previous.nonce + 1,
          };
        });
      }
    };

    window.addEventListener('popstate', syncFromLocation);
    window.addEventListener('hashchange', syncFromLocation);
    return () => {
      window.removeEventListener('popstate', syncFromLocation);
      window.removeEventListener('hashchange', syncFromLocation);
    };
  }, []);

  const openWorkbench = useCallback((options?: OpenWorkbenchOptions): void => {
    const target = defaultWorkbenchTarget(options);
    const url = buildWorkbenchUrl(target.scenarioId, target.tab);
    window.history.pushState(
      { view: 'workbench', scenarioId: target.scenarioId, tab: target.tab },
      '',
      url,
    );
    setView('workbench');
    setLaunch((previous) => ({
      scenarioId: target.scenarioId,
      tab: target.tab,
      nonce: previous.nonce + 1,
    }));
  }, []);

  const handleOverviewClick = useCallback((): void => {
    if (view === 'landing' && window.location.pathname === '/') return;
    window.history.pushState({ view: 'landing' }, '', '/');
    setView('landing');
  }, [view]);

  const handleWorkbenchClick = useCallback((): void => {
    if (view === 'workbench') return;
    openWorkbench();
  }, [openWorkbench, view]);

  return (
    <div className="flex h-screen min-h-0 flex-col overflow-hidden bg-canvas text-primary">
      <header className="flex h-11 shrink-0 items-center justify-between gap-3 border-b border-hairline bg-pane px-3">
        <div className="flex min-w-0 items-center gap-3">
          <span className="flex shrink-0 items-center gap-2">
            <span
              className="inline-flex h-[18px] w-[18px] items-center justify-center rounded-[2px] bg-primary font-mono text-[9px] font-semibold leading-none text-pane"
              aria-hidden="true"
            >
              AG
            </span>
            <span className="font-mono text-[12px] font-medium tracking-[-0.01em] text-primary">
              AutomataGuard v2
            </span>
          </span>

          <nav
            aria-label="Workspace views"
            className="flex shrink-0 items-center rounded-[2px] border border-hairline bg-canvas p-0.5"
          >
            <button
              type="button"
              onClick={handleOverviewClick}
              aria-current={view === 'landing' ? 'page' : undefined}
              className={`inline-flex h-6 items-center rounded-[2px] px-2.5 text-[11px] font-medium transition-colors cursor-pointer ${
                view === 'landing'
                  ? 'bg-pane text-primary'
                  : 'text-muted hover:text-primary'
              }`}
            >
              Overview
            </button>
            <button
              type="button"
              onClick={handleWorkbenchClick}
              aria-current={view === 'workbench' ? 'page' : undefined}
              className={`inline-flex h-6 items-center rounded-[2px] px-2.5 text-[11px] font-medium transition-colors cursor-pointer ${
                view === 'workbench'
                  ? 'bg-pane text-primary'
                  : 'text-muted hover:text-primary'
              }`}
            >
              Workbench
            </button>
          </nav>
        </div>

        <div className="flex shrink-0 items-center gap-2">
          <div className="hidden items-center gap-1.5 lg:flex" aria-label="Runtime properties">
            {HEADER_PILLS.map((pill) => (
              <span
                key={pill}
                className="inline-flex h-6 items-center rounded-[2px] border border-hairline bg-canvas px-2 font-mono text-[10px] leading-none text-muted"
              >
                {pill}
              </span>
            ))}
          </div>

          <a
            href={GITHUB_URL}
            target="_blank"
            rel="noreferrer noopener"
            className="inline-flex h-6 items-center gap-1.5 rounded-[2px] border border-hairline bg-canvas px-2 font-mono text-[10px] leading-none text-primary transition-colors hover:border-muted hover:text-cobalt"
          >
            <CodeXml size={14} aria-hidden="true" />
            <span>GitHub</span>
            <ExternalLink size={14} className="text-muted" aria-hidden="true" />
          </a>
        </div>
      </header>

      {view === 'landing' ? (
        <Landing onOpenWorkbench={openWorkbench} />
      ) : (
        <Workbench launch={launch} />
      )}
    </div>
  );
}
