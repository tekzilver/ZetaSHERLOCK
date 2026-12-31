import { useEffect, useState } from 'react';
import {
  Binary,
  BookOpen,
  FileSearch,
  Layers,
  Menu,
  Moon,
  Network,
  Printer,
  Radar,
  Sun,
  Trash2,
  X,
} from 'lucide-react';
import { ArtifactsView } from './components/ArtifactsView';
import { CorrelationsView } from './components/CorrelationsView';
import { GuideView } from './components/GuideView';
import { InvestigateView } from './components/InvestigateView';
import { LanguageSwitcher } from './components/LanguageSwitcher';
import { PayloadDecoderView } from './components/PayloadDecoderView';
import { ReportView } from './components/ReportView';
import { SubnetLabView } from './components/SubnetLabView';
import { ZetaLogo } from './components/ZetaLogo';
import { useI18n } from './i18n/I18nContext';
import { runForensicAnalysis } from './engine/analyzer';
import {
  clearLiveLookupCache,
  lookupArtifactLive,
  supportsLiveLookup,
  type LiveLookupResult,
} from './engine/liveLookup';
import type { ActiveView, AnalysisResult, ForensicArtifact } from './types/forensics';

function generateCaseRef(): string {
  const d = new Date();
  const ymd = `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, '0')}${String(
    d.getDate()
  ).padStart(2, '0')}`;
  const rand = Math.random().toString(36).slice(2, 6).toUpperCase();
  return `ZS-${ymd}-${rand}`;
}

/**
 * ZetaSHERLOCK enforces STRICT ZERO PERSISTENCE.
 * No localStorage, sessionStorage, IndexedDB, or cookies are ever written.
 * All evidence and decoded payloads live strictly in volatile memory (RAM)
 * and are completely wiped when the browser tab/window is closed or reset.
 */
export default function App() {
  const { t } = useI18n();
  const [view, setView] = useState<ActiveView>('investigate');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  // Theme stays in volatile memory only (no storage footprint)
  const [darkMode, setDarkMode] = useState<boolean>(false);

  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) root.classList.add('dark');
    else root.classList.remove('dark');
  }, [darkMode]);

  // Active volatile investigation state
  const [rawInput, setRawInput] = useState('');
  const [fileName, setFileName] = useState('');
  const [analysis, setAnalysis] = useState<AnalysisResult | null>(null);
  const [caseRef, setCaseRef] = useState<string>(generateCaseRef);
  const [caseTitle, setCaseTitle] = useState('Artifact Correlation & Network Analysis');
  const [analystName, setAnalystName] = useState('');
  const [organization, setOrganization] = useState('');
  const [notes, setNotes] = useState('');
  const [sessionResetKey, setSessionResetKey] = useState(0);
  const [liveResults, setLiveResults] = useState<Record<string, LiveLookupResult>>({});
  const [liveLoading, setLiveLoading] = useState<Record<string, boolean>>({});

  const runLiveLookup = async (art: ForensicArtifact, force = false) => {
    setLiveLoading((prev) => ({ ...prev, [art.id]: true }));
    try {
      const res = await lookupArtifactLive(art, force);
      setLiveResults((prev) => ({ ...prev, [art.id]: res }));
    } finally {
      setLiveLoading((prev) => ({ ...prev, [art.id]: false }));
    }
  };

  const handleAnalyze = (input: string, fName?: string, autoLive = false) => {
    const res = runForensicAnalysis(input, { fileName: fName, notes });
    setAnalysis(res);
    setCaseRef(generateCaseRef());
    if (fName) {
      setCaseTitle(`Investigation: ${fName}`);
    }
    if (autoLive) {
      const targets = res.artifacts.filter(supportsLiveLookup).slice(0, 6);
      for (const art of targets) {
        void runLiveLookup(art, false);
      }
    }
  };

  const handleAddResolvedIps = (ips: string[]) => {
    const existingLines = new Set(
      rawInput
        .split(/\r?\n/)
        .map((l) => l.trim().toLowerCase())
        .filter(Boolean)
    );
    const toAdd = ips.filter((ip) => !existingLines.has(ip.toLowerCase()));
    if (toAdd.length === 0) return;
    const next = `${rawInput.trim()}\n${toAdd.join('\n')}`;
    setRawInput(next);
    handleAnalyze(next, fileName || undefined, false);
  };

  const handleLoadSample = (content: string, sampleFile: string) => {
    setRawInput(content);
    setFileName(sampleFile);
    handleAnalyze(content, sampleFile, false);
  };

  const handleWipeSession = () => {
    setRawInput('');
    setFileName('');
    setAnalysis(null);
    setCaseRef(generateCaseRef());
    setCaseTitle('Artifact Correlation & Network Analysis');
    setAnalystName('');
    setOrganization('');
    setNotes('');
    setLiveResults({});
    setLiveLoading({});
    clearLiveLookupCache();
    setSessionResetKey((k) => k + 1);
    setView('investigate');
    setMobileMenuOpen(false);
    // Belt-and-suspenders: ensure zero leftover browser storage exists
    try {
      localStorage.removeItem('zetasherlock_saved_cases_v1');
      localStorage.removeItem('zetasherlock_theme_v1');
    } catch {
      // Ignore
    }
  };

  const navigate = (next: ActiveView) => {
    setView(next);
    setMobileMenuOpen(false);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const navItems: Array<{
    id: ActiveView;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
    count?: number;
  }> = [
    { id: 'investigate', label: t.nav.investigate, icon: FileSearch },
    {
      id: 'artifacts',
      label: t.nav.artifacts,
      icon: Layers,
      count: analysis ? analysis.artifacts.length : undefined,
    },
    {
      id: 'correlations',
      label: t.nav.correlations,
      icon: Network,
      count: analysis ? analysis.relationships.length : undefined,
    },
    {
      id: 'payloads',
      label: t.nav.payloads,
      icon: Binary,
      count:
        analysis && analysis.decodedPayloads.length > 0
          ? analysis.decodedPayloads.length
          : undefined,
    },
    { id: 'subnet-lab', label: t.nav.subnetLab, icon: Radar },
    { id: 'report', label: t.nav.report, icon: Printer },
    { id: 'guide', label: t.nav.guide, icon: BookOpen },
  ];

  const activeLabel = navItems.find((n) => n.id === view)?.label ?? t.nav.investigate;

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="no-print hidden lg:flex lg:flex-col lg:w-64 lg:shrink-0 lg:fixed lg:inset-y-0 lg:start-0 bg-white dark:bg-slate-900 border-e border-slate-200 dark:border-slate-800">
        <div className="px-5 py-5 border-b border-slate-100 dark:border-slate-800 flex items-center gap-3">
          <ZetaLogo size={34} className="shrink-0" />
          <span className="font-display text-lg font-extrabold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap">
            ZetaSHERLOCK
          </span>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto" aria-label="Primary navigation">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = view === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => navigate(item.id)}
                className={`w-full flex items-center justify-between gap-2 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  active
                    ? 'bg-slate-900 text-white dark:bg-sky-500 dark:text-slate-950'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                <span className="flex items-center gap-2.5 min-w-0">
                  <Icon className="w-4 h-4 shrink-0" />
                  <span className="truncate">{item.label}</span>
                </span>
                {item.count !== undefined && (
                  <span
                    className={`font-mono text-xs tabular-nums ${
                      active
                        ? 'text-slate-300 dark:text-slate-900/80'
                        : 'text-slate-400 dark:text-slate-500'
                    }`}
                  >
                    {item.count}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="px-5 py-4 border-t border-slate-100 dark:border-slate-800 space-y-2.5">
          <LanguageSwitcher className="w-full" />
          <button
            type="button"
            onClick={handleWipeSession}
            className="w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium text-red-700 dark:text-red-400 border border-slate-200 dark:border-slate-700 hover:bg-red-50 dark:hover:bg-red-950/40 transition-colors cursor-pointer"
          >
            <span>{t.chrome.wipeSession}</span>
            <Trash2 className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onClick={() => setDarkMode((v) => !v)}
            className="w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors cursor-pointer"
          >
            <span>{darkMode ? t.chrome.lightMode : t.chrome.darkMode}</span>
            {darkMode ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
          </button>
          <div className="text-[11px] leading-relaxed text-slate-500 dark:text-slate-400 pt-0.5">
            <p className="font-semibold text-slate-700 dark:text-slate-300">
              Powered by Tekzilver
            </p>
            <p className="mt-0.5">{t.chrome.zeroPersistence}</p>
          </div>
        </div>
      </aside>

      {/* Mobile Slide-out Drawer */}
      {mobileMenuOpen && (
        <div className="no-print fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-900/50"
            onClick={() => setMobileMenuOpen(false)}
          />
          <div className="relative w-64 max-w-[80vw] bg-white dark:bg-slate-900 h-full flex flex-col border-e border-slate-200 dark:border-slate-800 shadow-xl">
            <div className="px-5 py-4 border-b border-slate-100 dark:border-slate-800 flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <ZetaLogo size={30} />
                <span className="font-display text-base font-extrabold text-slate-900 dark:text-slate-100">
                  ZetaSHERLOCK
                </span>
              </div>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                aria-label="Close navigation"
                className="p-1.5 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
              {navItems.map((item) => {
                const Icon = item.icon;
                const active = view === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => navigate(item.id)}
                    className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-sm font-medium cursor-pointer ${
                      active
                        ? 'bg-slate-900 text-white dark:bg-sky-500 dark:text-slate-950'
                        : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'
                    }`}
                  >
                    <span className="flex items-center gap-2.5">
                      <Icon className="w-4 h-4" />
                      {item.label}
                    </span>
                    {item.count !== undefined && (
                      <span className="font-mono text-xs tabular-nums">{item.count}</span>
                    )}
                  </button>
                );
              })}
            </nav>
            <div className="px-5 py-4 border-t border-slate-100 dark:border-slate-800 space-y-2">
              <LanguageSwitcher className="w-full" />
              <button
                type="button"
                onClick={handleWipeSession}
                className="w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium text-red-700 dark:text-red-400 border border-slate-200 dark:border-slate-700 cursor-pointer"
              >
                <span>{t.chrome.wipeSession}</span>
                <Trash2 className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => setDarkMode((v) => !v)}
                className="w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 cursor-pointer"
              >
                <span>{darkMode ? t.chrome.lightMode : t.chrome.darkMode}</span>
                {darkMode ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
              </button>
              <p className="text-[11px] font-semibold text-slate-600 dark:text-slate-400">
                Powered by Tekzilver
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0 lg:ps-64">
        {/* Top Header */}
        <header className="no-print sticky top-0 z-30 h-14 bg-white/95 dark:bg-slate-900/95 backdrop-blur border-b border-slate-200 dark:border-slate-800 px-4 sm:px-8 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-1.5 -ms-1.5 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md cursor-pointer"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0 truncate">
              <span className="text-slate-400 dark:text-slate-500 hidden sm:inline">
                ZetaSHERLOCK
              </span>
              <span className="text-slate-300 dark:text-slate-700 hidden sm:inline">/</span>
              <span className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                {activeLabel}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2 sm:gap-3 shrink-0">
            <LanguageSwitcher compact />
            {view === 'report' && analysis ? (
              <button
                type="button"
                onClick={() => window.print()}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Printer className="w-3.5 h-3.5" />
                {t.chrome.printPdf}
              </button>
            ) : analysis ? (
              <button
                type="button"
                onClick={() => navigate('report')}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-slate-900 text-white hover:bg-slate-800 dark:bg-sky-500 dark:text-slate-950 dark:hover:bg-sky-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Printer className="w-3.5 h-3.5" />
                {t.chrome.printReport}
              </button>
            ) : (
              <button
                type="button"
                onClick={() => navigate('guide')}
                className="px-3.5 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                {t.chrome.userGuide}
              </button>
            )}
          </div>
        </header>

        {/* Active View Viewport */}
        <main className="flex-1 w-full max-w-[1220px] mx-auto px-4 sm:px-8 py-8">
          {view === 'investigate' && (
            <InvestigateView
              rawInput={rawInput}
              setRawInput={setRawInput}
              fileName={fileName}
              setFileName={setFileName}
              onAnalyze={handleAnalyze}
              onLoadSample={handleLoadSample}
              onNavigate={navigate}
              analysis={analysis}
              liveResults={liveResults}
              liveLoading={liveLoading}
              onRunLiveLookup={runLiveLookup}
              onAddResolvedIps={handleAddResolvedIps}
            />
          )}
          {view === 'artifacts' && (
            <ArtifactsView
              analysis={analysis}
              onGoInvestigate={() => navigate('investigate')}
              liveResults={liveResults}
              liveLoading={liveLoading}
              onRunLiveLookup={runLiveLookup}
              onAddResolvedIps={handleAddResolvedIps}
            />
          )}
          {view === 'correlations' && (
            <CorrelationsView
              analysis={analysis}
              onGoInvestigate={() => navigate('investigate')}
            />
          )}
          {view === 'payloads' && (
            <PayloadDecoderView
              key={`payloads-${sessionResetKey}`}
              analysis={analysis}
              caseRef={caseRef}
              analystName={analystName}
              organization={organization}
              setAnalystName={setAnalystName}
              setOrganization={setOrganization}
              onSendArtifactsToInvestigate={(artifactLines, label) => {
                setRawInput(artifactLines);
                setFileName(label);
                handleAnalyze(artifactLines, label);
                navigate('correlations');
              }}
            />
          )}
          {view === 'subnet-lab' && <SubnetLabView />}
          {view === 'report' && (
            <ReportView
              analysis={analysis}
              caseRef={caseRef}
              setCaseRef={setCaseRef}
              caseTitle={caseTitle}
              setCaseTitle={setCaseTitle}
              analystName={analystName}
              setAnalystName={setAnalystName}
              organization={organization}
              setOrganization={setOrganization}
              notes={notes}
              setNotes={setNotes}
              onGoInvestigate={() => navigate('investigate')}
            />
          )}
          {view === 'guide' && <GuideView />}
        </main>

        {/* Quiet Footer */}
        <footer className="no-print border-t border-slate-200 dark:border-slate-800 px-4 sm:px-8 py-4 text-xs text-slate-500 dark:text-slate-400">
          <div className="max-w-[1220px] mx-auto flex flex-wrap items-center justify-between gap-2">
            <span>{t.chrome.footerNote}</span>
            <span className="font-semibold text-slate-700 dark:text-slate-300">
              Powered by Tekzilver
            </span>
          </div>
        </footer>
      </div>
    </div>
  );
}
