import { useState, useMemo, lazy, Suspense } from 'react';
import { useTheme } from 'next-themes';
import { Sidebar } from '@/components/layout/Sidebar';
import { Header } from '@/components/layout/Header';
import { ScanInput, ScanMode } from '@/components/scan/ScanInput';
import { Terminal } from '@/components/scan/Terminal';
import { ProgressPanel } from '@/components/scan/ProgressPanel';
import { ResultsPanel } from '@/components/scan/ResultsPanel';
import { AnalysisCard } from '@/components/scan/AnalysisCard';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Button } from '@/components/ui/button';
import { useScan } from '@/hooks/useScan';
import {
  DocumentText16Regular,
  Shield16Regular,
  DeveloperBoard16Regular,
  Options16Regular,
  Eye16Regular,
  EyeOff16Regular,
  WindowConsole20Regular,
  SpinnerIos16Regular,
  Checkmark16Regular,
  CheckmarkCircle16Filled,
  DismissCircle16Filled,
  WeatherSunny16Regular,
  WeatherMoon16Regular,
  Desktop16Regular,
  DarkTheme20Regular,
  Color20Regular,
  LayerDiagonal20Regular,
  Gauge20Regular,
  GlobeShield20Regular,
  ShieldLock20Regular,
  Key20Regular,
  Bot20Regular,
  PlugConnectedCheckmark20Regular,
  Info20Regular,
} from '@fluentui/react-icons';
import { toast } from 'sonner';
import { useSettingsStore, ThemePalette } from '@/store/settings';
import { localApi } from '@/lib/api';
import { cn } from '@/lib/utils';

const WordlistUpload = lazy(() =>
  import('@/components/scan/WordlistUpload').then((m) => ({ default: m.WordlistUpload }))
);
const ReportExport = lazy(() =>
  import('@/components/scan/ReportExport').then((m) => ({ default: m.ReportExport }))
);
const BypassPanel = lazy(() =>
  import('@/components/scan/BypassPanel').then((m) => ({ default: m.BypassPanel }))
);
const IntruderPanel = lazy(() =>
  import('@/components/scan/IntruderPanel').then((m) => ({ default: m.IntruderPanel }))
);
const AdvancedPanel = lazy(() =>
  import('@/components/scan/advanced/AdvancedPanel').then((m) => ({ default: m.AdvancedPanel }))
);

const PanelFallback = () => (
  <div className="h-full w-full flex items-center justify-center">
    <div className="win-card px-4 py-3 flex items-center gap-2 text-[12.5px] text-muted-foreground">
      <SpinnerIos16Regular className="w-4 h-4 animate-spin text-[var(--accent-text)]" />
      <span>Loading view</span>
    </div>
  </div>
);

const PALETTE_OPTIONS: {
  id: ThemePalette;
  label: string;
  desc: string;
  swatches: [string, string, string];
}[] = [
  {
    id: 'windows',
    label: 'Ember Slate',
    desc: 'Charcoal layered chrome, matte grain, and burnt orange accents',
    swatches: ['#202020', '#2C2C2E', '#FF6633'],
  },
  {
    id: 'apple',
    label: 'Cobalt Glass',
    desc: 'Translucent optical chrome, specular edges, and pure cobalt',
    swatches: ['#1C1C1E', '#2C2C2E', '#0A84FF'],
  },
  {
    id: 'monochrome',
    label: 'Graphite Noir',
    desc: 'Neutral grayscale surfaces, crisp contrast, and green switches',
    swatches: ['#131314', '#212124', '#F4F4F5'],
  },
];

const Index = () => {
  const [activeTab, setActiveTab] = useState('scan');
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [customPaths, setCustomPaths] = useState<string[]>([]);
  const { state, startScan, stopScan, resetScan } = useScan();
  const {
    concurrency,
    protocol,
    wafDetection,
    themePalette,
    transparencyEffects,
    geminiApiKey,
    groqApiKey,
    nvidiaApiKey,
    setConcurrency,
    setProtocol,
    setWafDetection,
    setThemePalette,
    setTransparencyEffects,
    setGeminiApiKey,
    setGroqApiKey,
    setNvidiaApiKey,
  } = useSettingsStore();
  const { theme = 'dark', setTheme } = useTheme();
  const [showApiKey, setShowApiKey] = useState(false);
  const [showGeminiKey, setShowGeminiKey] = useState(false);
  const [showGroqKey, setShowGroqKey] = useState(false);
  const [mobileScannerTab, setMobileScannerTab] = useState<'control' | 'terminal' | 'results'>('control');
  const [aiProbes, setAiProbes] = useState<Array<{
    id: string;
    label: string;
    configured: boolean;
    ok: boolean;
    model: string;
    latencyMs: number;
    error?: string;
  }> | null>(null);
  const [testingAi, setTestingAi] = useState(false);

  const testAiProviders = async () => {
    setTestingAi(true);
    setAiProbes(null);
    try {
      const { data, error } = await localApi.invoke('ai-health', {
        body: {
          probe: true,
          apiKeys: { gemini: geminiApiKey, groq: groqApiKey, nvidia: nvidiaApiKey },
        },
      });
      if (error || !data?.probes) {
        toast.error('Provider test failed', { description: 'The backend did not return a probe result.' });
        return;
      }
      setAiProbes(data.probes);
      const working = data.probes.filter((probe: { ok: boolean }) => probe.ok).length;
      if (working > 0) {
        toast.success(`${working} model provider${working === 1 ? '' : 's'} reachable`);
      } else {
        toast.error('No model provider reachable', {
          description: 'Check the key and model, or leave the fields empty to use server keys.',
        });
      }
    } catch (probeError: unknown) {
      const message = probeError instanceof Error ? probeError.message : 'Unknown error';
      toast.error(`Provider test failed: ${message}`);
    } finally {
      setTestingAi(false);
    }
  };

  const isActive = useMemo(
    () =>
      ['fingerprinting', 'baseline', 'generating', 'scanning', 'intel', 'sensitive', 'analyzing'].includes(
        state.status
      ),
    [state.status]
  );

  const handleStartScan = (domain: string, mode: ScanMode) => {
    startScan(domain, customPaths, mode);
    setMobileScannerTab('terminal');
  };

  const handleExportPDF = async () => {
    if (state.status !== 'complete') {
      toast.error('Complete a scan first to export PDF');
      return;
    }
    try {
      const { generatePDFReport } = await import('@/lib/pdfExport');
      generatePDFReport(state);
      toast.success('PDF report downloaded');
    } catch {
      toast.error('Failed to generate PDF');
    }
  };

  const detectedStackCard = state.techFingerprint && state.techFingerprint.technologies.length > 0 && (
    <section className="win-card p-3.5 shrink-0 space-y-3">
      <div className="flex items-center justify-between">
        <h2 className="text-[13px] font-semibold text-foreground flex items-center gap-2">
          <DeveloperBoard16Regular className="w-4 h-4 text-[var(--accent-text)]" />
          Detected stack
        </h2>
        <span className="text-[11.5px] font-mono tabular-nums text-muted-foreground">
          {state.techFingerprint.technologies.length}
        </span>
      </div>

      <div className="flex flex-wrap gap-1.5">
        {state.techFingerprint.technologies.map((tech, i) => (
          <span
            key={i}
            className="px-2 py-0.5 rounded bg-[var(--surface-control)] border border-[var(--border-card)] text-[11.5px] font-medium text-foreground"
          >
            {tech}
            {(() => {
              const detected = state.techFingerprint?.detectedStack?.find(t => t.name === tech);
              return detected?.version ? (
                <span className="ml-1 font-mono text-[10.5px] text-muted-foreground">v{detected.version}</span>
              ) : null;
            })()}
          </span>
        ))}
      </div>

      {state.techFingerprint.detectedStack && state.techFingerprint.detectedStack.length > 0 && (
        <div className="space-y-1.5 pt-2 border-t border-[var(--border-divider)]">
          {state.techFingerprint.detectedStack.slice(0, 3).map((tech, i) => (
            <div key={i} className="flex items-center justify-between gap-2">
              <span className="text-[12px] text-foreground truncate">
                {tech.name}
                {tech.version ? <span className="ml-1 font-mono text-[10.5px] text-muted-foreground">v{tech.version}</span> : null}
              </span>
              <div className="flex items-center gap-2 shrink-0">
                <div className="w-16 h-1.5 rounded-full bg-[var(--surface-control)] overflow-hidden">
                  <div
                    className="h-full bg-[var(--accent-indicator)] rounded-full origin-left transition-transform duration-300 ease-fluent"
                    style={{ transform: `scaleX(${Math.max(0, Math.min(1, tech.confidence / 100))})` }}
                  />
                </div>
                <span className="text-[11.5px] text-muted-foreground font-mono tabular-nums w-9 text-right">
                  {tech.confidence}%
                </span>
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );

  const renderScanTab = () => (
    <div className="h-full flex flex-col overflow-hidden gap-3 min-h-0">
      {/* Narrow Viewport Segmented Control (< 1024px) */}
      <div className="lg:hidden flex items-center gap-1 p-1 win-subsurface shrink-0">
        {[
          { id: 'control', label: 'Controls', icon: <Options16Regular className="w-4 h-4" /> },
          { id: 'terminal', label: 'Terminal', icon: <WindowConsole20Regular className="w-4 h-4" /> },
          { id: 'results', label: 'Results', icon: <Shield16Regular className="w-4 h-4" /> },
        ].map((tab) => {
          const active = mobileScannerTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setMobileScannerTab(tab.id as 'control' | 'terminal' | 'results')}
              className={cn(
                'win-press flex-1 flex items-center justify-center gap-2 min-h-[34px] text-[12.5px] font-medium rounded-md transition-colors',
                active
                  ? 'bg-primary text-primary-foreground shadow-sm'
                  : 'text-muted-foreground hover:text-foreground hover:bg-[var(--surface-subtle-hover)]'
              )}
            >
              {tab.icon}
              {tab.label}
            </button>
          );
        })}
      </div>

      {/* Responsive Grid:
          - < 1024px: active tab pane fills height
          - 1024px..1279px (lg): 2-column split (5 cols scrollable left Controls+Results, 7 cols full-height Terminal)
          - >= 1280px (xl): 3-column workbench (3 cols Controls, 5 cols Terminal, 4 cols Results+Analysis) */}
      <div className="flex-1 flex flex-col lg:grid lg:grid-cols-12 gap-3 min-h-0">
        {/* Left Column: Target Controls, Pipeline & (at lg only) Results */}
        <div
          className={cn(
            'lg:col-span-5 xl:col-span-3 flex-col gap-3 min-h-0 lg:overflow-y-auto custom-scrollbar lg:pr-1',
            mobileScannerTab === 'control' ? 'flex flex-1 min-h-0 overflow-y-auto' : 'hidden lg:flex'
          )}
        >
          <ScanInput
            onStartScan={handleStartScan}
            onStopScan={stopScan}
            onReset={resetScan}
            isScanning={isActive}
            status={state.status}
            state={state}
          />
          <ProgressPanel state={state} />
          {detectedStackCard}

          {/* At 1024px-1279px (lg), keep Results + Analysis cleanly reachable in the scrollable left rail */}
          <div className="hidden lg:flex xl:hidden flex-col gap-3">
            <ResultsPanel
              results={state.foundPaths}
              sensitiveFiles={state.sensitiveFiles}
              scanMode={state.scanMode}
              pathInsights={state.analysis?.pathInsights}
            />
            <AnalysisCard
              analysis={state.analysis}
              isLoading={state.status === 'analyzing'}
              onExportPDF={handleExportPDF}
            />
          </div>
        </div>

        {/* Center Column: Live Terminal */}
        <div
          className={cn(
            'lg:col-span-7 xl:col-span-5 flex-col min-h-0 overflow-hidden rounded-[var(--radius-card)] border border-[var(--border-card)]',
            mobileScannerTab === 'terminal' ? 'flex flex-1 h-full' : 'hidden lg:flex lg:h-full'
          )}
        >
          <Terminal logs={state.logs} isActive={isActive} />
        </div>

        {/* Right Column (>= 1280px xl, or mobile Results tab): Discovery Results + Analysis */}
        <div
          className={cn(
            'xl:col-span-4 flex-col gap-3 min-h-0 xl:overflow-y-auto custom-scrollbar xl:pl-1',
            mobileScannerTab === 'results'
              ? 'flex flex-1 min-h-0 overflow-y-auto lg:hidden xl:flex'
              : 'hidden xl:flex'
          )}
        >
          <ResultsPanel
            results={state.foundPaths}
            sensitiveFiles={state.sensitiveFiles}
            scanMode={state.scanMode}
            pathInsights={state.analysis?.pathInsights}
          />
          <AnalysisCard
            analysis={state.analysis}
            isLoading={state.status === 'analyzing'}
            onExportPDF={handleExportPDF}
          />
        </div>
      </div>
    </div>
  );

  const renderWordlistTab = () => (
    <div className="h-full overflow-y-auto custom-scrollbar pr-1">
      <div className="max-w-5xl mx-auto grid lg:grid-cols-2 gap-4 py-1">
        <Suspense fallback={<PanelFallback />}>
          <WordlistUpload onWordlistChange={setCustomPaths} customPaths={customPaths} />
        </Suspense>
        <div className="space-y-4">
          <section className="win-card p-5 space-y-3">
            <h2 className="text-[14px] font-semibold text-foreground flex items-center gap-2">
              <DocumentText16Regular className="w-4 h-4 text-[var(--accent-text)]" />
              Wordlist guidelines
            </h2>
            <ul className="space-y-2 text-[13px] text-muted-foreground">
              {[
                'Supports newline, comma, or space-separated paths',
                'Lines starting with # are ignored as comments',
                'Duplicates are automatically normalized and removed',
                'Custom paths are scanned separately with source attribution',
                'Adaptive concurrency adjusts speed based on target responses',
                'Every path is validated against the baseline before appearing',
              ].map((text, i) => (
                <li key={i} className="flex items-start gap-2.5">
                  <Checkmark16Regular className="w-4 h-4 text-[var(--accent-text)] mt-0.5 shrink-0" />
                  <span>{text}</span>
                </li>
              ))}
            </ul>
          </section>

          <section className="win-card p-5 space-y-3">
            <h2 className="text-[14px] font-semibold text-foreground">Active sources</h2>
            <div className="space-y-1.5">
              {[
                { label: 'Model synthesis', value: 'Stack-adaptive', tone: 'text-[var(--accent-text)]' },
                { label: 'Tech-adaptive', value: 'Based on fingerprint', tone: 'text-foreground' },
                { label: 'Script & route crawl', value: 'JS parsing and links', tone: 'text-foreground' },
                { label: 'Static wordlist', value: '~100 paths', tone: 'text-muted-foreground' },
              ].map((src) => (
                <div
                  key={src.label}
                  className="flex items-center justify-between gap-3 px-3 py-2.5 rounded-md bg-[var(--surface-control)] border border-[var(--border-card)]"
                >
                  <span className="text-[13px] text-foreground">{src.label}</span>
                  <span className={cn('text-[12px] font-medium', src.tone)}>{src.value}</span>
                </div>
              ))}
              {customPaths.length > 0 && (
                <div className="flex items-center justify-between gap-3 px-3 py-2.5 rounded-md bg-[var(--accent-tint)] border border-[var(--accent-tint-border)]">
                  <span className="text-[13px] text-foreground font-medium">Custom paths</span>
                  <span className="text-[12px] font-mono tabular-nums text-[var(--accent-text)] font-medium">
                    {customPaths.length} paths
                  </span>
                </div>
              )}
            </div>
          </section>
        </div>
      </div>
    </div>
  );

  const renderReportsTab = () => (
    <div className="h-full overflow-y-auto custom-scrollbar pr-1">
      <div className="max-w-5xl mx-auto grid lg:grid-cols-2 gap-4 py-1">
        <Suspense fallback={<PanelFallback />}>
          <ReportExport state={state} />
        </Suspense>
        <section className="win-card p-5 space-y-4">
          <h2 className="text-[14px] font-semibold text-foreground flex items-center gap-2">
            <DocumentText16Regular className="w-4 h-4 text-[var(--accent-text)]" />
            Report structure
          </h2>
          <ul className="space-y-2">
            {[
              { num: '01', title: 'Executive summary & analysis', desc: 'Risk rating, scope grid, and narrative findings review' },
              { num: '02', title: 'Verification methodology', desc: 'Multi-signal scoring bands and soft-404 calibration rules' },
              { num: '03', title: 'Technology & baseline telemetry', desc: 'Fingerprinted runtime stack and reference HTTP behavior' },
              { num: '04', title: 'Validated admin endpoints', desc: 'Endpoint paths, status latency, signals, and source attribution' },
              { num: '05', title: 'Exposed sensitive artifacts', desc: 'Configs, credentials, backups, and validation evidence' },
              { num: '06', title: 'Remediation recommendations', desc: 'Ordered security hardening actions and JS extraction telemetry' },
            ].map((item) => (
              <li
                key={item.num}
                className="flex items-start gap-3 p-2.5 rounded-md bg-[var(--surface-control)] border border-[var(--border-card)]"
              >
                <span className="w-7 h-6 rounded bg-[var(--accent-tint)] border border-[var(--accent-tint-border)] flex items-center justify-center shrink-0 text-[11.5px] font-mono tabular-nums font-semibold text-[var(--accent-text)]">
                  {item.num}
                </span>
                <div className="min-w-0">
                  <p className="text-[13px] font-medium text-foreground">{item.title}</p>
                  <p className="text-[12px] text-muted-foreground">{item.desc}</p>
                </div>
              </li>
            ))}
          </ul>
        </section>
      </div>
    </div>
  );

  const renderSettingsTab = () => (
    <div className="h-full overflow-y-auto custom-scrollbar pr-1">
      <div className="max-w-3xl mx-auto space-y-6 py-1 pb-8">
        {/* Appearance & Theme Palette */}
        <section className="space-y-1.5">
          <h2 className="text-[13.5px] font-semibold text-foreground px-0.5 pb-1">
            Appearance &amp; Theme
          </h2>

          {/* Color Mode */}
          <div className="win-card px-4 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center gap-3 min-w-0">
              <div className="w-8 h-8 rounded-md bg-[var(--surface-control)] border border-[var(--border-card)] flex items-center justify-center shrink-0 text-[var(--accent-text)]">
                <DarkTheme20Regular className="w-4 h-4" />
              </div>
              <div className="min-w-0">
                <p className="text-[13.5px] font-medium text-foreground">Appearance mode</p>
                <p className="text-[12px] text-muted-foreground">
                  Choose Light, Dark, or follow system appearance
                </p>
              </div>
            </div>
            <div className="inline-flex items-center p-0.5 rounded-md bg-[var(--surface-control)] border border-[var(--border-card)] shrink-0 self-start sm:self-auto">
              {[
                { id: 'system', label: 'System', icon: <Desktop16Regular className="w-3.5 h-3.5" /> },
                { id: 'light', label: 'Light', icon: <WeatherSunny16Regular className="w-3.5 h-3.5" /> },
                { id: 'dark', label: 'Dark', icon: <WeatherMoon16Regular className="w-3.5 h-3.5" /> },
              ].map((opt) => {
                const active = theme === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => setTheme(opt.id)}
                    aria-pressed={active}
                    className={cn(
                      'win-press flex items-center gap-1.5 min-h-[30px] px-3 rounded text-[12px] font-medium transition-colors',
                      active
                        ? 'bg-[var(--surface-card)] text-foreground shadow-sm border border-[var(--border-card)]'
                        : 'text-muted-foreground hover:text-foreground border border-transparent'
                    )}
                  >
                    {opt.icon}
                    {opt.label}
                  </button>
                );
              })}
            </div>
          </div>

          {/* Native Platform Palette Selector */}
          <div className="win-card p-4 space-y-3">
            <div className="flex items-center gap-3">
              <div className="w-8 h-8 rounded-md bg-[var(--surface-control)] border border-[var(--border-card)] flex items-center justify-center shrink-0 text-[var(--accent-text)]">
                <Color20Regular className="w-4 h-4" />
              </div>
              <div className="min-w-0">
                <p className="text-[13.5px] font-medium text-foreground">Theme palette</p>
                <p className="text-[12px] text-muted-foreground">
                  Select surface material, backdrop depth, and accent palette
                </p>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              {PALETTE_OPTIONS.map((opt) => {
                const active = themePalette === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => setThemePalette(opt.id)}
                    aria-pressed={active}
                    className={cn(
                      'win-press p-3 rounded-lg border text-left transition-colors flex flex-col gap-2',
                      active
                        ? 'bg-[var(--accent-tint)] border-[var(--accent-tint-border)]'
                        : 'bg-[var(--surface-control)] border-[var(--border-card)] hover:bg-[var(--surface-control-hover)]'
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[13px] font-semibold text-foreground">{opt.label}</span>
                      <div className="flex items-center gap-1 shrink-0" aria-hidden="true">
                        {opt.swatches.map((hex, i) => (
                          <span
                            key={i}
                            className="w-3.5 h-3.5 rounded-[3px] border border-black/20 dark:border-white/20"
                            style={{ backgroundColor: hex }}
                          />
                        ))}
                      </div>
                    </div>
                    <p className="text-[11.5px] text-muted-foreground leading-snug">{opt.desc}</p>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Transparency / Blur Toggle */}
          <div className="win-card px-4 py-3.5 flex items-center justify-between gap-4">
            <div className="flex items-center gap-3 min-w-0">
              <div className="w-8 h-8 rounded-md bg-[var(--surface-control)] border border-[var(--border-card)] flex items-center justify-center shrink-0 text-[var(--accent-text)]">
                <LayerDiagonal20Regular className="w-4 h-4" />
              </div>
              <div className="min-w-0">
                <p className="text-[13.5px] font-medium text-foreground">Transparency effects</p>
                <p className="text-[12px] text-muted-foreground">
                  Enable backdrop blur, fine surface grain, and translucency on sidebars and overlays
                </p>
              </div>
            </div>
            <label className="relative inline-flex items-center cursor-pointer shrink-0">
              <input
                type="checkbox"
                className="sr-only peer"
                checked={transparencyEffects}
                onChange={(e) => setTransparencyEffects(e.target.checked)}
                aria-label="Transparency effects"
              />
              <div className="w-10 h-5 rounded-full border border-[var(--border-card-strong)] bg-[var(--surface-control)] peer-checked:bg-[var(--toggle-active)] peer-checked:border-[var(--toggle-active)] transition-colors relative after:content-[''] after:absolute after:top-0.5 after:left-0.5 after:w-3.5 after:h-3.5 after:rounded-full after:bg-foreground/75 after:shadow-sm peer-checked:after:bg-[var(--toggle-thumb)] peer-checked:after:translate-x-5 after:transition-transform after:duration-150" />
            </label>
          </div>
        </section>

        {/* Scan Behavior Group */}
        <section className="space-y-1.5">
          <h2 className="text-[13.5px] font-semibold text-foreground px-0.5 pb-1">Scan behavior</h2>
          <div className="space-y-1.5">
            <div className="win-card px-4 py-3.5 flex items-center justify-between gap-4">
              <div className="flex items-center gap-3 min-w-0">
                <div className="w-8 h-8 rounded-md bg-[var(--surface-control)] border border-[var(--border-card)] flex items-center justify-center shrink-0 text-[var(--accent-text)]">
                  <Gauge20Regular className="w-4 h-4" />
                </div>
                <div className="min-w-0">
                  <p className="text-[13.5px] font-medium text-foreground">Concurrency</p>
                  <p className="text-[12px] text-muted-foreground">
                    Parallel request limit across probe batches
                  </p>
                </div>
              </div>
              <div className="flex items-center gap-3 shrink-0">
                <input
                  type="range"
                  min="1"
                  max="20"
                  value={concurrency}
                  onChange={(e) => setConcurrency(parseInt(e.target.value, 10))}
                  aria-label="Concurrency"
                  className="w-28 sm:w-36 accent-[var(--accent-indicator)] cursor-pointer"
                />
                <span className="w-7 text-right font-mono text-[12.5px] font-semibold tabular-nums text-foreground">
                  {concurrency}
                </span>
              </div>
            </div>

            <div className="win-card px-4 py-3.5 flex items-center justify-between gap-4">
              <div className="flex items-center gap-3 min-w-0">
                <div className="w-8 h-8 rounded-md bg-[var(--surface-control)] border border-[var(--border-card)] flex items-center justify-center shrink-0 text-[var(--accent-text)]">
                  <GlobeShield20Regular className="w-4 h-4" />
                </div>
                <div className="min-w-0">
                  <p className="text-[13.5px] font-medium text-foreground">Protocol override</p>
                  <p className="text-[12px] text-muted-foreground">
                    Prefer HTTPS with optional HTTP fallback
                  </p>
                </div>
              </div>
              <Select
                value={protocol}
                onValueChange={(v: 'HTTPS + HTTP' | 'HTTPS Only' | 'HTTP Only') => setProtocol(v)}
              >
                <SelectTrigger className="w-[152px] h-8 text-[12.5px] win-control rounded-md text-foreground shrink-0">
                  <SelectValue placeholder="Protocol" />
                </SelectTrigger>
                <SelectContent className="win-flyout">
                  <SelectItem value="HTTPS + HTTP" className="text-[12.5px]">HTTPS + HTTP</SelectItem>
                  <SelectItem value="HTTPS Only" className="text-[12.5px]">HTTPS Only</SelectItem>
                  <SelectItem value="HTTP Only" className="text-[12.5px]">HTTP Only</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="win-card px-4 py-3.5 flex items-center justify-between gap-4">
              <div className="flex items-center gap-3 min-w-0">
                <div className="w-8 h-8 rounded-md bg-[var(--surface-control)] border border-[var(--border-card)] flex items-center justify-center shrink-0 text-[var(--accent-text)]">
                  <ShieldLock20Regular className="w-4 h-4" />
                </div>
                <div className="min-w-0">
                  <p className="text-[13.5px] font-medium text-foreground">WAF detection</p>
                  <p className="text-[12px] text-muted-foreground">
                    Automatically throttle requests when a firewall block is detected
                  </p>
                </div>
              </div>
              <label className="relative inline-flex items-center cursor-pointer shrink-0">
                <input
                  type="checkbox"
                  className="sr-only peer"
                  checked={wafDetection}
                  onChange={(e) => setWafDetection(e.target.checked)}
                  aria-label="WAF detection"
                />
                <div className="w-10 h-5 rounded-full border border-[var(--border-card-strong)] bg-[var(--surface-control)] peer-checked:bg-[var(--toggle-active)] peer-checked:border-[var(--toggle-active)] transition-colors relative after:content-[''] after:absolute after:top-0.5 after:left-0.5 after:w-3.5 after:h-3.5 after:rounded-full after:bg-foreground/75 after:shadow-sm peer-checked:after:bg-[var(--toggle-thumb)] peer-checked:after:translate-x-5 after:transition-transform after:duration-150" />
              </label>
            </div>
          </div>
        </section>

        {/* Model Providers Group */}
        <section className="space-y-1.5">
          <h2 className="text-[13.5px] font-semibold text-foreground px-0.5 pb-1">Model providers</h2>
          <div className="space-y-1.5">
            {[
              {
                label: 'Gemini API key',
                hint: 'aistudio.google.com/apikey',
                value: geminiApiKey,
                onChange: setGeminiApiKey,
                placeholder: 'AIza...',
                visible: showGeminiKey,
                toggleVisible: () => setShowGeminiKey(!showGeminiKey),
              },
              {
                label: 'Groq API key',
                hint: 'console.groq.com/keys',
                value: groqApiKey,
                onChange: setGroqApiKey,
                placeholder: 'gsk_...',
                visible: showGroqKey,
                toggleVisible: () => setShowGroqKey(!showGroqKey),
              },
              {
                label: 'NVIDIA NIM key',
                hint: 'Optional third fallback',
                value: nvidiaApiKey,
                onChange: setNvidiaApiKey,
                placeholder: 'nvapi-...',
                visible: showApiKey,
                toggleVisible: () => setShowApiKey(!showApiKey),
              },
            ].map((field) => (
              <div
                key={field.label}
                className="win-card px-4 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div className="flex items-center gap-3 min-w-0">
                  <div
                    className={cn(
                      'w-8 h-8 rounded-md border flex items-center justify-center shrink-0 transition-colors',
                      field.value.trim()
                        ? 'bg-[var(--accent-tint)] border-[var(--accent-tint-border)] text-[var(--accent-text)]'
                        : 'bg-[var(--surface-control)] border-[var(--border-card)] text-muted-foreground'
                    )}
                  >
                    <Key20Regular className="w-4 h-4" />
                  </div>
                  <div className="min-w-0">
                    <p className="text-[13.5px] font-medium text-foreground">{field.label}</p>
                    <p className="text-[12px] text-muted-foreground truncate">{field.hint}</p>
                  </div>
                </div>
                <div className="flex items-center gap-1.5 w-full sm:w-64 shrink-0">
                  <input
                    type={field.visible ? 'text' : 'password'}
                    value={field.value}
                    onChange={(e) => field.onChange(e.target.value)}
                    placeholder={field.placeholder}
                    className="w-full h-8 text-[12.5px] font-mono bg-[var(--surface-control)] border border-[var(--border-control)] focus:border-[var(--accent-indicator)] px-2.5 rounded-md outline-none text-foreground placeholder:text-muted-foreground/50 transition-colors"
                  />
                  <button
                    type="button"
                    onClick={field.toggleVisible}
                    aria-label={field.visible ? `Hide ${field.label}` : `Show ${field.label}`}
                    className="win-press w-8 h-8 rounded-md flex items-center justify-center text-muted-foreground hover:text-foreground hover:bg-[var(--surface-subtle-hover)] shrink-0"
                  >
                    {field.visible ? (
                      <EyeOff16Regular className="w-4 h-4" />
                    ) : (
                      <Eye16Regular className="w-4 h-4" />
                    )}
                  </button>
                </div>
              </div>
            ))}
          </div>

          {aiProbes && (
            <div className="grid gap-2 sm:grid-cols-3 pt-1">
              {aiProbes.map((probe) => (
                <div
                  key={probe.id}
                  className={cn(
                    'win-card p-3',
                    probe.ok
                      ? 'border-success/35'
                      : probe.configured
                        ? 'border-destructive/35'
                        : ''
                  )}
                >
                  <div className="flex items-center gap-1.5">
                    {probe.ok ? (
                      <CheckmarkCircle16Filled className="w-4 h-4 text-success shrink-0" />
                    ) : (
                      <DismissCircle16Filled
                        className={cn(
                          'w-4 h-4 shrink-0',
                          probe.configured ? 'text-destructive' : 'text-muted-foreground/50'
                        )}
                      />
                    )}
                    <span className="text-[12.5px] font-semibold text-foreground">{probe.label}</span>
                  </div>
                  <p
                    className="mt-1 truncate font-mono text-[11.5px] tabular-nums text-muted-foreground"
                    title={probe.error || probe.model}
                  >
                    {probe.ok
                      ? `${probe.model} · ${probe.latencyMs}ms`
                      : probe.configured
                        ? probe.error || 'Probe failed'
                        : 'Not configured'}
                  </p>
                </div>
              ))}
            </div>
          )}

          <div className="win-card px-4 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center gap-3 min-w-0">
              <div className="w-8 h-8 rounded-md bg-[var(--surface-control)] border border-[var(--border-card)] flex items-center justify-center shrink-0 text-[var(--accent-text)]">
                <Bot20Regular className="w-4 h-4" />
              </div>
              <p className="text-[12px] text-muted-foreground leading-snug">
                Keys save automatically in this browser. Probing sends a minimal two-token verification request.
              </p>
            </div>
            <Button
              type="button"
              onClick={testAiProviders}
              disabled={testingAi}
              size="sm"
              className="win-press shrink-0 min-h-[34px] px-3.5 text-[12.5px] font-medium"
            >
              {testingAi ? (
                <SpinnerIos16Regular className="w-3.5 h-3.5 animate-spin mr-1.5" />
              ) : (
                <PlugConnectedCheckmark20Regular className="w-4 h-4 mr-1.5" />
              )}
              {testingAi ? 'Testing providers' : 'Test providers'}
            </Button>
          </div>
        </section>

        {/* About Group */}
        <section className="space-y-1.5">
          <h2 className="text-[13.5px] font-semibold text-foreground px-0.5 pb-1">About</h2>
          <div className="win-card px-4 py-3.5 flex items-start gap-3">
            <div className="w-8 h-8 rounded-md bg-[var(--surface-control)] border border-[var(--border-card)] flex items-center justify-center shrink-0 text-[var(--accent-text)] mt-0.5">
              <Info20Regular className="w-4 h-4" />
            </div>
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <span className="text-[13.5px] font-semibold text-foreground">AuthHunt</span>
                <span className="text-[12px] font-mono tabular-nums text-muted-foreground">v4.1.0</span>
              </div>
              <p className="text-[12.5px] text-muted-foreground leading-relaxed">
                Automated attack surface mapping and reconnaissance workbench. Discovers hidden administrative panels and exposed artifacts using dynamic baseline filtering and adaptive verification.
              </p>
            </div>
          </div>
        </section>
      </div>
    </div>
  );

  const renderContent = () => {
    switch (activeTab) {
      case 'scan':
        return renderScanTab();
      case 'bypass':
        return (
          <div className="h-full overflow-hidden">
            <Suspense fallback={<PanelFallback />}>
              <BypassPanel />
            </Suspense>
          </div>
        );
      case 'intruder':
        return (
          <div className="h-full overflow-hidden">
            <Suspense fallback={<PanelFallback />}>
              <IntruderPanel />
            </Suspense>
          </div>
        );
      case 'advanced':
        return (
          <div className="h-full overflow-hidden">
            <Suspense fallback={<PanelFallback />}>
              <AdvancedPanel />
            </Suspense>
          </div>
        );
      case 'wordlist':
        return renderWordlistTab();
      case 'reports':
        return renderReportsTab();
      case 'settings':
        return renderSettingsTab();
      default:
        return null;
    }
  };

  return (
    <div className="h-[100dvh] flex flex-col-reverse md:flex-row w-full mica-shell overflow-hidden">
      <Sidebar
        activeTab={activeTab}
        onTabChange={setActiveTab}
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((c) => !c)}
      />

      <div className="flex-1 flex flex-col min-w-0 min-h-0 overflow-hidden">
        <Header
          activeTab={activeTab}
          scanStatus={state.status}
          progress={state.progress}
          domain={state.domain || undefined}
        />

        <main className="flex-1 min-h-0 overflow-hidden content-layer md:rounded-tl-[var(--radius-shell)] p-3 lg:p-4">
          <div key={activeTab} className="h-full w-full min-h-0 animate-view-enter">
            {renderContent()}
          </div>
        </main>
      </div>
    </div>
  );
};

export default Index;
