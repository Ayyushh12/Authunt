import { useState, useMemo } from 'react';
import { Sidebar } from '@/components/layout/Sidebar';
import { Header } from '@/components/layout/Header';
import { ScanInput, ScanMode } from '@/components/scan/ScanInput';
import { Terminal } from '@/components/scan/Terminal';
import { ProgressPanel } from '@/components/scan/ProgressPanel';
import { ResultsPanel } from '@/components/scan/ResultsPanel';
import { AnalysisCard } from '@/components/scan/AnalysisCard';
import { WordlistUpload } from '@/components/scan/WordlistUpload';
import { ReportExport } from '@/components/scan/ReportExport';
import { BypassPanel } from '@/components/scan/BypassPanel';
import { IntruderPanel } from '@/components/scan/IntruderPanel';
import { AdvancedPanel } from '@/components/scan/advanced/AdvancedPanel';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { useScan } from '@/hooks/useScan';
import { generatePDFReport } from '@/lib/pdfExport';
import { FileText, Shield, AlertTriangle, Cpu, Settings2, Zap, Lock, Globe, Key, Eye, EyeOff, Terminal as TerminalIcon, Loader2, CheckCircle2, XCircle } from 'lucide-react';
import { toast } from 'sonner';
import { useSettingsStore } from '@/store/settings';
import { localApi } from '@/lib/api';
import { motion, AnimatePresence } from 'framer-motion';
import { cn } from '@/lib/utils';

const Index = () => {
  const [activeTab, setActiveTab] = useState('scan');
  const [customPaths, setCustomPaths] = useState<string[]>([]);
  const { state, startScan, stopScan, resetScan } = useScan();
  const { concurrency, protocol, wafDetection, geminiApiKey, groqApiKey, nvidiaApiKey, setConcurrency, setProtocol, setWafDetection, setGeminiApiKey, setGroqApiKey, setNvidiaApiKey } = useSettingsStore();
  const [showApiKey, setShowApiKey] = useState(false);
  const [showGeminiKey, setShowGeminiKey] = useState(false);
  const [showGroqKey, setShowGroqKey] = useState(false);
  const [mobileScannerTab, setMobileScannerTab] = useState<'control' | 'terminal' | 'results'>('control');
  const [aiProbes, setAiProbes] = useState<Array<{ id: string; label: string; configured: boolean; ok: boolean; model: string; latencyMs: number; error?: string }> | null>(null);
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
        toast.error('AI provider test failed', { description: 'The backend did not return a probe result.' });
        return;
      }
      setAiProbes(data.probes);
      const working = data.probes.filter((probe: any) => probe.ok).length;
      if (working > 0) {
        toast.success(`${working} AI provider${working === 1 ? '' : 's'} reachable`);
      } else {
        toast.error('No AI provider is reachable', { description: 'Check the key and model, or leave the fields empty to use the server keys.' });
      }
    } catch (probeError: any) {
      toast.error(`AI provider test failed: ${probeError?.message || 'unknown error'}`);
    } finally {
      setTestingAi(false);
    }
  };

  const isActive = useMemo(() =>
    ['fingerprinting', 'baseline', 'generating', 'scanning', 'intel', 'sensitive', 'analyzing'].includes(state.status),
    [state.status]
  );

  const handleStartScan = (domain: string, mode: ScanMode) => {
    startScan(domain, customPaths, mode);
    // Auto-switch to terminal tab on mobile when scan starts
    setMobileScannerTab('terminal');
  };

  const handleExportPDF = () => {
    if (state.status !== 'complete') {
      toast.error('Complete a scan first to export PDF');
      return;
    }
    try {
      generatePDFReport(state);
      toast.success('PDF report downloaded');
    } catch {
      toast.error('Failed to generate PDF');
    }
  };

  const renderScanTab = () => (
    <div className="h-full flex flex-col overflow-hidden gap-3">

      {/* Mobile Segmented Control */}
      <div className="xl:hidden flex items-center gap-1 mx-1 p-1 bg-muted/20 border border-border/30 rounded-xl shrink-0">
        {[
          { id: 'control', label: 'Controls', icon: Settings2 },
          { id: 'terminal', label: 'Terminal', icon: TerminalIcon },
          { id: 'results', label: 'Results', icon: Shield }
        ].map(tab => (
          <button
            key={tab.id}
            onClick={() => setMobileScannerTab(tab.id as any)}
            className={cn(
              "flex-1 flex items-center justify-center gap-2 py-2 text-[11px] font-bold rounded-lg transition-all",
              mobileScannerTab === tab.id
                ? "bg-primary text-primary-foreground shadow-md shadow-primary/20"
                : "text-muted-foreground hover:text-foreground hover:bg-white/5"
            )}
          >
            <tab.icon className="w-3.5 h-3.5" />
            {tab.label}
          </button>
        ))}
      </div>

      {/* Responsive Grid — Stacks on mobile/tablet, 3-columns on large desktop */}
      <div className="flex-1 flex flex-col xl:grid xl:grid-cols-12 gap-4 min-h-0 p-1">
        {/* ── Left Column: Controls ── */}
        <div className={cn("xl:col-span-3 flex-col gap-4 min-h-0 xl:overflow-y-auto custom-scrollbar xl:pr-1", mobileScannerTab === 'control' ? "flex overflow-y-auto" : "hidden xl:flex")}>
          <ScanInput
            onStartScan={handleStartScan}
            onStopScan={stopScan}
            onReset={resetScan}
            isScanning={isActive}
            status={state.status}
            state={state}
          />
          <ProgressPanel state={state} />

          {/* Tech Stack Summary */}
          {state.techFingerprint && state.techFingerprint.technologies.length > 0 && (
            <div className="glass-card p-3 shrink-0">
              <h4 className="text-[10px] font-medium text-muted-foreground uppercase tracking-wider mb-2 flex items-center gap-1.5">
                <Cpu className="w-3 h-3" />
                Detected Stack
              </h4>
              <div className="flex flex-wrap gap-1.5">
                {state.techFingerprint.technologies.map((tech, i) => (
                  <span key={i} className="px-2 py-0.5 rounded-md bg-primary/10 text-primary text-[10px] font-medium border border-primary/15">
                    {tech}
                  </span>
                ))}
              </div>
              {state.techFingerprint.detectedStack && state.techFingerprint.detectedStack.length > 0 && (
                <div className="mt-2 space-y-1">
                  {state.techFingerprint.detectedStack.slice(0, 3).map((tech, i) => (
                    <div key={i} className="flex items-center justify-between">
                      <span className="text-[10px] text-foreground">{tech.name}</span>
                      <div className="flex items-center gap-1.5">
                        <div className="w-16 h-1 rounded-full bg-muted/30 overflow-hidden">
                          <div
                            className="h-full bg-primary rounded-full transition-all duration-500"
                            style={{ width: `${tech.confidence}%` }}
                          />
                        </div>
                        <span className="text-[9px] text-muted-foreground font-mono w-7 text-right">{tech.confidence}%</span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        {/* ── Center Column: Terminal ── */}
        <div className={cn("xl:col-span-5 flex-col shrink-0 xl:shrink xl:h-auto xl:min-h-0 overflow-hidden rounded-xl border border-glass-border", mobileScannerTab === 'terminal' ? "flex h-full" : "hidden xl:flex")}>
          <Terminal logs={state.logs} isActive={isActive} />
        </div>

        {/* ── Right Column: Results + Analysis ── */}
        <div className={cn("xl:col-span-4 flex-col gap-4 min-h-0 xl:overflow-y-auto custom-scrollbar xl:pl-1", mobileScannerTab === 'results' ? "flex overflow-y-auto" : "hidden xl:flex")}>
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

  const renderBypassTab = () => (
    <div className="h-full overflow-hidden">
      <BypassPanel />
    </div>
  );

  const renderIntruderTab = () => (
    <div className="h-full overflow-hidden">
      <IntruderPanel />
    </div>
  );

  const renderAdvancedTab = () => (
    <div className="h-full overflow-hidden">
      <AdvancedPanel />
    </div>
  );

  const renderWordlistTab = () => (
    <div className="h-full overflow-y-auto custom-scrollbar">
      <div className="grid lg:grid-cols-2 gap-4 fade-in">
        <WordlistUpload
          onWordlistChange={setCustomPaths}
          customPaths={customPaths}
        />
        <div className="space-y-4">
          <div className="glass-card p-5">
            <h3 className="text-sm font-medium text-foreground mb-4 flex items-center gap-2">
              <FileText className="w-4 h-4 text-primary" />
              Wordlist Guidelines
            </h3>
            <ul className="space-y-2.5 text-sm text-muted-foreground">
              {[
                'Supports newline, comma, or space separated paths',
                'Lines starting with # are ignored (comments)',
                'Duplicates auto-removed with entropy deduplication',
                'Custom paths scanned separately with source tracking',
                'Adaptive concurrency: adjusts speed based on target response',
                'Each path validated against baseline before display',
              ].map((text, i) => (
                <li key={i} className="flex items-start gap-2">
                  <span className="text-primary mt-0.5">•</span>
                  <span>{text}</span>
                </li>
              ))}
            </ul>
          </div>

          <div className="glass-card p-5">
            <h3 className="text-sm font-medium text-foreground mb-4">Active Sources</h3>
            <div className="space-y-2">
              {[
                { label: 'AI Generated', value: 'Unlimited', style: 'bg-success/5 border-success/10 text-success' },
                { label: 'Tech-Adaptive', value: 'Based on fingerprint', style: 'bg-primary/5 border-primary/10 text-primary' },
                { label: 'Deep Intelligence', value: 'JS parsing + expansion', style: 'bg-indigo-500/5 border-indigo-500/10 text-indigo-400' },
                { label: 'Static Wordlist', value: '~100 paths', style: 'bg-muted/50 border-border text-muted-foreground' },
              ].map(src => (
                <div key={src.label} className={`flex items-center justify-between p-3 rounded-lg border ${src.style.split(' ').filter(c => c.startsWith('bg-') || c.startsWith('border-')).join(' ')}`}>
                  <span className="text-sm text-foreground">{src.label}</span>
                  <span className={`text-xs font-medium ${src.style.split(' ').filter(c => c.startsWith('text-')).join(' ')}`}>{src.value}</span>
                </div>
              ))}
              {customPaths.length > 0 && (
                <div className="flex items-center justify-between p-3 rounded-lg bg-warning/5 border border-warning/10">
                  <span className="text-sm text-foreground">Custom Paths</span>
                  <span className="text-xs text-warning font-medium">{customPaths.length} paths</span>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );

  const renderReportsTab = () => (
    <div className="h-full overflow-y-auto custom-scrollbar">
      <div className="grid lg:grid-cols-2 gap-4 fade-in">
        <ReportExport state={state} />
        <div className="glass-card p-5">
          <h3 className="text-sm font-medium text-foreground mb-4 flex items-center gap-2">
            <FileText className="w-4 h-4 text-primary" />
            Report Contents
          </h3>
          <ul className="space-y-3">
            {[
              { num: '1', title: 'Executive Summary', desc: 'Risk assessment & confidence scoring' },
              { num: '2', title: 'Technology Evidence', desc: 'Multi-signal detection with proof' },
              { num: '3', title: 'Admin Entry Points', desc: 'Verified paths with verification trail' },
              { num: '4', title: 'Sensitive Files', desc: 'Exposed configs, backups & credentials' },
              { num: '5', title: 'Confidence Legend', desc: 'Scoring methodology explained' },
              { num: '6', title: 'Recommendations', desc: 'Actionable security improvements' },
            ].map((item) => (
              <li key={item.num} className="flex items-start gap-3">
                <div className="w-6 h-6 rounded-md bg-primary/10 flex items-center justify-center shrink-0">
                  <span className="text-xs font-semibold text-primary">{item.num}</span>
                </div>
                <div>
                  <p className="text-sm font-medium text-foreground">{item.title}</p>
                  <p className="text-xs text-muted-foreground">{item.desc}</p>
                </div>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );

  const renderSettingsTab = () => (
    <div className="h-full overflow-y-auto custom-scrollbar">
      <div className="max-w-2xl mx-auto space-y-4 fade-in">
        <div className="glass-card p-6">
          <h3 className="text-sm font-semibold text-foreground mb-1 flex items-center gap-2">
            <Settings2 className="w-4 h-4 text-primary" />
            Scan Configuration
          </h3>
          <p className="text-xs text-muted-foreground mb-5">Adjust scanning behavior and performance</p>

          <div className="space-y-4">
            {/* Concurrency Setting */}
            <div className="flex items-center justify-between p-3 rounded-xl bg-muted/15 border border-border/30">
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-lg bg-primary/10 flex items-center justify-center">
                  <Zap className="w-4 h-4 text-primary" />
                </div>
                <div>
                  <p className="text-sm font-medium text-foreground">Concurrency</p>
                  <p className="text-[10px] text-muted-foreground">Parallel request limit ({concurrency})</p>
                </div>
              </div>
              <input
                type="range"
                min="1"
                max="20"
                value={concurrency}
                onChange={(e) => setConcurrency(parseInt(e.target.value))}
                className="w-32 accent-emerald-500"
              />
            </div>

            {/* Protocol Setting */}
            <div className="flex items-center justify-between p-3 rounded-xl bg-muted/15 border border-border/30">
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-lg bg-primary/10 flex items-center justify-center">
                  <Globe className="w-4 h-4 text-primary" />
                </div>
                <div>
                  <p className="text-sm font-medium text-foreground">Protocol Override</p>
                  <p className="text-[10px] text-muted-foreground">Prefer HTTPS with HTTP fallback</p>
                </div>
              </div>
              <Select value={protocol} onValueChange={(v: any) => setProtocol(v)}>
                <SelectTrigger className="w-[140px] h-8 text-xs bg-muted/30 border border-border/50 text-foreground">
                  <SelectValue placeholder="Protocol" />
                </SelectTrigger>
                <SelectContent className="bg-popover border-border/50">
                  <SelectItem value="HTTPS + HTTP" className="text-xs">HTTPS + HTTP</SelectItem>
                  <SelectItem value="HTTPS Only" className="text-xs">HTTPS Only</SelectItem>
                  <SelectItem value="HTTP Only" className="text-xs">HTTP Only</SelectItem>
                </SelectContent>
              </Select>
            </div>

            {/* WAF Detection */}
            <div className="flex items-center justify-between p-3 rounded-xl bg-muted/15 border border-border/30">
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-lg bg-primary/10 flex items-center justify-center">
                  <Lock className="w-4 h-4 text-primary" />
                </div>
                <div>
                  <p className="text-sm font-medium text-foreground">WAF Detection</p>
                  <p className="text-[10px] text-muted-foreground">Auto-throttle on WAF detection</p>
                </div>
              </div>
              <label className="relative inline-flex items-center cursor-pointer">
                <input
                  type="checkbox"
                  className="sr-only peer"
                  checked={wafDetection}
                  onChange={(e) => setWafDetection(e.target.checked)}
                />
                <div className="w-9 h-5 bg-border rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-emerald-500"></div>
              </label>
            </div>

            {/* Gemini API Key */}
            <div className="flex items-center justify-between p-3 rounded-xl bg-muted/15 border border-border/30">
              <div className="flex items-center gap-3 w-1/2">
                <div className="w-8 h-8 rounded-lg bg-emerald-500/10 flex items-center justify-center shrink-0">
                  <Key className="w-4 h-4 text-emerald-400" />
                </div>
                <div>
                  <p className="text-sm font-medium text-foreground">Gemini Key <span className="text-[10px] text-emerald-400">(Free)</span></p>
                  <p className="text-[10px] text-muted-foreground">aistudio.google.com/apikey</p>
                </div>
              </div>
              <div className="flex items-center gap-2 flex-1 max-w-[200px]">
                <input
                  type={showGeminiKey ? "text" : "password"}
                  value={geminiApiKey}
                  onChange={(e) => setGeminiApiKey(e.target.value)}
                  placeholder="AIza..."
                  className="w-full text-xs bg-background/50 border border-border/50 px-2.5 py-1.5 rounded outline-none text-foreground placeholder:text-muted-foreground/30"
                />
                <button
                  onClick={() => setShowGeminiKey(!showGeminiKey)}
                  className="text-muted-foreground hover:text-foreground shrink-0 transition-colors"
                >
                  {showGeminiKey ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                </button>
              </div>
            </div>

            {/* Groq API Key */}
            <div className="flex items-center justify-between p-3 rounded-xl bg-muted/15 border border-border/30">
              <div className="flex items-center gap-3 w-1/2">
                <div className="w-8 h-8 rounded-lg bg-orange-500/10 flex items-center justify-center shrink-0">
                  <Key className="w-4 h-4 text-orange-400" />
                </div>
                <div>
                  <p className="text-sm font-medium text-foreground">Groq Key <span className="text-[10px] text-orange-400">(Free)</span></p>
                  <p className="text-[10px] text-muted-foreground">console.groq.com/keys</p>
                </div>
              </div>
              <div className="flex items-center gap-2 flex-1 max-w-[200px]">
                <input
                  type={showGroqKey ? "text" : "password"}
                  value={groqApiKey}
                  onChange={(e) => setGroqApiKey(e.target.value)}
                  placeholder="gsk_..."
                  className="w-full text-xs bg-background/50 border border-border/50 px-2.5 py-1.5 rounded outline-none text-foreground placeholder:text-muted-foreground/30"
                />
                <button
                  onClick={() => setShowGroqKey(!showGroqKey)}
                  className="text-muted-foreground hover:text-foreground shrink-0 transition-colors"
                >
                  {showGroqKey ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                </button>
              </div>
            </div>

            {/* NVIDIA API Key */}
            <div className="flex items-center justify-between p-3 rounded-xl bg-muted/15 border border-border/30">
              <div className="flex items-center gap-3 w-1/2">
                <div className="w-8 h-8 rounded-lg bg-green-500/10 flex items-center justify-center shrink-0">
                  <Key className="w-4 h-4 text-green-500" />
                </div>
                <div>
                  <p className="text-sm font-medium text-foreground">NVIDIA NIM Key</p>
                  <p className="text-[10px] text-muted-foreground">Optional third fallback</p>
                </div>
              </div>
              <div className="flex items-center gap-2 flex-1 max-w-[200px]">
                <input
                  type={showApiKey ? "text" : "password"}
                  value={nvidiaApiKey}
                  onChange={(e) => setNvidiaApiKey(e.target.value)}
                  placeholder="nvapi-..."
                  className="w-full text-xs bg-background/50 border border-border/50 px-2.5 py-1.5 rounded outline-none text-foreground placeholder:text-muted-foreground/30"
                />
                <button
                  onClick={() => setShowApiKey(!showApiKey)}
                  className="text-muted-foreground hover:text-foreground shrink-0 transition-colors"
                >
                  {showApiKey ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                </button>
              </div>
            </div>
            
            {aiProbes && (
              <div className="grid gap-2 sm:grid-cols-3">
                {aiProbes.map((probe) => (
                  <div
                    key={probe.id}
                    className={cn(
                      'rounded-lg border p-2.5',
                      probe.ok
                        ? 'border-emerald-500/25 bg-emerald-500/5'
                        : probe.configured
                          ? 'border-rose-500/25 bg-rose-500/5'
                          : 'border-border/30 bg-muted/10',
                    )}
                  >
                    <div className="flex items-center gap-1.5">
                      {probe.ok
                        ? <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                        : <XCircle className={cn('h-3.5 w-3.5', probe.configured ? 'text-rose-400' : 'text-muted-foreground/40')} />}
                      <span className="text-[11px] font-semibold text-foreground">{probe.label}</span>
                    </div>
                    <p className="mt-1 truncate font-mono text-[9.5px] text-muted-foreground" title={probe.error || probe.model}>
                      {probe.ok
                        ? `${probe.model} · ${probe.latencyMs}ms`
                        : probe.configured
                          ? (probe.error || 'Probe failed')
                          : 'Not configured'}
                    </p>
                  </div>
                ))}
              </div>
            )}

            <div className="flex flex-col gap-3 pt-2 sm:flex-row sm:items-center sm:justify-between">
              <p className="text-[10px] leading-snug text-muted-foreground">
                Keys save automatically in this browser. A live test sends a two-token JSON prompt to each configured provider.
              </p>
              <button
                onClick={testAiProviders}
                disabled={testingAi}
                className="shrink-0 px-4 py-2 bg-primary hover:bg-primary/90 disabled:opacity-60 text-primary-foreground text-xs font-bold rounded-lg shadow-sm transition-all flex items-center justify-center gap-2"
              >
                {testingAi ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Zap className="w-3.5 h-3.5" />}
                {testingAi ? 'Testing providers…' : 'Test AI providers'}
              </button>
            </div>
          </div>
        </div>

        <div className="glass-card p-6">
          <h3 className="text-sm font-semibold text-foreground mb-4">About AuthHunt</h3>
          <div className="space-y-2 text-xs text-muted-foreground">
            <p>Automated attack surface mapping and reconnaissance toolkit. Discovers hidden admin panels and exposed assets using dynamic baseline filtering and adaptive fuzzing to eliminate noise.</p>
            <p className="font-mono text-primary/50">v4.1.0 // Offensive Reconnaissance Engine</p>
          </div>
        </div>
      </div>
    </div>
  );

  const renderContent = () => {
    switch (activeTab) {
      case 'scan': return renderScanTab();
      case 'bypass': return renderBypassTab();
      case 'intruder': return renderIntruderTab();
      case 'advanced': return renderAdvancedTab();
      case 'wordlist': return renderWordlistTab();
      case 'reports': return renderReportsTab();
      case 'settings': return renderSettingsTab();
      default: return null;
    }
  };

  return (
    <div className="h-[100dvh] flex flex-col-reverse md:flex-row w-full bg-background overflow-hidden relative">
      <Sidebar activeTab={activeTab} onTabChange={setActiveTab} />

      <div className="flex-1 flex flex-col min-h-0 overflow-hidden relative z-0">
        <Header scanStatus={state.status} domain={state.domain || undefined} />

        <main className="flex-1 overflow-hidden p-3 lg:p-4">
          <div className="h-full overflow-hidden relative">
            <AnimatePresence mode="wait">
              <motion.div
                key={activeTab}
                initial={{ opacity: 0, scale: 0.98, y: 5 }}
                animate={{ opacity: 1, scale: 1, y: 0 }}
                exit={{ opacity: 0, scale: 0.98, y: -5 }}
                transition={{ 
                  type: 'tween',
                  ease: [0.16, 1, 0.3, 1],
                  duration: 0.4
                }}
                className="h-full w-full absolute inset-0"
              >
                {renderContent()}
              </motion.div>
            </AnimatePresence>
          </div>
        </main>
      </div>
    </div>
  );
};

export default Index;
