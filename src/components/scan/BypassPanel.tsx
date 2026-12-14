import React, { useState, useCallback, useRef, useEffect, useMemo } from 'react';
import {
  LockOpen16Filled,
  LockOpen20Regular,
  LockOpen20Filled,
  ShieldLock16Regular,
  ShieldCheckmark20Filled,
  ShieldTask16Regular,
  Globe16Regular,
  Gauge16Regular,
  LayerDiagonal16Regular,
  Braces16Regular,
  Play16Filled,
  Stop16Filled,
  ChevronDown16Regular,
  ChevronUp16Regular,
  Copy16Regular,
  Open16Regular,
  SpinnerIos16Regular,
  Warning16Filled,
} from '@fluentui/react-icons';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { cn } from '@/lib/utils';
import { toast } from 'sonner';

interface BypassResult {
  technique: string;
  category: string;
  url: string;
  statusCode: number;
  contentLength: number;
  success: boolean;
  kind?: 'bypass' | 'partial';
  evidence: string;
  headers?: Record<string, string>;
  responseTime: number;
  confidence?: 'high' | 'medium' | 'low';
  alsoVia?: string[];
  method?: string;
  title?: string;
}

interface BypassStats {
  totalTested: number;
  successCount: number;
  partialCount: number;
  originalStatus: number;
  targetPath: string;
  highConfidence?: number;
  mediumConfidence?: number;
  lowConfidence?: number;
  falsePositivesFiltered?: number;
  controlProbes?: number;
  reverified?: number;
  unstableFiltered?: number;
  categories: {
    headerInjection: number;
    pathManipulation: number;
    httpMethods: number;
    userAgents: number;
    protocolDowngrade: number;
  };
}

const TECHNIQUE_PILLS = [
  'IP Spoofing',
  'URL Override',
  'Host Override',
  'Path Manipulation',
  'Deep Encoding',
  'Unicode Normalization',
  'Semicolon Injection',
  'Mid-path Injection',
  'HTTP Method',
  'Method Override',
  'Sub-path Fuzzing',
  'Multi-Header Combo',
  'Header Duplication',
  'Header Smuggling',
  'User-Agent',
  'Cache Busting',
];

function formatDuration(s: number): string {
  const mins = Math.floor(s / 60);
  const secs = s % 60;
  return `${mins.toString().padStart(2, '0')}:${secs.toString().padStart(2, '0')}`;
}

export function BypassPanel() {
  const [domain, setDomain] = useState('');
  const [targetPath, setTargetPath] = useState('');
  const [originalStatus, setOriginalStatus] = useState(403);
  const [mode, setMode] = useState<'fast' | 'balanced' | 'deep'>('balanced');
  const [showVectors, setShowVectors] = useState(false);
  const [isRunning, setIsRunning] = useState(false);
  const [results, setResults] = useState<BypassResult[]>([]);
  const [stats, setStats] = useState<BypassStats | null>(null);
  const [expandedKey, setExpandedKey] = useState<string | null>(null);
  const [elapsedTime, setElapsedTime] = useState(0);

  const timerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const resultsCountRef = useRef(0);
  const statsRef = useRef<BypassStats | null>(null);
  const sseEventRef = useRef('');
  const scanPhaseRef = useRef<'idle' | 'baseline' | 'scanning' | 'complete'>('idle');
  const idleTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const [liveProgress, setLiveProgress] = useState<{
    tested: number;
    total: number;
    message: string;
    found: number;
    phase?: string;
  } | null>(null);
  const [scanPhase, setScanPhase] = useState<'idle' | 'baseline' | 'scanning' | 'complete'>('idle');

  useEffect(() => {
    scanPhaseRef.current = scanPhase;
  }, [scanPhase]);

  useEffect(() => {
    return () => {
      if (timerRef.current) clearInterval(timerRef.current);
      if (abortRef.current) abortRef.current.abort();
      if (idleTimeoutRef.current) clearTimeout(idleTimeoutRef.current);
    };
  }, []);

  const cleanupScan = useCallback(() => {
    setIsRunning(false);
    setLiveProgress(null);
    if (timerRef.current) {
      clearInterval(timerRef.current);
      timerRef.current = null;
    }
    if (idleTimeoutRef.current) {
      clearTimeout(idleTimeoutRef.current);
      idleTimeoutRef.current = null;
    }
  }, []);

  const stopBypass = useCallback(() => {
    if (abortRef.current) {
      abortRef.current.abort();
      abortRef.current = null;
    }
    setScanPhase('complete');
    cleanupScan();
    const count = resultsCountRef.current;
    if (count > 0) {
      toast.info(`Scan stopped. Found ${count} bypass${count === 1 ? '' : 'es'} so far.`);
    } else {
      toast.info('Scan stopped');
    }
  }, [cleanupScan]);

  const resetIdleTimeout = useCallback(() => {
    if (idleTimeoutRef.current) clearTimeout(idleTimeoutRef.current);
    idleTimeoutRef.current = setTimeout(() => {
      if (scanPhaseRef.current !== 'complete') {
        setScanPhase('complete');
        cleanupScan();
        const count = resultsCountRef.current;
        if (count > 0) {
          toast.warning(`Connection timed out. Found ${count} bypasses before timeout.`);
        } else {
          toast.error('Scan timed out with no response from server');
        }
      }
    }, 45000);
  }, [cleanupScan]);

  const processSSELines = useCallback(
    (lines: string[], setResultsFn: typeof setResults) => {
      for (const line of lines) {
        if (line.startsWith('event: ')) {
          sseEventRef.current = line.slice(7).trim();
        } else if (line.startsWith('data: ')) {
          const currentEvent = sseEventRef.current;
          const rawData = line.slice(6);
          try {
            const data = JSON.parse(rawData);
            resetIdleTimeout();

            if (currentEvent === 'progress') {
              const phase = data.phase || 'scanning';
              setScanPhase(phase === 'baseline' || phase === 'baseline_done' ? 'baseline' : 'scanning');
              setLiveProgress({
                tested: data.tested || 0,
                total: data.total || 0,
                message: data.message || '',
                found: data.found || data.successCount || 0,
                phase,
              });
            } else if (currentEvent === 'result') {
              resultsCountRef.current += 1;
              setResultsFn((prev) => [...prev, data]);
            } else if (currentEvent === 'result_update') {
              setResultsFn((prev) =>
                prev.map((item) =>
                  item.technique === data.technique && item.url === data.url
                    ? { ...item, ...data }
                    : item
                )
              );
            } else if (currentEvent === 'complete') {
              const finalResults = data.results || [];
              resultsCountRef.current = finalResults.length;
              statsRef.current = data.stats || null;
              setResultsFn(finalResults);
              setStats(data.stats || null);
              setScanPhase('complete');
            } else if (currentEvent === 'error') {
              toast.error(data.error || 'Scan failed');
            }
          } catch {
            // ignore malformed event chunks
          }
          sseEventRef.current = '';
        }
      }
    },
    [resetIdleTimeout]
  );

  const runBypass = useCallback(async () => {
    if (!domain.trim() || !targetPath.trim()) {
      toast.error('Enter both domain and target path');
      return;
    }

    if (abortRef.current) abortRef.current.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setIsRunning(true);
    setResults([]);
    setStats(null);
    setElapsedTime(0);
    setExpandedKey(null);
    setLiveProgress(null);
    setScanPhase('baseline');
    resultsCountRef.current = 0;
    statsRef.current = null;

    const startTime = Date.now();
    timerRef.current = setInterval(() => {
      setElapsedTime(Math.floor((Date.now() - startTime) / 1000));
    }, 500);

    resetIdleTimeout();

    try {
      const cleanDomain = domain.trim().replace(/^https?:\/\//, '');
      const cleanPath = targetPath.trim().startsWith('/')
        ? targetPath.trim()
        : `/${targetPath.trim()}`;

      const response = await fetch('/api/bypass-403', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          domain: cleanDomain,
          targetPath: cleanPath,
          originalStatus,
          mode,
        }),
        signal: controller.signal,
      });

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}: ${response.statusText}`);
      }

      const contentType = response.headers.get('content-type') || '';

      if (contentType.includes('text/event-stream')) {
        const reader = response.body?.getReader();
        if (!reader) throw new Error('No readable stream');

        const decoder = new TextDecoder();
        let buffer = '';

        while (true) {
          const { done, value } = await reader.read();
          if (value) buffer += decoder.decode(value, { stream: !done });

          const lines = buffer.split('\n');
          buffer = lines.pop() || '';
          if (lines.length > 0) processSSELines(lines, setResults);

          if (done) {
            if (buffer.trim()) processSSELines(buffer.split('\n'), setResults);
            break;
          }
        }
      } else {
        const data = await response.json();
        if (data.error) throw new Error(data.error);
        const finalResults = data.results || [];
        resultsCountRef.current = finalResults.length;
        statsRef.current = data.stats || null;
        setResults(finalResults);
        setStats(data.stats || null);
        setScanPhase('complete');
      }

      if (scanPhaseRef.current !== 'complete') {
        setScanPhase('complete');
      }

      const successCount = statsRef.current?.successCount ?? 0;
      if (successCount > 0) {
        toast.success(`Found ${successCount} bypass${successCount === 1 ? '' : 'es'}`);
      } else {
        toast.info('No bypasses found — target appears secured');
      }
    } catch (err: unknown) {
      if (err instanceof Error && err.name === 'AbortError') return;
      const msg = err instanceof Error ? err.message : 'Bypass scan failed';
      toast.error(msg);
    } finally {
      cleanupScan();
    }
  }, [domain, targetPath, originalStatus, mode, processSSELines, resetIdleTimeout, cleanupScan]);

  const handleToggleCard = useCallback((key: string) => {
    setExpandedKey((prev) => (prev === key ? null : key));
  }, []);

  const successResults = useMemo(() => results.filter((r) => r.success), [results]);
  const partialResults = useMemo(() => results.filter((r) => !r.success), [results]);

  return (
    <div className="h-full flex flex-col gap-3.5 overflow-hidden min-h-0">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 shrink-0">
        <div className="flex items-center gap-3 min-w-0">
          <div className="w-10 h-10 rounded-lg win-subsurface flex items-center justify-center shrink-0 text-[var(--accent-text)]">
            <LockOpen20Filled className="w-5 h-5" />
          </div>
          <div className="min-w-0">
            <h2 className="text-[16px] font-semibold text-foreground tracking-[-0.01em] truncate">
              403 Bypasser
            </h2>
            <p className="text-[12.5px] text-muted-foreground truncate">
              Multi-technique access control and path normalization validator
            </p>
          </div>
        </div>

        {isRunning && (
          <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-md bg-[var(--accent-tint)] border border-[var(--accent-tint-border)] self-start sm:self-auto shrink-0">
            <SpinnerIos16Regular className="w-3.5 h-3.5 text-[var(--accent-text)] animate-spin" />
            <span className="text-[12px] font-mono tabular-nums text-[var(--accent-text)] font-medium">
              {formatDuration(elapsedTime)}
            </span>
          </div>
        )}
      </div>

      {/* Configuration Card */}
      <section className="win-card p-4 shrink-0 space-y-3">
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <div className="md:col-span-5">
            <label
              htmlFor="bypass-domain"
              className="text-[12px] font-medium text-muted-foreground mb-1.5 flex items-center gap-1.5"
            >
              <Globe16Regular className="w-3.5 h-3.5 text-[var(--accent-text)]" />
              Target domain
            </label>
            <Input
              id="bypass-domain"
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
              placeholder="example.com"
              disabled={isRunning}
              className="min-h-[36px] font-mono text-[13px] bg-[var(--surface-control)] border-[var(--border-control)]"
            />
          </div>

          <div className="md:col-span-4">
            <label
              htmlFor="bypass-path"
              className="text-[12px] font-medium text-muted-foreground mb-1.5 flex items-center gap-1.5"
            >
              <ShieldLock16Regular className="w-3.5 h-3.5 text-[var(--accent-text)]" />
              Protected path
            </label>
            <Input
              id="bypass-path"
              value={targetPath}
              onChange={(e) => setTargetPath(e.target.value)}
              placeholder="/admin"
              disabled={isRunning}
              className="min-h-[36px] font-mono text-[13px] bg-[var(--surface-control)] border-[var(--border-control)]"
            />
          </div>

          <div className="md:col-span-1">
            <label
              htmlFor="bypass-status"
              className="block text-[12px] font-medium text-muted-foreground mb-1.5"
            >
              Status
            </label>
            <Input
              id="bypass-status"
              type="number"
              value={originalStatus}
              onChange={(e) => setOriginalStatus(parseInt(e.target.value, 10) || 403)}
              disabled={isRunning}
              className="min-h-[36px] font-mono tabular-nums text-[13px] text-center bg-[var(--surface-control)] border-[var(--border-control)]"
            />
          </div>

          <div className="md:col-span-2 flex items-end">
            {isRunning ? (
              <Button
                type="button"
                onClick={stopBypass}
                variant="destructive"
                className="win-press w-full min-h-[36px] text-[13px] font-medium rounded-md"
              >
                <Stop16Filled className="w-3.5 h-3.5 mr-1.5" />
                Stop
              </Button>
            ) : (
              <Button
                type="button"
                onClick={runBypass}
                disabled={!domain.trim() || !targetPath.trim()}
                className="win-press w-full min-h-[36px] text-[13px] font-medium rounded-md"
              >
                <Play16Filled className="w-3.5 h-3.5 mr-1.5" />
                Run scan
              </Button>
            )}
          </div>
        </div>

        {/* Scan Depth & Collapsible Vectors Strip */}
        <div className="flex flex-wrap items-center gap-3 pt-1">
          <span className="inline-flex items-center gap-1.5 text-[12px] font-medium text-muted-foreground">
            <Gauge16Regular className="w-3.5 h-3.5 text-[var(--accent-text)]" />
            Depth
          </span>
          <div className="inline-flex items-center p-0.5 win-subsurface">
            {(['fast', 'balanced', 'deep'] as const).map((level) => {
              const active = mode === level;
              return (
                <button
                  key={level}
                  type="button"
                  onClick={() => setMode(level)}
                  disabled={isRunning}
                  aria-pressed={active}
                  className={cn(
                    'win-press px-3 min-h-[28px] rounded text-[12px] font-medium capitalize transition-colors disabled:opacity-50',
                    active
                      ? 'bg-[var(--surface-card)] text-foreground shadow-sm border border-[var(--border-card)]'
                      : 'text-muted-foreground hover:text-foreground border border-transparent'
                  )}
                >
                  {level}
                </button>
              );
            })}
          </div>
          <span className="text-[12px] text-muted-foreground hidden lg:inline truncate">
            {mode === 'fast'
              ? 'Headers, host overrides, and core path mutations'
              : mode === 'balanced'
                ? 'Adds encoding, protocol, and HTTP method variants'
                : 'Full corpus including fuzzing, CRLF, and route normalization'}
          </span>

          <button
            type="button"
            onClick={() => setShowVectors((v) => !v)}
            aria-expanded={showVectors}
            className="win-press ml-auto inline-flex items-center gap-1.5 px-2.5 min-h-[28px] rounded-md win-control text-[11.5px] font-medium text-muted-foreground hover:text-foreground"
          >
            <LayerDiagonal16Regular className="w-3.5 h-3.5 text-[var(--accent-text)]" />
            <span>Vectors ({TECHNIQUE_PILLS.length})</span>
            {showVectors ? (
              <ChevronUp16Regular className="w-3.5 h-3.5" />
            ) : (
              <ChevronDown16Regular className="w-3.5 h-3.5" />
            )}
          </button>
        </div>

        {showVectors && (
          <div className="flex flex-wrap gap-1.5 pt-2 border-t border-[var(--border-divider)]">
            {TECHNIQUE_PILLS.map((cat) => (
              <span
                key={cat}
                className="px-2 py-0.5 rounded bg-[var(--surface-control)] border border-[var(--border-card)] text-[11.5px] text-muted-foreground"
              >
                {cat}
              </span>
            ))}
          </div>
        )}
      </section>

      {/* Live Metrics */}
      {isRunning && liveProgress && liveProgress.total > 0 && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-2.5 shrink-0">
          {[
            { label: 'Payloads', value: liveProgress.total, tone: 'text-foreground' },
            { label: 'Tested', value: liveProgress.tested, tone: 'text-[var(--accent-text)]' },
            {
              label: 'Found',
              value: liveProgress.found,
              tone: liveProgress.found > 0 ? 'text-success' : 'text-muted-foreground',
            },
            {
              label: 'Progress',
              value: `${Math.round((liveProgress.tested / liveProgress.total) * 100)}%`,
              tone: 'text-foreground',
            },
            { label: 'Duration', value: formatDuration(elapsedTime), tone: 'text-foreground' },
          ].map((stat, idx) => (
            <div
              key={stat.label}
              className={cn('win-card p-3 text-center', idx === 4 && 'col-span-2 md:col-span-1')}
            >
              <div className={cn('text-[18px] font-semibold font-mono tabular-nums', stat.tone)}>
                {stat.value}
              </div>
              <div className="text-[11.5px] text-muted-foreground mt-0.5">{stat.label}</div>
            </div>
          ))}
        </div>
      )}

      {/* Completed Stats */}
      {!isRunning && stats && (
        <div className="space-y-1.5 shrink-0">
          <div className="grid grid-cols-2 md:grid-cols-5 gap-2.5">
            <div className="win-card p-3 text-center">
              <div className="text-[18px] font-semibold font-mono tabular-nums text-foreground">
                {stats.totalTested}
              </div>
              <div className="text-[11.5px] text-muted-foreground mt-0.5">Payloads</div>
            </div>
            <div className="win-card p-3 text-center">
              <div
                className={cn(
                  'text-[18px] font-semibold font-mono tabular-nums',
                  stats.successCount > 0 ? 'text-success' : 'text-muted-foreground'
                )}
              >
                {stats.successCount}
              </div>
              <div className="text-[11.5px] text-muted-foreground mt-0.5">Bypassed</div>
            </div>
            <div className="win-card p-3 text-center">
              <div
                className={cn(
                  'text-[18px] font-semibold font-mono tabular-nums',
                  stats.partialCount > 0 ? 'text-warning' : 'text-muted-foreground'
                )}
              >
                {stats.partialCount}
              </div>
              <div className="text-[11.5px] text-muted-foreground mt-0.5">Partial</div>
            </div>
            <div className="win-card p-3 text-center">
              <div className="text-[18px] font-semibold font-mono tabular-nums text-destructive">
                {stats.originalStatus}
              </div>
              <div className="text-[11.5px] text-muted-foreground mt-0.5">Baseline status</div>
            </div>
            <div className="win-card p-3 text-center col-span-2 md:col-span-1">
              <div className="text-[18px] font-semibold font-mono tabular-nums text-foreground">
                {formatDuration(elapsedTime)}
              </div>
              <div className="text-[11.5px] text-muted-foreground mt-0.5">Duration</div>
            </div>
          </div>

          {((stats.falsePositivesFiltered ?? 0) > 0 || (stats.reverified ?? 0) > 0) && (
            <div className="text-[11.5px] text-muted-foreground text-center tabular-nums">
              {(stats.falsePositivesFiltered ?? 0) > 0 && (
                <span>
                  {stats.falsePositivesFiltered} catch-all response
                  {stats.falsePositivesFiltered === 1 ? '' : 's'} filtered by control probes
                </span>
              )}
              {(stats.falsePositivesFiltered ?? 0) > 0 && (stats.reverified ?? 0) > 0 && ' · '}
              {(stats.reverified ?? 0) > 0 && (
                <span>
                  {stats.reverified} finding{stats.reverified === 1 ? '' : 's'} re-verified
                  {(stats.unstableFiltered ?? 0) > 0
                    ? ` · ${stats.unstableFiltered} unstable rejected`
                    : ''}
                </span>
              )}
            </div>
          )}
        </div>
      )}

      {/* Results Stream */}
      <div className="flex-1 overflow-y-auto custom-scrollbar space-y-4 pr-0.5 pb-2 min-h-0">
        {successResults.length > 0 && (
          <div className="space-y-2">
            <div className="flex items-center gap-2 text-[12.5px] font-semibold text-success">
              <LockOpen16Filled className="w-4 h-4" />
              <span>Successful bypasses ({successResults.length})</span>
            </div>
            <div className="space-y-1.5">
              {successResults.map((r, idx) => {
                const rowKey = `s-${idx}-${r.technique}`;
                return (
                  <ResultCard
                    key={rowKey}
                    result={r}
                    isExpanded={expandedKey === rowKey}
                    onToggle={() => handleToggleCard(rowKey)}
                  />
                );
              })}
            </div>
          </div>
        )}

        {partialResults.length > 0 && (
          <div className="space-y-2">
            <div className="flex items-center gap-2 text-[12.5px] font-semibold text-warning">
              <Warning16Filled className="w-4 h-4" />
              <span>Status changes ({partialResults.length})</span>
            </div>
            <div className="space-y-1.5">
              {partialResults.map((r, idx) => {
                const rowKey = `p-${idx}-${r.technique}`;
                return (
                  <ResultCard
                    key={rowKey}
                    result={r}
                    isExpanded={expandedKey === rowKey}
                    onToggle={() => handleToggleCard(rowKey)}
                  />
                );
              })}
            </div>
          </div>
        )}

        {!isRunning && results.length === 0 && !stats && (
          <div className="win-card p-10 flex flex-col items-center justify-center text-center">
            <div className="w-11 h-11 rounded-lg win-subsurface flex items-center justify-center mb-3 text-muted-foreground">
              <LockOpen20Regular className="w-5 h-5" />
            </div>
            <h3 className="text-[14px] font-semibold text-foreground mb-1">Ready to test bypasses</h3>
            <p className="text-[12.5px] text-muted-foreground max-w-md leading-relaxed">
              Enter a target domain and protected endpoint to evaluate HTTP overrides, header injections, and path normalization edge cases.
            </p>
          </div>
        )}

        {!isRunning && stats && results.length === 0 && (
          <div className="win-card p-10 flex flex-col items-center justify-center text-center">
            <div className="w-11 h-11 rounded-lg bg-success/10 border border-success/25 flex items-center justify-center mb-3 text-success">
              <ShieldCheckmark20Filled className="w-5 h-5" />
            </div>
            <p className="text-[13.5px] font-semibold text-foreground">No bypasses found</p>
            <p className="text-[12px] text-muted-foreground mt-1">
              Target remained protected across {stats.totalTested} probes
            </p>
          </div>
        )}

        {isRunning && (
          <div className="win-card p-8 flex flex-col items-center justify-center gap-3">
            <SpinnerIos16Regular className="w-6 h-6 text-[var(--accent-text)] animate-spin" />
            {scanPhase === 'baseline' ? (
              <div className="w-full max-w-md space-y-2 text-center">
                <p className="text-[13.5px] font-medium text-foreground">Establishing baseline</p>
                <p className="text-[12px] text-muted-foreground">
                  Fingerprinting target and control responses to prevent false positives
                </p>
                {liveProgress?.message && (
                  <p className="text-[11.5px] font-mono text-[var(--accent-text)]">{liveProgress.message}</p>
                )}
              </div>
            ) : liveProgress && liveProgress.total > 0 ? (
              <div className="w-full max-w-md space-y-2">
                <div className="w-full h-1.5 bg-[var(--surface-control)] rounded-full overflow-hidden">
                  <div
                    className="h-full bg-[var(--accent-indicator)] rounded-full origin-left transition-transform duration-300 ease-fluent"
                    style={{
                      transform: `scaleX(${Math.max(0, Math.min(1, liveProgress.tested / liveProgress.total))})`,
                    }}
                  />
                </div>
                <div className="flex items-center justify-between text-[11.5px] font-mono tabular-nums text-muted-foreground">
                  <span>
                    {liveProgress.tested} / {liveProgress.total} tested
                  </span>
                  <span className="text-foreground font-semibold">
                    {Math.round((liveProgress.tested / liveProgress.total) * 100)}%
                  </span>
                </div>
                {liveProgress.message && (
                  <p className="text-[12px] text-center text-muted-foreground truncate">
                    {liveProgress.message}
                  </p>
                )}
              </div>
            ) : (
              <p className="text-[12.5px] text-muted-foreground">Connecting to bypass engine</p>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

const ResultCard = React.memo(
  ({
    result,
    isExpanded,
    onToggle,
  }: {
    result: BypassResult;
    isExpanded: boolean;
    onToggle: () => void;
  }) => {
    return (
      <div
        className={cn(
          'virtual-row win-card-interactive overflow-hidden animate-row-enter',
          result.success && 'border-success/30'
        )}
      >
        <button
          type="button"
          onClick={onToggle}
          aria-expanded={isExpanded}
          className="w-full p-3 flex flex-wrap sm:flex-nowrap items-center gap-2 text-left hover:bg-[var(--surface-subtle-hover)] transition-colors"
        >
          <span
            className={cn(
              'min-w-[44px] h-6 px-1.5 rounded flex items-center justify-center text-[11.5px] font-mono tabular-nums font-semibold shrink-0 border',
              result.statusCode === 200
                ? 'bg-success/12 text-success border-success/25'
                : result.statusCode < 400
                  ? 'bg-[var(--accent-tint)] text-[var(--accent-text)] border-[var(--accent-tint-border)]'
                  : 'bg-warning/12 text-warning border-warning/25'
            )}
          >
            {result.statusCode}
          </span>

          <span className="px-2 py-0.5 rounded text-[11.5px] bg-[var(--surface-control)] border border-[var(--border-card)] text-muted-foreground shrink-0">
            {result.category}
          </span>

          <span className="text-[12.5px] text-foreground truncate min-w-0 flex-1 font-mono">
            {result.technique}
          </span>

          <div className="flex items-center gap-1.5 shrink-0 ml-auto">
            {result.alsoVia && result.alsoVia.length > 0 && (
              <span
                className="px-1.5 py-0.5 rounded text-[11.5px] font-medium bg-[var(--accent-tint)] text-[var(--accent-text)] border border-[var(--accent-tint-border)]"
                title={`Also reachable via: ${result.alsoVia.join(', ')}`}
              >
                +{result.alsoVia.length} via
              </span>
            )}

            {result.method && result.method !== 'GET' && (
              <span className="px-1.5 py-0.5 rounded text-[11.5px] font-mono font-medium bg-[var(--surface-control)] border border-[var(--border-card)] text-muted-foreground">
                {result.method}
              </span>
            )}

            <span className="text-[11.5px] font-mono tabular-nums text-muted-foreground">
              {result.contentLength}B
            </span>
            <span className="text-[11.5px] font-mono tabular-nums text-muted-foreground hidden sm:inline">
              {result.responseTime}ms
            </span>

            {result.confidence && (
              <span
                className={cn(
                  'px-1.5 py-0.5 rounded text-[11.5px] font-semibold uppercase',
                  result.confidence === 'high'
                    ? 'bg-success/12 text-success'
                    : result.confidence === 'medium'
                      ? 'bg-warning/12 text-warning'
                      : 'bg-[var(--surface-control)] text-muted-foreground'
                )}
              >
                {result.confidence === 'high' ? 'High' : result.confidence === 'medium' ? 'Med' : 'Low'}
              </span>
            )}

            {isExpanded ? (
              <ChevronUp16Regular className="w-3.5 h-3.5 text-muted-foreground" />
            ) : (
              <ChevronDown16Regular className="w-3.5 h-3.5 text-muted-foreground" />
            )}
          </div>
        </button>

        {isExpanded && (
          <div className="px-3 pb-3 border-t border-[var(--border-divider)] pt-2.5 space-y-2">
            <div className="flex items-start gap-2 text-[12px]">
              <ShieldTask16Regular className="w-3.5 h-3.5 text-[var(--accent-text)] shrink-0 mt-0.5" />
              <span className="text-muted-foreground shrink-0">Evidence:</span>
              <span className="text-foreground wrap-safe">{result.evidence}</span>
            </div>

            <div className="flex items-center gap-2 min-w-0">
              <span className="text-[12px] text-muted-foreground shrink-0">URL:</span>
              <code className="text-[12px] text-[var(--accent-text)] font-mono truncate flex-1 min-w-0">
                {result.url}
              </code>
              <button
                type="button"
                onClick={() => {
                  navigator.clipboard.writeText(result.url);
                  toast.success('Copied to clipboard');
                }}
                aria-label="Copy URL"
                className="p-1 text-muted-foreground hover:text-foreground transition-colors shrink-0"
              >
                <Copy16Regular className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => window.open(result.url, '_blank', 'noopener,noreferrer')}
                aria-label="Open URL"
                className="p-1 text-muted-foreground hover:text-foreground transition-colors shrink-0"
              >
                <Open16Regular className="w-3.5 h-3.5" />
              </button>
            </div>

            {result.alsoVia && result.alsoVia.length > 0 && (
              <div className="flex items-start gap-2 text-[12px]">
                <span className="text-muted-foreground shrink-0">Also via:</span>
                <span className="text-foreground/85 font-mono wrap-safe">{result.alsoVia.join(' · ')}</span>
              </div>
            )}

            {result.headers && Object.keys(result.headers).length > 0 && (
              <div className="space-y-1">
                <span className="inline-flex items-center gap-1.5 text-[11.5px] text-muted-foreground">
                  <Braces16Regular className="w-3.5 h-3.5 text-[var(--accent-text)]" />
                  Headers used:
                </span>
                <div className="p-2.5 rounded win-subsurface font-mono text-[11.5px] text-foreground space-y-0.5 wrap-safe">
                  {Object.entries(result.headers).map(([k, v]) => (
                    <div key={k}>
                      <span className="text-[var(--accent-text)]">{k}:</span> {v}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    );
  }
);
ResultCard.displayName = 'ResultCard';
