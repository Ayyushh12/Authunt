import React, { useState, useCallback, useRef, useEffect, useMemo } from 'react';
import {
  Play16Filled,
  Stop16Filled,
  ChevronDown16Regular,
  ChevronUp16Regular,
  Copy16Regular,
  SpinnerIos16Regular,
  Checkmark16Regular,
  CheckmarkCircle16Filled,
  Warning16Regular,
  ArrowRight16Regular,
  ArrowDownload16Regular,
  TargetArrow16Regular,
  TargetArrow16Filled,
  LayerDiagonal16Regular,
  LayerDiagonal16Filled,
  Apps16Regular,
  Apps16Filled,
  PersonKey16Regular,
  PersonKey16Filled,
  PeopleTeam16Regular,
  PeopleTeam16Filled,
  KeyMultiple20Regular,
  KeyMultiple20Filled,
  Password16Regular,
  Password16Filled,
  Options16Regular,
  Options16Filled,
  DataBarVertical16Regular,
  DataBarVertical16Filled,
  ShieldKeyhole16Regular,
  Globe16Regular,
  DocumentBulletList16Regular,
  DocumentText16Regular,
  Lightbulb16Regular,
  Code16Regular,
  Gauge16Regular,
  Filter16Regular,
  ShieldLock16Regular,
  Key16Regular,
} from '@fluentui/react-icons';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { cn } from '@/lib/utils';
import { toast } from 'sonner';

interface IntruderResult {
  payload: string;
  payload2?: string;
  processedPayload: string;
  statusCode: number;
  contentLength: number;
  responseTime: number;
  redirectUrl?: string;
  match: boolean;
  confidence: number;
  confidenceLevel: 'HIGH' | 'MEDIUM' | 'LOW' | 'NONE';
  findingType?:
    | 'login-success'
    | 'mfa-required'
    | 'password-change-required'
    | 'account-locked'
    | 'username-enumeration'
    | 'none';
  authState?: 'authenticated' | 'mfa' | 'password-change' | 'locked' | 'invalid' | 'unknown';
  matchReason: string;
  matchSignals: string[];
  responseSnippet: string;
  responseTitle?: string;
  isRateLimited: boolean;
  isWafBlocked: boolean;
  wafName?: string;
  grepExtracts?: Record<string, string>;
  requestUrl?: string;
  requestMethod?: string;
  curlCommand?: string;
  retryAfter?: number;
  username?: string;
  password?: string;
  confirmed?: boolean;
  confirmation?: string;
  timingAnomaly?: boolean;
}

interface IntruderStats {
  totalTested: number;
  totalPlanned?: number;
  truncated?: boolean;
  matchCount: number;
  highConfidenceCount: number;
  mediumConfidenceCount: number;
  lowConfidenceCount?: number;
  rateLimitedCount: number;
  wafBlockedCount: number;
  findingCounts?: Record<string, number>;
  baseline: {
    status: number;
    contentLength: number;
    contentLengthStdDev: number;
    bodyHash: string;
    title: string;
  };
  formDetected: boolean;
  formInfo?: {
    action: string;
    method: string;
    usernameField: string;
    passwordField: string;
    hasCsrf: boolean;
    isJsonEndpoint?: boolean;
  };
  wordlistSize: number;
  attackMode: string;
  avgResponseTime: number;
  adaptiveThrottleActivated: boolean;
  elapsedMs?: number;
  timedOut?: boolean;
  confirmedMatchCount?: number;
  lockoutDetected?: boolean;
  timingEnumerationSuspected?: boolean;
}

type AttackMode = 'sniper' | 'pitchfork' | 'cluster-bomb' | 'credential-stuffing' | 'spray';
type PayloadRule =
  | 'none'
  | 'url-encode'
  | 'double-url-encode'
  | 'base64'
  | 'md5'
  | 'sha1'
  | 'sha256'
  | 'uppercase'
  | 'lowercase'
  | 'reverse'
  | 'html-encode'
  | 'unicode-escape'
  | 'case-substitution';

function ConfidenceBadge({ level, score }: { level: string; score: number }) {
  const config =
    {
      HIGH: 'bg-success/12 text-success border-success/25',
      MEDIUM: 'bg-warning/12 text-warning border-warning/25',
      LOW: 'bg-[var(--surface-control)] text-muted-foreground border-[var(--border-card)]',
      NONE: 'bg-[var(--surface-control)] text-muted-foreground/70 border-[var(--border-card)]',
    }[level] || 'bg-[var(--surface-control)] text-muted-foreground border-[var(--border-card)]';

  return (
    <div
      className={cn(
        'px-1.5 py-0.5 rounded text-[11.5px] font-mono tabular-nums font-medium border flex items-center gap-1 shrink-0',
        config
      )}
    >
      {level === 'HIGH' && <CheckmarkCircle16Filled className="w-3 h-3" />}
      {level === 'MEDIUM' && <Warning16Regular className="w-3 h-3" />}
      {score}%
    </div>
  );
}

const ATTACK_MODES: {
  id: AttackMode;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  activeIcon: React.ComponentType<{ className?: string }>;
  desc: string;
}[] = [
  {
    id: 'sniper',
    label: 'Sniper',
    icon: TargetArrow16Regular,
    activeIcon: TargetArrow16Filled,
    desc: 'Single list against one field',
  },
  {
    id: 'pitchfork',
    label: 'Pitchfork',
    icon: LayerDiagonal16Regular,
    activeIcon: LayerDiagonal16Filled,
    desc: 'Parallel lists (username + password)',
  },
  {
    id: 'cluster-bomb',
    label: 'Cluster Bomb',
    icon: Apps16Regular,
    activeIcon: Apps16Filled,
    desc: 'All permutations (user × pass)',
  },
  {
    id: 'credential-stuffing',
    label: 'Credential Stuffing',
    icon: PersonKey16Regular,
    activeIcon: PersonKey16Filled,
    desc: 'Combo list (user:pass)',
  },
  {
    id: 'spray',
    label: 'Password Spray',
    icon: PeopleTeam16Regular,
    activeIcon: PeopleTeam16Filled,
    desc: 'One password across many users',
  },
];

const PAYLOAD_RULES: { id: PayloadRule; label: string }[] = [
  { id: 'none', label: 'None' },
  { id: 'url-encode', label: 'URL encode' },
  { id: 'double-url-encode', label: 'Double URL encode' },
  { id: 'base64', label: 'Base64' },
  { id: 'md5', label: 'MD5 hash' },
  { id: 'sha1', label: 'SHA-1 hash' },
  { id: 'sha256', label: 'SHA-256 hash' },
  { id: 'uppercase', label: 'UPPERCASE' },
  { id: 'lowercase', label: 'lowercase' },
  { id: 'reverse', label: 'Reverse' },
  { id: 'html-encode', label: 'HTML encode' },
  { id: 'unicode-escape', label: 'Unicode escape' },
  { id: 'case-substitution', label: 'Leet (a→@, s→$)' },
];

function formatDuration(s: number): string {
  const mins = Math.floor(s / 60);
  const secs = s % 60;
  return `${mins.toString().padStart(2, '0')}:${secs.toString().padStart(2, '0')}`;
}

export function IntruderPanel() {
  const [targetUrl, setTargetUrl] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [attackMode, setAttackMode] = useState<AttackMode>('sniper');
  const [httpMethod, setHttpMethod] = useState('POST');
  const [contentType, setContentType] = useState('auto');
  const [customHeaders, setCustomHeaders] = useState('');

  const [payloadMode, setPayloadMode] = useState<'passwords' | 'usernames'>('passwords');
  const [customPayloads, setCustomPayloads] = useState('');
  const [customPayloads2, setCustomPayloads2] = useState('');
  const [comboList, setComboList] = useState('');
  const [aiPrompt, setAiPrompt] = useState('');
  const [payloadRules, setPayloadRules] = useState<PayloadRule[]>(['none']);
  const [payloadPrefix, setPayloadPrefix] = useState('');
  const [payloadSuffix, setPayloadSuffix] = useState('');

  const [delayMs, setDelayMs] = useState(200);
  const [concurrency, setConcurrency] = useState(3);
  const [adaptiveThrottle, setAdaptiveThrottle] = useState(true);
  const [refreshCsrf, setRefreshCsrf] = useState(false);
  const [successIndicators, setSuccessIndicators] = useState(
    'dashboard,welcome,logout,my account,profile,signed in,logged in'
  );
  const [failureIndicators, setFailureIndicators] = useState(
    'invalid,incorrect,wrong,failed,denied,try again,bad credentials,unauthorized'
  );
  const [matchRegex, setMatchRegex] = useState('');
  const [negativeMatchRegex, setNegativeMatchRegex] = useState('');
  const [responseTimeThreshold, setResponseTimeThreshold] = useState(0);

  const [isRunning, setIsRunning] = useState(false);
  const [results, setResults] = useState<IntruderResult[]>([]);
  const [stats, setStats] = useState<IntruderStats | null>(null);
  const [expandedIndex, setExpandedIndex] = useState<number | null>(null);
  const [intruderTab, setIntruderTab] = useState<'target' | 'payloads' | 'settings' | 'results'>(
    'target'
  );
  const [elapsedTime, setElapsedTime] = useState(0);
  const [sortBy, setSortBy] = useState<'default' | 'confidence' | 'status' | 'length' | 'time'>(
    'default'
  );
  const [resultFilter, setResultFilter] = useState<'all' | 'matches' | 'waf' | 'failed'>('all');
  const timerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const sseEventRef = useRef('');
  const resultsCountRef = useRef(0);
  const [liveProgress, setLiveProgress] = useState<{
    tested: number;
    total: number;
    message: string;
    matchCount: number;
    phase?: string;
  } | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current) clearInterval(timerRef.current);
      if (abortRef.current) abortRef.current.abort();
    };
  }, []);

  const needsSecondList = attackMode === 'pitchfork' || attackMode === 'cluster-bomb' || attackMode === 'spray';
  const isComboMode = attackMode === 'credential-stuffing';

  const runIntruder = useCallback(async () => {
    if (!targetUrl.trim()) {
      toast.error('Enter a target login URL');
      return;
    }

    if (abortRef.current) abortRef.current.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setIsRunning(true);
    setResults([]);
    setStats(null);
    setElapsedTime(0);
    setExpandedIndex(null);
    setIntruderTab('results');
    setLiveProgress(null);
    resultsCountRef.current = 0;
    sseEventRef.current = '';

    const startTime = Date.now();
    timerRef.current = setInterval(() => {
      setElapsedTime(Math.floor((Date.now() - startTime) / 1000));
    }, 500);

    try {
      const payloads = customPayloads.trim()
        ? customPayloads
            .split('\n')
            .map((l) => l.trim())
            .filter(Boolean)
        : undefined;

      const payloads2 = customPayloads2.trim()
        ? customPayloads2
            .split('\n')
            .map((l) => l.trim())
            .filter(Boolean)
        : undefined;

      const comboItems = comboList.trim()
        ? comboList
            .split('\n')
            .map((l) => l.trim())
            .filter(Boolean)
        : undefined;

      const parsedHeaders: Record<string, string> = {};
      if (customHeaders.trim()) {
        customHeaders.split('\n').forEach((line) => {
          const colonIdx = line.indexOf(':');
          if (colonIdx > 0) {
            parsedHeaders[line.substring(0, colonIdx).trim()] = line
              .substring(colonIdx + 1)
              .trim();
          }
        });
      }

      const response = await fetch('/api/login-intruder', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          targetUrl: targetUrl.trim(),
          username: username.trim() || undefined,
          password: password.trim() || undefined,
          payloadMode,
          payloads,
          payloads2,
          comboList: comboItems,
          attackMode,
          autoDetect: true,
          aiPrompt: aiPrompt.trim() || undefined,
          method: httpMethod,
          contentType,
          customHeaders: Object.keys(parsedHeaders).length > 0 ? parsedHeaders : undefined,
          payloadRules,
          payloadPrefix: payloadPrefix || undefined,
          payloadSuffix: payloadSuffix || undefined,
          delayMs,
          concurrency,
          adaptiveThrottle,
          refreshCsrf,
          successIndicators: successIndicators
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
          failureIndicators: failureIndicators
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
          matchRegex: matchRegex || undefined,
          negativeMatchRegex: negativeMatchRegex || undefined,
          responseTimeThreshold: responseTimeThreshold || undefined,
        }),
        signal: controller.signal,
      });

      if (!response.ok) {
        const errBody = await response.text();
        let errMsg = `Server error (HTTP ${response.status})`;
        try {
          const errJson = JSON.parse(errBody);
          errMsg = errJson.error || errMsg;
        } catch {
          // ignore
        }
        throw new Error(errMsg);
      }

      const responseContentType = response.headers.get('content-type') || '';
      let finalStats: IntruderStats | null = null;
      let streamedResults = 0;

      const processSSELines = (lines: string[]) => {
        for (const line of lines) {
          if (line.startsWith('event: ')) {
            sseEventRef.current = line.slice(7).trim();
          } else if (line.startsWith('data: ')) {
            const currentEvent = sseEventRef.current;
            try {
              const data = JSON.parse(line.slice(6));
              if (currentEvent === 'progress') {
                setLiveProgress({
                  tested: data.tested || 0,
                  total: data.total || 0,
                  message: data.message || '',
                  matchCount: data.matchCount || 0,
                  phase: data.phase,
                });
              } else if (currentEvent === 'result') {
                streamedResults += 1;
                resultsCountRef.current = streamedResults;
                setResults((prev) => [...prev, data]);
              } else if (currentEvent === 'complete') {
                finalStats = data.stats || null;
                setStats(data.stats || null);
                if (Array.isArray(data.results) && data.results.length > 0) {
                  setResults(data.results);
                  resultsCountRef.current = data.results.length;
                }
              } else if (currentEvent === 'error') {
                toast.error(data.error || 'Intruder attack failed');
              }
            } catch {
              // ignore malformed event
            }
            sseEventRef.current = '';
          }
        }
      };

      if (responseContentType.includes('text/event-stream')) {
        const reader = response.body?.getReader();
        if (!reader) throw new Error('No readable response stream');

        const decoder = new TextDecoder();
        let buffer = '';

        while (true) {
          const { done, value } = await reader.read();
          if (value) buffer += decoder.decode(value, { stream: !done });

          const lines = buffer.split('\n');
          buffer = lines.pop() || '';
          if (lines.length > 0) processSSELines(lines);

          if (done) {
            if (buffer.trim()) processSSELines(buffer.split('\n'));
            break;
          }
        }
      } else {
        const data = await response.json();
        if (data.error) throw new Error(data.error);
        finalStats = data.stats || null;
        setResults(data.results || []);
        setStats(data.stats || null);
        resultsCountRef.current = data.results?.length || 0;
      }

      const s = finalStats;
      if (s?.findingCounts?.['login-success']) {
        toast.success(
          `Valid credential found — ${s.findingCounts['login-success']} successful login(s)`
        );
      } else if (s?.findingCounts?.['mfa-required']) {
        toast.success('Credential accepted — MFA challenge detected');
      } else if (s?.findingCounts?.['password-change-required']) {
        toast.warning('Credential accepted — password change required');
      } else if (s?.highConfidenceCount > 0) {
        toast.success(`${s.highConfidenceCount} high-confidence match(es) found`);
      } else if (s?.mediumConfidenceCount > 0) {
        toast.warning(`${s.mediumConfidenceCount} medium-confidence match(es) require manual review`);
      } else {
        toast.info(`${resultsCountRef.current} payloads tested — no significant matches`);
      }
      if (s?.findingCounts?.['account-locked']) {
        toast.warning('Account lockout detected — execution halted to prevent further lockouts');
      }
      if (s?.timingEnumerationSuspected) {
        toast.warning('Timing side channel suggests username enumeration — verify manually');
      }
      if (s?.truncated) {
        toast.info(`Payload list capped at ${s.totalPlanned} requests`);
      }
      if (s?.rateLimitedCount > 0 || s?.wafBlockedCount > 0) {
        toast.warning(
          `${s.rateLimitedCount + s.wafBlockedCount} requests blocked by WAF or rate limiting`
        );
      }
    } catch (err: unknown) {
      if (err instanceof Error && err.name === 'AbortError') {
        toast.info('Intruder run stopped');
        return;
      }
      const errMsg = err instanceof Error ? err.message : 'Intruder run failed';
      toast.error(errMsg);
    } finally {
      setIsRunning(false);
      setLiveProgress(null);
      if (timerRef.current) {
        clearInterval(timerRef.current);
        timerRef.current = null;
      }
    }
  }, [
    targetUrl,
    username,
    password,
    payloadMode,
    customPayloads,
    customPayloads2,
    comboList,
    attackMode,
    httpMethod,
    contentType,
    customHeaders,
    aiPrompt,
    payloadRules,
    payloadPrefix,
    payloadSuffix,
    delayMs,
    concurrency,
    adaptiveThrottle,
    refreshCsrf,
    successIndicators,
    failureIndicators,
    matchRegex,
    negativeMatchRegex,
    responseTimeThreshold,
  ]);

  const filterCounts = useMemo(() => {
    let matches = 0;
    let waf = 0;
    let failed = 0;
    for (const r of results) {
      if (r.match) matches++;
      else if (r.isRateLimited || r.isWafBlocked) waf++;
      else failed++;
    }
    return { all: results.length, matches, waf, failed };
  }, [results]);

  const sortedResults = useMemo(() => {
    const filtered = results.filter((r) => {
      switch (resultFilter) {
        case 'matches':
          return r.match;
        case 'waf':
          return r.isRateLimited || r.isWafBlocked;
        case 'failed':
          return !r.match && !r.isRateLimited && !r.isWafBlocked;
        default:
          return true;
      }
    });
    if (sortBy === 'default') return filtered;
    return [...filtered].sort((a, b) => {
      switch (sortBy) {
        case 'confidence':
          return b.confidence - a.confidence;
        case 'status':
          return a.statusCode - b.statusCode;
        case 'length':
          return b.contentLength - a.contentLength;
        case 'time':
          return b.responseTime - a.responseTime;
        default:
          return 0;
      }
    });
  }, [results, resultFilter, sortBy]);

  const exportResults = () => {
    const csv = [
      [
        'Payload',
        'Payload2',
        'Status',
        'Length',
        'Time(ms)',
        'Confidence',
        'Level',
        'Finding',
        'Confirmed',
        'Redirect',
        'Signals',
        'WAF',
        'Rate-Limited',
      ].join(','),
      ...results.map((r) =>
        [
          `"${r.payload}"`,
          `"${r.payload2 || ''}"`,
          r.statusCode,
          r.contentLength,
          r.responseTime,
          r.confidence,
          r.confidenceLevel,
          r.findingType || 'none',
          r.confirmed === true ? 'Yes' : r.confirmed === false ? 'No' : 'Not replayed',
          `"${r.redirectUrl || ''}"`,
          `"${(r.matchSignals || []).join('; ')}"`,
          r.isWafBlocked ? 'Yes' : 'No',
          r.isRateLimited ? 'Yes' : 'No',
        ].join(',')
      ),
    ].join('\n');
    const blob = new Blob([csv], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `intruder-results-${Date.now()}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    toast.success('Results exported as CSV');
  };

  const activeModeLabel = ATTACK_MODES.find((m) => m.id === attackMode)?.label || 'Sniper';

  return (
    <div className="h-full flex flex-col gap-3 overflow-hidden">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between shrink-0 gap-3">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-lg win-subsurface flex items-center justify-center shrink-0 text-[var(--accent-text)]">
            <KeyMultiple20Filled className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-[16px] font-semibold text-foreground tracking-tight">Login Intruder</h2>
            <p className="text-[12px] text-muted-foreground">
              Multi-baseline statistical match engine · {activeModeLabel} mode
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          {intruderTab === 'results' && results.length > 0 && (
            <Button
              type="button"
              onClick={exportResults}
              variant="outline"
              size="sm"
              className="win-press h-9 px-3 text-[12px] gap-1.5 win-control"
            >
              <ArrowDownload16Regular className="w-3.5 h-3.5" />
              Export CSV
            </Button>
          )}

          {isRunning && (
            <div className="inline-flex items-center gap-2 px-3 h-9 rounded-md bg-[var(--accent-tint)] border border-[var(--accent-tint-border)]">
              <SpinnerIos16Regular className="w-3.5 h-3.5 text-[var(--accent-text)] animate-spin" />
              <span className="text-[12px] font-mono tabular-nums text-[var(--accent-text)]">
                {formatDuration(elapsedTime)}
              </span>
            </div>
          )}

          {isRunning ? (
            <Button
              type="button"
              onClick={() => {
                if (abortRef.current) {
                  abortRef.current.abort();
                  abortRef.current = null;
                }
              }}
              variant="destructive"
              className="win-press h-9 px-4 text-[13px] font-medium"
            >
              <Stop16Filled className="w-3.5 h-3.5 mr-1.5" />
              Stop attack
            </Button>
          ) : (
            <Button
              type="button"
              onClick={runIntruder}
              disabled={!targetUrl.trim()}
              className="win-press h-9 px-4 text-[13px] font-medium"
            >
              <Play16Filled className="w-3.5 h-3.5 mr-1.5" />
              Start intruder
            </Button>
          )}
        </div>
      </div>

      {/* Native Tab Strip */}
      <div className="flex items-center gap-1 border-b border-[var(--border-divider)] shrink-0 overflow-x-auto">
        {[
          {
            id: 'target',
            label: 'Target',
            renderIcon: (isActive: boolean) =>
              isActive ? (
                <TargetArrow16Filled className="w-4 h-4" />
              ) : (
                <TargetArrow16Regular className="w-4 h-4" />
              ),
          },
          {
            id: 'payloads',
            label: 'Payloads',
            renderIcon: (isActive: boolean) =>
              isActive ? <Password16Filled className="w-4 h-4" /> : <Password16Regular className="w-4 h-4" />,
          },
          {
            id: 'settings',
            label: 'Settings',
            renderIcon: (isActive: boolean) =>
              isActive ? <Options16Filled className="w-4 h-4" /> : <Options16Regular className="w-4 h-4" />,
          },
          {
            id: 'results',
            label: 'Results',
            renderIcon: (isActive: boolean) =>
              isActive ? (
                <DataBarVertical16Filled className="w-4 h-4" />
              ) : (
                <DataBarVertical16Regular className="w-4 h-4" />
              ),
          },
        ].map((tab) => {
          const active = intruderTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() =>
                setIntruderTab(tab.id as 'target' | 'payloads' | 'settings' | 'results')
              }
              className={cn(
                'relative flex items-center gap-2 px-3.5 py-2.5 text-[13px] font-medium transition-colors whitespace-nowrap',
                active ? 'text-foreground' : 'text-muted-foreground hover:text-foreground'
              )}
            >
              <span className={active ? 'text-[var(--accent-text)]' : ''}>
                {tab.renderIcon(active)}
              </span>
              {tab.label}
              {tab.id === 'results' && results.length > 0 && (
                <span className="px-1.5 py-0.5 rounded bg-[var(--surface-control)] border border-[var(--border-card)] text-[11.5px] font-mono tabular-nums text-muted-foreground">
                  {results.length}
                </span>
              )}
              {active && (
                <span
                  aria-hidden="true"
                  className="absolute inset-x-2 bottom-0 h-[2px] rounded-full bg-[var(--accent-indicator)]"
                />
              )}
            </button>
          );
        })}
      </div>

      {/* Tab Content */}
      <div className="flex-1 overflow-hidden flex flex-col min-h-0">
        {intruderTab === 'target' && (
          <div className="space-y-4 overflow-y-auto custom-scrollbar pr-1 h-full pb-4">
            <section className="win-card p-5 space-y-4">
              <h3 className="text-[14px] font-semibold text-foreground flex items-center gap-2 pb-2.5 border-b border-[var(--border-divider)]">
                <TargetArrow16Regular className="w-4 h-4 text-[var(--accent-text)]" />
                Target configuration
              </h3>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label
                    htmlFor="intruder-url"
                    className="block text-[12px] font-medium text-muted-foreground mb-1.5"
                  >
                    Target login URL
                  </label>
                  <Input
                    id="intruder-url"
                    value={targetUrl}
                    onChange={(e) => setTargetUrl(e.target.value)}
                    placeholder="https://target.com/login"
                    disabled={isRunning}
                    className="h-9 font-mono text-[13px] bg-[var(--surface-control)] border-[var(--border-control)]"
                  />
                  <p className="text-[11.5px] text-muted-foreground mt-1.5">
                    Auto-detects form fields, CSRF tokens, and JSON endpoints.
                  </p>
                </div>
                <div>
                  <label
                    htmlFor="intruder-username"
                    className="block text-[12px] font-medium text-muted-foreground mb-1.5"
                  >
                    Known username
                  </label>
                  <Input
                    id="intruder-username"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="admin"
                    disabled={isRunning}
                    className="h-9 font-mono text-[13px] bg-[var(--surface-control)] border-[var(--border-control)]"
                  />
                </div>
              </div>
            </section>

            <section className="win-card p-5 space-y-3">
              <h3 className="text-[14px] font-semibold text-foreground flex items-center gap-2 pb-2.5 border-b border-[var(--border-divider)]">
                <ShieldKeyhole16Regular className="w-4 h-4 text-[var(--accent-text)]" />
                Attack mode
              </h3>
              <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-2.5">
                {ATTACK_MODES.map((mode) => {
                  const Icon = mode.icon;
                  const ActiveIcon = mode.activeIcon;
                  const active = attackMode === mode.id;
                  return (
                    <button
                      key={mode.id}
                      type="button"
                      onClick={() => setAttackMode(mode.id)}
                      disabled={isRunning}
                      aria-pressed={active}
                      className={cn(
                        'win-press p-3 rounded-lg border text-left transition-colors',
                        active
                          ? 'bg-[var(--accent-tint)] border-[var(--accent-tint-border)]'
                          : 'bg-[var(--surface-control)] border-[var(--border-card)] hover:bg-[var(--surface-control-hover)]'
                      )}
                    >
                      <div className="flex items-center gap-2 mb-1">
                        {active ? (
                          <ActiveIcon className="w-4 h-4 text-[var(--accent-text)]" />
                        ) : (
                          <Icon className="w-4 h-4 text-muted-foreground" />
                        )}
                        <span className="text-[13px] font-medium text-foreground">{mode.label}</span>
                      </div>
                      <p className="text-[11.5px] text-muted-foreground leading-snug">{mode.desc}</p>
                    </button>
                  );
                })}
              </div>
            </section>

            <section className="win-card p-5 space-y-4">
              <h3 className="text-[14px] font-semibold text-foreground flex items-center gap-2 pb-2.5 border-b border-[var(--border-divider)]">
                <Globe16Regular className="w-4 h-4 text-[var(--accent-text)]" />
                Request configuration
              </h3>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div>
                  <span className="block text-[12px] font-medium text-muted-foreground mb-1.5">
                    HTTP method
                  </span>
                  <div className="grid grid-cols-3 gap-1 p-0.5 win-subsurface">
                    {['POST', 'GET', 'PUT'].map((m) => (
                      <button
                        key={m}
                        type="button"
                        onClick={() => setHttpMethod(m)}
                        disabled={isRunning}
                        className={cn(
                          'win-press h-7 rounded text-[12px] font-medium transition-colors',
                          httpMethod === m
                            ? 'bg-[var(--surface-card)] text-foreground shadow-sm border border-[var(--border-card)]'
                            : 'text-muted-foreground hover:text-foreground border border-transparent'
                        )}
                      >
                        {m}
                      </button>
                    ))}
                  </div>
                </div>

                <div>
                  <span className="block text-[12px] font-medium text-muted-foreground mb-1.5">
                    Content type
                  </span>
                  <div className="grid grid-cols-3 gap-1 p-0.5 win-subsurface">
                    {[
                      { id: 'auto', label: 'Auto' },
                      { id: 'form', label: 'Form' },
                      { id: 'json', label: 'JSON' },
                    ].map((ct) => (
                      <button
                        key={ct.id}
                        type="button"
                        onClick={() => setContentType(ct.id)}
                        disabled={isRunning}
                        className={cn(
                          'win-press h-7 rounded text-[12px] font-medium transition-colors',
                          contentType === ct.id
                            ? 'bg-[var(--surface-card)] text-foreground shadow-sm border border-[var(--border-card)]'
                            : 'text-muted-foreground hover:text-foreground border border-transparent'
                        )}
                      >
                        {ct.label}
                      </button>
                    ))}
                  </div>
                </div>

                <div>
                  <label
                    htmlFor="intruder-static-password"
                    className="block text-[12px] font-medium text-muted-foreground mb-1.5"
                  >
                    Static password
                  </label>
                  <Input
                    id="intruder-static-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="password"
                    disabled={isRunning}
                    className="h-8 font-mono text-[12px] bg-[var(--surface-control)] border-[var(--border-control)]"
                  />
                </div>
              </div>

              <div>
                <label
                  htmlFor="intruder-headers"
                  className="block text-[12px] font-medium text-muted-foreground mb-1.5"
                >
                  Custom headers (one Header: Value per line)
                </label>
                <textarea
                  id="intruder-headers"
                  value={customHeaders}
                  onChange={(e) => setCustomHeaders(e.target.value)}
                  disabled={isRunning}
                  placeholder={'X-Custom-Header: value\nAuthorization: Bearer token123'}
                  className="w-full h-20 bg-[var(--surface-control)] border border-[var(--border-control)] rounded-md p-2.5 text-[12px] font-mono text-foreground placeholder:text-muted-foreground/50 resize-none focus:outline-none focus:border-[var(--accent-indicator)] custom-scrollbar"
                />
              </div>
            </section>

            {stats?.formInfo && (
              <section className="win-card p-5 space-y-3 border-[var(--accent-tint-border)]">
                <h3 className="text-[14px] font-semibold flex items-center gap-2 text-[var(--accent-text)] pb-2 border-b border-[var(--border-divider)]">
                  <DocumentBulletList16Regular className="w-4 h-4" />
                  Auto-detected form
                </h3>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  {[
                    { label: 'Action URL', value: stats.formInfo.action },
                    { label: 'Method', value: stats.formInfo.method.toUpperCase() },
                    { label: 'Username field', value: stats.formInfo.usernameField },
                    { label: 'Password field', value: stats.formInfo.passwordField },
                  ].map((item) => (
                    <div key={item.label} className="win-subsurface p-2.5">
                      <span className="block text-[11.5px] text-muted-foreground mb-0.5">
                        {item.label}
                      </span>
                      <p className="text-[12px] font-mono text-foreground break-all">{item.value}</p>
                    </div>
                  ))}
                  <div className="sm:col-span-2 win-subsurface p-2.5 flex items-center justify-between">
                    <div>
                      <span className="block text-[11.5px] text-muted-foreground">CSRF tokens</span>
                      <p className="text-[12px] font-mono text-foreground">Dynamic extraction</p>
                    </div>
                    <span
                      className={cn(
                        'px-2 py-0.5 rounded text-[11.5px] font-medium border',
                        stats.formInfo.hasCsrf
                          ? 'bg-success/12 text-success border-success/25'
                          : 'bg-[var(--surface-card)] text-muted-foreground border-[var(--border-card)]'
                      )}
                    >
                      {stats.formInfo.hasCsrf ? 'Active' : 'Not found'}
                    </span>
                  </div>
                </div>
              </section>
            )}
          </div>
        )}

        {intruderTab === 'payloads' && (
          <div className="space-y-4 overflow-y-auto custom-scrollbar h-full pr-1 pb-4">
            <section className="win-card p-5 space-y-4">
              <h3 className="text-[14px] font-semibold text-foreground flex items-center gap-2 pb-2.5 border-b border-[var(--border-divider)]">
                <Password16Regular className="w-4 h-4 text-[var(--accent-text)]" />
                Payload configuration
              </h3>

              {attackMode === 'sniper' && (
                <div>
                  <span className="block text-[12px] font-medium text-muted-foreground mb-1.5">
                    Payload target field
                  </span>
                  <div className="inline-flex gap-1 p-0.5 win-subsurface">
                    <button
                      type="button"
                      onClick={() => setPayloadMode('passwords')}
                      disabled={isRunning}
                      className={cn(
                        'win-press px-4 h-8 rounded text-[12px] font-medium transition-colors',
                        payloadMode === 'passwords'
                          ? 'bg-[var(--surface-card)] text-foreground shadow-sm border border-[var(--border-card)]'
                          : 'text-muted-foreground hover:text-foreground border border-transparent'
                      )}
                    >
                      Passwords
                    </button>
                    <button
                      type="button"
                      onClick={() => setPayloadMode('usernames')}
                      disabled={isRunning}
                      className={cn(
                        'win-press px-4 h-8 rounded text-[12px] font-medium transition-colors',
                        payloadMode === 'usernames'
                          ? 'bg-[var(--surface-card)] text-foreground shadow-sm border border-[var(--border-card)]'
                          : 'text-muted-foreground hover:text-foreground border border-transparent'
                      )}
                    >
                      Usernames
                    </button>
                  </div>
                </div>
              )}

              {isComboMode && (
                <div>
                  <div className="flex items-center justify-between mb-1.5">
                    <label
                      htmlFor="intruder-combo-list"
                      className="text-[12px] font-medium text-muted-foreground flex items-center gap-1.5"
                    >
                      <PersonKey16Regular className="w-3.5 h-3.5" />
                      Combo list (user:pass)
                    </label>
                    <span className="text-[11.5px] font-mono tabular-nums px-2 py-0.5 rounded win-subsurface text-muted-foreground">
                      {comboList.trim()
                        ? `${comboList.split('\n').filter(Boolean).length} combos`
                        : 'Empty'}
                    </span>
                  </div>
                  <textarea
                    id="intruder-combo-list"
                    value={comboList}
                    onChange={(e) => setComboList(e.target.value)}
                    disabled={isRunning}
                    placeholder={'admin:password123\nuser:admin123\nroot:toor\ntest:test123'}
                    className="w-full h-36 bg-[var(--surface-control)] border border-[var(--border-control)] rounded-md p-3 text-[12px] font-mono text-foreground placeholder:text-muted-foreground/50 resize-none focus:outline-none focus:border-[var(--accent-indicator)] custom-scrollbar"
                  />
                  <p className="text-[11.5px] text-muted-foreground mt-1.5">
                    One credential pair per line in <code className="text-foreground">username:password</code> format.
                  </p>
                </div>
              )}

              {!isComboMode && (
                <div>
                  <div className="flex items-center justify-between mb-1.5">
                    <label
                      htmlFor="intruder-payload-1"
                      className="text-[12px] font-medium text-muted-foreground"
                    >
                      {needsSecondList ? 'Payload list 1 (Usernames)' : 'Payload list'}
                    </label>
                    <span className="text-[11.5px] font-mono tabular-nums px-2 py-0.5 rounded win-subsurface text-muted-foreground">
                      {customPayloads.trim()
                        ? `${customPayloads.split('\n').filter(Boolean).length} payloads`
                        : 'Auto-generated if empty'}
                    </span>
                  </div>
                  <textarea
                    id="intruder-payload-1"
                    value={customPayloads}
                    onChange={(e) => setCustomPayloads(e.target.value)}
                    disabled={isRunning}
                    placeholder={
                      'Enter payloads here, one per line.\n\nIf left empty, AuthHunt generates a contextual wordlist.'
                    }
                    className="w-full h-28 bg-[var(--surface-control)] border border-[var(--border-control)] rounded-md p-3 text-[12px] font-mono text-foreground placeholder:text-muted-foreground/50 resize-none focus:outline-none focus:border-[var(--accent-indicator)] custom-scrollbar"
                  />
                </div>
              )}

              {needsSecondList && (
                <div>
                  <div className="flex items-center justify-between mb-1.5">
                    <label
                      htmlFor="intruder-payload-2"
                      className="text-[12px] font-medium text-muted-foreground"
                    >
                      Payload list 2 (Passwords)
                    </label>
                    <span className="text-[11.5px] font-mono tabular-nums px-2 py-0.5 rounded win-subsurface text-muted-foreground">
                      {customPayloads2.trim()
                        ? `${customPayloads2.split('\n').filter(Boolean).length} payloads`
                        : 'Auto-generated if empty'}
                    </span>
                  </div>
                  <textarea
                    id="intruder-payload-2"
                    value={customPayloads2}
                    onChange={(e) => setCustomPayloads2(e.target.value)}
                    disabled={isRunning}
                    placeholder={'password123\nadmin123\nletmein'}
                    className="w-full h-28 bg-[var(--surface-control)] border border-[var(--border-control)] rounded-md p-3 text-[12px] font-mono text-foreground placeholder:text-muted-foreground/50 resize-none focus:outline-none focus:border-[var(--accent-indicator)] custom-scrollbar"
                  />
                  {attackMode === 'spray' && (
                    <p className="text-[11.5px] text-muted-foreground mt-1.5">
                      Spray uses the first 8 passwords and tries each one across every username before
                      moving on, so one account is not burned through. A lockout stops the run.
                    </p>
                  )}
                </div>
              )}

              <div>
                <label
                  htmlFor="intruder-ai-prompt"
                  className="block text-[12px] font-medium text-muted-foreground mb-1.5"
                >
                  Contextual guidance (optional)
                </label>
                <textarea
                  id="intruder-ai-prompt"
                  value={aiPrompt}
                  onChange={(e) => setAiPrompt(e.target.value)}
                  disabled={isRunning}
                  placeholder="Example: Hospital portal — employee IDs like R45678, passwords matching badge numbers"
                  className="w-full h-20 bg-[var(--surface-control)] border border-[var(--border-control)] rounded-md p-3 text-[12px] font-mono text-foreground placeholder:text-muted-foreground/50 resize-none focus:outline-none focus:border-[var(--accent-indicator)] custom-scrollbar"
                />
                <p className="text-[11.5px] text-muted-foreground mt-1.5 flex items-center gap-1.5">
                  <Lightbulb16Regular className="w-3.5 h-3.5 text-[var(--accent-text)] shrink-0" />
                  Generates targeted payloads tailored to the supplied context.
                </p>
              </div>
            </section>

            <section className="win-card p-5 space-y-4">
              <h3 className="text-[14px] font-semibold text-foreground flex items-center gap-2 pb-2.5 border-b border-[var(--border-divider)]">
                <Code16Regular className="w-4 h-4 text-[var(--accent-text)]" />
                Payload processing rules
              </h3>
              <div className="flex flex-wrap gap-1.5">
                {PAYLOAD_RULES.map((rule) => {
                  const active = payloadRules.includes(rule.id);
                  return (
                    <button
                      key={rule.id}
                      type="button"
                      disabled={isRunning}
                      aria-pressed={active}
                      onClick={() => {
                        if (rule.id === 'none') {
                          setPayloadRules(['none']);
                        } else {
                          const updated = payloadRules.filter((r) => r !== 'none');
                          if (updated.includes(rule.id)) {
                            const filtered = updated.filter((r) => r !== rule.id);
                            setPayloadRules(filtered.length === 0 ? ['none'] : filtered);
                          } else {
                            setPayloadRules([...updated, rule.id]);
                          }
                        }
                      }}
                      className={cn(
                        'win-press px-2.5 py-1 rounded-md text-[11.5px] font-medium border transition-colors',
                        active
                          ? 'bg-[var(--accent-tint)] text-[var(--accent-text)] border-[var(--accent-tint-border)]'
                          : 'bg-[var(--surface-control)] text-muted-foreground border-[var(--border-card)] hover:text-foreground'
                      )}
                    >
                      {rule.label}
                    </button>
                  );
                })}
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label
                    htmlFor="intruder-prefix"
                    className="block text-[12px] font-medium text-muted-foreground mb-1"
                  >
                    Prefix
                  </label>
                  <Input
                    id="intruder-prefix"
                    value={payloadPrefix}
                    onChange={(e) => setPayloadPrefix(e.target.value)}
                    disabled={isRunning}
                    placeholder="admin_"
                    className="h-8 font-mono text-[12px] bg-[var(--surface-control)] border-[var(--border-control)]"
                  />
                </div>
                <div>
                  <label
                    htmlFor="intruder-suffix"
                    className="block text-[12px] font-medium text-muted-foreground mb-1"
                  >
                    Suffix
                  </label>
                  <Input
                    id="intruder-suffix"
                    value={payloadSuffix}
                    onChange={(e) => setPayloadSuffix(e.target.value)}
                    disabled={isRunning}
                    placeholder="!2026"
                    className="h-8 font-mono text-[12px] bg-[var(--surface-control)] border-[var(--border-control)]"
                  />
                </div>
              </div>
            </section>
          </div>
        )}

        {intruderTab === 'settings' && (
          <div className="space-y-4 overflow-y-auto custom-scrollbar h-full pr-1 pb-4">
            <section className="win-card p-5 space-y-4">
              <h3 className="text-[14px] font-semibold text-foreground flex items-center gap-2 pb-2.5 border-b border-[var(--border-divider)]">
                <Gauge16Regular className="w-4 h-4 text-[var(--accent-text)]" />
                Resource pool and throttling
              </h3>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
                <div>
                  <div className="flex items-center justify-between text-[12px] mb-1.5">
                    <span className="font-medium text-muted-foreground">Delay between batches</span>
                    <span className="font-mono tabular-nums font-medium text-foreground">
                      {delayMs}ms
                    </span>
                  </div>
                  <input
                    type="range"
                    min="50"
                    max="5000"
                    step="50"
                    value={delayMs}
                    onChange={(e) => setDelayMs(+e.target.value)}
                    disabled={isRunning}
                    className="w-full accent-[var(--accent-indicator)] cursor-pointer"
                  />
                  <div className="flex justify-between text-[11.5px] text-muted-foreground mt-1">
                    <span>50ms (Fast)</span>
                    <span>5000ms (Stealth)</span>
                  </div>
                </div>
                <div>
                  <div className="flex items-center justify-between text-[12px] mb-1.5">
                    <span className="font-medium text-muted-foreground">Concurrent requests</span>
                    <span className="font-mono tabular-nums font-medium text-foreground">
                      {concurrency}
                    </span>
                  </div>
                  <input
                    type="range"
                    min="1"
                    max="20"
                    step="1"
                    value={concurrency}
                    onChange={(e) => setConcurrency(+e.target.value)}
                    disabled={isRunning}
                    className="w-full accent-[var(--accent-indicator)] cursor-pointer"
                  />
                  <div className="flex justify-between text-[11.5px] text-muted-foreground mt-1">
                    <span>1 (Serial)</span>
                    <span>20 (Aggressive)</span>
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-6 pt-3 border-t border-[var(--border-divider)]">
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={adaptiveThrottle}
                    onChange={(e) => setAdaptiveThrottle(e.target.checked)}
                    disabled={isRunning}
                    className="w-4 h-4 rounded accent-[var(--accent-indicator)]"
                  />
                  <span className="text-[12.5px] font-medium text-foreground">
                    Adaptive throttle
                  </span>
                  <span className="text-[11.5px] text-muted-foreground">(Auto-slow on 429)</span>
                </label>

                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={refreshCsrf}
                    onChange={(e) => setRefreshCsrf(e.target.checked)}
                    disabled={isRunning}
                    className="w-4 h-4 rounded accent-[var(--accent-indicator)]"
                  />
                  <span className="text-[12.5px] font-medium text-foreground">
                    Refresh CSRF per request
                  </span>
                </label>
              </div>
            </section>

            <section className="win-card p-5 space-y-4">
              <h3 className="text-[14px] font-semibold text-foreground flex items-center gap-2 pb-2.5 border-b border-[var(--border-divider)]">
                <Filter16Regular className="w-4 h-4 text-[var(--accent-text)]" />
                Match engine configuration
              </h3>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label
                    htmlFor="intruder-success-ind"
                    className="block text-[12px] font-medium text-muted-foreground mb-1.5"
                  >
                    Success indicators (comma-separated)
                  </label>
                  <textarea
                    id="intruder-success-ind"
                    value={successIndicators}
                    onChange={(e) => setSuccessIndicators(e.target.value)}
                    disabled={isRunning}
                    className="w-full h-16 bg-[var(--surface-control)] border border-[var(--border-control)] rounded-md p-2.5 text-[12px] font-mono text-foreground resize-none focus:outline-none focus:border-[var(--accent-indicator)] custom-scrollbar"
                  />
                </div>
                <div>
                  <label
                    htmlFor="intruder-failure-ind"
                    className="block text-[12px] font-medium text-muted-foreground mb-1.5"
                  >
                    Failure indicators (comma-separated)
                  </label>
                  <textarea
                    id="intruder-failure-ind"
                    value={failureIndicators}
                    onChange={(e) => setFailureIndicators(e.target.value)}
                    disabled={isRunning}
                    className="w-full h-16 bg-[var(--surface-control)] border border-[var(--border-control)] rounded-md p-2.5 text-[12px] font-mono text-foreground resize-none focus:outline-none focus:border-[var(--accent-indicator)] custom-scrollbar"
                  />
                </div>
                <div>
                  <label
                    htmlFor="intruder-match-regex"
                    className="block text-[12px] font-medium text-muted-foreground mb-1.5"
                  >
                    Custom match regex
                  </label>
                  <Input
                    id="intruder-match-regex"
                    value={matchRegex}
                    onChange={(e) => setMatchRegex(e.target.value)}
                    disabled={isRunning}
                    placeholder="token.*[a-f0-9]{32}"
                    className="h-8 font-mono text-[12px] bg-[var(--surface-control)] border-[var(--border-control)]"
                  />
                </div>
                <div>
                  <label
                    htmlFor="intruder-neg-regex"
                    className="block text-[12px] font-medium text-muted-foreground mb-1.5"
                  >
                    Negative match regex
                  </label>
                  <Input
                    id="intruder-neg-regex"
                    value={negativeMatchRegex}
                    onChange={(e) => setNegativeMatchRegex(e.target.value)}
                    disabled={isRunning}
                    placeholder="captcha|blocked"
                    className="h-8 font-mono text-[12px] bg-[var(--surface-control)] border-[var(--border-control)]"
                  />
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between text-[12px] mb-1.5">
                  <span className="font-medium text-muted-foreground">Response time threshold</span>
                  <span className="font-mono tabular-nums font-medium text-foreground">
                    {responseTimeThreshold === 0 ? 'Disabled' : `${responseTimeThreshold}ms`}
                  </span>
                </div>
                <input
                  type="range"
                  min="0"
                  max="10000"
                  step="100"
                  value={responseTimeThreshold}
                  onChange={(e) => setResponseTimeThreshold(+e.target.value)}
                  disabled={isRunning}
                  className="w-full accent-[var(--accent-indicator)] cursor-pointer"
                />
              </div>
            </section>

            <section className="win-card p-5 space-y-3">
              <h3 className="text-[14px] font-semibold text-foreground flex items-center gap-2 pb-2.5 border-b border-[var(--border-divider)]">
                <DataBarVertical16Regular className="w-4 h-4 text-[var(--accent-text)]" />
                Multi-baseline statistical model
              </h3>
              <ul className="space-y-2.5">
                {[
                  {
                    title: 'Baseline fingerprinting',
                    desc: 'Sends a known-bad login to capture median length, standard deviation, and structural hash without exhausting lockout budgets.',
                  },
                  {
                    title: 'Structural HTML hashing',
                    desc: 'Extracts tag structure to detect template changes independently of minor dynamic content.',
                  },
                  {
                    title: 'N-gram body similarity',
                    desc: 'Computes character n-gram Jaccard similarity (0–100%) and penalizes responses over 95% similar to baseline.',
                  },
                  {
                    title: 'Weighted confidence scoring',
                    desc: 'Scores status divergence (25), length deviation (20), structural hash (20), keywords (15), auth signals (10), title (5), and timing (5).',
                  },
                  {
                    title: 'WAF and rate-limit isolation',
                    desc: 'HTTP 429 and firewall challenge responses are categorized separately and never flagged as matches.',
                  },
                ].map((m, i) => (
                  <li key={i} className="flex gap-2.5 items-start">
                    <span className="font-mono text-[11.5px] font-semibold tabular-nums text-[var(--accent-text)] shrink-0 mt-0.5">
                      {i + 1}.
                    </span>
                    <div>
                      <p className="text-[13px] font-medium text-foreground">{m.title}</p>
                      <p className="text-[12px] text-muted-foreground leading-relaxed">{m.desc}</p>
                    </div>
                  </li>
                ))}
              </ul>
            </section>
          </div>
        )}

        {intruderTab === 'results' && (
          <div className="flex flex-col h-full min-h-0 gap-3">
            {stats && (
              <div className="shrink-0 space-y-2.5">
                <div className="grid grid-cols-2 sm:grid-cols-4 md:grid-cols-8 gap-2">
                  <StatBox label="Requests" value={stats.totalTested} />
                  <StatBox
                    label="Matches"
                    value={stats.matchCount}
                    color={stats.matchCount > 0 ? 'text-success' : undefined}
                  />
                  <StatBox
                    label="High"
                    value={stats.highConfidenceCount}
                    color={stats.highConfidenceCount > 0 ? 'text-success' : undefined}
                  />
                  <StatBox
                    label="Medium"
                    value={stats.mediumConfidenceCount}
                    color={stats.mediumConfidenceCount > 0 ? 'text-warning' : undefined}
                  />
                  <StatBox
                    label="WAF"
                    value={stats.wafBlockedCount}
                    color={stats.wafBlockedCount > 0 ? 'text-destructive' : undefined}
                  />
                  <StatBox
                    label="Rate-ltd"
                    value={stats.rateLimitedCount}
                    color={stats.rateLimitedCount > 0 ? 'text-warning' : undefined}
                  />
                  <StatBox
                    label="Baseline"
                    value={`${stats.baseline.status} / ${stats.baseline.contentLength}`}
                    small
                  />
                  <StatBox label="Elapsed" value={formatDuration(elapsedTime)} />
                </div>

                {stats.findingCounts &&
                  (stats.findingCounts['login-success'] ||
                    stats.findingCounts['mfa-required'] ||
                    stats.findingCounts['password-change-required'] ||
                    stats.findingCounts['account-locked'] ||
                    stats.findingCounts['username-enumeration']) && (
                    <div className="flex flex-wrap items-center gap-1.5">
                      {stats.findingCounts['login-success'] > 0 && (
                        <span className="px-2 py-0.5 rounded text-[11.5px] font-medium border bg-success/12 text-success border-success/25 tabular-nums">
                          Login success × {stats.findingCounts['login-success']}
                        </span>
                      )}
                      {stats.findingCounts['mfa-required'] > 0 && (
                        <span className="px-2 py-0.5 rounded text-[11.5px] font-medium border bg-[var(--accent-tint)] text-[var(--accent-text)] border-[var(--accent-tint-border)] tabular-nums">
                          MFA required × {stats.findingCounts['mfa-required']}
                        </span>
                      )}
                      {stats.findingCounts['password-change-required'] > 0 && (
                        <span className="px-2 py-0.5 rounded text-[11.5px] font-medium border bg-warning/12 text-warning border-warning/25 tabular-nums">
                          Password change × {stats.findingCounts['password-change-required']}
                        </span>
                      )}
                      {stats.findingCounts['account-locked'] > 0 && (
                        <span className="px-2 py-0.5 rounded text-[11.5px] font-medium border bg-destructive/12 text-destructive border-destructive/25 tabular-nums">
                          Account locked × {stats.findingCounts['account-locked']}
                        </span>
                      )}
                      {stats.findingCounts['username-enumeration'] > 0 && (
                        <span className="px-2 py-0.5 rounded text-[11.5px] font-medium border bg-[var(--surface-control)] text-foreground border-[var(--border-card-strong)] tabular-nums">
                          User enumeration × {stats.findingCounts['username-enumeration']}
                        </span>
                      )}
                    </div>
                  )}

                {stats.adaptiveThrottleActivated && (
                  <div className="flex items-center gap-2 px-3 py-2 rounded-md bg-warning/10 border border-warning/25 text-[12px] text-warning">
                    <Warning16Regular className="w-4 h-4 shrink-0" />
                    <span>Adaptive throttle activated — request pace slowed due to rate limiting</span>
                  </div>
                )}

                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 flex-wrap">
                    <span className="text-[11.5px] font-medium text-muted-foreground mr-1">Filter:</span>
                    {(
                      [
                        { id: 'all', label: 'All', count: filterCounts.all },
                        { id: 'matches', label: 'Matches', count: filterCounts.matches },
                        { id: 'waf', label: 'WAF / RL', count: filterCounts.waf },
                        { id: 'failed', label: 'Failed', count: filterCounts.failed },
                      ] as const
                    ).map((f) => (
                      <button
                        key={f.id}
                        type="button"
                        onClick={() => setResultFilter(f.id)}
                        className={cn(
                          'win-press px-2.5 py-1 rounded-md text-[11.5px] font-medium border transition-colors tabular-nums',
                          resultFilter === f.id
                            ? 'bg-[var(--accent-tint)] text-[var(--accent-text)] border-[var(--accent-tint-border)]'
                            : 'bg-[var(--surface-control)] text-muted-foreground border-[var(--border-card)] hover:text-foreground'
                        )}
                      >
                        {f.label} ({f.count})
                      </button>
                    ))}
                  </div>

                  <div className="flex items-center gap-1.5 flex-wrap">
                    <span className="text-[11.5px] font-medium text-muted-foreground mr-1">Sort:</span>
                    {(['default', 'confidence', 'status', 'length', 'time'] as const).map((s) => (
                      <button
                        key={s}
                        type="button"
                        onClick={() => setSortBy(s)}
                        className={cn(
                          'win-press px-2.5 py-1 rounded-md text-[11.5px] font-medium border transition-colors',
                          sortBy === s
                            ? 'bg-[var(--accent-tint)] text-[var(--accent-text)] border-[var(--accent-tint-border)]'
                            : 'bg-[var(--surface-control)] text-muted-foreground border-[var(--border-card)] hover:text-foreground'
                        )}
                      >
                        {s === 'default' ? 'Order' : s.charAt(0).toUpperCase() + s.slice(1)}
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {isRunning && liveProgress && liveProgress.total > 0 && (
              <div className="shrink-0 win-card p-3 space-y-1.5">
                <div className="flex items-center justify-between text-[11.5px] font-mono tabular-nums text-muted-foreground">
                  <span className="truncate">{liveProgress.message}</span>
                  <span className="shrink-0 ml-2">
                    {liveProgress.tested}/{liveProgress.total} · {liveProgress.matchCount} match(es)
                  </span>
                </div>
                <div className="h-1.5 rounded-full bg-[var(--surface-control)] overflow-hidden">
                  <div
                    className="h-full bg-[var(--accent-indicator)] origin-left transition-transform duration-300 ease-fluent"
                    style={{
                      transform: `scaleX(${Math.max(0, Math.min(1, liveProgress.tested / liveProgress.total))})`,
                    }}
                  />
                </div>
              </div>
            )}

            <div className="flex-1 overflow-y-auto custom-scrollbar space-y-1.5 min-h-0 pr-0.5 pb-2">
              {sortedResults.map((r, idx) => (
                <IntruderResultRow
                  key={`${r.payload}-${r.payload2 || ''}-${idx}`}
                  result={r}
                  baseline={stats?.baseline}
                  isExpanded={expandedIndex === idx}
                  onToggle={() => setExpandedIndex((prev) => (prev === idx ? null : idx))}
                />
              ))}

              {!isRunning && results.length === 0 && !stats && (
                <div className="win-card p-10 flex flex-col items-center justify-center text-center">
                  <div className="w-11 h-11 rounded-lg win-subsurface flex items-center justify-center mb-3 text-muted-foreground">
                    <KeyMultiple20Regular className="w-5 h-5" />
                  </div>
                  <p className="text-[14px] font-semibold text-foreground mb-1">Ready to test</p>
                  <p className="text-[12px] text-muted-foreground max-w-sm">
                    Configure Target, Payloads, and Settings, then click Start intruder.
                  </p>
                  <Button
                    type="button"
                    onClick={() => setIntruderTab('target')}
                    variant="outline"
                    size="sm"
                    className="win-press mt-4 h-8 text-[12px] win-control"
                  >
                    Configure target
                  </Button>
                </div>
              )}

              {isRunning && results.length === 0 && (
                <div className="win-card p-10 flex flex-col items-center justify-center text-center gap-3">
                  <SpinnerIos16Regular className="w-6 h-6 text-[var(--accent-text)] animate-spin" />
                  <p className="text-[13px] font-medium text-foreground">Running Intruder</p>
                  <p className="text-[12px] text-muted-foreground">
                    {liveProgress?.message || 'Building baseline fingerprint'}
                  </p>
                </div>
              )}

              {!isRunning && results.length > 0 && sortedResults.length === 0 && (
                <div className="win-card p-8 text-center">
                  <p className="text-[12px] text-muted-foreground">
                    No results match the selected filter.
                  </p>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

function StatBox({
  label,
  value,
  color,
  small,
}: {
  label: string;
  value: string | number;
  color?: string;
  small?: boolean;
}) {
  return (
    <div className="win-card p-2.5 text-center">
      <div
        className={cn(
          small ? 'text-[11.5px]' : 'text-[16px]',
          'font-semibold font-mono tabular-nums truncate',
          color || 'text-foreground'
        )}
      >
        {value}
      </div>
      <div className="text-[11.5px] text-muted-foreground mt-0.5">{label}</div>
    </div>
  );
}

const IntruderResultRow = React.memo(
  ({
    result,
    baseline,
    isExpanded,
    onToggle,
  }: {
    result: IntruderResult;
    baseline?: { status: number; contentLength: number; contentLengthStdDev: number };
    isExpanded: boolean;
    onToggle: () => void;
  }) => {
    const lenDiff = baseline ? result.contentLength - baseline.contentLength : 0;

    const findingBadge: Record<string, { label: string; cls: string }> = {
      'login-success': {
        label: 'Login OK',
        cls: 'bg-success/12 text-success border-success/25',
      },
      'mfa-required': {
        label: 'MFA',
        cls: 'bg-[var(--accent-tint)] text-[var(--accent-text)] border-[var(--accent-tint-border)]',
      },
      'password-change-required': {
        label: 'Pwd change',
        cls: 'bg-warning/12 text-warning border-warning/25',
      },
      'account-locked': {
        label: 'Locked',
        cls: 'bg-destructive/12 text-destructive border-destructive/25',
      },
      'username-enumeration': {
        label: 'Enum',
        cls: 'bg-[var(--surface-control)] text-foreground border-[var(--border-card-strong)]',
      },
    };
    const badge = result.findingType ? findingBadge[result.findingType] : undefined;

    const rowAccent =
      result.findingType === 'login-success' || result.confidenceLevel === 'HIGH'
        ? 'border-success/30'
        : result.isRateLimited || result.isWafBlocked || result.confidenceLevel === 'MEDIUM'
          ? 'border-warning/25'
          : '';

    let redirectPath = '';
    if (result.redirectUrl) {
      try {
        redirectPath = new URL(result.redirectUrl).pathname;
      } catch {
        redirectPath = result.redirectUrl;
      }
    }

    return (
      <div className={cn('virtual-row win-card-interactive overflow-hidden', rowAccent)}>
        <button
          type="button"
          onClick={onToggle}
          aria-expanded={isExpanded}
          className="w-full p-2.5 flex flex-wrap sm:flex-nowrap items-center gap-2 text-left hover:bg-[var(--surface-subtle-hover)] transition-colors"
        >
          {result.isRateLimited ? (
            <span title="Rate-limited">
              <Gauge16Regular className="w-4 h-4 text-warning shrink-0" />
            </span>
          ) : result.isWafBlocked ? (
            <span title={`WAF: ${result.wafName}`}>
              <ShieldLock16Regular className="w-4 h-4 text-destructive shrink-0" />
            </span>
          ) : (
            <ConfidenceBadge level={result.confidenceLevel} score={result.confidence} />
          )}

          {badge && (
            <span className={cn('px-1.5 py-0.5 rounded text-[11.5px] font-medium border shrink-0', badge.cls)}>
              {badge.label}
            </span>
          )}

          {result.confirmed === true && (
            <span
              className="px-1.5 py-0.5 rounded text-[11.5px] font-medium border shrink-0 bg-success/12 text-success border-success/25"
              title={result.confirmation || 'Reproduced on a second request'}
            >
              Confirmed
            </span>
          )}
          {result.confirmed === false && (
            <span
              className="px-1.5 py-0.5 rounded text-[11.5px] font-medium border shrink-0 bg-warning/12 text-warning border-warning/25"
              title={result.confirmation || 'Not reproducible'}
            >
              {result.match ? 'Unverified' : 'Suppressed'}
            </span>
          )}

          <span className="text-[12.5px] font-mono text-foreground truncate min-w-0 max-w-[180px]">
            {result.payload}
          </span>
          {result.payload2 && (
            <span className="text-[11.5px] font-mono text-[var(--accent-text)] truncate max-w-[100px]">
              :{result.payload2}
            </span>
          )}

          <span
            className={cn(
              'min-w-[40px] h-6 px-1.5 rounded flex items-center justify-center text-[11.5px] font-mono tabular-nums font-medium shrink-0 border',
              result.statusCode === 200
                ? 'bg-success/12 text-success border-success/25'
                : [301, 302, 303, 307, 308].includes(result.statusCode)
                  ? 'bg-[var(--accent-tint)] text-[var(--accent-text)] border-[var(--accent-tint-border)]'
                  : result.statusCode === 429
                    ? 'bg-warning/12 text-warning border-warning/25'
                    : result.statusCode >= 400
                      ? 'bg-destructive/12 text-destructive border-destructive/25'
                      : 'bg-[var(--surface-control)] text-muted-foreground border-[var(--border-card)]'
            )}
          >
            {result.statusCode || '—'}
          </span>

          <div className="flex items-center gap-1 shrink-0 text-[11.5px] font-mono tabular-nums">
            <span className="text-muted-foreground">{result.contentLength}B</span>
            {lenDiff !== 0 && (
              <span className={lenDiff > 0 ? 'text-success' : 'text-destructive'}>
                {lenDiff > 0 ? `+${lenDiff}` : lenDiff}
              </span>
            )}
          </div>

          <span className="text-[11.5px] font-mono tabular-nums text-muted-foreground shrink-0">
            {result.responseTime}ms
          </span>

          {result.redirectUrl && (
            <div className="hidden lg:flex items-center gap-1 shrink-0 text-[var(--accent-text)]">
              <ArrowRight16Regular className="w-3 h-3" />
              <span className="text-[11.5px] font-mono truncate max-w-[100px]">{redirectPath}</span>
            </div>
          )}

          <span className="hidden md:inline text-[11.5px] truncate min-w-0 flex-1 text-muted-foreground">
            {result.matchSignals && result.matchSignals.length > 0
              ? result.matchSignals[0]
              : result.matchReason}
          </span>

          <span className="ml-auto shrink-0">
            {isExpanded ? (
              <ChevronUp16Regular className="w-3.5 h-3.5 text-muted-foreground" />
            ) : (
              <ChevronDown16Regular className="w-3.5 h-3.5 text-muted-foreground" />
            )}
          </span>
        </button>

        {isExpanded && (
          <div className="px-3 pb-3 border-t border-[var(--border-divider)] pt-2.5 space-y-2.5">
            {result.matchSignals && result.matchSignals.length > 0 && (
              <div>
                <span className="text-[11.5px] font-medium text-muted-foreground">Match signals</span>
                <div className="mt-1 space-y-1">
                  {result.matchSignals.map((signal, i) => (
                    <div key={i} className="flex items-start gap-2">
                      <Checkmark16Regular
                        className={cn(
                          'mt-0.5 w-3.5 h-3.5 shrink-0',
                          result.confidenceLevel === 'HIGH'
                            ? 'text-success'
                            : result.confidenceLevel === 'MEDIUM'
                              ? 'text-warning'
                              : 'text-muted-foreground'
                        )}
                      />
                      <span className="text-[12px] text-foreground/85 wrap-safe">{signal}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {result.isWafBlocked && result.wafName && (
              <div className="flex items-center gap-2 px-2.5 py-1.5 rounded bg-destructive/10 border border-destructive/25 text-[11.5px] text-destructive">
                <ShieldLock16Regular className="w-3.5 h-3.5 shrink-0" />
                <span>WAF detected: {result.wafName}</span>
              </div>
            )}

            {result.findingType && result.findingType !== 'none' && (
              <div className="flex items-center gap-2 px-2.5 py-1.5 rounded bg-[var(--accent-tint)] border border-[var(--accent-tint-border)] text-[11.5px]">
                <Key16Regular className="w-3.5 h-3.5 text-[var(--accent-text)]" />
                <span className="text-[var(--accent-text)] font-medium capitalize">
                  {result.findingType.replace(/-/g, ' ')}
                </span>
                {result.authState && (
                  <span className="text-[11.5px] text-muted-foreground font-mono">
                    ({result.authState})
                  </span>
                )}
              </div>
            )}

            {result.confirmation && (
              <div
                className={cn(
                  'flex items-start gap-2 px-2.5 py-1.5 rounded border text-[11.5px]',
                  result.confirmed
                    ? 'bg-success/10 border-success/25 text-success'
                    : 'bg-warning/10 border-warning/25 text-warning'
                )}
              >
                <CheckmarkCircle16Filled className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                <span className="wrap-safe">{result.confirmation}</span>
              </div>
            )}

            {result.retryAfter !== undefined && (
              <div className="flex items-center gap-2 text-[11.5px]">
                <span className="text-muted-foreground">Retry-After:</span>
                <span className="font-mono tabular-nums text-warning">{result.retryAfter}s</span>
              </div>
            )}

            {result.requestMethod && result.requestUrl && (
              <div className="flex items-start gap-2 text-[11.5px]">
                <span className="text-muted-foreground shrink-0">Request:</span>
                <code className="font-mono text-foreground break-all">
                  {result.requestMethod} {result.requestUrl}
                </code>
              </div>
            )}

            {result.responseTitle && (
              <div className="flex items-center gap-2 text-[11.5px]">
                <span className="text-muted-foreground shrink-0">Page title:</span>
                <span className="font-mono text-foreground">{result.responseTitle}</span>
              </div>
            )}

            {result.redirectUrl && (
              <div className="flex items-center gap-2 text-[11.5px]">
                <span className="text-muted-foreground shrink-0">Redirect:</span>
                <code className="font-mono text-[var(--accent-text)] truncate">
                  {result.redirectUrl}
                </code>
              </div>
            )}

            {result.grepExtracts && Object.keys(result.grepExtracts).length > 0 && (
              <div>
                <span className="text-[11.5px] font-medium text-muted-foreground">Extracted data</span>
                <div className="mt-1 space-y-1">
                  {Object.entries(result.grepExtracts).map(([name, value]) => (
                    <div
                      key={name}
                      className="flex items-center gap-2 px-2 py-1 rounded win-subsurface text-[11.5px]"
                    >
                      <DocumentText16Regular className="w-3.5 h-3.5 text-[var(--accent-text)]" />
                      <span className="font-medium text-foreground">{name}:</span>
                      <code className="font-mono text-muted-foreground">{value}</code>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {result.responseSnippet && (
              <div>
                <span className="text-[11.5px] text-muted-foreground">Response preview</span>
                <div className="mt-1 p-2.5 rounded win-subsurface font-mono text-[11.5px] text-muted-foreground leading-relaxed max-h-24 overflow-y-auto custom-scrollbar">
                  {result.responseSnippet}
                </div>
              </div>
            )}

            <div className="flex flex-wrap items-center gap-1.5 pt-1">
              <button
                type="button"
                onClick={() => {
                  navigator.clipboard.writeText(result.payload);
                  toast.success('Payload copied');
                }}
                className="win-press inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11.5px] text-muted-foreground hover:text-foreground win-control"
              >
                <Copy16Regular className="w-3 h-3" />
                Copy payload
              </button>
              {result.payload2 && (
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard.writeText(`${result.payload}:${result.payload2}`);
                    toast.success('Combo copied');
                  }}
                  className="win-press inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11.5px] text-muted-foreground hover:text-foreground win-control"
                >
                  <Copy16Regular className="w-3 h-3" />
                  Copy combo
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  navigator.clipboard.writeText(result.responseSnippet || '');
                  toast.success('Response copied');
                }}
                className="win-press inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11.5px] text-muted-foreground hover:text-foreground win-control"
              >
                <Copy16Regular className="w-3 h-3" />
                Copy response
              </button>
              {result.curlCommand && (
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard.writeText(result.curlCommand || '');
                    toast.success('cURL command copied');
                  }}
                  className="win-press inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11.5px] font-medium bg-[var(--accent-tint)] text-[var(--accent-text)] border border-[var(--accent-tint-border)]"
                >
                  <Copy16Regular className="w-3 h-3" />
                  Copy cURL
                </button>
              )}
            </div>
          </div>
        )}
      </div>
    );
  }
);
IntruderResultRow.displayName = 'IntruderResultRow';
