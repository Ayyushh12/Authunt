import React, { useState, useRef, useEffect, useCallback, useMemo } from 'react';
import { createPortal } from 'react-dom';
import {
  WindowConsole20Regular,
  WindowConsole20Filled,
  Play16Filled,
  Stop16Filled,
  Copy16Regular,
  Delete16Regular,
  ArrowDownload16Regular,
  Options16Regular,
  ShieldError16Regular,
  Pulse20Regular,
  FullScreenMaximize16Regular,
  FullScreenMinimize16Regular,
  Database16Regular,
  Key16Regular,
  Globe16Regular,
  Code16Regular,
  Info16Regular,
  ShieldCheckmark16Regular,
  ArrowDown16Regular,
  Search16Regular,
  CheckmarkCircle16Regular,
  Warning16Regular,
  DismissCircle16Regular,
  Clock16Regular,
  ChevronDown16Regular,
  DeveloperBoard16Regular,
  ArrowClockwise16Regular,
  SpinnerIos16Regular,
  TargetArrow16Regular,
} from '@fluentui/react-icons';
import { cn } from '@/lib/utils';
import { localApi } from '@/lib/api';
import { useSettingsStore } from '@/store/settings';
import { toast } from 'sonner';

export interface FeatureInfo {
  id: string;
  name: string;
  icon: React.ComponentType<{ className?: string }>;
  activeIcon?: React.ComponentType<{ className?: string }>;
  category: string;
  desc: string;
  tags: string[];
  budget?: string;
  evidence?: string;
  note?: string;
}

type Severity = 'critical' | 'high' | 'medium' | 'low' | 'success' | 'warn';
type FindingClass = 'confirmed' | 'review' | 'observation';
type RunState = 'idle' | 'running' | 'done' | 'aborted' | 'error';
type FindingsFilter = 'all' | FindingClass;

interface Finding {
  id: string;
  severity: Severity;
  message: string;
  raw: string;
  timestamp: Date;
  category: 'auth' | 'data' | 'network' | 'code' | 'general';
}

interface FindingAssessment {
  id: string;
  impact: string;
  verification: string[];
  remediation: string[];
  confidence: 'low' | 'medium' | 'high';
}

interface TriagePayload {
  aiAssisted: boolean;
  degraded: boolean;
  provider: string;
  model: string;
  latencyMs: number;
  cached: boolean;
  scope: string;
  overview: string;
  priority: string;
  nextSteps: string[];
  assessments: FindingAssessment[];
}

type TriageState = 'idle' | 'loading' | 'ready' | 'unavailable';

const MAX_RENDERED_LOGS = 600;

const SEVERITY_META: Record<
  Severity,
  {
    label: string;
    text: string;
    border: string;
    bg: string;
  }
> = {
  critical: {
    label: 'Confirmed · Critical',
    text: 'text-destructive',
    border: 'border-destructive/25',
    bg: 'bg-destructive/[0.05]',
  },
  high: {
    label: 'Confirmed · High',
    text: 'text-warning',
    border: 'border-warning/30',
    bg: 'bg-warning/[0.06]',
  },
  medium: {
    label: 'Confirmed · Medium',
    text: 'text-warning',
    border: 'border-warning/20',
    bg: 'bg-warning/[0.04]',
  },
  low: {
    label: 'Confirmed · Low',
    text: 'text-[var(--accent-text)]',
    border: 'border-[var(--accent-tint-border)]',
    bg: 'bg-[var(--accent-tint)]',
  },
  success: {
    label: 'Verified observation',
    text: 'text-success',
    border: 'border-success/25',
    bg: 'bg-success/[0.05]',
  },
  warn: {
    label: 'Needs manual review',
    text: 'text-warning',
    border: 'border-warning/25',
    bg: 'bg-warning/[0.05]',
  },
};

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 6,
  high: 5,
  medium: 4,
  low: 3,
  warn: 2,
  success: 1,
};

const FILTERS: Array<{ id: FindingsFilter; label: string }> = [
  { id: 'all', label: 'All' },
  { id: 'confirmed', label: 'Confirmed' },
  { id: 'review', label: 'Review' },
  { id: 'observation', label: 'Observations' },
];

const lineColors: Record<string, string> = {
  info: 'text-sky-300',
  active: 'text-sky-400',
  warn: 'text-amber-300',
  medium: 'text-amber-300',
  low: 'text-sky-300',
  critical: 'text-red-400 font-semibold',
  success: 'text-emerald-400 font-semibold',
  debug: 'text-zinc-500',
  done: 'text-emerald-300 font-semibold',
  error: 'text-red-400 font-semibold',
  target: 'text-cyan-300 font-medium',
  ai: 'text-sky-300 font-medium',
  default: 'text-zinc-300',
  indent: 'text-zinc-400',
};

function getLineType(log: string): string {
  if (log.startsWith('  └─') || log.startsWith('  ├─') || log.startsWith('  ')) return 'indent';
  if (/\[(?:CRITICAL(?:\s+[A-Z]+)?|FATAL)\]/.test(log)) return 'critical';
  if (log.includes('[ERROR]')) return 'error';
  if (log.includes('[HIGH]')) return 'error';
  if (log.includes('[MEDIUM]')) return 'medium';
  if (log.includes('[LOW]')) return 'low';
  if (log.includes('[SUCCESS]')) return 'success';
  if (log.includes('[WARN]')) return 'warn';
  if (log.includes('[ACTIVE]')) return 'active';
  if (log.includes('[INFO]')) return 'info';
  if (log.includes('[DEBUG]')) return 'debug';
  if (log.includes('[DONE]')) return 'done';
  if (log.includes('[TARGET]')) return 'target';
  if (log.includes('[AI]')) return 'ai';
  return 'default';
}

function highlightLog(text: string) {
  const parts = text.split(
    /(HTTP \d{3}|\bCRITICAL\b|\bHIGH\b|\bFATAL\b|\bBLOCKED\b|ACCESS DENIED|\bLIVE\b|\bCONFIRMED\b)/g
  );
  return parts.map((part, index) => {
    if (/^HTTP \d{3}$/.test(part))
      return (
        <span key={index} className="font-semibold text-zinc-400">
          {part}
        </span>
      );
    if (part === 'LIVE')
      return (
        <span key={index} className="font-semibold text-emerald-400">
          {part}
        </span>
      );
    if (/^(CRITICAL|HIGH|FATAL|CONFIRMED)$/.test(part))
      return (
        <span key={index} className="font-semibold text-red-400 underline decoration-red-500/40">
          {part}
        </span>
      );
    if (/^(BLOCKED|ACCESS DENIED)$/.test(part))
      return (
        <span key={index} className="font-semibold text-amber-300">
          {part}
        </span>
      );
    return <span key={index}>{part}</span>;
  });
}

const LogLineRow = React.memo(({ log, lineNumber }: { log: string; lineNumber: number }) => {
  const lineType = getLineType(log);
  return (
    <div
      className={cn(
        'flex gap-3 rounded px-2 py-0.5 transition-colors hover:bg-white/[0.03]',
        lineType === 'success' && 'bg-emerald-500/[0.04]',
        (lineType === 'error' || lineType === 'critical') && 'bg-red-500/[0.05]'
      )}
    >
      <span className="w-8 shrink-0 select-none text-right font-mono text-[11.5px] tabular-nums text-zinc-600">
        {lineNumber}
      </span>
      {lineType === 'indent' ? (
        <span className="break-all border-l border-white/10 pl-3 text-zinc-400">
          {highlightLog(log)}
        </span>
      ) : (
        <span className={cn('break-all text-[12px]', lineColors[lineType])}>{highlightLog(log)}</span>
      )}
    </div>
  );
});
LogLineRow.displayName = 'LogLineRow';

function findingClass(severity: Severity): FindingClass {
  if (severity === 'success') return 'observation';
  if (severity === 'warn') return 'review';
  return 'confirmed';
}

function CategoryIcon({ category, className }: { category: Finding['category']; className?: string }) {
  const props = { className: cn('w-3.5 h-3.5', className) };
  switch (category) {
    case 'auth':
      return <Key16Regular {...props} />;
    case 'data':
      return <Database16Regular {...props} />;
    case 'network':
      return <Globe16Regular {...props} />;
    case 'code':
      return <Code16Regular {...props} />;
    default:
      return <Pulse20Regular {...props} />;
  }
}

function SeverityGlyph({ severity }: { severity: Severity }) {
  switch (severity) {
    case 'critical':
      return <DismissCircle16Regular className="h-3.5 w-3.5 shrink-0" />;
    case 'high':
    case 'medium':
    case 'warn':
      return <Warning16Regular className="h-3.5 w-3.5 shrink-0" />;
    case 'success':
      return <CheckmarkCircle16Regular className="h-3.5 w-3.5 shrink-0" />;
    default:
      return <Info16Regular className="h-3.5 w-3.5 shrink-0" />;
  }
}

const FindingCard = React.memo(
  ({
    finding,
    assessment,
    onCopy,
  }: {
    finding: Finding;
    assessment?: FindingAssessment;
    onCopy: (finding: Finding) => void;
  }) => {
    const meta = SEVERITY_META[finding.severity] ?? SEVERITY_META.warn;
    return (
      <div
        className={cn(
          'virtual-row win-card p-4 transition-colors hover:border-[var(--border-card-strong)]',
          meta.bg,
          meta.border
        )}
      >
        <div className="mb-2 flex flex-wrap items-center gap-2">
          <span className={cn('inline-flex items-center gap-1.5 text-[11.5px] font-semibold', meta.text)}>
            <SeverityGlyph severity={finding.severity} />
            {meta.label}
          </span>
          <span className="inline-flex items-center gap-1 rounded border border-[var(--border-card)] bg-[var(--surface-control)] px-1.5 py-0.5 text-[11.5px] text-muted-foreground capitalize">
            <CategoryIcon category={finding.category} className="h-3 w-3" />
            {finding.category}
          </span>
          <span className="ml-auto font-mono text-[11.5px] tabular-nums text-muted-foreground">
            {finding.timestamp.toLocaleTimeString()}
          </span>
          <button
            type="button"
            onClick={() => onCopy(finding)}
            title="Copy finding"
            aria-label="Copy finding"
            className="rounded p-1 text-muted-foreground transition-colors hover:bg-[var(--surface-subtle-hover)] hover:text-foreground"
          >
            <Copy16Regular className="h-3.5 w-3.5" />
          </button>
        </div>

        <p className="wrap-safe text-[13.5px] font-medium leading-relaxed text-foreground">
          {finding.message}
        </p>

        {assessment && finding.severity !== 'success' && (
          <div className="mt-3 space-y-2 rounded-md border border-[var(--accent-tint-border)] bg-[var(--accent-tint)] p-3">
            <div className="flex flex-wrap items-center gap-2">
              <DeveloperBoard16Regular className="h-3.5 w-3.5 text-[var(--accent-text)]" />
              <span className="text-[11.5px] font-semibold text-[var(--accent-text)]">
                Triage guidance
              </span>
              <span
                className={cn(
                  'rounded border px-1.5 py-0.5 text-[11.5px] font-medium capitalize',
                  assessment.confidence === 'high'
                    ? 'border-success/25 bg-success/10 text-success'
                    : assessment.confidence === 'medium'
                      ? 'border-warning/25 bg-warning/10 text-warning'
                      : 'border-[var(--border-card)] bg-[var(--surface-control)] text-muted-foreground'
                )}
              >
                {assessment.confidence} confidence
              </span>
            </div>
            <p className="text-[12px] leading-relaxed text-foreground/85">{assessment.impact}</p>

            {assessment.verification.length > 0 && (
              <details open>
                <summary className="cursor-pointer select-none text-[11.5px] font-semibold text-foreground/80 hover:text-foreground">
                  How to verify ({assessment.verification.length})
                </summary>
                <ol className="mt-1.5 space-y-1">
                  {assessment.verification.map((step, index) => (
                    <li
                      key={index}
                      className="flex gap-2 text-[12px] leading-snug text-muted-foreground"
                    >
                      <span className="shrink-0 font-mono tabular-nums text-[var(--accent-text)]">
                        {index + 1}.
                      </span>
                      <span>{step}</span>
                    </li>
                  ))}
                </ol>
              </details>
            )}

            {assessment.remediation.length > 0 && (
              <details>
                <summary className="cursor-pointer select-none text-[11.5px] font-semibold text-foreground/80 hover:text-foreground">
                  Remediation ({assessment.remediation.length})
                </summary>
                <ol className="mt-1.5 space-y-1">
                  {assessment.remediation.map((step, index) => (
                    <li
                      key={index}
                      className="flex gap-2 text-[12px] leading-snug text-muted-foreground"
                    >
                      <span className="shrink-0 font-mono tabular-nums text-[var(--accent-text)]">
                        {index + 1}.
                      </span>
                      <span>{step}</span>
                    </li>
                  ))}
                </ol>
              </details>
            )}
          </div>
        )}

        <details className="mt-3">
          <summary className="cursor-pointer select-none text-[11.5px] font-medium text-muted-foreground transition-colors hover:text-foreground">
            Raw evidence
          </summary>
          <pre className="mt-2 max-h-56 overflow-auto rounded-md border border-[var(--border-card)] terminal-surface p-3 font-mono text-[11.5px] whitespace-pre-wrap break-all">
            {finding.raw}
          </pre>
        </details>
      </div>
    );
  }
);
FindingCard.displayName = 'FindingCard';

export function AdvancedScan({
  featureId,
  featureInfo,
}: {
  featureId: string;
  featureInfo: FeatureInfo;
}) {
  const [isRunning, setIsRunning] = useState(false);
  const [runState, setRunState] = useState<RunState>('idle');
  const [logs, setLogs] = useState<string[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [activeTab, setActiveTab] = useState<'terminal' | 'findings'>('terminal');
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [newFindings, setNewFindings] = useState(0);
  const [filter, setFilter] = useState<FindingsFilter>('all');
  const [query, setQuery] = useState('');
  const [setupOpen, setSetupOpen] = useState(true);
  const [configOpen, setConfigOpen] = useState(false);

  const [targetUrl, setTargetUrl] = useState('');
  const [config, setConfig] = useState<Record<string, string>>({});

  const [elapsed, setElapsed] = useState(0);
  const [pinned, setPinned] = useState(true);
  const [triage, setTriage] = useState<TriagePayload | null>(null);
  const [triageState, setTriageState] = useState<TriageState>('idle');

  const abortRef = useRef<AbortController | null>(null);
  const scrollRef = useRef<HTMLDivElement>(null);
  const rafRef = useRef<number | null>(null);
  const timerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const confirmedCountRef = useRef(0);
  const seenFindingsRef = useRef<Set<string>>(new Set());
  const activeTabRef = useRef(activeTab);
  const pinnedRef = useRef(true);
  const findingsRef = useRef<Finding[]>([]);
  const runTokenRef = useRef(0);

  useEffect(() => {
    activeTabRef.current = activeTab;
    if (activeTab === 'findings') setNewFindings(0);
  }, [activeTab]);

  const visibleLogs = useMemo(() => logs.slice(-MAX_RENDERED_LOGS), [logs]);
  const logStartOffset = Math.max(0, logs.length - visibleLogs.length);

  useEffect(() => {
    if (activeTab === 'terminal' && pinnedRef.current && scrollRef.current) {
      if (rafRef.current) cancelAnimationFrame(rafRef.current);
      rafRef.current = requestAnimationFrame(() => {
        if (scrollRef.current) {
          scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
        }
      });
    }
    return () => {
      if (rafRef.current) cancelAnimationFrame(rafRef.current);
    };
  }, [visibleLogs, activeTab, isFullscreen]);

  useEffect(() => {
    setLogs([]);
    setFindings([]);
    findingsRef.current = [];
    setTriage(null);
    setTriageState('idle');
    setRunState('idle');
    confirmedCountRef.current = 0;
    seenFindingsRef.current.clear();
    setIsRunning(false);
    setElapsed(0);
    setConfig({});
    setActiveTab('terminal');
    setIsFullscreen(false);
    setNewFindings(0);
    setFilter('all');
    setQuery('');
    setSetupOpen(true);
    setConfigOpen(false);
    setPinned(true);
    pinnedRef.current = true;
    if (abortRef.current) abortRef.current.abort();
    if (timerRef.current) clearInterval(timerRef.current);
  }, [featureId]);

  useEffect(() => {
    if (isRunning) {
      setElapsed(0);
      timerRef.current = setInterval(() => setElapsed((e) => e + 1), 1000);
    } else {
      if (timerRef.current) clearInterval(timerRef.current);
    }
    return () => {
      if (timerRef.current) clearInterval(timerRef.current);
    };
  }, [isRunning]);

  const assessmentById = useMemo(() => {
    const map = new Map<string, FindingAssessment>();
    for (const assessment of triage?.assessments ?? []) {
      map.set(assessment.id, assessment);
    }
    return map;
  }, [triage]);

  const counts = useMemo(() => {
    let confirmed = 0;
    let review = 0;
    let observation = 0;
    for (const finding of findings) {
      const cls = findingClass(finding.severity);
      if (cls === 'confirmed') confirmed++;
      else if (cls === 'review') review++;
      else observation++;
    }
    return { total: findings.length, confirmed, review, observation };
  }, [findings]);

  const visibleFindings = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return findings
      .filter((finding) => filter === 'all' || findingClass(finding.severity) === filter)
      .filter(
        (finding) =>
          !needle ||
          finding.message.toLowerCase().includes(needle) ||
          finding.raw.toLowerCase().includes(needle)
      )
      .slice()
      .sort(
        (a, b) =>
          SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
          b.timestamp.getTime() - a.timestamp.getTime()
      );
  }, [findings, filter, query]);

  const handleScroll = useCallback(() => {
    const el = scrollRef.current;
    if (!el) return;
    const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 56;
    pinnedRef.current = nearBottom;
    setPinned((prev) => (prev === nearBottom ? prev : nearBottom));
  }, []);

  const jumpToLatest = useCallback(() => {
    const el = scrollRef.current;
    if (!el) return;
    el.scrollTop = el.scrollHeight;
    pinnedRef.current = true;
    setPinned(true);
  }, []);

  const handleStop = useCallback(() => {
    if (abortRef.current) abortRef.current.abort();
    setIsRunning(false);
  }, []);

  const handleClear = useCallback(() => {
    setLogs([]);
    setFindings([]);
    findingsRef.current = [];
    setTriage(null);
    setTriageState('idle');
    setRunState('idle');
    confirmedCountRef.current = 0;
    seenFindingsRef.current.clear();
    setElapsed(0);
    setNewFindings(0);
    setFilter('all');
    setQuery('');
  }, []);

  const handleCopy = useCallback(() => {
    navigator.clipboard.writeText(logs.join('\n'));
    toast.success('Logs copied to clipboard');
  }, [logs]);

  const copyFinding = useCallback(
    (finding: Finding) => {
      const assessment = triage?.assessments.find((item) => item.id === finding.id);
      const parts = [finding.raw];
      if (assessment) {
        parts.push('', `Impact: ${assessment.impact}`, '', 'Verification:');
        assessment.verification.forEach((step, index) => parts.push(`${index + 1}. ${step}`));
        if (assessment.remediation.length > 0) {
          parts.push('', 'Remediation:');
          assessment.remediation.forEach((step) => parts.push(`- ${step}`));
        }
      }
      navigator.clipboard.writeText(parts.join('\n'));
      toast.success('Finding copied to clipboard');
    },
    [triage]
  );

  const handleExport = useCallback(() => {
    const report = [
      `# ${featureInfo.name} — AuthHunt report`,
      '',
      `- Target: ${targetUrl || 'n/a'}`,
      `- Module: ${featureInfo.id}`,
      `- Status: ${runState}`,
      `- Generated: ${new Date().toISOString()}`,
      '',
      '## Summary',
      '',
      `- Confirmed findings: ${counts.confirmed}`,
      `- Needs manual review: ${counts.review}`,
      `- Verified observations: ${counts.observation}`,
      `- Log lines: ${logs.length}`,
      '',
      ...(triage
        ? [
            '## Grounded triage',
            '',
            `- Provider: ${triage.provider} / ${triage.model}${triage.cached ? ' (cached)' : ''}`,
            `- Scope: ${triage.scope}`,
            `- Mode: ${triage.aiAssisted ? 'Model-assisted, evidence-grounded' : 'Deterministic fallback (no model output used)'}`,
            '',
            triage.overview,
            '',
            `**Priority:** ${triage.priority}`,
            '',
            ...(triage.nextSteps.length > 0
              ? ['**Next steps:**', '', ...triage.nextSteps.map((step) => `- ${step}`), '']
              : []),
          ]
        : []),
      '## Findings',
      '',
      ...(findings.length === 0
        ? ['_No findings were reported. See the raw log for the evidence trail._']
        : findings
            .slice()
            .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity])
            .map((f) => {
              const assessment = triage?.assessments.find((item) => item.id === f.id);
              return [
                `### ${SEVERITY_META[f.severity]?.label ?? f.severity}: ${f.message}`,
                '',
                ...(assessment && f.severity !== 'success'
                  ? [
                      `**Impact:** ${assessment.impact}`,
                      '',
                      '**Verification:**',
                      '',
                      ...assessment.verification.map((step, index) => `${index + 1}. ${step}`),
                      '',
                      '**Remediation:**',
                      '',
                      ...assessment.remediation.map((step) => `- ${step}`),
                      '',
                    ]
                  : []),
                '```',
                f.raw,
                '```',
                '',
              ].join('\n');
            })),
      '',
      '## Raw log',
      '',
      '```',
      ...logs,
      '```',
      '',
    ].join('\n');

    const blob = new Blob([report], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `authunt-report-${featureId}-${Date.now()}.md`;
    a.click();
    URL.revokeObjectURL(url);
    toast.success('Report exported');
  }, [featureInfo.id, featureInfo.name, targetUrl, runState, counts, findings, logs, featureId, triage]);

  const inferCategory = (msg: string): Finding['category'] => {
    const m = msg.toLowerCase();
    if (
      m.includes('jwt') ||
      m.includes('token') ||
      m.includes('auth') ||
      m.includes('cookie') ||
      m.includes('key')
    )
      return 'auth';
    if (
      m.includes('sql') ||
      m.includes('database') ||
      m.includes('.env') ||
      m.includes('secret') ||
      m.includes('backup')
    )
      return 'data';
    if (
      m.includes('cors') ||
      m.includes('waf') ||
      m.includes('redirect') ||
      m.includes('host') ||
      m.includes('takeover')
    )
      return 'network';
    if (m.includes('xss') || m.includes('ssti') || m.includes('git') || m.includes('rce') || m.includes('injection'))
      return 'code';
    return 'general';
  };

  const parseNewFinding = (line: string) => {
    let severity: Finding['severity'] | null = null;
    if (/\[(?:CRITICAL(?:\s+[A-Z]+)?|FATAL)\]/i.test(line)) severity = 'critical';
    else if (line.includes('[HIGH]')) severity = 'high';
    else if (line.includes('[MEDIUM]')) severity = 'medium';
    else if (line.includes('[LOW]')) severity = 'low';
    else if (line.includes('[SUCCESS]')) severity = 'success';
    else if (line.includes('[WARN]')) severity = 'warn';

    if (severity) {
      const cleanMsg = line
        .replace(/^\s*(?:\[[A-Z][A-Z0-9 _-]*\]\s*)+/i, '')
        .replace(/^[│└├─\s]+/, '')
        .trim();

      const dedupeKey = `${severity}:${cleanMsg}`;
      if (seenFindingsRef.current.has(dedupeKey)) return;
      seenFindingsRef.current.add(dedupeKey);

      if (findingClass(severity) === 'confirmed') {
        confirmedCountRef.current += 1;
        if (activeTabRef.current !== 'findings') setNewFindings((n) => n + 1);
      }

      const nextFinding: Finding = {
        id: `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`,
        severity,
        message: cleanMsg || line,
        raw: line,
        timestamp: new Date(),
        category: inferCategory(cleanMsg),
      };
      findingsRef.current = [...findingsRef.current, nextFinding];
      setFindings(findingsRef.current);
    }
  };

  const requestTriage = useCallback(
    async (token: number, target: string) => {
      const list = findingsRef.current;
      if (list.length === 0) {
        setTriageState('idle');
        return;
      }
      setTriageState('loading');
      const settings = useSettingsStore.getState();
      const { data, error } = await localApi.invoke('advanced-ai', {
        body: {
          featureId,
          targetUrl: target,
          findings: list.map((finding) => ({
            id: finding.id,
            severity: finding.severity,
            message: finding.message,
            raw: finding.raw,
          })),
          apiKeys: {
            gemini: settings.geminiApiKey,
            groq: settings.groqApiKey,
            nvidia: settings.nvidiaApiKey,
          },
        },
      });
      if (token !== runTokenRef.current) return;
      if (error || !data) {
        setTriage(null);
        setTriageState('unavailable');
        return;
      }
      setTriage(data as TriagePayload);
      setTriageState('ready');
    },
    [featureId]
  );

  const handleStart = async () => {
    if (!targetUrl) {
      toast.error('Enter a target URL');
      return;
    }
    let url = targetUrl.trim();
    if (!url.startsWith('http://') && !url.startsWith('https://')) url = `https://${url}`;
    setTargetUrl(url);

    setIsRunning(true);
    setRunState('running');
    setSetupOpen(false);
    setConfigOpen(false);
    setLogs([`[INFO] Initializing ${featureInfo.name} engine...`, `[DEBUG] Target acquired: ${url}`]);
    setFindings([]);
    findingsRef.current = [];
    setTriage(null);
    setTriageState('idle');
    runTokenRef.current += 1;
    const runToken = runTokenRef.current;
    setFilter('all');
    setQuery('');
    setNewFindings(0);
    confirmedCountRef.current = 0;
    seenFindingsRef.current.clear();
    setActiveTab('terminal');
    setPinned(true);
    pinnedRef.current = true;

    const controller = new AbortController();
    abortRef.current = controller;

    const consumeLines = (incoming: string[]) => {
      const clean = incoming.map((l) => l.replace(/\r$/, '')).filter((l) => l.trim().length > 0);
      if (clean.length === 0) return;
      setLogs((prev) => [...prev, ...clean]);
      clean.forEach(parseNewFinding);
    };

    try {
      const response = await fetch('/api/advanced-engine', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ featureId, targetUrl: url, options: config }),
        signal: controller.signal,
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      if (!response.body) throw new Error('Stream not supported');

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const parts = buffer.split('\n');
        buffer = parts.pop() ?? '';
        consumeLines(parts);
      }
      buffer += decoder.decode();
      if (buffer.trim()) consumeLines([buffer]);

      setRunState('done');
      void requestTriage(runToken, url);
      if (confirmedCountRef.current > 0) {
        setActiveTab('findings');
      } else {
        toast.message('Scan complete', {
          description: 'No confirmed findings. Review the terminal for the evidence trail.',
        });
      }
    } catch (error: unknown) {
      if (error instanceof Error && error.name === 'AbortError') {
        setRunState('aborted');
        setLogs((prev) => [...prev, '[WARN] Execution aborted by operator. Partial results are kept.']);
      } else {
        const msg = error instanceof Error ? error.message : 'Unknown error';
        setRunState('error');
        setLogs((prev) => [...prev, `[ERROR] ${msg}`]);
        toast.error(`Execution failed: ${msg}`);
      }
    } finally {
      setIsRunning(false);
      abortRef.current = null;
    }
  };

  const inputClasses =
    'w-full bg-[var(--surface-control)] border border-[var(--border-control)] font-mono text-[12px] rounded-md px-2.5 h-8 outline-none focus:border-[var(--accent-indicator)] text-foreground transition-colors';
  const selectClasses =
    'w-full bg-[var(--surface-control)] border border-[var(--border-control)] text-[12px] font-medium rounded-md px-2.5 h-8 outline-none focus:border-[var(--accent-indicator)] text-foreground transition-colors cursor-pointer';

  const renderConfigNote = (text: string) => (
    <div className="flex items-start gap-2 rounded-md border border-[var(--border-card)] bg-[var(--surface-control)] p-2.5 text-[11.5px] leading-snug text-muted-foreground">
      <Info16Regular className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--accent-text)]" />
      <span>{text}</span>
    </div>
  );

  const renderModuleConfig = () => {
    const wrapLabel = (text: string) => (
      <label className="mb-1.5 block text-[11.5px] font-medium text-muted-foreground">
        {text}
      </label>
    );

    switch (featureId) {
      case 'fuzzer':
        return (
          <div className="mt-3 flex flex-col gap-3 border-t border-[var(--border-divider)] pt-3">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              <div className="flex flex-col">
                {wrapLabel('Mutation depth')}
                <select
                  className={selectClasses}
                  value={config.depth || '2'}
                  onChange={(e) => setConfig({ ...config, depth: e.target.value })}
                  disabled={isRunning}
                >
                  <option value="1">L1 · Fast surface (~12s)</option>
                  <option value="2">L2 · Adaptive mutation (~30s)</option>
                  <option value="3">L3 · Deep mastery (~48s)</option>
                </select>
              </div>
              <div className="flex flex-col">
                {wrapLabel('Target extensions')}
                <select
                  className={selectClasses}
                  value={config.ext || 'common'}
                  onChange={(e) => setConfig({ ...config, ext: e.target.value })}
                  disabled={isRunning}
                >
                  <option value="common">Priority (.php, .bak, .json, .env)</option>
                  <option value="all">Universal (all known dev extensions)</option>
                  <option value="none">Directories only</option>
                </select>
              </div>
              <div className="flex flex-col">
                {wrapLabel('Concurrency')}
                <select
                  className={selectClasses}
                  value={config.threads || '20'}
                  onChange={(e) => setConfig({ ...config, threads: e.target.value })}
                  disabled={isRunning}
                >
                  <option value="5">5 workers · stealth</option>
                  <option value="20">20 workers · balanced</option>
                  <option value="50">50 workers · loud</option>
                </select>
              </div>
            </div>
            <div className="flex flex-col">
              {wrapLabel('Context hint (optional)')}
              <input
                type="text"
                placeholder="e.g. Hospital portal, patient records, doctor dashboard"
                className={inputClasses}
                value={config.aiPrompt || ''}
                onChange={(e) => setConfig({ ...config, aiPrompt: e.target.value })}
                disabled={isRunning}
              />
              <p className="mt-1.5 text-[11.5px] leading-snug text-muted-foreground">
                The hint only seeds candidate paths. Static filters, soft-404 calibration, and content proofs decide what is reported.
              </p>
            </div>
          </div>
        );
      case '403-engine':
        return (
          <div className="mt-3 flex flex-col gap-3 border-t border-[var(--border-divider)] pt-3">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              <div className="md:col-span-2 flex flex-col">
                {wrapLabel('Restricted path override')}
                <input
                  type="text"
                  placeholder="/admin, /api/v1/private, /_next/data"
                  className={inputClasses}
                  value={config.path || ''}
                  onChange={(e) => setConfig({ ...config, path: e.target.value })}
                  disabled={isRunning}
                />
              </div>
              <div className="flex flex-col">
                {wrapLabel('Bypass strategy')}
                <select
                  className={selectClasses}
                  value={config.strategy || 'all'}
                  onChange={(e) => setConfig({ ...config, strategy: e.target.value })}
                  disabled={isRunning}
                >
                  <option value="all">Full arsenal (encodings, headers, pathing)</option>
                  <option value="headers">HTTP header spoofing only</option>
                  <option value="unicode">Unicode / URL normalization only</option>
                </select>
              </div>
            </div>
            {renderConfigNote(
              'Runs only when the target returns 401, 403, or a protected redirect. Public 200 pages exit with an explanation.'
            )}
          </div>
        );
      case 'waf':
        return (
          <div className="mt-3 flex flex-col gap-3 border-t border-[var(--border-divider)] pt-3">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div className="flex flex-col">
                {wrapLabel('Provocation level')}
                <select
                  className={selectClasses}
                  value={config.level || 'active'}
                  onChange={(e) => setConfig({ ...config, level: e.target.value })}
                  disabled={isRunning}
                >
                  <option value="passive">Passive fingerprint (no payloads)</option>
                  <option value="active">Active block trigger (XSS/SQLi probes)</option>
                </select>
              </div>
              <div className="flex flex-col">
                {wrapLabel('Evasion encoding')}
                <select
                  className={selectClasses}
                  value={config.encoding || 'double'}
                  onChange={(e) => setConfig({ ...config, encoding: e.target.value })}
                  disabled={isRunning}
                >
                  <option value="double">Double URL encoding</option>
                  <option value="unicode">Unicode obfuscation</option>
                  <option value="null">Null-byte encapsulation</option>
                  <option value="json">JSON body discrepancy</option>
                </select>
              </div>
            </div>
            {renderConfigNote(
              'Only a payload the target blocks is used to test evasion. Reflected payloads alone are not flagged as bypasses.'
            )}
          </div>
        );
      case 'jwt':
        return (
          <div className="mt-3 flex flex-col gap-3 border-t border-[var(--border-divider)] pt-3">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              <div className="md:col-span-2 flex w-full flex-col">
                {wrapLabel('JWT / DPoP token (optional)')}
                <input
                  type="text"
                  placeholder="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
                  className={inputClasses}
                  value={config.token || ''}
                  onChange={(e) => setConfig({ ...config, token: e.target.value })}
                  disabled={isRunning}
                />
              </div>
              <div className="flex flex-col">
                {wrapLabel('Signature tests')}
                <select
                  className={selectClasses}
                  value={config.attack || 'all'}
                  onChange={(e) => setConfig({ ...config, attack: e.target.value })}
                  disabled={isRunning}
                >
                  <option value="all">Full spectrum (alg:none, empty sig, confusion)</option>
                  <option value="none">alg:none & weak parameters only</option>
                  <option value="confusion">Asymmetric → symmetric confusion (RS→HS)</option>
                </select>
              </div>
            </div>
            {renderConfigNote(
              'Active forgery tests run only after a token opens a protected response. Weak HS256 secrets are checked offline.'
            )}
          </div>
        );
      case 'cms':
        return (
          <div className="mt-3 flex flex-col gap-3 border-t border-[var(--border-divider)] pt-3">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div className="flex flex-col">
                {wrapLabel('Aggressiveness')}
                <select
                  className={selectClasses}
                  value={config.aggressiveness || 'high'}
                  onChange={(e) => setConfig({ ...config, aggressiveness: e.target.value })}
                  disabled={isRunning}
                >
                  <option value="high">Aggressive (API leaks + plugin enumeration)</option>
                  <option value="low">Passive (technology fingerprinting only)</option>
                </select>
              </div>
              <div className="flex flex-col">
                {wrapLabel('Framework')}
                <select
                  className={selectClasses}
                  value={config.framework || 'auto'}
                  onChange={(e) => setConfig({ ...config, framework: e.target.value })}
                  disabled={isRunning}
                >
                  <option value="auto">Auto-detect stack</option>
                  <option value="wordpress">Force WordPress checks</option>
                  <option value="drupal">Force Drupal checks</option>
                  <option value="joomla">Force Joomla checks</option>
                </select>
              </div>
            </div>
            {renderConfigNote(
              'Technology detection reuses the fingerprint layer. Version banners are logged as observations, not findings.'
            )}
          </div>
        );
      case 'logger':
        return (
          <div className="mt-3 flex flex-col gap-3 border-t border-[var(--border-divider)] pt-3">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div className="flex flex-col">
                {wrapLabel('Trace intensity')}
                <select
                  className={selectClasses}
                  value={config.intensity || 'deep'}
                  onChange={(e) => setConfig({ ...config, intensity: e.target.value })}
                  disabled={isRunning}
                >
                  <option value="deep">Deep (method matrix, SSTI, redirects, CORS)</option>
                  <option value="light">Light (method enumeration only)</option>
                </select>
              </div>
              <div className="flex flex-col">
                {wrapLabel('CORS auditing')}
                <select
                  className={selectClasses}
                  value={config.cors || 'aggressive'}
                  onChange={(e) => setConfig({ ...config, cors: e.target.value })}
                  disabled={isRunning}
                >
                  <option value="aggressive">Aggressive (arbitrary & null Origin trust)</option>
                  <option value="disabled">Disabled</option>
                </select>
              </div>
            </div>
            {renderConfigNote(
              'PUT/DELETE/PATCH/POST target a random non-existent path so real data cannot be modified.'
            )}
          </div>
        );
      case 'timestamp':
        return (
          <div className="mt-3 flex flex-col gap-3 border-t border-[var(--border-divider)] pt-3">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div className="flex flex-col">
                {wrapLabel('Cache tactic')}
                <select
                  className={selectClasses}
                  value={config.tactic || 'unkeyed'}
                  onChange={(e) => setConfig({ ...config, tactic: e.target.value })}
                  disabled={isRunning}
                >
                  <option value="unkeyed">Unkeyed header poisoning</option>
                  <option value="delimiter">Path delimiter confusion (%00, ;, %2e)</option>
                  <option value="smuggle">Cache smuggling (informational only)</option>
                </select>
              </div>
            </div>
            {config.tactic === 'smuggle'
              ? renderConfigNote(
                  'Smuggling needs a desync-capable front end. This checks cache-key and deception behavior without simulating desync.'
                )
              : renderConfigNote(
                  'Poisoning is confirmed only when the canary survives same-key replay with a cache-hit header.'
                )}
          </div>
        );
      case 'nessus':
        return (
          <div className="mt-3 flex flex-col gap-3 border-t border-[var(--border-divider)] pt-3">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div className="flex flex-col">
                {wrapLabel('Exposure scope')}
                <select
                  className={selectClasses}
                  value={config.scope || 'all'}
                  onChange={(e) => setConfig({ ...config, scope: e.target.value })}
                  disabled={isRunning}
                >
                  <option value="all">All curated sensitive paths</option>
                  <option value="configs">Environment & cloud exposure (.env, .aws)</option>
                  <option value="repo">Unsealed repositories (.git/.svn)</option>
                </select>
              </div>
            </div>
            {renderConfigNote(
              'Every candidate is re-validated with canonical content rules. Standard metadata is ignored.'
            )}
          </div>
        );
      case 'rate-limit':
        return (
          <div className="mt-3 flex flex-col gap-3 border-t border-[var(--border-divider)] pt-3">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div className="flex flex-col">
                {wrapLabel('Burst size')}
                <select
                  className={selectClasses}
                  value={config.burst || '30'}
                  onChange={(e) => setConfig({ ...config, burst: e.target.value })}
                  disabled={isRunning}
                >
                  <option value="10">10 requests · quiet</option>
                  <option value="20">20 requests · balanced</option>
                  <option value="30">30 requests · default</option>
                  <option value="50">50 requests · loud</option>
                </select>
              </div>
            </div>
            {renderConfigNote(
              'Header or method bypasses require a paired control request that remains rate-limited.'
            )}
          </div>
        );
      default:
        return (
          <div className="mt-3 border-t border-[var(--border-divider)] pt-3">
            {renderConfigNote('This module runs with calibrated defaults. No tuning is required.')}
          </div>
        );
    }
  };

  const Icon = featureInfo.activeIcon || featureInfo.icon;

  const statusMeta: Record<RunState, { label: string; text: string; icon: React.ReactNode }> = {
    idle: {
      label: 'Standby',
      text: 'text-muted-foreground',
      icon: <Clock16Regular className="h-3.5 w-3.5 shrink-0" />,
    },
    running: {
      label: 'Scanning',
      text: 'text-[var(--accent-text)]',
      icon: <SpinnerIos16Regular className="h-3.5 w-3.5 animate-spin shrink-0" />,
    },
    done: {
      label: 'Complete',
      text: 'text-success',
      icon: <CheckmarkCircle16Regular className="h-3.5 w-3.5 shrink-0" />,
    },
    aborted: {
      label: 'Stopped',
      text: 'text-warning',
      icon: <Warning16Regular className="h-3.5 w-3.5 shrink-0" />,
    },
    error: {
      label: 'Failed',
      text: 'text-destructive',
      icon: <DismissCircle16Regular className="h-3.5 w-3.5 shrink-0" />,
    },
  };
  const status = statusMeta[runState];

  const renderTerminal = () => (
    <div
      ref={scrollRef}
      onScroll={handleScroll}
      className="absolute inset-0 overflow-y-auto custom-scrollbar p-4 font-mono text-[12px] leading-relaxed terminal-surface"
    >
      {logs.length === 0 ? (
        <div className="flex h-full select-none flex-col items-center justify-center gap-3 px-6 text-center text-zinc-500">
          <div className="flex h-12 w-12 items-center justify-center rounded-lg border border-white/10 bg-white/[0.03]">
            <WindowConsole20Regular className="h-5 w-5 opacity-70" />
          </div>
          <div className="max-w-md space-y-1.5">
            <p className="text-[13px] font-medium font-sans text-zinc-300">Engine standby</p>
            <p className="text-[12px] font-sans leading-relaxed text-zinc-500">
              Enter a target URL and execute. Findings appear after baseline validation.
            </p>
            {featureInfo.budget && (
              <p className="inline-flex items-center gap-1.5 rounded border border-white/10 bg-white/[0.04] px-2 py-0.5 text-[11.5px] font-mono tabular-nums text-zinc-400 mt-1">
                <Clock16Regular className="h-3 w-3" /> Time budget {featureInfo.budget}
              </p>
            )}
          </div>
        </div>
      ) : (
        <div className="pb-6">
          {visibleLogs.map((log, i) => (
            <LogLineRow key={logStartOffset + i} log={log} lineNumber={logStartOffset + i + 1} />
          ))}
        </div>
      )}
    </div>
  );

  const renderEmptyFindings = () => {
    let icon = <ShieldError16Regular className="h-6 w-6 text-muted-foreground" />;
    let title = 'Awaiting evidence';
    let body = 'Enter a target and execute the module. Nothing is listed until validated.';

    if (runState === 'running') {
      icon = <SpinnerIos16Regular className="h-6 w-6 animate-spin text-[var(--accent-text)]" />;
      title = 'Scanning — validating evidence';
      body =
        'Soft-404 shells, reflected payloads, and unconfirmed candidates are filtered before listing.';
    } else if (runState === 'done') {
      icon = <CheckmarkCircle16Regular className="h-6 w-6 text-success" />;
      title = 'No confirmed findings';
      body =
        'The module completed without a verified vulnerability. Review the terminal tab for the full evidence trail.';
    } else if (runState === 'aborted') {
      icon = <Warning16Regular className="h-6 w-6 text-warning" />;
      title = 'Scan stopped early';
      body = 'Execution was aborted before completion. Re-run the module to complete coverage.';
    } else if (runState === 'error') {
      icon = <DismissCircle16Regular className="h-6 w-6 text-destructive" />;
      title = 'Scan could not complete';
      body = 'The module encountered an error. Check the terminal tab for request details.';
    }

    return (
      <div className="flex min-h-[40vh] flex-col items-center justify-center px-6 text-center">
        <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-lg win-subsurface">
          {icon}
        </div>
        <h3 className="mb-1.5 text-[14px] font-semibold text-foreground">{title}</h3>
        <p className="max-w-lg text-[12.5px] leading-relaxed text-muted-foreground">{body}</p>

        {(featureInfo.evidence || featureInfo.note) && (
          <div className="mt-5 w-full max-w-lg space-y-2 text-left">
            {featureInfo.evidence && (
              <div className="flex items-start gap-2 rounded-md border border-success/20 bg-success/[0.05] p-3 text-[11.5px] leading-snug text-muted-foreground">
                <ShieldCheckmark16Regular className="mt-0.5 h-3.5 w-3.5 shrink-0 text-success" />
                <span>
                  <span className="font-semibold text-success">Evidence rule:</span>{' '}
                  {featureInfo.evidence}
                </span>
              </div>
            )}
            {featureInfo.note && (
              <div className="flex items-start gap-2 rounded-md border border-[var(--border-card)] bg-[var(--surface-control)] p-3 text-[11.5px] leading-snug text-muted-foreground">
                <Info16Regular className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--accent-text)]" />
                <span>
                  <span className="font-semibold text-foreground">Known limit:</span>{' '}
                  {featureInfo.note}
                </span>
              </div>
            )}
          </div>
        )}
      </div>
    );
  };

  const renderTriagePanel = () => {
    if (counts.total === 0) return null;

    if (triageState === 'idle') {
      return (
        <div className="mb-3 flex flex-wrap items-center gap-2 rounded-lg border border-[var(--border-card)] bg-[var(--surface-control)] px-3 py-2 text-[12px] text-muted-foreground">
          <DeveloperBoard16Regular className="h-4 w-4 text-[var(--accent-text)]" />
          <span>Triage summary has not run for this result set.</span>
          <button
            type="button"
            onClick={() => void requestTriage(runTokenRef.current, targetUrl)}
            className="win-press ml-auto rounded border border-[var(--accent-tint-border)] bg-[var(--accent-tint)] px-2.5 py-1 text-[11.5px] font-medium text-[var(--accent-text)]"
          >
            Run triage
          </button>
        </div>
      );
    }

    if (triageState === 'loading') {
      return (
        <div className="mb-3 flex items-center gap-2 rounded-lg border border-[var(--accent-tint-border)] bg-[var(--accent-tint)] px-3 py-2.5 text-[12px] text-foreground">
          <SpinnerIos16Regular className="h-4 w-4 animate-spin text-[var(--accent-text)]" />
          <span>
            Reviewing {counts.total} finding{counts.total === 1 ? '' : 's'}. Evidence and severity remain code-enforced.
          </span>
        </div>
      );
    }

    if (triageState === 'unavailable' || !triage) {
      return (
        <div className="mb-3 flex flex-wrap items-center gap-2 rounded-lg border border-[var(--border-card)] bg-[var(--surface-control)] px-3 py-2 text-[12px] text-muted-foreground">
          <Warning16Regular className="h-4 w-4 text-warning" />
          <span>Model triage is unavailable. Deterministic guidance remains active.</span>
          <button
            type="button"
            onClick={() => void requestTriage(runTokenRef.current, targetUrl)}
            className="win-press ml-auto inline-flex items-center gap-1 rounded px-2.5 py-1 text-[11.5px] font-medium win-control text-foreground"
          >
            <ArrowClockwise16Regular className="h-3.5 w-3.5" />
            Retry
          </button>
        </div>
      );
    }

    return (
      <div className="mb-3 rounded-lg border border-[var(--accent-tint-border)] bg-[var(--accent-tint)] p-3.5 space-y-2">
        <div className="flex flex-wrap items-center gap-2">
          <DeveloperBoard16Regular className="h-4 w-4 text-[var(--accent-text)]" />
          <span className="text-[12px] font-semibold text-[var(--accent-text)]">Grounded triage</span>
          <span
            className={cn(
              'rounded border px-1.5 py-0.5 text-[11.5px] font-medium',
              triage.aiAssisted
                ? 'border-[var(--accent-tint-border)] bg-[var(--surface-card)] text-[var(--accent-text)]'
                : 'border-[var(--border-card)] bg-[var(--surface-control)] text-muted-foreground'
            )}
          >
            {triage.aiAssisted ? 'Grounded' : 'Deterministic'}
          </span>
          <span className="font-mono text-[11.5px] text-muted-foreground">
            {triage.aiAssisted ? `${triage.provider} · ${triage.model}` : 'no model output used'}
            {triage.cached ? ' · cached' : ''}
          </span>
          <button
            type="button"
            onClick={() => void requestTriage(runTokenRef.current, targetUrl)}
            title="Refresh triage"
            aria-label="Refresh triage"
            className="ml-auto rounded p-1 text-muted-foreground transition-colors hover:bg-[var(--surface-subtle-hover)] hover:text-foreground"
          >
            <ArrowClockwise16Regular className="h-3.5 w-3.5" />
          </button>
        </div>

        <p className="text-[12px] font-medium text-foreground">{triage.scope}</p>
        <p className="text-[12px] leading-relaxed text-foreground/85">{triage.overview}</p>
        {triage.priority && (
          <p className="text-[12px] leading-relaxed text-foreground">
            <span className="font-semibold text-[var(--accent-text)]">Priority: </span>
            {triage.priority}
          </p>
        )}
        {triage.nextSteps.length > 0 && (
          <details>
            <summary className="cursor-pointer select-none text-[11.5px] font-semibold text-foreground/80 hover:text-foreground">
              Next steps ({triage.nextSteps.length})
            </summary>
            <ol className="mt-1.5 space-y-1">
              {triage.nextSteps.map((step, index) => (
                <li
                  key={index}
                  className="flex gap-2 text-[11.5px] leading-snug text-muted-foreground"
                >
                  <span className="shrink-0 font-mono tabular-nums text-[var(--accent-text)]">
                    {index + 1}.
                  </span>
                  <span>{step}</span>
                </li>
              ))}
            </ol>
          </details>
        )}
        <p className="border-t border-[var(--border-divider)] pt-2 text-[11.5px] leading-snug text-muted-foreground">
          Triage explains verified evidence only; it cannot add findings or alter severity.
        </p>
      </div>
    );
  };

  const renderFindings = (fullscreen: boolean) => {
    const noConfirmed = counts.confirmed === 0;

    return (
      <div
        className={cn(
          'absolute inset-0 overflow-y-auto custom-scrollbar',
          fullscreen ? 'p-4 lg:p-6' : 'p-3 lg:p-4'
        )}
      >
        <div className={cn('mx-auto', fullscreen ? 'max-w-6xl' : 'max-w-5xl')}>
          {counts.total === 0 ? (
            renderEmptyFindings()
          ) : (
            <>
              <div className="sticky top-0 z-20 -mx-1 mb-3 border-b border-[var(--border-divider)] chrome-acrylic px-2 pb-3 pt-1.5 rounded-t-md">
                <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[12px] tabular-nums">
                  <span className="font-semibold text-foreground">{counts.confirmed} confirmed</span>
                  <span className="text-muted-foreground">·</span>
                  <span className="text-warning">{counts.review} need review</span>
                  <span className="text-muted-foreground">·</span>
                  <span className="text-success">{counts.observation} observations</span>
                  {noConfirmed && (
                    <span className="rounded border border-[var(--border-card)] bg-[var(--surface-control)] px-2 py-0.5 text-[11.5px] text-muted-foreground">
                      No confirmed vulnerabilities{runState === 'running' ? ' yet' : ''}
                    </span>
                  )}
                  <span className={cn('ml-auto inline-flex items-center gap-1.5 font-mono text-[11.5px]', status.text)}>
                    {status.icon}
                    {status.label}
                  </span>
                </div>

                <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                  {FILTERS.map((option) => {
                    const active = filter === option.id;
                    const count =
                      option.id === 'all'
                        ? counts.total
                        : option.id === 'confirmed'
                          ? counts.confirmed
                          : option.id === 'review'
                            ? counts.review
                            : counts.observation;
                    return (
                      <button
                        key={option.id}
                        type="button"
                        aria-pressed={active}
                        onClick={() => setFilter(option.id)}
                        className={cn(
                          'win-press inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-[11.5px] font-medium transition-colors',
                          active
                            ? 'border-[var(--accent-tint-border)] bg-[var(--accent-tint)] text-[var(--accent-text)]'
                            : 'border-[var(--border-card)] bg-[var(--surface-control)] text-muted-foreground hover:text-foreground'
                        )}
                      >
                        {option.label}
                        <span className="font-mono text-[11.5px] tabular-nums opacity-80">
                          {count}
                        </span>
                      </button>
                    );
                  })}

                  <div className="relative ml-auto w-full sm:w-56">
                    <Search16Regular className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
                    <input
                      type="text"
                      value={query}
                      onChange={(e) => setQuery(e.target.value)}
                      placeholder="Filter findings"
                      className="w-full h-7 rounded-md border border-[var(--border-control)] bg-[var(--surface-control)] pl-8 pr-3 text-[12px] text-foreground outline-none transition-colors placeholder:text-muted-foreground/60 focus:border-[var(--accent-indicator)]"
                    />
                  </div>
                </div>
              </div>

              {renderTriagePanel()}

              {visibleFindings.length === 0 ? (
                <div className="flex min-h-[30vh] flex-col items-center justify-center text-center text-muted-foreground">
                  <Search16Regular className="mb-2 h-6 w-6 opacity-50" />
                  <p className="text-[13px] font-medium text-foreground">No findings match this filter</p>
                  <button
                    type="button"
                    onClick={() => {
                      setFilter('all');
                      setQuery('');
                    }}
                    className="mt-1.5 text-[12px] font-medium text-[var(--accent-text)] hover:underline"
                  >
                    Clear filter
                  </button>
                </div>
              ) : (
                <div className={cn('grid gap-2.5', fullscreen ? 'grid-cols-1 lg:grid-cols-2' : 'grid-cols-1')}>
                  {visibleFindings.map((finding) => (
                    <FindingCard
                      key={finding.id}
                      finding={finding}
                      assessment={assessmentById.get(finding.id)}
                      onCopy={copyFinding}
                    />
                  ))}
                </div>
              )}
            </>
          )}
        </div>
      </div>
    );
  };

  if (isFullscreen) {
    return createPortal(
      <div className="fixed inset-0 z-[100] flex flex-col mica-shell animate-view-enter">
        <div className="flex items-center justify-between gap-3 border-b border-[var(--border-divider)] chrome-acrylic px-4 py-3">
          <div className="flex min-w-0 items-center gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg win-subsurface text-[var(--accent-text)]">
              <Icon className="h-5 w-5" />
            </div>
            <div className="min-w-0">
              <h2 className="truncate text-[15px] font-semibold tracking-tight text-foreground">
                {featureInfo.name}
              </h2>
              <div className="flex flex-wrap items-center gap-2 text-[11.5px] text-muted-foreground tabular-nums">
                <span className="font-medium text-foreground/80">{featureInfo.category}</span>
                <span>·</span>
                <span className="font-mono">
                  {counts.confirmed} confirmed · {counts.observation} observations
                </span>
              </div>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            {isRunning && (
              <div className="hidden items-center gap-1.5 rounded-md border border-[var(--accent-tint-border)] bg-[var(--accent-tint)] px-2.5 py-1 sm:flex">
                <SpinnerIos16Regular className="h-3.5 w-3.5 animate-spin text-[var(--accent-text)]" />
                <span className="font-mono text-[12px] font-medium tabular-nums text-[var(--accent-text)]">
                  {elapsed}s
                </span>
              </div>
            )}
            <div className="flex items-center rounded-md p-0.5 win-subsurface">
              <button
                type="button"
                onClick={() => setActiveTab('terminal')}
                className={cn(
                  'win-press flex items-center gap-1.5 rounded px-3 h-7 text-[12px] font-medium transition-colors',
                  activeTab === 'terminal'
                    ? 'bg-[var(--surface-card)] text-foreground shadow-sm border border-[var(--border-card)]'
                    : 'text-muted-foreground hover:text-foreground border border-transparent'
                )}
              >
                <WindowConsole20Regular className="h-3.5 w-3.5" />
                <span className="hidden sm:inline">Terminal</span>
              </button>
              <button
                type="button"
                onClick={() => setActiveTab('findings')}
                className={cn(
                  'win-press flex items-center gap-1.5 rounded px-3 h-7 text-[12px] font-medium transition-colors',
                  activeTab === 'findings'
                    ? 'bg-[var(--surface-card)] text-foreground shadow-sm border border-[var(--border-card)]'
                    : 'text-muted-foreground hover:text-foreground border border-transparent'
                )}
              >
                <ShieldError16Regular className="h-3.5 w-3.5" />
                <span className="hidden sm:inline">Findings</span>
                {counts.total > 0 && <span className="font-mono tabular-nums">({counts.total})</span>}
              </button>
            </div>
            <button
              type="button"
              onClick={() => setIsFullscreen(false)}
              className="win-press flex items-center gap-1.5 rounded-md px-3 h-8 text-[12px] font-medium win-control text-foreground"
            >
              <FullScreenMinimize16Regular className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Exit fullscreen</span>
            </button>
          </div>
        </div>

        <div className="relative min-h-[250px] flex-1 overflow-hidden content-layer">
          {activeTab === 'findings' ? (
            renderFindings(true)
          ) : (
            <>
              {renderTerminal()}
              {!pinned && logs.length > 0 && (
                <button
                  type="button"
                  onClick={jumpToLatest}
                  className="win-press absolute bottom-4 right-4 z-20 inline-flex items-center gap-1.5 rounded-md border border-white/15 bg-zinc-800/95 px-3 py-1.5 text-[11.5px] font-medium text-zinc-100 shadow-lg"
                >
                  <ArrowDown16Regular className="h-3.5 w-3.5" /> Jump to latest
                </button>
              )}
            </>
          )}
        </div>
      </div>,
      document.body
    );
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
      {/* Module Header & Setup */}
      <div className="shrink-0 border-b border-[var(--border-divider)] p-4 space-y-3">
        <div className="flex flex-col items-start justify-between gap-3 md:flex-row md:items-center">
          <div className="flex items-start gap-3 min-w-0">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg win-subsurface text-[var(--accent-text)]">
              <Icon className="h-5 w-5" />
            </div>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="truncate text-[15px] font-semibold tracking-tight text-foreground">
                  {featureInfo.name}
                </h3>
                <span className="shrink-0 rounded px-1.5 py-0.5 text-[11.5px] font-medium bg-[var(--accent-tint)] border border-[var(--accent-tint-border)] text-[var(--accent-text)]">
                  {featureInfo.category}
                </span>
                {featureInfo.budget && (
                  <span className="hidden shrink-0 items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[11.5px] tabular-nums bg-[var(--surface-control)] border border-[var(--border-card)] text-muted-foreground min-[1180px]:inline-flex">
                    <Clock16Regular className="h-3 w-3" /> {featureInfo.budget}
                  </span>
                )}
              </div>
              <p className="mt-0.5 text-[12px] leading-snug text-muted-foreground">
                {featureInfo.desc}
              </p>
            </div>
          </div>

          <div className="flex w-full items-center justify-end gap-2 md:w-auto shrink-0">
            <span
              className={cn(
                'inline-flex items-center gap-1.5 rounded-md border border-[var(--border-card)] bg-[var(--surface-control)] px-2.5 min-h-[32px] font-mono text-[11.5px] font-medium',
                status.text
              )}
            >
              {status.icon}
              {status.label}
            </span>

            {isRunning && (
              <div className="flex items-center gap-1.5 rounded-md border border-[var(--accent-tint-border)] bg-[var(--accent-tint)] px-2.5 min-h-[32px]">
                <SpinnerIos16Regular className="h-3.5 w-3.5 animate-spin text-[var(--accent-text)]" />
                <span className="font-mono text-[12px] font-medium tabular-nums text-[var(--accent-text)]">
                  {elapsed}s
                </span>
              </div>
            )}

            <button
              type="button"
              onClick={isRunning ? handleStop : handleStart}
              className={cn(
                'win-press flex items-center justify-center gap-1.5 whitespace-nowrap rounded-md px-4 min-h-[32px] text-[12.5px] font-medium transition-colors',
                isRunning
                  ? 'bg-destructive text-destructive-foreground hover:bg-destructive/90'
                  : 'bg-primary text-primary-foreground hover:bg-primary/90'
              )}
            >
              {isRunning ? (
                <Stop16Filled className="h-3.5 w-3.5" />
              ) : (
                <Play16Filled className="h-3.5 w-3.5" />
              )}
              {isRunning ? 'Stop module' : 'Run module'}
            </button>
          </div>
        </div>

        {setupOpen ? (
          <div className="rounded-lg border border-[var(--border-card)] bg-[var(--surface-layer)] p-3 space-y-2.5 max-h-[36vh] overflow-y-auto custom-scrollbar">
            <div className="flex items-center gap-2">
              <TargetArrow16Regular className="h-4 w-4 text-[var(--accent-text)] shrink-0" />
              <span className="text-[12px] font-medium text-foreground">Target and options</span>
              <button
                type="button"
                onClick={() => setConfigOpen((open) => !open)}
                aria-expanded={configOpen}
                className="win-press ml-auto inline-flex items-center gap-1.5 rounded-md px-2.5 h-7 text-[11.5px] font-medium win-control text-foreground"
              >
                <Options16Regular className="h-3.5 w-3.5" />
                {configOpen ? 'Hide options' : 'Module options'}
                <ChevronDown16Regular
                  className={cn('h-3.5 w-3.5 transition-transform', configOpen && 'rotate-180')}
                />
              </button>
              <button
                type="button"
                onClick={() => setSetupOpen(false)}
                title="Collapse setup"
                aria-label="Collapse setup"
                className="win-press inline-flex items-center justify-center rounded-md h-7 w-7 win-control text-muted-foreground hover:text-foreground"
              >
                <ChevronDown16Regular className="h-3.5 w-3.5 rotate-180" />
              </button>
            </div>

            <div className="flex items-center overflow-hidden rounded-md border border-[var(--border-control)] bg-[var(--surface-control)] focus-within:border-[var(--accent-indicator)] transition-colors">
              <span className="shrink-0 border-r border-[var(--border-divider)] px-3 py-2 font-mono text-[11.5px] font-medium text-muted-foreground">
                Target URL
              </span>
              <input
                type="text"
                placeholder="https://example.com"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && !isRunning && handleStart()}
                disabled={isRunning}
                className="flex-1 bg-transparent px-3 py-2 font-mono text-[13px] text-foreground outline-none disabled:opacity-50"
              />
            </div>

            {configOpen && (
              <div className="custom-scrollbar max-h-[26vh] overflow-y-auto pr-0.5">
                {renderModuleConfig()}
              </div>
            )}

            {featureInfo.evidence && (
              <div className="flex items-start gap-2 border-t border-[var(--border-divider)] pt-2.5 text-[11.5px] leading-snug text-muted-foreground">
                <ShieldCheckmark16Regular className="mt-[1px] h-3.5 w-3.5 shrink-0 text-success" />
                <span>
                  <span className="font-medium text-foreground">Evidence rule:</span>{' '}
                  {featureInfo.evidence}
                </span>
              </div>
            )}
          </div>
        ) : (
          <button
            type="button"
            onClick={() => setSetupOpen(true)}
            title="Expand target setup"
            className="flex w-full items-center gap-2 rounded-md border border-[var(--border-card)] bg-[var(--surface-control)] px-3 py-2 text-left transition-colors hover:bg-[var(--surface-control-hover)]"
          >
            <TargetArrow16Regular className="h-4 w-4 shrink-0 text-[var(--accent-text)]" />
            <span className="shrink-0 text-[11.5px] font-medium text-muted-foreground">Target</span>
            <span className="truncate font-mono text-[12px] text-foreground">
              {targetUrl || 'Not set — click to configure'}
            </span>
            {featureInfo.budget && (
              <span className="ml-auto hidden shrink-0 items-center gap-1 font-mono text-[11.5px] tabular-nums text-muted-foreground sm:inline-flex">
                <Clock16Regular className="h-3 w-3" /> {featureInfo.budget}
              </span>
            )}
            <Options16Regular
              className={cn(
                'h-3.5 w-3.5 shrink-0 text-muted-foreground',
                featureInfo.budget ? 'ml-1' : 'ml-auto'
              )}
            />
          </button>
        )}
      </div>

      {/* Output Tabs */}
      <div className="flex h-10 shrink-0 items-center gap-4 border-b border-[var(--border-divider)] bg-[var(--surface-layer)] px-4">
        <button
          type="button"
          onClick={() => setActiveTab('terminal')}
          className={cn(
            'relative flex items-center gap-1.5 h-full text-[12.5px] font-medium transition-colors',
            activeTab === 'terminal' ? 'text-foreground' : 'text-muted-foreground hover:text-foreground'
          )}
        >
          {activeTab === 'terminal' ? (
            <WindowConsole20Filled className="h-4 w-4 text-[var(--accent-text)]" />
          ) : (
            <WindowConsole20Regular className="h-4 w-4" />
          )}
          Live terminal
          {activeTab === 'terminal' && (
            <span
              aria-hidden="true"
              className="absolute inset-x-0 bottom-0 h-[2px] rounded-full bg-[var(--accent-indicator)]"
            />
          )}
        </button>

        <button
          type="button"
          onClick={() => setActiveTab('findings')}
          className={cn(
            'relative flex items-center gap-1.5 h-full text-[12.5px] font-medium transition-colors',
            activeTab === 'findings' ? 'text-foreground' : 'text-muted-foreground hover:text-foreground'
          )}
        >
          <ShieldError16Regular
            className={cn(
              'h-4 w-4',
              counts.confirmed > 0
                ? 'text-destructive'
                : activeTab === 'findings'
                  ? 'text-[var(--accent-text)]'
                  : ''
            )}
          />
          Findings
          {counts.total > 0 && (
            <span
              className={cn(
                'rounded px-1.5 py-0.5 text-[11.5px] font-mono tabular-nums border',
                counts.confirmed > 0
                  ? 'border-destructive/25 bg-destructive/10 text-destructive'
                  : 'border-[var(--border-card)] bg-[var(--surface-control)] text-muted-foreground'
              )}
            >
              {counts.total}
            </span>
          )}
          {newFindings > 0 && (
            <span className="rounded bg-destructive px-1.5 py-0.5 text-[11.5px] font-medium text-destructive-foreground tabular-nums">
              +{newFindings}
            </span>
          )}
          {activeTab === 'findings' && (
            <span
              aria-hidden="true"
              className="absolute inset-x-0 bottom-0 h-[2px] rounded-full bg-[var(--accent-indicator)]"
            />
          )}
        </button>

        <div className="ms-auto flex items-center gap-1.5">
          <span className="hidden rounded border border-[var(--border-card)] bg-[var(--surface-control)] px-2 py-0.5 font-mono text-[11.5px] tabular-nums text-muted-foreground sm:inline">
            {logs.length} {logs.length === 1 ? 'line' : 'lines'}
          </span>

          {(logs.length > 0 || findings.length > 0) && (
            <button
              type="button"
              onClick={() => setIsFullscreen(true)}
              className="win-press flex items-center gap-1 rounded px-2 h-7 text-[11.5px] font-medium win-control text-foreground"
            >
              <FullScreenMaximize16Regular className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Fullscreen</span>
            </button>
          )}

          <div className="mx-0.5 h-4 w-px bg-[var(--border-divider)]" />
          <button
            type="button"
            onClick={handleCopy}
            className="p-1.5 rounded text-muted-foreground transition-colors hover:bg-[var(--surface-subtle-hover)] hover:text-foreground"
            title="Copy log"
            aria-label="Copy log"
          >
            <Copy16Regular className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={handleExport}
            className="p-1.5 rounded text-muted-foreground transition-colors hover:bg-[var(--surface-subtle-hover)] hover:text-foreground"
            title="Export report"
            aria-label="Export report"
          >
            <ArrowDownload16Regular className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={handleClear}
            className="p-1.5 rounded text-muted-foreground transition-colors hover:bg-[var(--surface-subtle-hover)] hover:text-destructive"
            title="Clear results"
            aria-label="Clear results"
          >
            <Delete16Regular className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {/* Content Area */}
      <div className="relative flex-1 overflow-hidden">
        {activeTab === 'findings' ? (
          renderFindings(false)
        ) : (
          <>
            {renderTerminal()}
            {!pinned && logs.length > 0 && (
              <button
                type="button"
                onClick={jumpToLatest}
                className="win-press absolute bottom-4 right-4 z-20 inline-flex items-center gap-1.5 rounded-md border border-white/15 bg-zinc-800/95 px-3 py-1.5 text-[11.5px] font-medium text-zinc-100 shadow-lg"
              >
                <ArrowDown16Regular className="h-3.5 w-3.5" /> Jump to latest
              </button>
            )}
          </>
        )}
      </div>
    </div>
  );
}
