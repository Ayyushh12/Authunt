import { useState, useRef, useEffect, useCallback, useMemo } from 'react';
import { createPortal } from 'react-dom';
import {
    Terminal, Play, Square, Copy, Trash2, Download, Settings2, ShieldAlert,
    Crosshair, Activity, Maximize2, Minimize2, Database, Key, Globe, FileCode,
    Info, ShieldCheck, ArrowDown, Search, CheckCircle2, AlertTriangle, XCircle, Clock,
    ChevronDown, Sparkles, RefreshCw, Loader2
} from 'lucide-react';
import { cn } from '@/lib/utils';
import { localApi } from '@/lib/api';
import { useSettingsStore } from '@/store/settings';
import { toast } from 'sonner';

export interface FeatureInfo {
    id: string;
    name: string;
    icon: any;
    severity: string;
    desc: string;
    tags: string[];
    /** Human-readable time budget enforced by the module. */
    budget?: string;
    /** What the module requires before it will report a confirmed finding. */
    evidence?: string;
    /** Honest limitation of the module, shown when the result is empty. */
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

const SEVERITY_META: Record<Severity, {
    label: string;
    text: string;
    border: string;
    bg: string;
    dot: string;
}> = {
    critical: { label: 'Confirmed · Critical', text: 'text-red-400', border: 'border-red-500/25', bg: 'bg-red-500/[0.04]', dot: 'bg-red-400' },
    high: { label: 'Confirmed · High', text: 'text-orange-400', border: 'border-orange-500/25', bg: 'bg-orange-500/[0.04]', dot: 'bg-orange-400' },
    medium: { label: 'Confirmed · Medium', text: 'text-amber-300', border: 'border-amber-500/25', bg: 'bg-amber-500/[0.04]', dot: 'bg-amber-300' },
    low: { label: 'Confirmed · Low', text: 'text-sky-300', border: 'border-sky-500/25', bg: 'bg-sky-500/[0.04]', dot: 'bg-sky-300' },
    success: { label: 'Verified observation', text: 'text-emerald-400', border: 'border-emerald-500/25', bg: 'bg-emerald-500/[0.04]', dot: 'bg-emerald-400' },
    warn: { label: 'Needs manual review', text: 'text-yellow-400', border: 'border-yellow-500/25', bg: 'bg-yellow-500/[0.04]', dot: 'bg-yellow-400' },
};

const SEVERITY_RANK: Record<Severity, number> = {
    critical: 6, high: 5, medium: 4, low: 3, warn: 2, success: 1,
};

const FILTERS: Array<{ id: FindingsFilter; label: string }> = [
    { id: 'all', label: 'All' },
    { id: 'confirmed', label: 'Confirmed' },
    { id: 'review', label: 'Review' },
    { id: 'observation', label: 'Observations' },
];

function findingClass(severity: Severity): FindingClass {
    if (severity === 'success') return 'observation';
    if (severity === 'warn') return 'review';
    return 'confirmed';
}

function CategoryIcon({ category, className }: { category: Finding['category']; className?: string }) {
    const props = { className: cn('w-4 h-4', className) };
    switch (category) {
        case 'auth': return <Key {...props} />;
        case 'data': return <Database {...props} />;
        case 'network': return <Globe {...props} />;
        case 'code': return <FileCode {...props} />;
        default: return <Activity {...props} />;
    }
}

function FindingCard({ finding, assessment, onCopy }: { finding: Finding; assessment?: FindingAssessment; onCopy: (finding: Finding) => void }) {
    const meta = SEVERITY_META[finding.severity] ?? SEVERITY_META.warn;
    return (
        <div className={cn(
            'relative overflow-hidden rounded-xl border bg-[#0a0a0a] p-4 transition-colors hover:border-white/20',
            meta.bg, meta.border,
        )}>
            <div className="mb-2 flex flex-wrap items-center gap-2">
                <span className={cn('inline-flex items-center gap-1.5 text-[10px] font-black uppercase tracking-wider', meta.text)}>
                    <span className={cn('h-1.5 w-1.5 rounded-full', meta.dot)} />
                    {meta.label}
                </span>
                <span className="inline-flex items-center gap-1 rounded border border-white/10 px-1.5 py-0.5 text-[9px] uppercase tracking-wider text-muted-foreground/70">
                    <CategoryIcon category={finding.category} className="h-3 w-3" />
                    {finding.category}
                </span>
                <span className="ml-auto font-mono text-[10px] text-muted-foreground/50">{finding.timestamp.toLocaleTimeString()}</span>
                <button
                    type="button"
                    onClick={() => onCopy(finding)}
                    title="Copy finding"
                    className="rounded p-1 text-muted-foreground/50 transition-colors hover:bg-white/5 hover:text-foreground"
                >
                    <Copy className="h-3.5 w-3.5" />
                </button>
            </div>

            <p className="break-words text-[13px] font-semibold leading-relaxed tracking-wide text-white/90">
                {finding.message}
            </p>

            {assessment && finding.severity !== 'success' && (
                <div className="mt-3 space-y-2 rounded-lg border border-primary/15 bg-primary/[0.03] p-3">
                    <div className="flex flex-wrap items-center gap-2">
                        <Sparkles className="h-3.5 w-3.5 text-primary/80" />
                        <span className="text-[10px] font-black uppercase tracking-wider text-primary/90">Triage guidance</span>
                        <span className={cn(
                            'rounded border px-1.5 py-0.5 text-[9px] font-bold uppercase tracking-wider',
                            assessment.confidence === 'high'
                                ? 'border-emerald-500/25 bg-emerald-500/10 text-emerald-400'
                                : assessment.confidence === 'medium'
                                    ? 'border-amber-500/25 bg-amber-500/10 text-amber-300'
                                    : 'border-border/40 bg-muted/20 text-muted-foreground',
                        )}>
                            {assessment.confidence} confidence
                        </span>
                    </div>
                    <p className="text-[11.5px] leading-relaxed text-muted-foreground">{assessment.impact}</p>

                    {assessment.verification.length > 0 && (
                        <details open>
                            <summary className="cursor-pointer select-none text-[10px] font-bold uppercase tracking-wider text-foreground/60 hover:text-foreground">
                                How to verify ({assessment.verification.length})
                            </summary>
                            <ol className="mt-1.5 space-y-1">
                                {assessment.verification.map((step, index) => (
                                    <li key={index} className="flex gap-2 text-[11px] leading-snug text-muted-foreground/90">
                                        <span className="shrink-0 font-mono text-primary/70">{index + 1}.</span>
                                        <span>{step}</span>
                                    </li>
                                ))}
                            </ol>
                        </details>
                    )}

                    {assessment.remediation.length > 0 && (
                        <details>
                            <summary className="cursor-pointer select-none text-[10px] font-bold uppercase tracking-wider text-foreground/60 hover:text-foreground">
                                Fix ({assessment.remediation.length})
                            </summary>
                            <ul className="mt-1.5 space-y-1">
                                {assessment.remediation.map((step, index) => (
                                    <li key={index} className="flex gap-2 text-[11px] leading-snug text-muted-foreground/90">
                                        <span className="mt-[6px] h-1 w-1 shrink-0 rounded-full bg-primary/60" />
                                        <span>{step}</span>
                                    </li>
                                ))}
                            </ul>
                        </details>
                    )}
                </div>
            )}

            <details className="group mt-3">
                <summary className="cursor-pointer select-none text-[10px] font-bold uppercase tracking-wider text-muted-foreground/60 transition-colors hover:text-muted-foreground">
                    Raw evidence
                </summary>
                <pre className="mt-2 max-h-56 overflow-auto rounded-lg border border-white/5 bg-[#060606] p-3 font-mono text-[11px] whitespace-pre-wrap break-all text-muted-foreground">
                    {finding.raw}
                </pre>
            </details>
        </div>
    );
}

export function AdvancedScan({ featureId, featureInfo }: { featureId: string; featureInfo: FeatureInfo }) {
    const [isRunning, setIsRunning] = useState(false);
    const [runState, setRunState] = useState<RunState>('idle');
    const [logs, setLogs] = useState<string[]>([]);
    const [findings, setFindings] = useState<Finding[]>([]);
    const [activeTab, setActiveTab] = useState<'terminal' | 'findings'>('terminal');
    const [isFullscreen, setIsFullscreen] = useState(false);
    const [newFindings, setNewFindings] = useState(0);
    const [filter, setFilter] = useState<FindingsFilter>('all');
    const [query, setQuery] = useState('');
    // Setup collapses after a run starts so the terminal/findings get the room.
    const [setupOpen, setSetupOpen] = useState(true);
    // Module tuning is collapsed by default so the terminal always gets room.
    const [configOpen, setConfigOpen] = useState(false);

    // Config state
    const [targetUrl, setTargetUrl] = useState('');
    const [config, setConfig] = useState<Record<string, any>>({});

    const [elapsed, setElapsed] = useState(0);
    const [pinned, setPinned] = useState(true);
    const [triage, setTriage] = useState<TriagePayload | null>(null);
    const [triageState, setTriageState] = useState<TriageState>('idle');

    const abortRef = useRef<AbortController | null>(null);
    const scrollRef = useRef<HTMLDivElement>(null);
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

    // Only follow the log tail when the operator is already at the bottom.
    useEffect(() => {
        if (activeTab === 'terminal' && pinnedRef.current && scrollRef.current) {
            const el = scrollRef.current;
            el.scrollTop = el.scrollHeight;
        }
    }, [logs, activeTab, isFullscreen]);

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
            timerRef.current = setInterval(() => setElapsed(e => e + 1), 1000);
        } else {
            if (timerRef.current) clearInterval(timerRef.current);
        }
        return () => { if (timerRef.current) clearInterval(timerRef.current); };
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
            .filter(finding => filter === 'all' || findingClass(finding.severity) === filter)
            .filter(finding => !needle
                || finding.message.toLowerCase().includes(needle)
                || finding.raw.toLowerCase().includes(needle))
            .slice()
            .sort((a, b) => (
                SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]
                || b.timestamp.getTime() - a.timestamp.getTime()
            ));
    }, [findings, filter, query]);

    const handleScroll = useCallback(() => {
        const el = scrollRef.current;
        if (!el) return;
        const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 56;
        pinnedRef.current = nearBottom;
        setPinned(prev => (prev === nearBottom ? prev : nearBottom));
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

    const copyFinding = useCallback((finding: Finding) => {
        const assessment = triage?.assessments.find(item => item.id === finding.id);
        const parts = [finding.raw];
        if (assessment) {
            parts.push('', `Impact: ${assessment.impact}`, '', 'Verification:');
            assessment.verification.forEach((step, index) => parts.push(`${index + 1}. ${step}`));
            if (assessment.remediation.length > 0) {
                parts.push('', 'Remediation:');
                assessment.remediation.forEach(step => parts.push(`- ${step}`));
            }
        }
        navigator.clipboard.writeText(parts.join('\n'));
        toast.success('Finding copied to clipboard');
    }, [triage]);

    const handleExport = useCallback(() => {
        const report = [
            `# ${featureInfo.name} — Authunt report`,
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
            ...(triage ? [
                '## AI triage',
                '',
                `- Provider: ${triage.provider} / ${triage.model}${triage.cached ? ' (cached)' : ''}`,
                `- Scope: ${triage.scope}`,
                `- Mode: ${triage.aiAssisted ? 'AI-assisted, evidence-grounded' : 'Deterministic fallback (no model output used)'}`,
                '',
                triage.overview,
                '',
                `**Priority:** ${triage.priority}`,
                '',
                ...(triage.nextSteps.length > 0
                    ? ['**Next steps:**', '', ...triage.nextSteps.map(step => `- ${step}`), '']
                    : []),
            ] : []),
            '## Findings',
            '',
            ...(findings.length === 0
                ? ['_No findings were reported. See the raw log for the evidence trail._']
                : findings
                    .slice()
                    .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity])
                    .map(f => {
                        const assessment = triage?.assessments.find(item => item.id === f.id);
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
                                    ...assessment.remediation.map(step => `- ${step}`),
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
        if (m.includes('jwt') || m.includes('token') || m.includes('auth') || m.includes('cookie') || m.includes('key')) return 'auth';
        if (m.includes('sql') || m.includes('database') || m.includes('.env') || m.includes('secret') || m.includes('backup')) return 'data';
        if (m.includes('cors') || m.includes('waf') || m.includes('redirect') || m.includes('host') || m.includes('takeover')) return 'network';
        if (m.includes('xss') || m.includes('ssti') || m.includes('git') || m.includes('rce') || m.includes('injection')) return 'code';
        return 'general';
    };

    const parseNewFinding = (line: string) => {
        let severity: Finding['severity'] | null = null;
        // A line such as "[SUCCESS] [HIGH] ..." is a high-severity finding, not
        // an observation: always parse the highest severity token first.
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
                if (activeTabRef.current !== 'findings') setNewFindings(n => n + 1);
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

    const requestTriage = useCallback(async (token: number, target: string) => {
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
                findings: list.map(finding => ({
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
        // A newer run invalidates this response.
        if (token !== runTokenRef.current) return;
        if (error || !data) {
            setTriage(null);
            setTriageState('unavailable');
            return;
        }
        setTriage(data as TriagePayload);
        setTriageState('ready');
    }, [featureId]);

    const handleStart = async () => {
        if (!targetUrl) { toast.error('Enter a target URL'); return; }
        let url = targetUrl.trim();
        if (!url.startsWith('http://') && !url.startsWith('https://')) url = `https://${url}`;
        setTargetUrl(url);

        setIsRunning(true);
        setRunState('running');
        setSetupOpen(false);
        setConfigOpen(false);
        setLogs([`[INFO] Initializing ${featureInfo.name} engine...`, `[DEBUG] Live target acquired: ${url}`]);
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
            const clean = incoming.map(l => l.replace(/\r$/, '')).filter(l => l.trim().length > 0);
            if (clean.length === 0) return;
            setLogs(prev => [...prev, ...clean]);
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
            // Buffer partial lines so a chunk boundary never truncates or
            // half-parses a finding.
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
            // Grounded AI triage runs after the evidence is complete; it can
            // never add findings and the deterministic guidance is already
            // present if the provider is unavailable.
            void requestTriage(runToken, url);
            if (confirmedCountRef.current > 0) {
                setActiveTab('findings');
            } else {
                toast.message('Scan complete', {
                    description: 'No confirmed findings. Open the terminal to read the evidence trail.',
                });
            }
        } catch (error: any) {
            if (error.name === 'AbortError') {
                setRunState('aborted');
                setLogs(prev => [...prev, '[WARN] Execution aborted by operator. Partial results are kept.']);
            } else {
                setRunState('error');
                setLogs(prev => [...prev, `[ERROR] ${error.message}`]);
                toast.error(`Execution failed: ${error.message}`);
            }
        } finally {
            setIsRunning(false);
            abortRef.current = null;
        }
    };

    const inputClasses = 'w-full bg-background/50 border border-border/40 font-mono text-[11px] rounded p-2 outline-none focus:border-primary/50 focus:bg-primary/5 text-foreground transition-all';
    const selectClasses = 'w-full bg-black/60 border border-border/40 text-[11px] font-medium rounded p-2 outline-none focus:border-primary/50 focus:bg-primary/5 text-foreground transition-all cursor-pointer [&>option]:bg-[#0a0a0a] [&>option]:text-white';

    const renderConfigNote = (text: string) => (
        <div className="flex items-start gap-2 rounded-lg border border-border/30 bg-black/30 p-3 text-[11px] leading-snug text-muted-foreground">
            <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-primary/60" />
            <span>{text}</span>
        </div>
    );

    const renderModuleConfig = () => {
        const wrapLabel = (text: string) => (
            <label className="mb-1.5 flex items-center gap-1.5 text-[10px] font-bold uppercase tracking-wider text-muted-foreground">
                <Settings2 className="h-3 w-3 text-primary/70" />{text}
            </label>
        );

        switch (featureId) {
            case 'fuzzer':
                return (
                    <div className="mt-3 flex flex-col gap-3 border-t border-border/20 pt-3">
                        <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
                            <div className="flex flex-col">
                                {wrapLabel('Mutation Depth')}
                                <select className={selectClasses} value={config.depth || '2'} onChange={(e) => setConfig({ ...config, depth: e.target.value })} disabled={isRunning}>
                                    <option value="1">L1 · Fast surface (~12s)</option>
                                    <option value="2">L2 · Smart mutation (~30s)</option>
                                    <option value="3">L3 · Deep mastery (~48s)</option>
                                </select>
                            </div>
                            <div className="flex flex-col">
                                {wrapLabel('Target Extensions')}
                                <select className={selectClasses} value={config.ext || 'common'} onChange={(e) => setConfig({ ...config, ext: e.target.value })} disabled={isRunning}>
                                    <option value="common">High value (.php, .bak, .json, .env)</option>
                                    <option value="all">Universal (all known dev extensions)</option>
                                    <option value="none">Directories only</option>
                                </select>
                            </div>
                            <div className="flex flex-col">
                                {wrapLabel('Concurrency')}
                                <select className={selectClasses} value={config.threads || '20'} onChange={(e) => setConfig({ ...config, threads: e.target.value })} disabled={isRunning}>
                                    <option value="5">5 workers · stealth</option>
                                    <option value="20">20 workers · balanced</option>
                                    <option value="50">50 workers · loud</option>
                                </select>
                            </div>
                        </div>
                        <div className="flex flex-col">
                            {wrapLabel('Context Hint (optional)')}
                            <input
                                type="text"
                                placeholder="e.g. 'Hospital portal, patient records, doctor dashboard'"
                                className={inputClasses}
                                value={config.aiPrompt || ''}
                                onChange={(e) => setConfig({ ...config, aiPrompt: e.target.value })}
                                disabled={isRunning}
                            />
                            <p className="mt-1.5 text-[10px] leading-snug text-muted-foreground/60">
                                The hint only seeds candidate paths. Static filters, soft-404 calibration and content proofs still decide what is reported. At depth 2+, a bounded parameter-discovery phase compares each candidate against two random-parameter controls.
                            </p>
                        </div>
                    </div>
                );
            case '403-engine':
                return (
                    <div className="mt-3 flex flex-col gap-3 border-t border-border/20 pt-3">
                        <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
                            <div className="col-span-2 flex flex-col">
                                {wrapLabel('Restricted path override')}
                                <input type="text" placeholder="/admin, /api/v1/private, /_next/data" className={inputClasses} value={config.path || ''} onChange={(e) => setConfig({ ...config, path: e.target.value })} disabled={isRunning} />
                            </div>
                            <div className="flex flex-col">
                                {wrapLabel('Bypass strategy')}
                                <select className={selectClasses} value={config.strategy || 'all'} onChange={(e) => setConfig({ ...config, strategy: e.target.value })} disabled={isRunning}>
                                    <option value="all">Full arsenal (encodings, headers, pathing)</option>
                                    <option value="headers">HTTP header spoofing only</option>
                                    <option value="unicode">Unicode / URL normalization only</option>
                                </select>
                            </div>
                        </div>
                        {renderConfigNote('Runs only when the target actually returns 401/403/redirect. An already-public 200 page exits with an explanation instead of claiming a bypass.')}
                    </div>
                );
            case 'waf':
                return (
                    <div className="mt-3 flex flex-col gap-3 border-t border-border/20 pt-3">
                        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                            <div className="flex flex-col">
                                {wrapLabel('Provocation level')}
                                <select className={selectClasses} value={config.level || 'active'} onChange={(e) => setConfig({ ...config, level: e.target.value })} disabled={isRunning}>
                                    <option value="passive">Passive fingerprint (no payloads)</option>
                                    <option value="active">Active block trigger (XSS/SQLi probes)</option>
                                </select>
                            </div>
                            <div className="flex flex-col">
                                {wrapLabel('Evasion encoding')}
                                <select className={selectClasses} value={config.encoding || 'double'} onChange={(e) => setConfig({ ...config, encoding: e.target.value })} disabled={isRunning}>
                                    <option value="double">Double URL encoding</option>
                                    <option value="unicode">Unicode obfuscation</option>
                                    <option value="null">Null-byte encapsulation</option>
                                    <option value="json">JSON body discrepancy</option>
                                </select>
                            </div>
                        </div>
                        {renderConfigNote('Only a payload the target actually blocks is used to test evasion. A reflected payload is never called a bypass on its own.')}
                    </div>
                );
            case 'jwt':
                return (
                    <div className="mt-3 flex flex-col gap-3 border-t border-border/20 pt-3">
                        <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
                            <div className="col-span-2 flex w-full flex-col">
                                {wrapLabel('JWT / DPoP token (optional)')}
                                <input type="text" placeholder="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..." className={inputClasses} value={config.token || ''} onChange={(e) => setConfig({ ...config, token: e.target.value })} disabled={isRunning} />
                            </div>
                            <div className="flex flex-col">
                                {wrapLabel('Signature tests')}
                                <select className={selectClasses} value={config.attack || 'all'} onChange={(e) => setConfig({ ...config, attack: e.target.value })} disabled={isRunning}>
                                    <option value="all">Full spectrum (alg:none, empty signature, confusion)</option>
                                    <option value="none">alg:none & weak parameters only</option>
                                    <option value="confusion">Asymmetric → symmetric confusion (RS→HS)</option>
                                </select>
                            </div>
                        </div>
                        {renderConfigNote('Active forgery tests only run after the token is proven to open a protected response. Tokens discovered in the page are reviewed structurally only. Weak HS256 secrets are matched offline against a curated corpus and target-derived guesses.')}
                    </div>
                );
            case 'cms':
                return (
                    <div className="mt-3 flex flex-col gap-3 border-t border-border/20 pt-3">
                        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                            <div className="flex flex-col">
                                {wrapLabel('Aggressiveness')}
                                <select className={selectClasses} value={config.aggressiveness || 'high'} onChange={(e) => setConfig({ ...config, aggressiveness: e.target.value })} disabled={isRunning}>
                                    <option value="high">Aggressive (API leaks + plugin enumeration)</option>
                                    <option value="low">Passive (technology fingerprinting only)</option>
                                </select>
                            </div>
                            <div className="flex flex-col">
                                {wrapLabel('Framework')}
                                <select className={selectClasses} value={config.framework || 'auto'} onChange={(e) => setConfig({ ...config, framework: e.target.value })} disabled={isRunning}>
                                    <option value="auto">Auto-detect stack</option>
                                    <option value="wordpress">Force WordPress checks</option>
                                    <option value="drupal">Force Drupal checks</option>
                                    <option value="joomla">Force Joomla checks</option>
                                </select>
                            </div>
                        </div>
                        {renderConfigNote('Technology detection reuses the fingerprint layer. Plugin readmes and version banners are reported as observations, not vulnerabilities.')}
                    </div>
                );
            case 'logger':
                return (
                    <div className="mt-3 flex flex-col gap-3 border-t border-border/20 pt-3">
                        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                            <div className="flex flex-col">
                                {wrapLabel('Trace intensity')}
                                <select className={selectClasses} value={config.intensity || 'deep'} onChange={(e) => setConfig({ ...config, intensity: e.target.value })} disabled={isRunning}>
                                    <option value="deep">Deep (method matrix, SSTI, redirects, CORS)</option>
                                    <option value="light">Light (method enumeration only)</option>
                                </select>
                            </div>
                            <div className="flex flex-col">
                                {wrapLabel('CORS auditing')}
                                <select className={selectClasses} value={config.cors || 'aggressive'} onChange={(e) => setConfig({ ...config, cors: e.target.value })} disabled={isRunning}>
                                    <option value="aggressive">Aggressive (arbitrary & null Origin trust)</option>
                                    <option value="disabled">Disabled</option>
                                </select>
                            </div>
                        </div>
                        {renderConfigNote('PUT/DELETE/PATCH/POST are sent to a random non-existent path so the module cannot modify real data. TRACE and XST need a canary echo to count.')}
                    </div>
                );
            case 'timestamp':
                return (
                    <div className="mt-3 flex flex-col gap-3 border-t border-border/20 pt-3">
                        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                            <div className="flex flex-col">
                                {wrapLabel('Cache tactic')}
                                <select className={selectClasses} value={config.tactic || 'unkeyed'} onChange={(e) => setConfig({ ...config, tactic: e.target.value })} disabled={isRunning}>
                                    <option value="unkeyed">Unkeyed header poisoning</option>
                                    <option value="delimiter">Path delimiter confusion (%00, ;, %2e)</option>
                                    <option value="smuggle">Cache smuggling (informational only)</option>
                                </select>
                            </div>
                        </div>
                        {config.tactic === 'smuggle'
                            ? renderConfigNote('Smuggling needs a desync-capable front end and a second request to prove. This run tests cache-key and deception behaviour instead of simulating a desync.')
                            : renderConfigNote('Poisoning is only confirmed when the canary survives a same-key replay and the response shows a cache hit (Age / X-Cache).')}
                    </div>
                );
            case 'nessus':
                return (
                    <div className="mt-3 flex flex-col gap-3 border-t border-border/20 pt-3">
                        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                            <div className="flex flex-col">
                                {wrapLabel('Exposure scope')}
                                <select className={selectClasses} value={config.scope || 'all'} onChange={(e) => setConfig({ ...config, scope: e.target.value })} disabled={isRunning}>
                                    <option value="all">All curated sensitive paths</option>
                                    <option value="configs">Environment & cloud exposure (.env, .aws)</option>
                                    <option value="repo">Unsealed repositories (.git/.svn)</option>
                                </select>
                            </div>
                        </div>
                        {renderConfigNote('Every candidate is re-validated with the canonical content rules. Standard metadata such as robots.txt and sitemap.xml is never reported as a finding.')}
                    </div>
                );
            case 'rate-limit':
                return (
                    <div className="mt-3 flex flex-col gap-3 border-t border-border/20 pt-3">
                        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                            <div className="flex flex-col">
                                {wrapLabel('Burst size')}
                                <select className={selectClasses} value={config.burst || '30'} onChange={(e) => setConfig({ ...config, burst: e.target.value })} disabled={isRunning}>
                                    <option value="10">10 requests · quiet</option>
                                    <option value="20">20 requests · balanced</option>
                                    <option value="30">30 requests · default</option>
                                    <option value="50">50 requests · loud</option>
                                </select>
                            </div>
                        </div>
                        {renderConfigNote('A header or method bypass is only reported when a paired control request is still rate-limited at the same moment.')}
                    </div>
                );
            default:
                return (
                    <div className="mt-3 border-t border-border/20 pt-3">
                        {renderConfigNote('This module runs with calibrated defaults. No tuning is required.')}
                    </div>
                );
        }
    };

    const Icon = featureInfo.icon;
    const sevTone: Record<string, string> = {
        critical: 'from-red-600/20 to-transparent border-red-500/20',
        high: 'from-orange-600/20 to-transparent border-orange-500/20',
        medium: 'from-yellow-600/20 to-transparent border-yellow-500/20',
        low: 'from-sky-600/20 to-transparent border-sky-500/20',
    };
    const sevText: Record<string, string> = { critical: 'text-red-400', high: 'text-orange-400', medium: 'text-yellow-400', low: 'text-sky-400' };
    const sevBg: Record<string, string> = { critical: 'bg-red-500/15 ring-red-500/30', high: 'bg-orange-500/15 ring-orange-500/30', medium: 'bg-yellow-500/15 ring-yellow-500/30', low: 'bg-sky-500/15 ring-sky-500/30' };

    const statusMeta: Record<RunState, { label: string; text: string; dot: string }> = {
        idle: { label: 'Standby', text: 'text-muted-foreground', dot: 'bg-muted-foreground/60' },
        running: { label: 'Scanning', text: 'text-primary', dot: 'bg-primary animate-pulse' },
        done: { label: 'Complete', text: 'text-emerald-400', dot: 'bg-emerald-400' },
        aborted: { label: 'Stopped', text: 'text-amber-400', dot: 'bg-amber-400' },
        error: { label: 'Failed', text: 'text-red-400', dot: 'bg-red-400' },
    };
    const status = statusMeta[runState];

    const highlightLog = (text: string) => {
        const parts = text.split(/(HTTP \d{3}|\bCRITICAL\b|\bHIGH\b|\bFATAL\b|\bBLOCKED\b|ACCESS DENIED|\bLIVE\b|\bCONFIRMED\b)/g);
        return parts.map((part, index) => {
            if (/^HTTP \d{3}$/.test(part)) return <span key={index} className="font-bold text-neutral-400">{part}</span>;
            if (part === 'LIVE') return <span key={index} className="animate-pulse font-black text-emerald-400">{part}</span>;
            if (/^(CRITICAL|HIGH|FATAL|CONFIRMED)$/.test(part)) return <span key={index} className="font-black text-red-400 underline decoration-red-500/50">{part}</span>;
            if (/^(BLOCKED|ACCESS DENIED)$/.test(part)) return <span key={index} className="font-black text-amber-400">{part}</span>;
            return <span key={index}>{part}</span>;
        });
    };

    const renderTerminal = () => (
        <div
            ref={scrollRef}
            onScroll={handleScroll}
            className="absolute inset-0 overflow-y-auto custom-scrollbar p-4 font-mono text-[13px] leading-relaxed"
            style={{ backgroundImage: 'radial-gradient(ellipse at 50% 0%, rgba(139,92,246,0.02) 0%, transparent 80%)' }}
        >
            {logs.length === 0 ? (
                <div className="flex h-full select-none flex-col items-center justify-center gap-4 px-6 text-center text-muted-foreground/30">
                    <div className="flex h-20 w-20 items-center justify-center rounded-2xl border border-border/10 bg-muted/5 shadow-inner">
                        <Terminal className="h-8 w-8 opacity-50" />
                    </div>
                    <div className="max-w-md space-y-2">
                        <p className="text-sm font-semibold text-muted-foreground/50">Engine standby</p>
                        <p className="text-[11px] leading-relaxed text-muted-foreground/40">
                            Enter a target and execute. Findings appear only after the module validates them against its baseline.
                        </p>
                        {featureInfo.budget && (
                            <p className="inline-flex items-center gap-1.5 rounded-full border border-border/30 bg-black/30 px-2.5 py-1 text-[10px] font-mono text-muted-foreground/60">
                                <Clock className="h-3 w-3" /> Time budget {featureInfo.budget}
                            </p>
                        )}
                    </div>
                </div>
            ) : (
                <div className="pb-6">
                    {logs.map((log, i) => {
                        const lineType = getLineType(log);
                        return (
                            <div key={i} className={cn(
                                'flex gap-4 rounded px-2 py-0.5 transition-colors hover:bg-white/[0.03]',
                                lineType === 'success' && 'bg-emerald-500/[0.03]',
                                (lineType === 'error' || lineType === 'critical') && 'bg-red-500/[0.05]',
                            )}>
                                <span className="w-8 shrink-0 select-none text-right font-medium tabular-nums text-white/10">
                                    {i + 1}
                                </span>
                                {lineType === 'indent' ? (
                                    <span className="break-all border-l border-white/10 pl-3 text-muted-foreground/60">{highlightLog(log)}</span>
                                ) : (
                                    <span className={cn('break-all text-[12.5px] font-medium tracking-tight', lineColors[lineType])}>
                                        {highlightLog(log)}
                                    </span>
                                )}
                            </div>
                        );
                    })}
                    {isRunning && (
                        <div className="mt-1 flex gap-4 px-2 py-0.5">
                            <span className="w-8 shrink-0 select-none text-right font-medium tabular-nums text-white/10">
                                {logs.length + 1}
                            </span>
                            <span className="animate-pulse font-bold text-primary">_</span>
                        </div>
                    )}
                </div>
            )}
        </div>
    );

    const renderEmptyFindings = () => {
        let icon = <ShieldAlert className="h-8 w-8 text-muted-foreground/40" />;
        let title = 'Awaiting intelligence';
        let body = 'Enter a target and execute the module. Nothing is listed until the engine has evidence.';

        if (runState === 'running') {
            icon = <Activity className="h-8 w-8 animate-pulse text-primary/70" />;
            title = 'Scanning — evidence first';
            body = 'The module is validating responses against its baseline. Soft-404 shells, reflected payloads and unconfirmed candidates are filtered before they reach this list.';
        } else if (runState === 'done') {
            icon = <CheckCircle2 className="h-8 w-8 text-emerald-400/70" />;
            title = 'No confirmed findings';
            body = 'The module completed without a verified finding. This is a real result: candidates that failed the evidence rule were discarded, not hidden. Read the terminal for the evidence trail.';
        } else if (runState === 'aborted') {
            icon = <AlertTriangle className="h-8 w-8 text-amber-400/70" />;
            title = 'Scan stopped early';
            body = 'The run was aborted before completion. Any result above is partial; re-run the module to finish the assessment.';
        } else if (runState === 'error') {
            icon = <XCircle className="h-8 w-8 text-red-400/70" />;
            title = 'Scan could not complete';
            body = 'The engine hit an error before it could finish. Check the terminal for the failing request or configuration.';
        }

        return (
            <div className="flex min-h-[46vh] flex-col items-center justify-center px-6 text-center">
                <div className="mb-5 flex h-16 w-16 items-center justify-center rounded-2xl border border-white/5 bg-white/[0.03] shadow-xl">
                    {icon}
                </div>
                <h3 className="mb-2 text-lg font-bold text-white">{title}</h3>
                <p className="max-w-lg text-[12px] leading-relaxed text-muted-foreground">{body}</p>

                {(featureInfo.evidence || featureInfo.note) && (
                    <div className="mt-6 w-full max-w-lg space-y-2 text-left">
                        {featureInfo.evidence && (
                            <div className="flex items-start gap-2 rounded-lg border border-emerald-500/15 bg-emerald-500/[0.03] p-3 text-[11px] leading-snug text-muted-foreground">
                                <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400/80" />
                                <span><span className="font-semibold text-emerald-400/90">Evidence rule:</span> {featureInfo.evidence}</span>
                            </div>
                        )}
                        {featureInfo.note && (
                            <div className="flex items-start gap-2 rounded-lg border border-border/30 bg-black/30 p-3 text-[11px] leading-snug text-muted-foreground/80">
                                <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-primary/60" />
                                <span><span className="font-semibold text-foreground/80">Known limit:</span> {featureInfo.note}</span>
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
                <div className="mb-3 flex flex-wrap items-center gap-2 rounded-xl border border-border/30 bg-black/30 px-3 py-2 text-[11px] text-muted-foreground">
                    <Sparkles className="h-3.5 w-3.5 text-primary/70" />
                    <span>AI triage has not run for this result set.</span>
                    <button
                        type="button"
                        onClick={() => void requestTriage(runTokenRef.current, targetUrl)}
                        className="ml-auto rounded-md border border-primary/30 bg-primary/10 px-2 py-1 text-[10px] font-bold text-primary transition-colors hover:bg-primary/20"
                    >
                        Run triage
                    </button>
                </div>
            );
        }

        if (triageState === 'loading') {
            return (
                <div className="mb-3 flex items-center gap-2 rounded-xl border border-primary/20 bg-primary/[0.04] px-3 py-2.5 text-[11px] text-muted-foreground">
                    <Loader2 className="h-3.5 w-3.5 animate-spin text-primary" />
                    <span>Reviewing {counts.total} finding{counts.total === 1 ? '' : 's'} with the AI provider. Evidence and severity are never changed.</span>
                </div>
            );
        }

        if (triageState === 'unavailable' || !triage) {
            return (
                <div className="mb-3 flex flex-wrap items-center gap-2 rounded-xl border border-border/30 bg-black/30 px-3 py-2 text-[11px] text-muted-foreground">
                    <AlertTriangle className="h-3.5 w-3.5 text-amber-400" />
                    <span>AI triage is unavailable. The deterministic guidance below is still valid.</span>
                    <button
                        type="button"
                        onClick={() => void requestTriage(runTokenRef.current, targetUrl)}
                        className="ml-auto inline-flex items-center gap-1 rounded-md border border-border/40 px-2 py-1 text-[10px] font-bold text-foreground transition-colors hover:border-primary/30"
                    >
                        <RefreshCw className="h-3 w-3" /> Retry
                    </button>
                </div>
            );
        }

        return (
            <div className="mb-3 rounded-xl border border-primary/20 bg-gradient-to-br from-primary/[0.06] to-transparent p-3">
                <div className="flex flex-wrap items-center gap-2">
                    <Sparkles className="h-3.5 w-3.5 text-primary" />
                    <span className="text-[10px] font-black uppercase tracking-wider text-primary">AI triage</span>
                    <span className={cn(
                        'rounded border px-1.5 py-0.5 text-[9px] font-bold uppercase tracking-wider',
                        triage.aiAssisted
                            ? 'border-primary/25 bg-primary/10 text-primary'
                            : 'border-border/40 bg-muted/20 text-muted-foreground',
                    )}>
                        {triage.aiAssisted ? 'Grounded' : 'Deterministic'}
                    </span>
                    <span className="font-mono text-[9.5px] text-muted-foreground/60">
                        {triage.aiAssisted ? `${triage.provider} · ${triage.model}` : 'no model output used'}
                        {triage.cached ? ' · cached' : ''}
                    </span>
                    <button
                        type="button"
                        onClick={() => void requestTriage(runTokenRef.current, targetUrl)}
                        title="Refresh AI triage"
                        className="ml-auto rounded p-1 text-muted-foreground/50 transition-colors hover:bg-white/5 hover:text-foreground"
                    >
                        <RefreshCw className="h-3.5 w-3.5" />
                    </button>
                </div>

                <p className="mt-2 text-[11px] font-semibold text-foreground/70">{triage.scope}</p>
                <p className="mt-1 text-[11.5px] leading-relaxed text-muted-foreground">{triage.overview}</p>
                {triage.priority && (
                    <p className="mt-2 text-[11.5px] leading-relaxed text-foreground/85">
                        <span className="font-bold text-primary/90">Priority: </span>{triage.priority}
                    </p>
                )}
                {triage.nextSteps.length > 0 && (
                    <details className="mt-2">
                        <summary className="cursor-pointer select-none text-[10px] font-bold uppercase tracking-wider text-muted-foreground/70 hover:text-foreground">
                            Next steps ({triage.nextSteps.length})
                        </summary>
                        <ol className="mt-1.5 space-y-1">
                            {triage.nextSteps.map((step, index) => (
                                <li key={index} className="flex gap-2 text-[11px] leading-snug text-muted-foreground">
                                    <span className="shrink-0 font-mono text-primary/70">{index + 1}.</span>
                                    <span>{step}</span>
                                </li>
                            ))}
                        </ol>
                    </details>
                )}
                <p className="mt-2 border-t border-white/5 pt-2 text-[9.5px] leading-snug text-muted-foreground/50">
                    AI triage explains the evidence; it cannot add findings, raise severity, or invent URLs/CVEs. Rejected model output falls back to deterministic rules.
                </p>
            </div>
        );
    };

    const renderFindings = (fullscreen: boolean) => {
        const noConfirmed = counts.confirmed === 0;

        return (
            <div
                className={cn('absolute inset-0 overflow-y-auto custom-scrollbar', fullscreen ? 'p-4 lg:p-8' : 'p-3 lg:p-4')}
                style={{ backgroundImage: 'radial-gradient(ellipse at 50% 0%, rgba(139,92,246,0.03) 0%, transparent 80%)' }}
            >
                <div className={cn('mx-auto', fullscreen ? 'max-w-6xl' : 'max-w-5xl')}>
                    {counts.total === 0 ? renderEmptyFindings() : (
                        <>
                            <div className="sticky top-0 z-20 -mx-1 mb-3 border-b border-border/20 bg-[#020202]/95 px-1 pb-3 pt-1 backdrop-blur">
                                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px]">
                                    <span className="font-bold text-foreground">{counts.confirmed} confirmed</span>
                                    <span className="text-muted-foreground/40">·</span>
                                    <span className="text-yellow-400/90">{counts.review} need review</span>
                                    <span className="text-muted-foreground/40">·</span>
                                    <span className="text-emerald-400/90">{counts.observation} observations</span>
                                    {noConfirmed && (
                                        <span className="rounded-full border border-border/40 bg-muted/20 px-2 py-0.5 text-[10px] text-muted-foreground">
                                            No confirmed vulnerabilities{runState === 'running' ? ' yet' : ''}
                                        </span>
                                    )}
                                    <span className={cn('ml-auto inline-flex items-center gap-1.5 font-mono text-[10px]', status.text)}>
                                        <span className={cn('h-1.5 w-1.5 rounded-full', status.dot)} />
                                        {status.label}
                                    </span>
                                </div>

                                <div className="mt-3 flex flex-wrap items-center gap-1.5">
                                    {FILTERS.map(option => {
                                        const active = filter === option.id;
                                        const count = option.id === 'all'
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
                                                    'inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[10px] font-bold transition-colors',
                                                    active
                                                        ? 'border-primary/40 bg-primary/15 text-primary'
                                                        : 'border-border/40 bg-black/30 text-muted-foreground hover:border-border hover:text-foreground',
                                                )}
                                            >
                                                {option.label}
                                                <span className={cn('rounded-full px-1.5 py-0.5 text-[9px] tabular-nums', active ? 'bg-primary/20' : 'bg-white/5')}>
                                                    {count}
                                                </span>
                                            </button>
                                        );
                                    })}

                                    <div className="relative ml-auto w-full sm:w-56">
                                        <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground/50" />
                                        <input
                                            type="text"
                                            value={query}
                                            onChange={(e) => setQuery(e.target.value)}
                                            placeholder="Filter findings..."
                                            className="w-full rounded-full border border-border/40 bg-black/40 py-1.5 pl-8 pr-3 text-[11px] text-foreground outline-none transition-colors placeholder:text-muted-foreground/40 focus:border-primary/50"
                                        />
                                    </div>
                                </div>
                            </div>

                            {renderTriagePanel()}

                            {visibleFindings.length === 0 ? (
                                <div className="flex min-h-[30vh] flex-col items-center justify-center text-center text-muted-foreground/50">
                                    <Search className="mb-3 h-8 w-8 opacity-30" />
                                    <p className="text-sm font-semibold">No findings match this filter</p>
                                    <button
                                        type="button"
                                        onClick={() => { setFilter('all'); setQuery(''); }}
                                        className="mt-2 text-[11px] font-bold text-primary hover:underline"
                                    >
                                        Clear filter
                                    </button>
                                </div>
                            ) : (
                                <div className={cn('grid gap-3', fullscreen ? 'grid-cols-1 lg:grid-cols-2' : 'grid-cols-1')}>
                                    {visibleFindings.map(finding => (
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

    // --- FULLSCREEN OVERLAY ---
    if (isFullscreen) {
        // Portal to <body>: the glass card uses backdrop filters that would
        // otherwise become the containing block and clip the overlay.
        return createPortal(
            <div className="fixed inset-0 z-[100] flex animate-in flex-col items-stretch justify-start bg-[#050505] fade-in duration-200">
                <div className="flex items-center justify-between gap-3 border-b border-white/10 bg-black/80 p-3 lg:p-4">
                    <div className="flex min-w-0 items-center gap-3">
                        <div className={cn('flex h-10 w-10 shrink-0 items-center justify-center rounded-xl ring-1', sevBg[featureInfo.severity])}>
                            <Icon className={cn('h-5 w-5', sevText[featureInfo.severity])} />
                        </div>
                        <div className="min-w-0">
                            <h2 className="flex items-center gap-3 truncate text-lg font-bold tracking-tight text-white">
                                {featureInfo.name}
                                <span className="hidden text-sm font-normal text-muted-foreground sm:inline">/ Mission intelligence</span>
                            </h2>
                            <div className="mt-1 flex flex-wrap items-center gap-2">
                                <span className={cn('rounded bg-background/50 px-1.5 text-[10px] font-bold uppercase', sevText[featureInfo.severity])}>{featureInfo.severity} risk potential</span>
                                <Activity className="h-3 w-3 text-muted-foreground" />
                                <span className="font-mono text-[10px] text-muted-foreground">{counts.confirmed} confirmed · {counts.observation} observations</span>
                            </div>
                        </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-2 lg:gap-3">
                        {isRunning && (
                            <div className="hidden items-center gap-2 rounded border border-primary/20 bg-primary/10 px-3 py-1 sm:flex">
                                <div className="h-2 w-2 animate-pulse rounded-full bg-primary" />
                                <span className="font-mono text-xs font-bold text-primary">{elapsed}s</span>
                            </div>
                        )}
                        <div className="flex items-center rounded-lg border border-white/10 bg-black/40 p-1">
                            <button onClick={() => setActiveTab('terminal')} className={cn('flex items-center gap-2 rounded-md px-3 py-1.5 text-xs font-bold transition-all', activeTab === 'terminal' ? 'bg-white/10 text-white shadow-sm' : 'text-muted-foreground hover:text-white')}><Terminal className="h-3.5 w-3.5" /> <span className="hidden sm:inline">Terminal</span></button>
                            <button onClick={() => setActiveTab('findings')} className={cn('flex items-center gap-2 rounded-md px-3 py-1.5 text-xs font-bold transition-all', activeTab === 'findings' ? 'bg-white/10 text-white shadow-sm' : 'text-muted-foreground hover:text-white')}>
                                <ShieldAlert className="h-3.5 w-3.5" /> <span className="hidden sm:inline">Findings</span> {counts.total > 0 && `(${counts.total})`}
                                {newFindings > 0 && <span className="rounded-full bg-red-500 px-1.5 text-[9px] font-black text-white">{newFindings}</span>}
                            </button>
                        </div>
                        <button onClick={() => setIsFullscreen(false)} className="flex items-center gap-2 rounded-lg border border-white/5 bg-white/5 px-3 py-2 text-sm font-semibold text-white transition-colors hover:bg-white/10">
                            <Minimize2 className="h-4 w-4" /> <span className="hidden sm:inline">Exit fullscreen</span>
                        </button>
                    </div>
                </div>

                <div className="relative min-h-[250px] flex-1 overflow-hidden bg-[#020202]">
                    {activeTab === 'findings' ? renderFindings(true) : (
                        <>
                            {renderTerminal()}
                            {!pinned && logs.length > 0 && (
                                <button
                                    type="button"
                                    onClick={jumpToLatest}
                                    className="absolute bottom-4 right-4 z-20 inline-flex items-center gap-1.5 rounded-full border border-primary/30 bg-primary/15 px-3 py-1.5 text-[11px] font-bold text-primary shadow-lg backdrop-blur transition-colors hover:bg-primary/25"
                                >
                                    <ArrowDown className="h-3.5 w-3.5" /> Jump to latest
                                </button>
                            )}
                        </>
                    )}
                </div>
            </div>,
            document.body,
        );
    }

    // --- STANDARD INLINE UI ---
    return (
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden bg-background">
            {/* Header / Config Panel */}
            <div className={cn('relative shrink-0 border-b border-border/30 bg-gradient-to-br p-3 shadow-inner lg:p-4', sevTone[featureInfo.severity])}>
                <div className="pointer-events-none absolute right-0 top-0 h-64 w-64 translate-x-1/2 -translate-y-1/2 transform rounded-full bg-white/[0.03]" />

                <div className="relative z-10 flex flex-col items-start justify-between gap-4 md:flex-row">
                    <div className="flex w-full items-start gap-3 md:w-auto">
                        <div className={cn('mt-1 flex h-10 w-10 shrink-0 items-center justify-center rounded-xl shadow-2xl ring-1 lg:mt-0 lg:h-12 lg:w-12 lg:rounded-2xl', sevBg[featureInfo.severity])}>
                            <Icon className={cn('h-5 w-5 drop-shadow-md lg:h-6 lg:w-6', sevText[featureInfo.severity])} />
                        </div>
                        <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-2 lg:gap-3">
                                <h3 className="truncate text-base font-extrabold tracking-tight text-foreground drop-shadow-sm lg:text-xl">{featureInfo.name}</h3>
                                <span className={cn('shrink-0 rounded-md border px-2 py-0.5 text-[9px] font-black uppercase tracking-wider shadow-sm', sevBg[featureInfo.severity], sevText[featureInfo.severity])}>
                                    {featureInfo.severity} module
                                </span>
                                {featureInfo.budget && (
                                    <span className="hidden shrink-0 items-center gap-1 rounded-md border border-border/40 bg-black/30 px-2 py-0.5 font-mono text-[9px] text-muted-foreground min-[1180px]:inline-flex">
                                        <Clock className="h-3 w-3" /> {featureInfo.budget}
                                    </span>
                                )}
                            </div>
                            <p className="mt-1 max-w-xl text-xs font-medium leading-snug text-muted-foreground lg:text-sm">{featureInfo.desc}</p>
                        </div>
                    </div>

                    <div className="flex w-full items-center justify-end gap-2 md:w-auto lg:gap-3">
                        <span className={cn('inline-flex items-center gap-1.5 rounded-lg border border-border/40 bg-black/30 px-2.5 py-1.5 font-mono text-[10px] font-bold uppercase tracking-wider', status.text)}>
                            <span className={cn('h-1.5 w-1.5 rounded-full', status.dot)} />
                            {status.label}
                        </span>
                        {isRunning && (
                            <div className="flex items-center gap-2 rounded-xl border border-primary/20 bg-primary/10 px-3 py-1.5 shadow-inner lg:px-4 lg:py-2">
                                <div className="h-1.5 w-1.5 animate-[pulse_1s_ease-in-out_infinite] rounded-full bg-primary lg:h-2 lg:w-2" />
                                <span className="font-mono text-xs font-bold tabular-nums tracking-widest text-primary lg:text-sm">{elapsed}s</span>
                            </div>
                        )}
                        <button
                            onClick={isRunning ? handleStop : handleStart}
                            className={cn(
                                'flex w-full items-center justify-center gap-2 whitespace-nowrap rounded-xl px-4 py-2 text-[11px] font-bold shadow-xl transition-all active:scale-95 md:w-auto lg:px-6 lg:py-2.5 lg:text-[13px]',
                                isRunning
                                    ? 'border border-red-500/30 bg-red-500/10 text-red-500 hover:bg-red-500/20'
                                    : 'border border-primary/50 bg-gradient-to-b from-primary to-primary/80 text-primary-foreground hover:brightness-110',
                            )}
                        >
                            {isRunning ? <Square className="h-3.5 w-3.5 lg:h-4 lg:w-4" /> : <Play className="h-3.5 w-3.5 fill-current lg:h-4 lg:w-4" />}
                            {isRunning ? 'Halt module' : 'Execute sequence'}
                        </button>
                    </div>
                </div>

                {setupOpen ? (
                <div className="relative z-10 mt-4 rounded-xl border border-white/10 bg-black/60 p-3 shadow-2xl lg:p-4">
                    <div className="mb-2 flex items-center gap-2">
                        <Crosshair className="h-3.5 w-3.5 text-primary drop-shadow-[0_0_8px_rgba(139,92,246,0.8)]" />
                        <span className="text-[10px] font-black uppercase tracking-widest text-white/90">Target telemetry & directives</span>
                        <button
                            type="button"
                            onClick={() => setConfigOpen(open => !open)}
                            aria-expanded={configOpen}
                            className="ml-auto inline-flex items-center gap-1.5 rounded-md border border-white/10 bg-white/[0.03] px-2 py-1 text-[10px] font-bold text-muted-foreground transition-colors hover:border-primary/30 hover:text-foreground"
                        >
                            <Settings2 className="h-3 w-3" />
                            {configOpen ? 'Hide options' : 'Module options'}
                            <ChevronDown className={cn('h-3 w-3 transition-transform', configOpen && 'rotate-180')} />
                        </button>
                        <button
                            type="button"
                            onClick={() => setSetupOpen(false)}
                            title="Hide target and setup"
                            aria-label="Hide target and setup"
                            className="inline-flex items-center rounded-md border border-white/10 bg-white/[0.03] p-1 text-muted-foreground transition-colors hover:border-primary/30 hover:text-foreground"
                        >
                            <ChevronDown className="h-3 w-3 rotate-180" />
                        </button>
                    </div>

                    <div className="mt-3 flex flex-col items-stretch gap-2 sm:flex-row sm:items-center">
                        <div className="group flex flex-1 items-center overflow-hidden rounded-lg border border-white/10 bg-[#050505] shadow-inner transition-all focus-within:border-primary/60">
                            <span className="shrink-0 border-r border-white/10 bg-white/[0.02] px-3 py-2.5 font-mono text-[9px] font-black text-muted-foreground transition-colors group-focus-within:bg-primary/[0.02] group-focus-within:text-primary lg:px-4 lg:py-3 lg:text-[10px]">TARGET URI</span>
                            <input
                                type="text"
                                placeholder="https://vulnerable-domain.com"
                                value={targetUrl}
                                onChange={(e) => setTargetUrl(e.target.value)}
                                onKeyDown={(e) => e.key === 'Enter' && !isRunning && handleStart()}
                                disabled={isRunning}
                                className="flex-1 bg-transparent px-5 py-3 font-mono text-sm font-bold text-foreground outline-none disabled:opacity-50"
                            />
                        </div>
                    </div>

                    {configOpen && (
                        <div className="custom-scrollbar max-h-[26vh] overflow-y-auto pr-0.5">
                            {renderModuleConfig()}
                        </div>
                    )}

                    {featureInfo.evidence && (
                        <div className="mt-3 flex items-start gap-2 border-t border-white/5 pt-3 text-[10.5px] leading-snug text-muted-foreground">
                            <ShieldCheck className="mt-[1px] h-3.5 w-3.5 shrink-0 text-emerald-400/70" />
                            <span><span className="font-semibold text-foreground/80">Evidence rule:</span> {featureInfo.evidence}</span>
                        </div>
                    )}
                </div>
                ) : (
                    <button
                        type="button"
                        onClick={() => setSetupOpen(true)}
                        title="Show target and setup"
                        className="relative z-10 mt-3 flex w-full items-center gap-2 rounded-lg border border-white/10 bg-black/50 px-3 py-2 text-left transition-colors hover:border-primary/30"
                    >
                        <Crosshair className="h-3.5 w-3.5 shrink-0 text-primary/80" />
                        <span className="shrink-0 text-[9px] font-black uppercase tracking-widest text-muted-foreground">Target</span>
                        <span className="truncate font-mono text-[11px] font-semibold text-foreground/90">
                            {targetUrl || 'Not set — click to configure'}
                        </span>
                        {featureInfo.budget && (
                            <span className="ml-auto hidden shrink-0 items-center gap-1 font-mono text-[10px] text-muted-foreground sm:inline-flex">
                                <Clock className="h-3 w-3" /> {featureInfo.budget}
                            </span>
                        )}
                        <Settings2 className={cn('h-3.5 w-3.5 shrink-0 text-muted-foreground', featureInfo.budget ? 'ml-1' : 'ml-auto')} />
                    </button>
                )}
            </div>

            {/* Results Nav Tabs */}
            <div className="flex h-[50px] shrink-0 items-center gap-4 border-b border-border/20 bg-muted/20 px-3 pt-4 lg:gap-6 lg:px-4">
                <button
                    onClick={() => setActiveTab('terminal')}
                    className={cn(
                        'relative flex items-center gap-2 px-1 pb-3 text-[13px] font-bold transition-all',
                        activeTab === 'terminal' ? 'text-primary' : 'text-muted-foreground hover:text-foreground',
                    )}
                >
                    <Terminal className="h-4 w-4" />
                    Live terminal
                    {activeTab === 'terminal' && <div className="absolute bottom-0 left-0 h-[3px] w-full rounded-t-full bg-primary shadow-[0_-2px_10px_rgba(139,92,246,0.5)]" />}
                </button>
                <button
                    onClick={() => setActiveTab('findings')}
                    className={cn(
                        'relative flex items-center gap-2 px-1 pb-3 text-[13px] font-bold transition-all',
                        activeTab === 'findings' ? 'text-primary' : 'text-muted-foreground hover:text-foreground',
                    )}
                >
                    <ShieldAlert className={cn('h-4 w-4 transition-colors', counts.confirmed > 0 ? 'text-red-400' : '')} />
                    Findings
                    {counts.total > 0 && (
                        <span className={cn(
                            'rounded border px-2 py-0.5 text-[10px] font-black tabular-nums shadow-sm',
                            counts.confirmed > 0
                                ? 'border-red-500/20 bg-red-500/20 text-red-400'
                                : 'border-border/40 bg-muted/30 text-muted-foreground',
                        )}>
                            {counts.total}
                        </span>
                    )}
                    {newFindings > 0 && (
                        <span className="animate-pulse rounded-full bg-red-500 px-1.5 py-0.5 text-[9px] font-black text-white">{newFindings} new</span>
                    )}
                    {activeTab === 'findings' && <div className="absolute bottom-0 left-0 h-[3px] w-full rounded-t-full bg-primary shadow-[0_-2px_10px_rgba(139,92,246,0.5)]" />}
                </button>

                <div className="ms-auto flex items-center gap-2 pb-3 lg:gap-3">
                    <span className="hidden rounded border border-white/5 bg-black/20 px-2 py-0.5 font-mono text-[10px] font-semibold text-muted-foreground sm:inline">{logs.length} log lines</span>

                    {(logs.length > 0 || findings.length > 0) && (
                        <button
                            onClick={() => setIsFullscreen(true)}
                            className="group flex items-center gap-1.5 rounded border border-white/10 bg-white/5 px-2.5 py-1 text-xs font-bold text-white shadow-sm transition-colors hover:bg-white/10 lg:px-3"
                        >
                            <Maximize2 className="h-3.5 w-3.5 transition-transform group-hover:scale-110" /> <span className="hidden sm:inline">Fullscreen</span>
                        </button>
                    )}

                    <div className="mx-1 h-4 w-[1px] bg-border/50" />
                    <button onClick={handleCopy} className="text-muted-foreground transition-colors hover:text-white" title="Copy log"><Copy className="h-4 w-4" /></button>
                    <button onClick={handleExport} className="text-muted-foreground transition-colors hover:text-white" title="Export report"><Download className="h-4 w-4" /></button>
                    <button onClick={handleClear} className="text-muted-foreground transition-colors hover:text-red-400" title="Clear results"><Trash2 className="h-4 w-4" /></button>
                </div>
            </div>

            {/* Content Area */}
            <div className="relative flex-1 overflow-hidden bg-[#020202]">
                {activeTab === 'findings' ? renderFindings(false) : (
                    <>
                        {renderTerminal()}
                        {!pinned && logs.length > 0 && (
                            <button
                                type="button"
                                onClick={jumpToLatest}
                                className="absolute bottom-4 right-4 z-20 inline-flex items-center gap-1.5 rounded-full border border-primary/30 bg-primary/15 px-3 py-1.5 text-[11px] font-bold text-primary shadow-lg backdrop-blur transition-colors hover:bg-primary/25"
                            >
                                <ArrowDown className="h-3.5 w-3.5" /> Jump to latest
                            </button>
                        )}
                    </>
                )}
            </div>
        </div>
    );
}

const lineColors: Record<string, string> = {
    info: 'text-blue-400/90',
    active: 'text-violet-400',
    warn: 'text-amber-400',
    medium: 'text-amber-300',
    low: 'text-sky-300',
    critical: 'text-red-400 font-bold',
    success: 'text-emerald-400 font-bold',
    debug: 'text-muted-foreground/60',
    done: 'text-cyan-400 font-bold shadow-cyan-500/50',
    error: 'text-red-400 font-bold',
    target: 'text-cyan-300 font-semibold',
    ai: 'text-fuchsia-400 font-semibold',
    default: 'text-gray-300/80',
    indent: 'text-muted-foreground/50',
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
