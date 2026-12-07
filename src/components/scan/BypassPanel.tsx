import React, { useState, useCallback, useRef, useEffect, useMemo } from 'react';
import { Unlock, Play, Square, ChevronDown, ChevronUp, Copy, ExternalLink, Loader2, CheckCircle2, XCircle, AlertTriangle, Activity, ShieldCheck, ShieldAlert, Zap } from 'lucide-react';
import gsap from 'gsap';
import { useGSAP } from '@gsap/react';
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

const categoryColors: Record<string, string> = {
    'IP Spoofing': 'text-violet-400 bg-violet-500/10 border-violet-500/20',
    'URL Override': 'text-blue-400 bg-blue-500/10 border-blue-500/20',
    'Host Override': 'text-cyan-400 bg-cyan-500/10 border-cyan-500/20',
    'Protocol Override': 'text-teal-400 bg-teal-500/10 border-teal-500/20',
    'Content Manipulation': 'text-amber-400 bg-amber-500/10 border-amber-500/20',
    'Referer Spoofing': 'text-pink-400 bg-pink-500/10 border-pink-500/20',
    'Path Manipulation': 'text-orange-400 bg-orange-500/10 border-orange-500/20',
    'HTTP Method': 'text-green-400 bg-green-500/10 border-green-500/20',
    'User-Agent': 'text-indigo-400 bg-indigo-500/10 border-indigo-500/20',
    'Protocol Downgrade': 'text-red-400 bg-red-500/10 border-red-500/20',
    'Header Smuggling': 'text-rose-400 bg-rose-500/10 border-rose-500/20',
    'Method Override': 'text-emerald-400 bg-emerald-500/10 border-emerald-500/20',
    'Protocol': 'text-sky-400 bg-sky-500/10 border-sky-500/20',
    'Header Spoofing': 'text-fuchsia-400 bg-fuchsia-500/10 border-fuchsia-500/20',
    'Content Negotiation': 'text-lime-400 bg-lime-500/10 border-lime-500/20',
    'Unicode Normalization': 'text-amber-300 bg-amber-400/10 border-amber-400/20',
    'Semicolon Injection': 'text-rose-300 bg-rose-400/10 border-rose-400/20',
    'Sub-path Fuzzing': 'text-sky-300 bg-sky-400/10 border-sky-400/20',
    'Multi-Header Combo': 'text-purple-400 bg-purple-500/10 border-purple-500/20',
    'Cache Busting': 'text-teal-300 bg-teal-400/10 border-teal-400/20',
    'Mid-path Injection': 'text-orange-300 bg-orange-400/10 border-orange-400/20',
    'Case Flipping': 'text-amber-200 bg-amber-300/10 border-amber-300/20',
    'Bug Bounty Tips': 'text-lime-300 bg-lime-400/10 border-lime-400/20',
    'Header Duplication': 'text-violet-300 bg-violet-400/10 border-violet-400/20',
    'Absolute URI': 'text-sky-200 bg-sky-300/10 border-sky-300/20',
    'Deep Encoding': 'text-orange-200 bg-orange-300/10 border-orange-300/20',
    'CRLF Injection': 'text-red-300 bg-red-400/10 border-red-400/20',
    'API Versioning': 'text-blue-300 bg-blue-400/10 border-blue-400/20',
    'Auth Forgery': 'text-rose-200 bg-rose-300/10 border-rose-300/20',
    'WAF Evasion': 'text-fuchsia-300 bg-fuchsia-400/10 border-fuchsia-400/20',
    'Range Abuse': 'text-cyan-300 bg-cyan-400/10 border-cyan-400/20',
};

export function BypassPanel() {
    const [domain, setDomain] = useState('');
    const [targetPath, setTargetPath] = useState('');
    const [originalStatus, setOriginalStatus] = useState(403);
    const [mode, setMode] = useState<'fast' | 'balanced' | 'deep'>('balanced');
    const [isRunning, setIsRunning] = useState(false);
    const [results, setResults] = useState<BypassResult[]>([]);
    const [stats, setStats] = useState<BypassStats | null>(null);
    const [expandedIndex, setExpandedIndex] = useState<number | null>(null);
    const [elapsedTime, setElapsedTime] = useState(0);
    const timerRef = useRef<ReturnType<typeof setInterval> | null>(null);
    const containerRef = useRef<HTMLDivElement>(null);
    const resultsRef = useRef<HTMLDivElement>(null);
    const abortRef = useRef<AbortController | null>(null);
    const resultsCountRef = useRef(0);
    const statsRef = useRef<BypassStats | null>(null);
    const sseEventRef = useRef('');
    const scanPhaseRef = useRef<'idle' | 'baseline' | 'scanning' | 'complete'>('idle');
    const lastEventTimeRef = useRef<number>(0);
    const idleTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);

    const [liveProgress, setLiveProgress] = useState<{ tested: number; total: number; message: string; found: number; phase?: string } | null>(null);
    const [scanPhase, setScanPhase] = useState<'idle' | 'baseline' | 'scanning' | 'complete'>('idle');

    useEffect(() => { scanPhaseRef.current = scanPhase; }, [scanPhase]);

    useGSAP(() => {
        if (resultsRef.current && results.length > 0) {
            const unAnimatedItems = Array.from(resultsRef.current.querySelectorAll('.result-item:not([data-animated="true"])'));
            
            if (unAnimatedItems.length > 0) {
                gsap.to(unAnimatedItems, {
                    y: 0,
                    opacity: 1,
                    duration: 0.3,
                    stagger: 0.05,
                    ease: 'power2.out',
                    onComplete: function() {
                        unAnimatedItems.forEach(el => el.setAttribute('data-animated', 'true'));
                    }
                });
            }
        }
    }, { dependencies: [results.length], scope: resultsRef });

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
        if (timerRef.current) { clearInterval(timerRef.current); timerRef.current = null; }
        if (idleTimeoutRef.current) { clearTimeout(idleTimeoutRef.current); idleTimeoutRef.current = null; }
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
            toast.info(`Scan stopped. Found ${count} bypass(es) so far.`);
        } else {
            toast.info('Scan stopped.');
        }
    }, [cleanupScan]);

    const resetIdleTimeout = useCallback(() => {
        lastEventTimeRef.current = Date.now();
        if (idleTimeoutRef.current) clearTimeout(idleTimeoutRef.current);
        idleTimeoutRef.current = setTimeout(() => {
            if (scanPhaseRef.current !== 'complete') {
                console.warn('[BypassPanel] Idle timeout — no events for 45s');
                setScanPhase('complete');
                cleanupScan();
                const count = resultsCountRef.current;
                if (count > 0) {
                    toast.warning(`Connection timed out. Found ${count} bypass(es) before timeout.`);
                } else {
                    toast.error('Scan timed out — no response from server');
                }
            }
        }, 45000);
    }, [cleanupScan]);

    const processSSELines = useCallback((lines: string[], setResultsFn: typeof setResults) => {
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
                        if (phase === 'baseline' || phase === 'baseline_done') {
                            setScanPhase('baseline');
                        } else {
                            setScanPhase('scanning');
                        }
                        setLiveProgress({
                            tested: data.tested || 0,
                            total: data.total || 0,
                            message: data.message || '',
                            found: data.found || data.successCount || 0,
                            phase,
                        });
                    } else if (currentEvent === 'result') {
                        resultsCountRef.current += 1;
                        setResultsFn(prev => [...prev, data]);
                    } else if (currentEvent === 'result_update') {
                        setResultsFn(prev => prev.map(item =>
                            item.technique === data.technique && item.url === data.url
                                ? { ...item, ...data }
                                : item));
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
                } catch { }
                sseEventRef.current = '';
            }
        }
    }, [resetIdleTimeout]);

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
        setExpandedIndex(null);
        setLiveProgress(null);
        setScanPhase('baseline');
        resultsCountRef.current = 0;
        statsRef.current = null;

        const startTime = Date.now();
        timerRef.current = setInterval(() => {
            setElapsedTime(Math.floor((Date.now() - startTime) / 1000));
        }, 200);

        resetIdleTimeout();

        try {
            const cleanDomain = domain.trim().replace(/^https?:\/\//, '');
            const cleanPath = targetPath.trim().startsWith('/') ? targetPath.trim() : `/${targetPath.trim()}`;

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
                    
                    if (value) {
                        buffer += decoder.decode(value, { stream: !done });
                    }

                    const lines = buffer.split('\n');
                    buffer = lines.pop() || '';
                    
                    if (lines.length > 0) {
                        processSSELines(lines, setResults);
                    }
                    
                    if (done) {
                        if (buffer.trim()) {
                            const remainingLines = buffer.split('\n');
                            processSSELines(remainingLines, setResults);
                        }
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
                toast.success(`Found ${successCount} bypass(es)!`);
            } else {
                toast.info('No bypasses found — target appears properly secured');
            }
        } catch (err: any) {
            if (err?.name === 'AbortError') {
                return;
            }
            console.error('[BypassPanel] Error:', err);
            toast.error(err?.message || 'Bypass scan failed');
            setScanPhase('complete');
        } finally {
            cleanupScan();
        }
    }, [domain, targetPath, originalStatus, mode, processSSELines, resetIdleTimeout, cleanupScan]);

    const handleToggleCard = useCallback((idx: number) => {
        setExpandedIndex(prev => prev === idx ? null : idx);
    }, []);

    const successResults = useMemo(() => results.filter(r => r.success), [results]);
    const partialResults = useMemo(() => results.filter(r => !r.success), [results]);

    const formatTime = (s: number) => {
        const mins = Math.floor(s / 60);
        const secs = s % 60;
        return `${mins.toString().padStart(2, '0')}:${secs.toString().padStart(2, '0')}`;
    };

    return (
        <div ref={containerRef} className="h-full flex flex-col gap-5 overflow-hidden p-2 md:p-4">
            <div className="flex flex-col md:flex-row md:items-center justify-between shrink-0 gap-3">
                <div className="flex items-center gap-4">
                    <div className="w-12 h-12 rounded-xl bg-gradient-to-br from-indigo-500/20 to-purple-500/10 flex items-center justify-center border border-indigo-500/30 shadow-[0_0_15px_rgba(99,102,241,0.15)] glow-pulse">
                        <Unlock className="w-6 h-6 text-indigo-400" />
                    </div>
                    <div>
                        <h2 className="text-lg font-bold text-foreground tracking-tight">403 Bypasser</h2>
                        <p className="text-xs text-muted-foreground/80 font-medium">Advanced Multi-technique Access Control Evader</p>
                    </div>
                </div>
                {isRunning && (
                    <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-primary/5 border border-primary/15">
                        <Loader2 className="w-3.5 h-3.5 text-primary animate-spin" />
                        <span className="text-xs font-mono text-primary">{formatTime(elapsedTime)}</span>
                    </div>
                )}
            </div>

            <div className="glass-card p-5 shrink-0 space-y-4 shadow-sm border-border/40 relative overflow-hidden">
                <div className="absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-indigo-500/30 to-transparent"></div>

                <div className="grid grid-cols-1 md:grid-cols-12 gap-4 relative z-10">
                    <div className="md:col-span-5">
                        <label className="block text-xs font-semibold text-muted-foreground mb-2 uppercase tracking-wider flex items-center gap-1.5">
                            <Activity className="w-3.5 h-3.5" /> Target Domain
                        </label>
                        <Input
                            value={domain}
                            onChange={e => setDomain(e.target.value)}
                            placeholder="example.com"
                            disabled={isRunning}
                            className="bg-background/80 focus:bg-background border-border/50 hover:border-border h-11 font-mono text-sm transition-all focus:ring-1 focus:ring-indigo-500/50"
                        />
                    </div>
                    <div className="md:col-span-4">
                        <label className="block text-xs font-semibold text-muted-foreground mb-2 uppercase tracking-wider">Protected Path</label>
                        <Input
                            value={targetPath}
                            onChange={e => setTargetPath(e.target.value)}
                            placeholder="/admin"
                            disabled={isRunning}
                            className="bg-background/80 focus:bg-background border-border/50 hover:border-border h-11 font-mono text-sm transition-all focus:ring-1 focus:ring-indigo-500/50"
                        />
                    </div>
                    <div className="md:col-span-1">
                        <label className="block text-xs font-semibold text-muted-foreground mb-2 uppercase tracking-wider">Status</label>
                        <Input
                            type="number"
                            value={originalStatus}
                            onChange={e => setOriginalStatus(parseInt(e.target.value) || 403)}
                            disabled={isRunning}
                            className="bg-background/80 focus:bg-background border-border/50 hover:border-border h-11 font-mono text-sm transition-all text-center focus:ring-1 focus:ring-amber-500/50"
                        />
                    </div>
                    <div className="md:col-span-2 flex items-end">
                        {isRunning ? (
                            <Button onClick={stopBypass} variant="destructive" className="w-full h-11 font-bold tracking-wide shadow-lg shadow-red-500/20 overflow-hidden relative group">
                                <div className="absolute inset-0 bg-gradient-to-r from-red-600 to-red-500 opacity-80 group-hover:opacity-100 transition-opacity"></div>
                                <Square className="w-4 h-4 mr-2 relative z-10" />
                                <span className="relative z-10">Stop</span>
                            </Button>
                        ) : (
                            <Button onClick={runBypass} disabled={!domain.trim() || !targetPath.trim()} className="w-full h-11 bg-primary hover:bg-primary/90 text-primary-foreground font-bold tracking-wide shadow-lg shadow-primary/20 overflow-hidden relative group">
                                <div className="absolute inset-0 bg-gradient-to-r from-indigo-500 to-purple-600 opacity-90 group-hover:opacity-100 transition-opacity"></div>
                                <Play className="w-4 h-4 mr-2 relative z-10" />
                                <span className="relative z-10">Initiate</span>
                            </Button>
                        )}
                    </div>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                    <span className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">Scan Depth</span>
                    {(['fast', 'balanced', 'deep'] as const).map(level => (
                        <button
                            key={level}
                            type="button"
                            onClick={() => setMode(level)}
                            disabled={isRunning}
                            className={cn(
                                'px-3 py-1 rounded-md text-[10px] font-bold uppercase tracking-wider border transition-all capitalize disabled:opacity-50',
                                mode === level
                                    ? 'bg-indigo-500/20 text-indigo-300 border-indigo-500/40 shadow-[0_0_10px_rgba(99,102,241,0.15)]'
                                    : 'bg-muted/20 text-muted-foreground border-border/40 hover:border-indigo-500/30',
                            )}
                        >
                            {level}
                        </button>
                    ))}
                    <span className="text-[10px] text-muted-foreground/70 ml-auto hidden md:block">
                        {mode === 'fast' ? 'Headers, host & core path tricks' : mode === 'balanced' ? 'Adds encoding, protocol & method variants' : 'Full arsenal incl. fuzzing, CRLF & routes'}
                    </span>
                </div>

                <div className="flex flex-wrap gap-1.5">
                    {['IP Spoofing', 'URL Override', 'Host Override', 'Path Manipulation', 'Deep Encoding', 'Unicode Normalization', 'Semicolon Injection', 'Mid-path Injection', 'HTTP Method', 'Method Override', 'Sub-path Fuzzing', 'Multi-Header Combo', 'Header Duplication', 'Header Smuggling', 'User-Agent', 'Bug Bounty Tips', 'Cache Busting'].map(cat => (
                        <span key={cat} className={cn('px-2 py-0.5 rounded-md text-[9px] font-medium border', categoryColors[cat] || 'text-muted-foreground bg-muted/20 border-border')}>
                            {cat}
                        </span>
                    ))}
                </div>
            </div>

            {isRunning && liveProgress && liveProgress.total > 0 && (
                <div className="grid grid-cols-2 md:grid-cols-5 gap-3 shrink-0">
                    <div className="glass-card p-4 text-center border-border/40 hover:border-indigo-500/30 transition-colors shadow-sm">
                        <div className="text-2xl font-black text-foreground">{liveProgress.total}</div>
                        <div className="text-[10px] text-muted-foreground font-semibold uppercase tracking-widest mt-1">Payloads</div>
                    </div>
                    <div className="glass-card p-4 text-center border-border/40 hover:border-indigo-500/30 transition-colors shadow-sm">
                        <div className="text-2xl font-black text-indigo-400">{liveProgress.tested}</div>
                        <div className="text-[10px] text-muted-foreground font-semibold uppercase tracking-widest mt-1">Tested</div>
                    </div>
                    <div className="glass-card p-4 text-center border-border/40 hover:border-success/30 transition-colors shadow-sm">
                        <div className={cn("text-2xl font-black", liveProgress.found > 0 ? "text-success drop-shadow-[0_0_8px_rgba(34,197,94,0.3)]" : "text-muted-foreground")}>{liveProgress.found}</div>
                        <div className="text-[10px] text-muted-foreground font-semibold uppercase tracking-widest mt-1">Found</div>
                    </div>
                    <div className="glass-card p-4 text-center border-border/40 hover:border-primary/30 transition-colors shadow-sm">
                        <div className="text-2xl font-black text-primary">{Math.round((liveProgress.tested / liveProgress.total) * 100)}%</div>
                        <div className="text-[10px] text-muted-foreground font-semibold uppercase tracking-widest mt-1">Progress</div>
                    </div>
                    <div className="glass-card p-4 text-center border-border/40 transition-colors shadow-sm col-span-2 md:col-span-1">
                        <div className="text-2xl font-black text-indigo-400 font-mono drop-shadow-[0_0_8px_rgba(99,102,241,0.3)]">{formatTime(elapsedTime)}</div>
                        <div className="text-[10px] text-muted-foreground font-semibold uppercase tracking-widest mt-1">Duration</div>
                    </div>
                </div>
            )}

            {!isRunning && stats && (
                <div className="grid grid-cols-2 md:grid-cols-5 gap-3 shrink-0">
                    <div className="glass-card p-4 text-center border-border/40 hover:border-indigo-500/30 transition-colors shadow-sm">
                        <div className="text-2xl font-black text-foreground">{stats.totalTested}</div>
                        <div className="text-[10px] text-muted-foreground font-semibold uppercase tracking-widest mt-1">Payloads</div>
                    </div>
                    <div className="glass-card p-4 text-center border-border/40 hover:border-success/30 transition-colors shadow-sm">
                        <div className={cn("text-2xl font-black", stats.successCount > 0 ? "text-success drop-shadow-[0_0_8px_rgba(34,197,94,0.3)]" : "text-muted-foreground")}>{stats.successCount}</div>
                        <div className="text-[10px] text-muted-foreground font-semibold uppercase tracking-widest mt-1">Bypassed</div>
                    </div>
                    <div className="glass-card p-4 text-center border-border/40 hover:border-warning/30 transition-colors shadow-sm">
                        <div className={cn("text-2xl font-black", stats.partialCount > 0 ? "text-warning drop-shadow-[0_0_8px_rgba(234,179,8,0.3)]" : "text-muted-foreground")}>{stats.partialCount}</div>
                        <div className="text-[10px] text-muted-foreground font-semibold uppercase tracking-widest mt-1">Partial</div>
                    </div>
                    <div className="glass-card p-4 text-center border-border/40 hover:border-red-500/30 transition-colors shadow-sm">
                        <div className="text-2xl font-black text-red-400 drop-shadow-[0_0_8px_rgba(248,113,113,0.3)]">{stats.originalStatus}</div>
                        <div className="text-[10px] text-muted-foreground font-semibold uppercase tracking-widest mt-1">Status</div>
                    </div>
                    <div className="glass-card p-4 text-center border-border/40 transition-colors shadow-sm col-span-2 md:col-span-1">
                        <div className="text-2xl font-black text-indigo-400 font-mono drop-shadow-[0_0_8px_rgba(99,102,241,0.3)]">{formatTime(elapsedTime)}</div>
                        <div className="text-[10px] text-muted-foreground font-semibold uppercase tracking-widest mt-1">Duration</div>
                    </div>
                </div>
            )}

            {!isRunning && stats && ((stats.falsePositivesFiltered ?? 0) > 0 || (stats.reverified ?? 0) > 0) && (
                <div className="text-[10px] text-muted-foreground text-center -mt-1 space-y-0.5">
                    {(stats.falsePositivesFiltered ?? 0) > 0 && (
                        <div>
                            {stats.falsePositivesFiltered} catch-all response{(stats.falsePositivesFiltered ?? 0) === 1 ? '' : 's'} filtered by control probes
                        </div>
                    )}
                    {(stats.reverified ?? 0) > 0 && (
                        <div>
                            {stats.reverified} high/medium finding{(stats.reverified ?? 0) === 1 ? '' : 's'} re-verified
                            {(stats.unstableFiltered ?? 0) > 0 ? ` · ${stats.unstableFiltered} unstable response${(stats.unstableFiltered ?? 0) === 1 ? '' : 's'} rejected` : ''}
                        </div>
                    )}
                </div>
            )}

            <div ref={resultsRef} className="flex-1 overflow-y-auto custom-scrollbar space-y-3 pb-4">
                {successResults.length > 0 && (
                    <div>
                        <div className="flex items-center gap-2 mb-2">
                            <CheckCircle2 className="w-3.5 h-3.5 text-success" />
                            <h3 className="text-xs font-semibold text-success uppercase tracking-wider">
                                Successful Bypasses ({successResults.length})
                            </h3>
                        </div>
                        <div className="space-y-1.5">
                            {successResults.map((r, idx) => (
                                <ResultCard
                                    key={`s-${idx}-${r.technique}`}
                                    result={r}
                                    isExpanded={expandedIndex === idx}
                                    onToggle={() => handleToggleCard(idx)}
                                />
                            ))}
                        </div>
                    </div>
                )}

                {partialResults.length > 0 && (
                    <div>
                        <div className="flex items-center gap-2 mb-2">
                            <AlertTriangle className="w-3.5 h-3.5 text-warning" />
                            <h3 className="text-xs font-semibold text-warning uppercase tracking-wider">
                                Status Changes ({partialResults.length})
                            </h3>
                        </div>
                        <div className="space-y-1.5">
                            {partialResults.map((r, idx) => (
                                <ResultCard
                                    key={`p-${idx}-${r.technique}`}
                                    result={r}
                                    isExpanded={expandedIndex === 1000 + idx}
                                    onToggle={() => handleToggleCard(1000 + idx)}
                                />
                            ))}
                        </div>
                    </div>
                )}

                {!isRunning && results.length === 0 && !stats && (
                    <div className="flex-1 flex flex-col items-center justify-center py-24 text-center">
                        <div className="w-16 h-16 rounded-full bg-indigo-500/10 flex items-center justify-center mb-6 max-w-[250px] mx-auto border border-indigo-500/20">
                            <Unlock className="w-8 h-8 text-indigo-400/50" />
                        </div>
                        <h3 className="text-xl font-bold text-foreground mb-2">Ready to Bypass</h3>
                        <p className="text-sm text-muted-foreground/80 max-w-sm">Enter a target and highly secured endpoint. We'll deploy advanced heuristic payloads, HTTP overrides, and header injections.</p>
                    </div>
                )}

                {!isRunning && stats && results.length === 0 && (
                    <div className="flex-1 flex flex-col items-center justify-center py-16">
                        <XCircle className="w-12 h-12 text-success/30 mb-4" />
                        <p className="text-sm text-foreground mb-1">No bypasses found</p>
                        <p className="text-[10px] text-muted-foreground">Target appears properly secured against {stats.totalTested} bypass techniques</p>
                    </div>
                )}

                {isRunning && (
                    <div className="flex flex-col items-center justify-center py-12 gap-4">
                        <Loader2 className="w-8 h-8 text-primary animate-spin" />
                        
                        {scanPhase === 'baseline' ? (
                            <div className="w-full max-w-md space-y-3 text-center">
                                <div className="flex items-center justify-center gap-2">
                                    <span className="relative flex h-2.5 w-2.5">
                                        <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-indigo-400 opacity-75"></span>
                                        <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-indigo-500"></span>
                                    </span>
                                    <p className="text-sm text-foreground font-medium">Establishing baseline...</p>
                                </div>
                                <p className="text-[10px] text-muted-foreground">Fingerprinting target & homepage for false-positive elimination</p>
                                {liveProgress?.message && (
                                    <p className="text-xs text-primary/80 animate-pulse font-mono">{liveProgress.message}</p>
                                )}
                                <div className="text-xs font-mono text-muted-foreground">{formatTime(elapsedTime)}</div>
                            </div>
                        ) : liveProgress && liveProgress.total > 0 ? (
                            <div className="w-full max-w-md space-y-3">
                                <div className="w-full h-2 bg-muted/30 rounded-full overflow-hidden">
                                    <div 
                                        className="h-full bg-gradient-to-r from-indigo-500 to-purple-500 rounded-full transition-all duration-300 ease-out"
                                        style={{ width: `${Math.round((liveProgress.tested / liveProgress.total) * 100)}%` }}
                                    />
                                </div>
                                
                                <div className="flex items-center justify-between text-[10px] text-muted-foreground font-mono">
                                    <span>{liveProgress.tested} / {liveProgress.total} tested</span>
                                    <span className="text-primary font-bold">{Math.round((liveProgress.tested / liveProgress.total) * 100)}%</span>
                                    {liveProgress.found > 0 && (
                                        <span className="text-success font-bold">{liveProgress.found} found</span>
                                    )}
                                </div>
                                
                                <p className="text-xs text-center text-foreground/80 animate-pulse">
                                    {liveProgress.message}
                                </p>
                            </div>
                        ) : (
                            <>
                                <p className="text-sm text-foreground mb-1">Connecting to scan engine...</p>
                                <p className="text-[10px] text-muted-foreground">Waiting for server response</p>
                            </>
                        )}
                    </div>
                )}
            </div>
        </div>
    );
}

const ResultCard = React.memo(({ result, isExpanded, onToggle }: { result: BypassResult; isExpanded: boolean; onToggle: () => void }) => {
    const catColor = categoryColors[result.category] || 'text-muted-foreground bg-muted/20 border-border';

    return (
        <div className={cn(
            "result-item glass-card overflow-hidden transition-all duration-200 opacity-0 translate-y-2",
            result.success ? "border-success/20" : "border-border/30"
        )}>
            <button onClick={onToggle} className="w-full p-3 flex items-center gap-3 text-left hover:bg-accent/30 transition-colors">
                <div className={cn(
                    "w-11 h-7 rounded-md flex items-center justify-center text-xs font-bold shrink-0",
                    result.statusCode === 200 ? "bg-success/15 text-success" :
                        result.statusCode < 400 ? "bg-blue-500/15 text-blue-400" :
                            "bg-warning/15 text-warning"
                )}>
                    {result.statusCode}
                </div>

                <span className={cn("px-2 py-0.5 rounded text-[9px] font-medium border shrink-0", catColor)}>
                    {result.category}
                </span>

                <span className="text-xs text-foreground truncate flex-1 font-mono">{result.technique}</span>

                {result.alsoVia && result.alsoVia.length > 0 && (
                    <span
                        className="px-1.5 py-0.5 rounded text-[8px] font-bold bg-indigo-500/15 text-indigo-300 border border-indigo-500/20 shrink-0"
                        title={`Same response also reachable via: ${result.alsoVia.join(', ')}`}
                    >
                        +{result.alsoVia.length} via
                    </span>
                )}

                {result.method && result.method !== 'GET' && (
                    <span className="px-1.5 py-0.5 rounded text-[8px] font-bold bg-muted/30 text-muted-foreground shrink-0">
                        {result.method}
                    </span>
                )}

                <span className="text-[10px] text-muted-foreground shrink-0">{result.contentLength}b</span>
                <span className="text-[10px] text-muted-foreground shrink-0">{result.responseTime}ms</span>

                {result.confidence && (
                    <span className={cn(
                        "px-1.5 py-0.5 rounded text-[8px] font-bold uppercase shrink-0",
                        result.confidence === 'high' ? "bg-success/15 text-success" :
                        result.confidence === 'medium' ? "bg-amber-500/15 text-amber-400" :
                        "bg-muted/30 text-muted-foreground"
                    )}>
                        {result.confidence === 'high' ? 'HIGH' : result.confidence === 'medium' ? 'MED' : 'LOW'}
                    </span>
                )}

                {isExpanded ? <ChevronUp className="w-3.5 h-3.5 text-muted-foreground shrink-0" /> : <ChevronDown className="w-3.5 h-3.5 text-muted-foreground shrink-0" />}
            </button>

            {isExpanded && (
                <div className="px-3 pb-3 border-t border-border/30 pt-2 space-y-2">
                    <div className="flex items-center gap-2">
                        <span className="text-[10px] text-muted-foreground shrink-0">Evidence:</span>
                        <span className="text-[10px] text-foreground">{result.evidence}</span>
                    </div>
                    <div className="flex items-center gap-2">
                        <span className="text-[10px] text-muted-foreground shrink-0">URL:</span>
                        <code className="text-[10px] text-primary font-mono truncate flex-1">{result.url}</code>
                        <button
                            onClick={() => { navigator.clipboard.writeText(result.url); toast.success('Copied'); }}
                            className="p-1 text-muted-foreground hover:text-foreground transition-colors shrink-0"
                        >
                            <Copy className="w-3 h-3" />
                        </button>
                        <button
                            onClick={() => window.open(result.url, '_blank')}
                            className="p-1 text-muted-foreground hover:text-foreground transition-colors shrink-0"
                        >
                            <ExternalLink className="w-3 h-3" />
                        </button>
                    </div>
                    {result.alsoVia && result.alsoVia.length > 0 && (
                        <div className="flex items-start gap-2">
                            <span className="text-[10px] text-muted-foreground shrink-0">Also via:</span>
                            <span className="text-[10px] text-indigo-300/90 font-mono">{result.alsoVia.join(' · ')}</span>
                        </div>
                    )}
                    {result.headers && Object.keys(result.headers).length > 0 && (
                        <div>
                            <span className="text-[10px] text-muted-foreground">Headers used:</span>
                            <div className="mt-1 p-2 rounded bg-muted/20 font-mono text-[10px] text-foreground space-y-0.5">
                                {Object.entries(result.headers).map(([k, v]) => (
                                    <div key={k}><span className="text-primary">{k}:</span> {v}</div>
                                ))}
                            </div>
                        </div>
                    )}
                </div>
            )}
        </div>
    );
});
