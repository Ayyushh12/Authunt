import { useState, useCallback, useRef, useEffect } from 'react';
import { Crosshair, Square, ChevronDown, ChevronUp, Copy, Loader2, CheckCircle2, XCircle, AlertTriangle, Zap, Database, Target, Hash, Clock, ArrowRight, Activity, Shield, ShieldAlert, Settings, Download, BarChart3, Layers, Users, Key, Combine, FileText } from 'lucide-react';
import gsap from 'gsap';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { cn } from '@/lib/utils';
import { toast } from 'sonner';
import { localApi } from '@/lib/api';

// ──────────────────────────────────────────
// TYPES
// ──────────────────────────────────────────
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
    findingType?: 'login-success' | 'mfa-required' | 'password-change-required' | 'account-locked' | 'username-enumeration' | 'none';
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
}

type AttackMode = 'sniper' | 'pitchfork' | 'cluster-bomb' | 'credential-stuffing';
type PayloadRule = 'none' | 'url-encode' | 'double-url-encode' | 'base64' | 'md5' | 'sha1' | 'sha256'
    | 'uppercase' | 'lowercase' | 'reverse' | 'html-encode' | 'unicode-escape' | 'case-substitution';

// ──────────────────────────────────────────
// CONFIDENCE BADGE COMPONENT
// ──────────────────────────────────────────
function ConfidenceBadge({ level, score }: { level: string; score: number }) {
    const config = {
        HIGH: { bg: 'bg-green-500/15', text: 'text-green-400', border: 'border-green-500/30', glow: 'shadow-[0_0_8px_rgba(34,197,94,0.3)]' },
        MEDIUM: { bg: 'bg-yellow-500/15', text: 'text-yellow-400', border: 'border-yellow-500/30', glow: 'shadow-[0_0_8px_rgba(234,179,8,0.2)]' },
        LOW: { bg: 'bg-orange-500/10', text: 'text-orange-400/70', border: 'border-orange-500/20', glow: '' },
        NONE: { bg: 'bg-muted/10', text: 'text-muted-foreground/50', border: 'border-border/20', glow: '' },
    }[level] || { bg: 'bg-muted/10', text: 'text-muted-foreground/50', border: 'border-border/20', glow: '' };

    return (
        <div className={cn("px-2 py-0.5 rounded-md text-[9px] font-bold uppercase border flex items-center gap-1", config.bg, config.text, config.border, config.glow)}>
            {level === 'HIGH' && <CheckCircle2 className="w-2.5 h-2.5" />}
            {level === 'MEDIUM' && <AlertTriangle className="w-2.5 h-2.5" />}
            {score}%
        </div>
    );
}

// ──────────────────────────────────────────
// MAIN PANEL
// ──────────────────────────────────────────
export function IntruderPanel() {
    // ── Target state ──
    const [targetUrl, setTargetUrl] = useState('');
    const [username, setUsername] = useState('');
    const [password, setPassword] = useState('');
    const [attackMode, setAttackMode] = useState<AttackMode>('sniper');
    const [httpMethod, setHttpMethod] = useState('POST');
    const [contentType, setContentType] = useState('auto');
    const [customHeaders, setCustomHeaders] = useState('');

    // ── Payload state ──
    const [payloadMode, setPayloadMode] = useState<'passwords' | 'usernames'>('passwords');
    const [customPayloads, setCustomPayloads] = useState('');
    const [customPayloads2, setCustomPayloads2] = useState('');
    const [comboList, setComboList] = useState('');
    const [aiPrompt, setAiPrompt] = useState('');
    const [payloadRules, setPayloadRules] = useState<PayloadRule[]>(['none']);
    const [payloadPrefix, setPayloadPrefix] = useState('');
    const [payloadSuffix, setPayloadSuffix] = useState('');

    // ── Settings state ──
    const [delayMs, setDelayMs] = useState(200);
    const [concurrency, setConcurrency] = useState(3);
    const [adaptiveThrottle, setAdaptiveThrottle] = useState(true);
    const [refreshCsrf, setRefreshCsrf] = useState(false);
    const [successIndicators, setSuccessIndicators] = useState('dashboard,welcome,logout,my account,profile,signed in,logged in');
    const [failureIndicators, setFailureIndicators] = useState('invalid,incorrect,wrong,failed,denied,try again,bad credentials,unauthorized');
    const [matchRegex, setMatchRegex] = useState('');
    const [negativeMatchRegex, setNegativeMatchRegex] = useState('');
    const [responseTimeThreshold, setResponseTimeThreshold] = useState(0);

    // ── UI state ──
    const [isRunning, setIsRunning] = useState(false);
    const [results, setResults] = useState<IntruderResult[]>([]);
    const [stats, setStats] = useState<IntruderStats | null>(null);
    const [expandedIndex, setExpandedIndex] = useState<number | null>(null);
    const [intruderTab, setIntruderTab] = useState<'target' | 'payloads' | 'settings' | 'results'>('target');
    const [elapsedTime, setElapsedTime] = useState(0);
    const [sortBy, setSortBy] = useState<'default' | 'confidence' | 'status' | 'length' | 'time'>('default');
    const [resultFilter, setResultFilter] = useState<'all' | 'matches' | 'waf' | 'failed'>('all');
    const timerRef = useRef<ReturnType<typeof setInterval> | null>(null);
    const containerRef = useRef<HTMLDivElement>(null);
    const tableRef = useRef<HTMLDivElement>(null);
    const abortRef = useRef<AbortController | null>(null);
    const sseEventRef = useRef('');
    const resultsCountRef = useRef(0);
    const [liveProgress, setLiveProgress] = useState<{ tested: number; total: number; message: string; matchCount: number; phase?: string } | null>(null);

    useEffect(() => {
        return () => {
            if (timerRef.current) clearInterval(timerRef.current);
            if (abortRef.current) abortRef.current.abort();
        };
    }, []);

    // Show/hide second payload list based on attack mode
    const needsSecondList = attackMode === 'pitchfork' || attackMode === 'cluster-bomb';
    const isComboMode = attackMode === 'credential-stuffing';

    const runIntruder = useCallback(async () => {
        if (!targetUrl.trim()) {
            toast.error('Enter a target login URL');
            return;
        }

        // Abort previous request if any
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
                ? customPayloads.split('\n').map(l => l.trim()).filter(Boolean)
                : undefined;

            const payloads2 = customPayloads2.trim()
                ? customPayloads2.split('\n').map(l => l.trim()).filter(Boolean)
                : undefined;

            const comboItems = comboList.trim()
                ? comboList.split('\n').map(l => l.trim()).filter(Boolean)
                : undefined;

            // Parse custom headers
            const parsedHeaders: Record<string, string> = {};
            if (customHeaders.trim()) {
                customHeaders.split('\n').forEach(line => {
                    const colonIdx = line.indexOf(':');
                    if (colonIdx > 0) {
                        parsedHeaders[line.substring(0, colonIdx).trim()] = line.substring(colonIdx + 1).trim();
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
                    payloads2: payloads2,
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
                    successIndicators: successIndicators.split(',').map(s => s.trim()).filter(Boolean),
                    failureIndicators: failureIndicators.split(',').map(s => s.trim()).filter(Boolean),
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
                } catch { /* use default */ }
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
                                setResults(prev => [...prev, data]);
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
                        } catch { /* ignore malformed event */ }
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

            if (tableRef.current && resultsCountRef.current > 0) {
                const unAnimatedItems = Array.from(tableRef.current.querySelectorAll('.intruder-result-item:not([data-animated="true"])'));
                if (unAnimatedItems.length > 0) {
                    gsap.to(unAnimatedItems, {
                        x: 0, opacity: 1, duration: 0.3, stagger: 0.03, ease: 'power2.out',
                        onComplete: () => {
                            unAnimatedItems.forEach(el => el.setAttribute('data-animated', 'true'));
                        }
                    });
                }
            }

            const s = finalStats;
            if (s?.findingCounts?.['login-success']) {
                toast.success(`🎯 Valid credential found — ${s.findingCounts['login-success']} successful login(s)!`);
            } else if (s?.findingCounts?.['mfa-required']) {
                toast.success(`🔐 Credential accepted — MFA challenge detected!`);
            } else if (s?.findingCounts?.['password-change-required']) {
                toast.warning(`🔑 Credential accepted — password change required`);
            } else if (s?.highConfidenceCount > 0) {
                toast.success(`🎯 ${s.highConfidenceCount} HIGH confidence match(es) found!`);
            } else if (s?.mediumConfidenceCount > 0) {
                toast.warning(`⚠️ ${s.mediumConfidenceCount} MEDIUM confidence match(es) — investigate manually`);
            } else {
                toast.info(`${resultsCountRef.current} payloads tested — no significant matches`);
            }
            if (s?.findingCounts?.['account-locked']) {
                toast.warning(`🛑 Account lockout detected — attack stopped to avoid further lockout`);
            }
            if (s?.truncated) {
                toast.info(`Payload list was capped at ${s.totalPlanned} requests`);
            }
            if (s?.rateLimitedCount > 0 || s?.wafBlockedCount > 0) {
                toast.warning(`🛡️ ${s.rateLimitedCount + s.wafBlockedCount} requests blocked by WAF/rate-limit`);
            }
        } catch (err: any) {
            if (err?.name === 'AbortError') {
                toast.info('Intruder attack stopped');
                return;
            }
            const errMsg = err?.message || 'Intruder scan failed';
            toast.error(errMsg);
            console.error('[Intruder]', err);
        } finally {
            setIsRunning(false);
            setLiveProgress(null);
            if (timerRef.current) { clearInterval(timerRef.current); timerRef.current = null; }
        }
    }, [targetUrl, username, password, payloadMode, customPayloads, customPayloads2, comboList, attackMode, httpMethod, contentType, customHeaders, aiPrompt, payloadRules, payloadPrefix, payloadSuffix, delayMs, concurrency, adaptiveThrottle, refreshCsrf, successIndicators, failureIndicators, matchRegex, negativeMatchRegex, responseTimeThreshold]);

    // ── Result filtering & sorting ──
    const filteredResults = results.filter(r => {
        switch (resultFilter) {
            case 'matches': return r.match;
            case 'waf': return r.isRateLimited || r.isWafBlocked;
            case 'failed': return !r.match && !r.isRateLimited && !r.isWafBlocked;
            default: return true;
        }
    });

    const sortedResults = [...filteredResults].sort((a, b) => {
        switch (sortBy) {
            case 'confidence': return b.confidence - a.confidence;
            case 'status': return a.statusCode - b.statusCode;
            case 'length': return b.contentLength - a.contentLength;
            case 'time': return b.responseTime - a.responseTime;
            default: return 0;
        }
    });

    const formatTime = (s: number) => {
        const mins = Math.floor(s / 60);
        const secs = s % 60;
        return `${mins.toString().padStart(2, '0')}:${secs.toString().padStart(2, '0')}`;
    };

    const exportResults = () => {
        const csv = [
            ['Payload', 'Payload2', 'Status', 'Length', 'Time(ms)', 'Confidence', 'Level', 'Redirect', 'Signals', 'WAF', 'Rate-Limited'].join(','),
            ...results.map(r => [
                `"${r.payload}"`, `"${r.payload2 || ''}"`, r.statusCode, r.contentLength, r.responseTime,
                r.confidence, r.confidenceLevel, `"${r.redirectUrl || ''}"`,
                `"${(r.matchSignals || []).join('; ')}"`, r.isWafBlocked ? 'Yes' : 'No', r.isRateLimited ? 'Yes' : 'No'
            ].join(','))
        ].join('\n');
        const blob = new Blob([csv], { type: 'text/csv' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url; a.download = `intruder-results-${Date.now()}.csv`; a.click();
        URL.revokeObjectURL(url);
        toast.success('Results exported as CSV');
    };

    const ATTACK_MODES: { id: AttackMode; label: string; icon: any; desc: string }[] = [
        { id: 'sniper', label: 'Sniper', icon: Target, desc: 'Single list → single position' },
        { id: 'pitchfork', label: 'Pitchfork', icon: Layers, desc: 'Parallel lists (user + pass)' },
        { id: 'cluster-bomb', label: 'Cluster Bomb', icon: Combine, desc: 'All combinations (user × pass)' },
        { id: 'credential-stuffing', label: 'Credential Stuffing', icon: Users, desc: 'Combo list (user:pass)' },
    ];

    const PAYLOAD_RULES: { id: PayloadRule; label: string }[] = [
        { id: 'none', label: 'None' },
        { id: 'url-encode', label: 'URL Encode' },
        { id: 'double-url-encode', label: 'Double URL Encode' },
        { id: 'base64', label: 'Base64' },
        { id: 'md5', label: 'MD5 Hash' },
        { id: 'sha1', label: 'SHA-1 Hash' },
        { id: 'sha256', label: 'SHA-256 Hash' },
        { id: 'uppercase', label: 'UPPERCASE' },
        { id: 'lowercase', label: 'lowercase' },
        { id: 'reverse', label: 'Reverse' },
        { id: 'html-encode', label: 'HTML Encode' },
        { id: 'unicode-escape', label: 'Unicode Escape' },
        { id: 'case-substitution', label: 'Leet (a→@, s→$)' },
    ];

    return (
        <div ref={containerRef} className="h-full flex flex-col gap-5 overflow-hidden p-2 md:p-4">
            {/* Header */}
            <div className="flex flex-col md:flex-row md:items-center justify-between shrink-0 gap-3">
                <div className="flex items-center gap-4">
                    <div className="w-12 h-12 rounded-xl bg-gradient-to-br from-orange-500/20 to-red-500/10 flex items-center justify-center border border-orange-500/30 shadow-[0_0_15px_rgba(249,115,22,0.15)] glow-pulse">
                        <Target className="w-6 h-6 text-orange-400" />
                    </div>
                    <div>
                        <h2 className="text-lg font-bold text-foreground tracking-tight">Login Intruder</h2>
                        <p className="text-xs text-muted-foreground/80 font-medium">Multi-Baseline Statistical Match Engine • Confidence Scoring • {attackMode === 'sniper' ? 'Sniper' : attackMode === 'pitchfork' ? 'Pitchfork' : attackMode === 'cluster-bomb' ? 'Cluster Bomb' : 'Credential Stuffing'} Mode</p>
                    </div>
                </div>
                <div className="flex items-center gap-3">
                    {intruderTab === 'results' && results.length > 0 && (
                        <Button onClick={exportResults} variant="outline" className="h-9 px-3 text-[10px] gap-1.5">
                            <Download className="w-3 h-3" /> Export CSV
                        </Button>
                    )}

                    {isRunning && (
                        <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-orange-500/5 border border-orange-500/15 h-11">
                            <Loader2 className="w-3.5 h-3.5 text-orange-400 animate-spin" />
                            <span className="text-sm font-mono text-orange-400">{formatTime(elapsedTime)}</span>
                        </div>
                    )}

                    {isRunning ? (
                        <Button onClick={() => { if (abortRef.current) { abortRef.current.abort(); abortRef.current = null; } }} variant="destructive" className="h-11 px-8 font-bold tracking-wide shadow-[0_0_20px_rgba(239,68,68,0.3)] overflow-hidden relative group">
                            <div className="absolute inset-0 bg-gradient-to-r from-red-600 to-red-500 opacity-80 group-hover:opacity-100 transition-opacity"></div>
                            <Square className="w-4 h-4 mr-2 relative z-10" />
                            <span className="relative z-10">Stop Attack</span>
                        </Button>
                    ) : (
                        <Button onClick={runIntruder} disabled={!targetUrl.trim()} className="h-11 px-8 bg-orange-600 hover:bg-orange-500 text-white shadow-[0_0_20px_rgba(234,88,12,0.3)] overflow-hidden relative group font-bold tracking-wide transition-all border border-orange-500/50">
                            <div className="absolute inset-0 bg-gradient-to-r from-orange-500 to-red-600 opacity-90 group-hover:opacity-100 transition-opacity"></div>
                            <Zap className="w-4 h-4 mr-2 relative z-10" />
                            <span className="relative z-10">Deploy Intruder</span>
                        </Button>
                    )}
                </div>
            </div>

            {/* Navigation Tabs */}
            <div className="flex items-center gap-1 border-b border-border/40 shrink-0 px-2">
                {[
                    { id: 'target', label: '1. Target', icon: Target },
                    { id: 'payloads', label: '2. Payloads', icon: Database },
                    { id: 'settings', label: '3. Settings', icon: Settings },
                    { id: 'results', label: '4. Results', icon: Crosshair }
                ].map(tab => (
                    <button
                        key={tab.id}
                        onClick={() => setIntruderTab(tab.id as any)}
                        className={cn(
                            "flex items-center gap-2 px-4 py-2 text-xs font-semibold uppercase tracking-wider border-b-2 transition-all",
                            intruderTab === tab.id
                                ? "border-orange-500 text-orange-400 bg-orange-500/5"
                                : "border-transparent text-muted-foreground hover:text-foreground hover:bg-accent/30"
                        )}
                    >
                        <tab.icon className="w-3.5 h-3.5" />
                        {tab.label}
                    </button>
                ))}
            </div>

            {/* Content Area */}
            <div className="flex-1 overflow-hidden flex flex-col min-h-0 bg-background/30 rounded-lg border border-border/20 p-4">

                {/* ── TARGET TAB ── */}
                {intruderTab === 'target' && (
                    <div className="space-y-6 w-full fade-in overflow-y-auto custom-scrollbar pr-2 h-full">
                        {/* Target Configuration */}
                        <div className="glass-card p-5 space-y-4">
                            <h3 className="text-sm font-semibold text-foreground flex items-center gap-2 mb-4 border-b border-border/30 pb-3">
                                <Target className="w-4 h-4 text-primary" /> Target Configuration
                            </h3>
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                                <div>
                                    <label className="block text-xs font-semibold text-foreground/90 mb-2 uppercase tracking-wider">Target Login URL</label>
                                    <Input
                                        value={targetUrl}
                                        onChange={e => setTargetUrl(e.target.value)}
                                        placeholder="https://target.com/login"
                                        disabled={isRunning}
                                        className="bg-black/40 focus:bg-background border-border/80 hover:border-orange-500/50 h-12 font-mono text-sm transition-all focus:ring-1 focus:ring-orange-500/50 shadow-inner rounded-xl px-4 w-full"
                                    />
                                    <p className="text-[11px] text-muted-foreground mt-2 flex items-center gap-1.5"><Target className="w-3 h-3 text-orange-500/70" /> Auto-detects form fields, CSRF tokens, and endpoint type.</p>
                                </div>
                                <div>
                                    <label className="block text-xs font-semibold text-foreground/90 mb-2 uppercase tracking-wider">Known Username</label>
                                    <Input
                                        value={username}
                                        onChange={e => setUsername(e.target.value)}
                                        placeholder="admin"
                                        disabled={isRunning}
                                        className="bg-black/40 focus:bg-background border-border/80 hover:border-orange-500/50 h-12 font-mono text-sm transition-all focus:ring-1 focus:ring-orange-500/50 shadow-inner rounded-xl px-4 w-full"
                                    />
                                </div>
                            </div>
                        </div>

                        {/* Attack Mode Selection */}
                        <div className="glass-card p-5">
                            <h3 className="text-sm font-semibold text-foreground flex items-center gap-2 mb-4 border-b border-border/30 pb-3">
                                <Crosshair className="w-4 h-4 text-primary" /> Attack Mode
                            </h3>
                            <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                                {ATTACK_MODES.map(mode => (
                                    <button
                                        key={mode.id}
                                        onClick={() => setAttackMode(mode.id)}
                                        disabled={isRunning}
                                        className={cn(
                                            "p-3 rounded-lg border text-left transition-all group",
                                            attackMode === mode.id
                                                ? "bg-orange-500/10 border-orange-500/40 shadow-[0_0_12px_rgba(249,115,22,0.1)]"
                                                : "bg-background/50 border-border/30 hover:border-border hover:bg-muted/20"
                                        )}
                                    >
                                        <div className="flex items-center gap-2 mb-1.5">
                                            <mode.icon className={cn("w-4 h-4", attackMode === mode.id ? "text-orange-400" : "text-muted-foreground/60")} />
                                            <span className={cn("text-xs font-bold", attackMode === mode.id ? "text-orange-400" : "text-foreground")}>{mode.label}</span>
                                        </div>
                                        <p className="text-[9px] text-muted-foreground leading-relaxed">{mode.desc}</p>
                                    </button>
                                ))}
                            </div>
                        </div>

                        {/* Advanced Target Settings */}
                        <div className="glass-card p-5">
                            <h3 className="text-sm font-semibold text-foreground flex items-center gap-2 mb-4 border-b border-border/30 pb-3">
                                <Settings className="w-4 h-4 text-primary" /> Request Configuration
                            </h3>
                            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                                <div>
                                    <label className="block text-[10px] font-bold text-muted-foreground mb-2 uppercase tracking-wider">HTTP Method</label>
                                    <div className="flex gap-1 p-1 bg-muted/20 rounded-lg border border-border/30">
                                        {['POST', 'GET', 'PUT'].map(m => (
                                            <button key={m} onClick={() => setHttpMethod(m)} disabled={isRunning}
                                                className={cn("flex-1 px-3 py-1.5 rounded text-[10px] font-bold transition-all",
                                                    httpMethod === m ? "bg-background text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground"
                                                )}>{m}</button>
                                        ))}
                                    </div>
                                </div>
                                <div>
                                    <label className="block text-[10px] font-bold text-muted-foreground mb-2 uppercase tracking-wider">Content Type</label>
                                    <div className="flex gap-1 p-1 bg-muted/20 rounded-lg border border-border/30">
                                        {[
                                            { id: 'auto', label: 'Auto' },
                                            { id: 'form', label: 'Form' },
                                            { id: 'json', label: 'JSON' },
                                        ].map(ct => (
                                            <button key={ct.id} onClick={() => setContentType(ct.id)} disabled={isRunning}
                                                className={cn("flex-1 px-3 py-1.5 rounded text-[10px] font-bold transition-all",
                                                    contentType === ct.id ? "bg-background text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground"
                                                )}>{ct.label}</button>
                                        ))}
                                    </div>
                                </div>
                                <div>
                                    <label className="block text-[10px] font-bold text-muted-foreground mb-2 uppercase tracking-wider">Static Password</label>
                                    <Input value={password} onChange={e => setPassword(e.target.value)} placeholder="password" disabled={isRunning}
                                        className="bg-black/40 border-border/80 h-9 font-mono text-xs shadow-inner rounded-lg px-3 w-full" />
                                </div>
                            </div>
                            <div className="mt-4">
                                <label className="block text-[10px] font-bold text-muted-foreground mb-2 uppercase tracking-wider">Custom Headers (one per line: Header: Value)</label>
                                <textarea value={customHeaders} onChange={e => setCustomHeaders(e.target.value)} disabled={isRunning}
                                    placeholder="X-Custom-Header: value&#10;Authorization: Bearer token123"
                                    className="w-full h-16 bg-background/80 border border-border/50 rounded-lg p-2.5 text-[10px] font-mono text-foreground placeholder:text-muted-foreground/30 resize-none focus:outline-none focus:ring-1 focus:ring-primary/30 shadow-inner custom-scrollbar" />
                            </div>
                        </div>

                        {/* Form Detection Results */}
                        {stats?.formInfo && (
                            <div className="glass-card p-5 shrink-0 border-primary/20 bg-primary/5">
                                <h3 className="text-sm font-semibold flex items-center gap-2 mb-4 text-primary border-b border-primary/20 pb-3">
                                    <Database className="w-4 h-4" /> Auto-Detected Form
                                </h3>
                                <div className="grid grid-cols-2 gap-y-3 gap-x-6">
                                    {[
                                        { label: 'Action URL', value: stats.formInfo.action },
                                        { label: 'Method', value: stats.formInfo.method.toUpperCase() },
                                        { label: 'Username Field', value: stats.formInfo.usernameField },
                                        { label: 'Password Field', value: stats.formInfo.passwordField },
                                    ].map(item => (
                                        <div key={item.label} className="bg-background/50 p-2.5 rounded-lg border border-border/30">
                                            <span className="block text-[9px] font-bold text-muted-foreground uppercase tracking-widest mb-0.5">{item.label}</span>
                                            <p className="text-[11px] font-mono text-foreground break-all">{item.value}</p>
                                        </div>
                                    ))}
                                    <div className="col-span-2 bg-background/50 p-2.5 rounded-lg border border-border/30 flex items-center justify-between">
                                        <div>
                                            <span className="block text-[9px] font-bold text-muted-foreground uppercase tracking-widest mb-0.5">CSRF Tokens</span>
                                            <p className="text-[11px] font-mono text-foreground">Dynamic Extraction</p>
                                        </div>
                                        <span className={cn("px-2 py-0.5 rounded text-[10px] font-bold uppercase", stats.formInfo.hasCsrf ? "bg-green-500/20 text-green-400" : "bg-muted/30 text-muted-foreground")}>
                                            {stats.formInfo.hasCsrf ? 'Active' : 'Not Found'}
                                        </span>
                                    </div>
                                </div>
                            </div>
                        )}
                    </div>
                )}

                {/* ── PAYLOADS TAB ── */}
                {intruderTab === 'payloads' && (
                    <div className="space-y-6 w-full fade-in overflow-y-auto custom-scrollbar h-full pr-2">
                        <div className="glass-card p-5">
                            <h3 className="text-sm font-semibold text-foreground flex items-center gap-2 mb-4 border-b border-border/30 pb-3">
                                <Database className="w-4 h-4 text-primary" /> Payload Configuration
                            </h3>

                            {/* Payload mode (only for Sniper) */}
                            {attackMode === 'sniper' && (
                                <div className="mb-6">
                                    <label className="block text-[10px] font-bold text-muted-foreground mb-2 uppercase tracking-wider">Payload Position</label>
                                    <div className="flex gap-2 p-1 bg-muted/20 rounded-lg border border-border/30 w-fit">
                                        <button onClick={() => setPayloadMode('passwords')} disabled={isRunning}
                                            className={cn("px-6 py-2 rounded-md text-xs font-bold transition-all",
                                                payloadMode === 'passwords' ? "bg-background text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground hover:bg-background/50"
                                            )}>Brute Force Passwords</button>
                                        <button onClick={() => setPayloadMode('usernames')} disabled={isRunning}
                                            className={cn("px-6 py-2 rounded-md text-xs font-bold transition-all",
                                                payloadMode === 'usernames' ? "bg-background text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground hover:bg-background/50"
                                            )}>Brute Force Usernames</button>
                                    </div>
                                </div>
                            )}

                            {/* Credential Stuffing combo list */}
                            {isComboMode && (
                                <div className="mb-6">
                                    <div className="flex items-center justify-between mb-2">
                                        <label className="block text-[10px] font-bold text-muted-foreground uppercase tracking-wider">
                                            <Users className="w-3 h-3 inline mr-1" /> Combo List (user:pass)
                                        </label>
                                        <span className="text-[9px] px-2 py-0.5 rounded bg-orange-500/10 text-orange-400 border border-orange-500/20">
                                            {comboList.trim() ? `${comboList.split('\n').filter(Boolean).length} combos` : 'Empty'}
                                        </span>
                                    </div>
                                    <textarea value={comboList} onChange={e => setComboList(e.target.value)} disabled={isRunning}
                                        placeholder={"admin:password123\nuser:admin123\nroot:toor\ntest:test123"}
                                        className="w-full h-36 bg-background/80 border border-orange-500/30 rounded-lg p-3 text-xs font-mono text-foreground placeholder:text-orange-400/20 resize-none focus:outline-none focus:ring-1 focus:ring-orange-500/30 shadow-inner custom-scrollbar" />
                                    <p className="text-[10px] text-muted-foreground mt-1.5">One credential pair per line in <code className="text-orange-400">username:password</code> format.</p>
                                </div>
                            )}

                            {/* Primary payload list */}
                            {!isComboMode && (
                                <div>
                                    <div className="flex items-center justify-between mb-2">
                                        <label className="block text-[10px] font-bold text-muted-foreground uppercase tracking-wider">
                                            {needsSecondList ? 'Payload List 1 (Usernames)' : 'Payload List'}
                                        </label>
                                        <span className="text-[9px] px-2 py-0.5 rounded bg-primary/10 text-primary border border-primary/20">
                                            {customPayloads.trim() ? `${customPayloads.split('\n').filter(Boolean).length} payloads` : 'Auto-generating AI List'}
                                        </span>
                                    </div>
                                    <textarea value={customPayloads} onChange={e => setCustomPayloads(e.target.value)} disabled={isRunning}
                                        placeholder={"Enter payloads here, one per line.\n\nIf left empty, AuthHunt generates a targeted\ncontextual wordlist using AI."}
                                        className="w-full h-28 bg-background/80 border border-border/50 rounded-lg p-3 text-xs font-mono text-foreground placeholder:text-muted-foreground/30 resize-none focus:outline-none focus:ring-1 focus:ring-primary/30 shadow-inner custom-scrollbar" />
                                </div>
                            )}

                            {/* Second payload list (Pitchfork/Cluster Bomb) */}
                            {needsSecondList && (
                                <div className="mt-4">
                                    <div className="flex items-center justify-between mb-2">
                                        <label className="block text-[10px] font-bold text-muted-foreground uppercase tracking-wider">
                                            Payload List 2 (Passwords)
                                        </label>
                                        <span className="text-[9px] px-2 py-0.5 rounded bg-blue-500/10 text-blue-400 border border-blue-500/20">
                                            {customPayloads2.trim() ? `${customPayloads2.split('\n').filter(Boolean).length} payloads` : 'Auto-generating AI List'}
                                        </span>
                                    </div>
                                    <textarea value={customPayloads2} onChange={e => setCustomPayloads2(e.target.value)} disabled={isRunning}
                                        placeholder={"password123\nadmin123\nletmein\n\nIf empty, auto-generates password list."}
                                        className="w-full h-28 bg-background/80 border border-blue-500/30 rounded-lg p-3 text-xs font-mono text-foreground placeholder:text-blue-400/20 resize-none focus:outline-none focus:ring-1 focus:ring-blue-500/30 shadow-inner custom-scrollbar" />
                                </div>
                            )}

                            {/* AI Prompt */}
                            <div className="mt-4">
                                <label className="block text-[10px] font-bold text-muted-foreground uppercase tracking-wider mb-2">
                                    AI Deep Logic Guidance (Optional)
                                </label>
                                <textarea value={aiPrompt} onChange={e => setAiPrompt(e.target.value)} disabled={isRunning}
                                    placeholder="Example: 'Hospital portal — employee IDs like R45678, passwords matching badge numbers'"
                                    className="w-full h-20 bg-background/80 border border-primary/30 rounded-lg p-3 text-xs font-mono text-foreground placeholder:text-primary/30 resize-none focus:outline-none focus:ring-1 focus:ring-primary shadow-inner custom-scrollbar" />
                                <p className="text-[10px] text-primary/80 mt-1.5 flex items-center gap-1">
                                    <Zap className="w-3 h-3" />
                                    AI generates intelligent payloads based on your context.
                                </p>
                            </div>
                        </div>

                        {/* Payload Processing Rules */}
                        <div className="glass-card p-5">
                            <h3 className="text-sm font-semibold text-foreground flex items-center gap-2 mb-4 border-b border-border/30 pb-3">
                                <Activity className="w-4 h-4 text-primary" /> Payload Processing Rules
                            </h3>
                            <div className="flex flex-wrap gap-2 mb-4">
                                {PAYLOAD_RULES.map(rule => (
                                    <button key={rule.id} disabled={isRunning}
                                        onClick={() => {
                                            if (rule.id === 'none') {
                                                setPayloadRules(['none']);
                                            } else {
                                                const updated = payloadRules.filter(r => r !== 'none');
                                                if (updated.includes(rule.id)) {
                                                    const filtered = updated.filter(r => r !== rule.id);
                                                    setPayloadRules(filtered.length === 0 ? ['none'] : filtered);
                                                } else {
                                                    setPayloadRules([...updated, rule.id]);
                                                }
                                            }
                                        }}
                                        className={cn(
                                            "px-3 py-1.5 rounded-md text-[10px] font-bold border transition-all",
                                            payloadRules.includes(rule.id)
                                                ? "bg-primary/15 text-primary border-primary/30"
                                                : "bg-background/50 text-muted-foreground border-border/30 hover:border-border hover:text-foreground"
                                        )}
                                    >{rule.label}</button>
                                ))}
                            </div>
                            <div className="grid grid-cols-2 gap-4">
                                <div>
                                    <label className="block text-[10px] font-bold text-muted-foreground mb-1.5 uppercase tracking-wider">Prefix</label>
                                    <Input value={payloadPrefix} onChange={e => setPayloadPrefix(e.target.value)} disabled={isRunning}
                                        placeholder="e.g. admin_" className="bg-black/40 border-border/80 h-8 font-mono text-[10px] shadow-inner rounded-lg px-3" />
                                </div>
                                <div>
                                    <label className="block text-[10px] font-bold text-muted-foreground mb-1.5 uppercase tracking-wider">Suffix</label>
                                    <Input value={payloadSuffix} onChange={e => setPayloadSuffix(e.target.value)} disabled={isRunning}
                                        placeholder="e.g. !2024" className="bg-black/40 border-border/80 h-8 font-mono text-[10px] shadow-inner rounded-lg px-3" />
                                </div>
                            </div>
                        </div>
                    </div>
                )}

                {/* ── SETTINGS TAB ── */}
                {intruderTab === 'settings' && (
                    <div className="space-y-6 w-full fade-in overflow-y-auto custom-scrollbar h-full pr-2">
                        {/* Throttle Controls */}
                        <div className="glass-card p-5">
                            <h3 className="text-sm font-semibold text-foreground flex items-center gap-2 mb-4 border-b border-border/30 pb-3">
                                <Clock className="w-4 h-4 text-primary" /> Resource Pool & Throttling
                            </h3>
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                                <div>
                                    <label className="block text-[10px] font-bold text-muted-foreground mb-2 uppercase tracking-wider">
                                        Delay Between Batches: <span className="text-orange-400">{delayMs}ms</span>
                                    </label>
                                    <input type="range" min="50" max="5000" step="50" value={delayMs} onChange={e => setDelayMs(+e.target.value)} disabled={isRunning}
                                        className="w-full h-2 bg-muted/30 rounded-lg appearance-none cursor-pointer accent-orange-500" />
                                    <div className="flex justify-between text-[9px] text-muted-foreground/60 mt-1">
                                        <span>50ms (Fast)</span><span>5000ms (Stealth)</span>
                                    </div>
                                </div>
                                <div>
                                    <label className="block text-[10px] font-bold text-muted-foreground mb-2 uppercase tracking-wider">
                                        Concurrent Requests: <span className="text-orange-400">{concurrency}</span>
                                    </label>
                                    <input type="range" min="1" max="20" step="1" value={concurrency} onChange={e => setConcurrency(+e.target.value)} disabled={isRunning}
                                        className="w-full h-2 bg-muted/30 rounded-lg appearance-none cursor-pointer accent-orange-500" />
                                    <div className="flex justify-between text-[9px] text-muted-foreground/60 mt-1">
                                        <span>1 (Serial)</span><span>20 (Aggressive)</span>
                                    </div>
                                </div>
                            </div>
                            <div className="flex items-center gap-6 mt-5 pt-4 border-t border-border/20">
                                <label className="flex items-center gap-2 cursor-pointer group">
                                    <input type="checkbox" checked={adaptiveThrottle} onChange={e => setAdaptiveThrottle(e.target.checked)} disabled={isRunning}
                                        className="w-4 h-4 rounded border-border accent-orange-500" />
                                    <span className="text-xs font-semibold text-foreground group-hover:text-orange-400 transition-colors">Adaptive Throttle</span>
                                    <span className="text-[9px] text-muted-foreground">(Auto-slow on 429)</span>
                                </label>
                                <label className="flex items-center gap-2 cursor-pointer group">
                                    <input type="checkbox" checked={refreshCsrf} onChange={e => setRefreshCsrf(e.target.checked)} disabled={isRunning}
                                        className="w-4 h-4 rounded border-border accent-orange-500" />
                                    <span className="text-xs font-semibold text-foreground group-hover:text-orange-400 transition-colors">Refresh CSRF per Request</span>
                                </label>
                            </div>
                        </div>

                        {/* Match Configuration */}
                        <div className="glass-card p-5">
                            <h3 className="text-sm font-semibold text-foreground flex items-center gap-2 mb-4 border-b border-border/30 pb-3">
                                <BarChart3 className="w-4 h-4 text-primary" /> Match Engine Configuration
                            </h3>
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                                <div>
                                    <label className="block text-[10px] font-bold text-muted-foreground mb-1.5 uppercase tracking-wider">Success Indicators (comma-separated)</label>
                                    <textarea value={successIndicators} onChange={e => setSuccessIndicators(e.target.value)} disabled={isRunning}
                                        className="w-full h-16 bg-background/80 border border-green-500/30 rounded-lg p-2.5 text-[10px] font-mono text-foreground resize-none focus:outline-none focus:ring-1 focus:ring-green-500/30 shadow-inner custom-scrollbar" />
                                </div>
                                <div>
                                    <label className="block text-[10px] font-bold text-muted-foreground mb-1.5 uppercase tracking-wider">Failure Indicators (comma-separated)</label>
                                    <textarea value={failureIndicators} onChange={e => setFailureIndicators(e.target.value)} disabled={isRunning}
                                        className="w-full h-16 bg-background/80 border border-red-500/30 rounded-lg p-2.5 text-[10px] font-mono text-foreground resize-none focus:outline-none focus:ring-1 focus:ring-red-500/30 shadow-inner custom-scrollbar" />
                                </div>
                                <div>
                                    <label className="block text-[10px] font-bold text-muted-foreground mb-1.5 uppercase tracking-wider">Custom Match Regex</label>
                                    <Input value={matchRegex} onChange={e => setMatchRegex(e.target.value)} disabled={isRunning}
                                        placeholder="e.g. token.*[a-f0-9]{32}" className="bg-black/40 border-border/80 h-8 font-mono text-[10px] shadow-inner rounded-lg px-3" />
                                </div>
                                <div>
                                    <label className="block text-[10px] font-bold text-muted-foreground mb-1.5 uppercase tracking-wider">Negative Match Regex</label>
                                    <Input value={negativeMatchRegex} onChange={e => setNegativeMatchRegex(e.target.value)} disabled={isRunning}
                                        placeholder="e.g. captcha|blocked" className="bg-black/40 border-border/80 h-8 font-mono text-[10px] shadow-inner rounded-lg px-3" />
                                </div>
                            </div>
                            <div className="mt-4">
                                <label className="block text-[10px] font-bold text-muted-foreground mb-2 uppercase tracking-wider">
                                    Response Time Threshold: <span className="text-orange-400">{responseTimeThreshold === 0 ? 'Disabled' : `${responseTimeThreshold}ms`}</span>
                                </label>
                                <input type="range" min="0" max="10000" step="100" value={responseTimeThreshold} onChange={e => setResponseTimeThreshold(+e.target.value)} disabled={isRunning}
                                    className="w-full h-2 bg-muted/30 rounded-lg appearance-none cursor-pointer accent-orange-500" />
                            </div>
                        </div>

                        {/* Match Engine Info */}
                        <div className="glass-card p-5">
                            <h3 className="text-sm font-semibold text-foreground flex items-center gap-2 mb-4 border-b border-border/30 pb-3">
                                <Shield className="w-4 h-4 text-primary" /> Multi-Baseline Statistical Engine
                            </h3>
                            <ul className="space-y-3">
                                {[
                                    { title: 'Baseline Fingerprinting', desc: 'Sends a known-bad login to build a statistical profile (median length, standard deviation, structural hash). Kept to a single request by default to avoid exhausting account lockout budgets.' },
                                    { title: 'Structural HTML Hashing', desc: 'Extracts the HTML tag skeleton (strips all text) and hashes it. Detects page layout changes vs. just content changes.' },
                                    { title: 'N-gram Body Similarity', desc: 'Computes character n-gram Jaccard similarity (0-100%) between response and baseline. Penalizes responses >95% similar.' },
                                    { title: 'Confidence Scoring (0-100)', desc: 'Weighted multi-signal scoring: status divergence (25pts), length deviation (20pts), structural hash (20pts), keywords (15pts), auth elements (10pts), title change (5pts), timing (5pts).' },
                                    { title: 'WAF/Rate-Limit Separation', desc: 'HTTP 429 and WAF blocks are categorized separately — never flagged as successful matches.' },
                                ].map((m, i) => (
                                    <li key={i} className="flex gap-3 items-start">
                                        <div className="mt-0.5 w-1.5 h-1.5 rounded-full bg-orange-500 shrink-0 shadow-[0_0_8px_rgba(249,115,22,0.8)]" />
                                        <div>
                                            <p className="text-xs font-bold text-foreground">{m.title}</p>
                                            <p className="text-[10px] text-muted-foreground leading-relaxed">{m.desc}</p>
                                        </div>
                                    </li>
                                ))}
                            </ul>
                        </div>
                    </div>
                )}

                {/* ── RESULTS TAB ── */}
                {intruderTab === 'results' && (
                    <div className="flex flex-col h-full fade-in">
                        {/* Stats Row */}
                        {stats && (
                            <div className="shrink-0 mb-4 space-y-3">
                                <div className="grid grid-cols-4 md:grid-cols-8 gap-2 px-1">
                                    <StatBox label="Requests" value={stats.totalTested} />
                                    <StatBox label="Matches" value={stats.matchCount} color={stats.matchCount > 0 ? "text-green-400" : undefined} />
                                    <StatBox label="High" value={stats.highConfidenceCount} color={stats.highConfidenceCount > 0 ? "text-green-400 drop-shadow-[0_0_8px_rgba(34,197,94,0.4)]" : undefined} />
                                    <StatBox label="Medium" value={stats.mediumConfidenceCount} color={stats.mediumConfidenceCount > 0 ? "text-yellow-400" : undefined} />
                                    <StatBox label="WAF" value={stats.wafBlockedCount} color={stats.wafBlockedCount > 0 ? "text-red-400" : undefined} />
                                    <StatBox label="Rate-Ltd" value={stats.rateLimitedCount} color={stats.rateLimitedCount > 0 ? "text-orange-400" : undefined} />
                                    <StatBox label="Baseline" value={`${stats.baseline.status} / ${stats.baseline.contentLength}`} small />
                                    <StatBox label="Elapsed" value={formatTime(elapsedTime)} color="text-orange-400" />
                                </div>

                                {stats.findingCounts && (stats.findingCounts['login-success'] || stats.findingCounts['mfa-required'] || stats.findingCounts['password-change-required'] || stats.findingCounts['account-locked'] || stats.findingCounts['username-enumeration']) ? (
                                    <div className="flex flex-wrap items-center gap-1.5 px-1">
                                        {stats.findingCounts['login-success'] > 0 && (
                                            <span className="px-2 py-0.5 rounded text-[9px] font-bold border bg-green-500/15 text-green-300 border-green-500/30">
                                                LOGIN SUCCESS × {stats.findingCounts['login-success']}
                                            </span>
                                        )}
                                        {stats.findingCounts['mfa-required'] > 0 && (
                                            <span className="px-2 py-0.5 rounded text-[9px] font-bold border bg-cyan-500/15 text-cyan-300 border-cyan-500/30">
                                                MFA REQUIRED × {stats.findingCounts['mfa-required']}
                                            </span>
                                        )}
                                        {stats.findingCounts['password-change-required'] > 0 && (
                                            <span className="px-2 py-0.5 rounded text-[9px] font-bold border bg-amber-500/15 text-amber-300 border-amber-500/30">
                                                PASSWORD CHANGE × {stats.findingCounts['password-change-required']}
                                            </span>
                                        )}
                                        {stats.findingCounts['account-locked'] > 0 && (
                                            <span className="px-2 py-0.5 rounded text-[9px] font-bold border bg-red-500/15 text-red-300 border-red-500/30">
                                                ACCOUNT LOCKED × {stats.findingCounts['account-locked']}
                                            </span>
                                        )}
                                        {stats.findingCounts['username-enumeration'] > 0 && (
                                            <span className="px-2 py-0.5 rounded text-[9px] font-bold border bg-purple-500/15 text-purple-300 border-purple-500/30">
                                                USER ENUMERATION × {stats.findingCounts['username-enumeration']}
                                            </span>
                                        )}
                                    </div>
                                ) : null}

                                {stats.adaptiveThrottleActivated && (
                                    <div className="flex items-center gap-2 px-3 py-2 rounded-lg bg-yellow-500/5 border border-yellow-500/20 mx-1">
                                        <AlertTriangle className="w-3.5 h-3.5 text-yellow-400" />
                                        <span className="text-[10px] text-yellow-400 font-semibold">Adaptive throttle activated — attack slowed due to rate-limiting</span>
                                    </div>
                                )}

                                {/* Filter & Sort Controls */}
                                <div className="flex items-center gap-3 px-1">
                                    <div className="flex items-center gap-1.5">
                                        <span className="text-[9px] text-muted-foreground font-bold uppercase">Filter:</span>
                                        {([
                                            { id: 'all', label: 'All', count: results.length },
                                            { id: 'matches', label: 'Matches', count: results.filter(r => r.match).length },
                                            { id: 'waf', label: 'WAF/RL', count: results.filter(r => r.isRateLimited || r.isWafBlocked).length },
                                            { id: 'failed', label: 'Failed', count: results.filter(r => !r.match && !r.isRateLimited && !r.isWafBlocked).length },
                                        ] as const).map(f => (
                                            <button key={f.id} onClick={() => setResultFilter(f.id)}
                                                className={cn("px-2 py-0.5 rounded text-[9px] font-bold border transition-all",
                                                    resultFilter === f.id ? "bg-orange-500/15 text-orange-400 border-orange-500/30" : "bg-background text-muted-foreground border-border/50 hover:bg-muted/30"
                                                )}>{f.label} ({f.count})</button>
                                        ))}
                                    </div>
                                    <div className="flex items-center gap-1.5 ml-auto">
                                        <span className="text-[9px] text-muted-foreground font-bold uppercase">Sort:</span>
                                        {(['default', 'confidence', 'status', 'length', 'time'] as const).map(s => (
                                            <button key={s} onClick={() => setSortBy(s)}
                                                className={cn("px-2 py-0.5 rounded text-[9px] font-bold border transition-all",
                                                    sortBy === s ? "bg-orange-500/15 text-orange-400 border-orange-500/30" : "bg-background text-muted-foreground border-border/50 hover:bg-muted/30"
                                                )}>{s === 'default' ? 'Order' : s.charAt(0).toUpperCase() + s.slice(1)}</button>
                                        ))}
                                    </div>
                                </div>
                            </div>
                        )}

                        {/* Live progress while results stream in */}
                        {isRunning && liveProgress && liveProgress.total > 0 && (
                            <div className="shrink-0 mb-2 px-1">
                                <div className="flex items-center justify-between text-[9px] font-mono text-muted-foreground mb-1">
                                    <span className="truncate">{liveProgress.message}</span>
                                    <span className="shrink-0 ml-2">{liveProgress.tested}/{liveProgress.total} · {liveProgress.matchCount} match(es)</span>
                                </div>
                                <div className="h-1 rounded-full bg-muted/30 overflow-hidden">
                                    <div
                                        className="h-full bg-gradient-to-r from-orange-500 to-amber-400 transition-all duration-300"
                                        style={{ width: `${Math.min(100, Math.round((liveProgress.tested / liveProgress.total) * 100))}%` }}
                                    />
                                </div>
                            </div>
                        )}

                        {/* Results List */}
                        <div ref={tableRef} className="flex-1 overflow-y-auto custom-scrollbar space-y-1.5 min-h-0 bg-background/50 rounded-lg border border-border/20 p-2 shadow-inner">
                            {sortedResults.map((r, idx) => (
                                <IntruderResultRow
                                    key={`r-${idx}`}
                                    result={r}
                                    baseline={stats?.baseline}
                                    isExpanded={expandedIndex === idx}
                                    onToggle={() => setExpandedIndex(expandedIndex === idx ? null : idx)}
                                />
                            ))}

                            {/* Empty States */}
                            {!isRunning && results.length === 0 && !stats && (
                                <div className="w-full h-full flex flex-col items-center justify-center py-20 text-center">
                                    <div className="w-16 h-16 rounded-2xl bg-muted/10 flex items-center justify-center mb-4 border border-border/20 shadow-inner">
                                        <Crosshair className="w-8 h-8 text-muted-foreground/30" />
                                    </div>
                                    <p className="text-sm font-bold text-foreground mb-2">Ready to Attack</p>
                                    <p className="text-xs text-muted-foreground max-w-sm">
                                        Configure Target, Payloads, and Settings, then click Deploy Intruder.
                                    </p>
                                    <Button onClick={() => setIntruderTab('target')} variant="outline" className="mt-6 h-8 text-xs">
                                        Configure Target
                                    </Button>
                                </div>
                            )}

                            {isRunning && results.length === 0 && (
                                <div className="w-full h-full flex flex-col items-center justify-center py-20">
                                    <div className="relative mb-6">
                                        <div className="absolute inset-0 bg-orange-500/20 rounded-full blur-xl animate-pulse" />
                                        <div className="relative w-16 h-16 rounded-full bg-card border border-orange-500/30 flex items-center justify-center shadow-[0_0_15px_rgba(234,88,12,0.2)]">
                                            <Loader2 className="w-8 h-8 text-orange-500 animate-spin" />
                                        </div>
                                    </div>
                                    <p className="text-sm font-bold text-foreground tracking-wide mb-1">Executing Intruder Attack...</p>
                                    <p className="text-[10px] text-muted-foreground uppercase tracking-widest">
                                        {liveProgress?.message || 'Building baseline fingerprint'}
                                    </p>
                                    {liveProgress && liveProgress.total > 0 && (
                                        <div className="mt-4 w-56">
                                            <div className="h-1.5 rounded-full bg-muted/30 overflow-hidden">
                                                <div
                                                    className="h-full bg-gradient-to-r from-orange-500 to-amber-400 transition-all duration-300"
                                                    style={{ width: `${Math.min(100, Math.round((liveProgress.tested / liveProgress.total) * 100))}%` }}
                                                />
                                            </div>
                                            <div className="mt-1.5 text-[9px] font-mono text-muted-foreground text-center">
                                                {liveProgress.tested}/{liveProgress.total} · {liveProgress.matchCount} match(es)
                                            </div>
                                        </div>
                                    )}
                                </div>
                            )}

                            {!isRunning && results.length > 0 && sortedResults.length === 0 && (
                                <div className="w-full flex flex-col items-center justify-center py-12 text-center">
                                    <p className="text-xs text-muted-foreground">No results match the current filter.</p>
                                </div>
                            )}
                        </div>
                    </div>
                )}
            </div>
        </div>
    );
}

// ──────────────────────────────────────────
// STAT BOX COMPONENT
// ──────────────────────────────────────────
function StatBox({ label, value, color, small }: { label: string; value: string | number; color?: string; small?: boolean }) {
    return (
        <div className="bg-background/50 border border-border/30 rounded-lg p-2 text-center shadow-sm">
            <div className={cn(small ? "text-[10px]" : "text-lg", "font-bold font-mono", color || "text-foreground")}>{value}</div>
            <div className="text-[8px] text-muted-foreground font-bold uppercase tracking-wider">{label}</div>
        </div>
    );
}

// ──────────────────────────────────────────
// RESULT ROW COMPONENT
// ──────────────────────────────────────────
function IntruderResultRow({
    result,
    baseline,
    isExpanded,
    onToggle,
}: {
    result: IntruderResult;
    baseline?: { status: number; contentLength: number; contentLengthStdDev: number };
    isExpanded: boolean;
    onToggle: () => void;
}) {
    const lenDiff = baseline ? result.contentLength - baseline.contentLength : 0;

    const findingBadge: Record<string, { label: string; cls: string }> = {
        'login-success': { label: 'LOGIN OK', cls: 'bg-green-500/20 text-green-300 border-green-500/40' },
        'mfa-required': { label: 'MFA', cls: 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40' },
        'password-change-required': { label: 'PWD CHANGE', cls: 'bg-amber-500/20 text-amber-300 border-amber-500/40' },
        'account-locked': { label: 'LOCKED', cls: 'bg-red-500/20 text-red-300 border-red-500/40' },
        'username-enumeration': { label: 'ENUM', cls: 'bg-purple-500/20 text-purple-300 border-purple-500/40' },
    };
    const badge = result.findingType ? findingBadge[result.findingType] : undefined;

    const rowBorder = result.isRateLimited || result.isWafBlocked
        ? "border-yellow-500/20 bg-yellow-500/[0.02]"
        : result.findingType === 'login-success' ? "border-green-500/40 bg-green-500/[0.05]"
            : result.findingType === 'mfa-required' ? "border-cyan-500/30 bg-cyan-500/[0.04]"
                : result.findingType === 'account-locked' ? "border-red-500/30 bg-red-500/[0.04]"
                    : result.confidenceLevel === 'HIGH' ? "border-green-500/30 bg-green-500/[0.03]"
                        : result.confidenceLevel === 'MEDIUM' ? "border-yellow-500/20 bg-yellow-500/[0.02]"
                            : "border-border/20";

    // Safe redirect path extraction
    let redirectPath = '';
    if (result.redirectUrl) {
        try {
            redirectPath = new URL(result.redirectUrl).pathname;
        } catch {
            redirectPath = result.redirectUrl;
        }
    }

    return (
        <div className={cn("glass-card overflow-hidden transition-all duration-200", rowBorder)}>
            <button onClick={onToggle} className="w-full p-2.5 flex items-center gap-2.5 text-left hover:bg-accent/30 transition-colors">
                {/* WAF/RL indicator OR confidence badge */}
                {result.isRateLimited ? (
                    <span title="Rate-Limited"><ShieldAlert className="w-4 h-4 text-orange-400 shrink-0" /></span>
                ) : result.isWafBlocked ? (
                    <span title={`WAF: ${result.wafName}`}><Shield className="w-4 h-4 text-red-400 shrink-0" /></span>
                ) : (
                    <ConfidenceBadge level={result.confidenceLevel} score={result.confidence} />
                )}

                {badge && (
                    <span className={cn("px-1.5 py-0.5 rounded text-[8px] font-bold uppercase border shrink-0", badge.cls)}>
                        {badge.label}
                    </span>
                )}

                {/* Payload */}
                <span className="text-xs font-mono text-foreground truncate min-w-[100px] max-w-[180px]">{result.payload}</span>
                {result.payload2 && (
                    <span className="text-[9px] font-mono text-blue-400 truncate max-w-[100px]">:{result.payload2}</span>
                )}

                {/* Status */}
                <div className={cn(
                    "w-10 h-6 rounded flex items-center justify-center text-[10px] font-bold shrink-0",
                    result.statusCode === 200 ? "bg-green-500/15 text-green-400" :
                        [301, 302, 303, 307, 308].includes(result.statusCode) ? "bg-blue-500/15 text-blue-400" :
                            result.statusCode === 429 ? "bg-orange-500/15 text-orange-400" :
                                result.statusCode >= 400 ? "bg-red-500/15 text-red-400" :
                                    "bg-muted/15 text-muted-foreground"
                )}>
                    {result.statusCode || '—'}
                </div>

                {/* Content-Length */}
                <div className="flex items-center gap-1 shrink-0 min-w-[75px]">
                    <Hash className="w-2.5 h-2.5 text-muted-foreground/50" />
                    <span className="text-[10px] font-mono text-muted-foreground">{result.contentLength}</span>
                    {lenDiff !== 0 && (
                        <span className={cn("text-[9px] font-mono", lenDiff > 0 ? "text-green-400" : "text-red-400")}>
                            {lenDiff > 0 ? `+${lenDiff}` : lenDiff}
                        </span>
                    )}
                </div>

                {/* Response Time */}
                <div className="flex items-center gap-1 shrink-0 min-w-[50px]">
                    <Clock className="w-2.5 h-2.5 text-muted-foreground/50" />
                    <span className="text-[10px] font-mono text-muted-foreground">{result.responseTime}ms</span>
                </div>

                {/* Redirect */}
                {result.redirectUrl && (
                    <div className="flex items-center gap-1 shrink-0">
                        <ArrowRight className="w-2.5 h-2.5 text-blue-400" />
                        <span className="text-[9px] text-blue-400 truncate max-w-[100px]">{redirectPath}</span>
                    </div>
                )}

                {/* Match reason (abbreviated) */}
                <span className={cn(
                    "text-[9px] truncate flex-1 ml-1",
                    result.isRateLimited || result.isWafBlocked ? "text-yellow-400/70" :
                        result.confidenceLevel === 'HIGH' ? "text-green-400/80" :
                            result.confidenceLevel === 'MEDIUM' ? "text-yellow-400/70" :
                                "text-muted-foreground/40"
                )}>
                    {(result.matchSignals && result.matchSignals.length > 0) ? result.matchSignals[0] : result.matchReason}
                </span>

                {isExpanded ? <ChevronUp className="w-3 h-3 text-muted-foreground shrink-0" /> : <ChevronDown className="w-3 h-3 text-muted-foreground shrink-0" />}
            </button>

            {isExpanded && (
                <div className="px-3 pb-3 border-t border-border/30 pt-2 space-y-2.5">
                    {/* All signals */}
                    {result.matchSignals && result.matchSignals.length > 0 && (
                        <div>
                            <span className="text-[9px] text-muted-foreground font-bold uppercase tracking-wider">Match Signals:</span>
                            <div className="mt-1 space-y-1">
                                {result.matchSignals.map((signal, i) => (
                                    <div key={i} className="flex items-start gap-2">
                                        <div className={cn("mt-1 w-1 h-1 rounded-full shrink-0",
                                            result.confidenceLevel === 'HIGH' ? "bg-green-400" : result.confidenceLevel === 'MEDIUM' ? "bg-yellow-400" : "bg-muted-foreground/40"
                                        )} />
                                        <span className="text-[10px] text-muted-foreground">{signal}</span>
                                    </div>
                                ))}
                            </div>
                        </div>
                    )}

                    {/* WAF info */}
                    {result.isWafBlocked && result.wafName && (
                        <div className="flex items-center gap-2 px-2 py-1.5 rounded bg-red-500/5 border border-red-500/20">
                            <Shield className="w-3 h-3 text-red-400" />
                            <span className="text-[10px] text-red-400 font-semibold">WAF Detected: {result.wafName}</span>
                        </div>
                    )}

                    {/* Finding classification */}
                    {result.findingType && result.findingType !== 'none' && (
                        <div className="flex items-center gap-2 px-2 py-1.5 rounded bg-primary/5 border border-primary/15">
                            <Target className="w-3 h-3 text-primary" />
                            <span className="text-[10px] text-primary font-semibold uppercase tracking-wide">
                                {result.findingType.replace(/-/g, ' ')}
                            </span>
                            {result.authState && (
                                <span className="text-[9px] text-muted-foreground font-mono">({result.authState})</span>
                            )}
                        </div>
                    )}

                    {result.retryAfter !== undefined && (
                        <div className="flex items-center gap-2">
                            <span className="text-[10px] text-muted-foreground shrink-0">Retry-After:</span>
                            <span className="text-[10px] font-mono text-orange-400">{result.retryAfter}s</span>
                        </div>
                    )}

                    {/* Request that produced this result */}
                    {result.requestMethod && result.requestUrl && (
                        <div className="flex items-start gap-2">
                            <span className="text-[10px] text-muted-foreground shrink-0">Request:</span>
                            <code className="text-[9px] text-foreground/80 font-mono break-all">
                                {result.requestMethod} {result.requestUrl}
                            </code>
                        </div>
                    )}

                    {/* Response title */}
                    {result.responseTitle && (
                        <div className="flex items-center gap-2">
                            <span className="text-[10px] text-muted-foreground shrink-0">Page Title:</span>
                            <span className="text-[10px] font-mono text-foreground">{result.responseTitle}</span>
                        </div>
                    )}

                    {/* Redirect */}
                    {result.redirectUrl && (
                        <div className="flex items-center gap-2">
                            <span className="text-[10px] text-muted-foreground shrink-0">Redirect:</span>
                            <code className="text-[10px] text-blue-400 font-mono">{result.redirectUrl}</code>
                        </div>
                    )}

                    {/* Grep Extracts */}
                    {result.grepExtracts && Object.keys(result.grepExtracts).length > 0 && (
                        <div>
                            <span className="text-[9px] text-muted-foreground font-bold uppercase tracking-wider">Extracted Data:</span>
                            <div className="mt-1 space-y-1">
                                {Object.entries(result.grepExtracts).map(([name, value]) => (
                                    <div key={name} className="flex items-center gap-2 px-2 py-1 rounded bg-primary/5 border border-primary/10">
                                        <FileText className="w-2.5 h-2.5 text-primary" />
                                        <span className="text-[9px] text-primary font-bold">{name}:</span>
                                        <code className="text-[9px] font-mono text-foreground">{value}</code>
                                    </div>
                                ))}
                            </div>
                        </div>
                    )}

                    {/* Response snippet */}
                    {result.responseSnippet && (
                        <div>
                            <span className="text-[10px] text-muted-foreground">Response Preview:</span>
                            <div className="mt-1 p-2 rounded bg-muted/20 font-mono text-[9px] text-muted-foreground/80 leading-relaxed max-h-24 overflow-y-auto custom-scrollbar">
                                {result.responseSnippet}
                            </div>
                        </div>
                    )}

                    {/* Actions */}
                    <div className="flex items-center gap-2 pt-1">
                        <button
                            onClick={() => { navigator.clipboard.writeText(result.payload); toast.success('Payload copied'); }}
                            className="flex items-center gap-1 px-2 py-1 rounded text-[9px] text-muted-foreground hover:text-foreground bg-muted/20 hover:bg-muted/30 transition-colors"
                        >
                            <Copy className="w-2.5 h-2.5" />
                            Copy Payload
                        </button>
                        {result.payload2 && (
                            <button
                                onClick={() => { navigator.clipboard.writeText(`${result.payload}:${result.payload2}`); toast.success('Combo copied'); }}
                                className="flex items-center gap-1 px-2 py-1 rounded text-[9px] text-muted-foreground hover:text-foreground bg-muted/20 hover:bg-muted/30 transition-colors"
                            >
                                <Copy className="w-2.5 h-2.5" />
                                Copy Combo
                            </button>
                        )}
                        <button
                            onClick={() => { navigator.clipboard.writeText(result.responseSnippet || ''); toast.success('Response copied'); }}
                            className="flex items-center gap-1 px-2 py-1 rounded text-[9px] text-muted-foreground hover:text-foreground bg-muted/20 hover:bg-muted/30 transition-colors"
                        >
                            <Copy className="w-2.5 h-2.5" />
                            Copy Response
                        </button>
                        {result.curlCommand && (
                            <button
                                onClick={() => { navigator.clipboard.writeText(result.curlCommand || ''); toast.success('cURL command copied'); }}
                                className="flex items-center gap-1 px-2 py-1 rounded text-[9px] text-primary hover:text-primary/80 bg-primary/10 hover:bg-primary/15 border border-primary/20 transition-colors"
                            >
                                <Copy className="w-2.5 h-2.5" />
                                Copy cURL
                            </button>
                        )}
                    </div>
                </div>
            )}
        </div>
    );
}
