import { useState, useRef, useEffect, useCallback, useMemo } from 'react';
import {
    Terminal, Play, Square, Copy, Trash2, Download, CheckCircle2, AlertTriangle,
    XCircle, Info, Settings2, ShieldAlert, Crosshair, ExternalLink, Activity,
    Maximize2, Minimize2, Database, Key, Globe, FileCode, Lock, Unplug
} from 'lucide-react';
import { cn } from '@/lib/utils';
import { toast } from 'sonner';

interface FeatureInfo {
    id: string;
    name: string;
    icon: any;
    severity: string;
    desc: string;
    tags: string[];
}

interface Finding {
    id: string;
    severity: 'critical' | 'high' | 'medium' | 'low' | 'success' | 'warn';
    message: string;
    raw: string;
    timestamp: Date;
    category: 'auth' | 'data' | 'network' | 'code' | 'general';
}

export function AdvancedScan({ featureId, featureInfo }: { featureId: string; featureInfo: FeatureInfo }) {
    const [isRunning, setIsRunning] = useState(false);
    const [logs, setLogs] = useState<string[]>([]);
    const [findings, setFindings] = useState<Finding[]>([]);
    const [activeTab, setActiveTab] = useState<'terminal' | 'findings'>('terminal');
    const [isFullscreen, setIsFullscreen] = useState(false);

    // Config state
    const [targetUrl, setTargetUrl] = useState('');
    const [config, setConfig] = useState<Record<string, any>>({});

    const [elapsed, setElapsed] = useState(0);
    const abortRef = useRef<AbortController | null>(null);
    const scrollRef = useRef<HTMLDivElement>(null);
    const timerRef = useRef<ReturnType<typeof setInterval> | null>(null);
    const findingsCountRef = useRef(0);
    const seenFindingsRef = useRef<Set<string>>(new Set());

    useEffect(() => {
        if (activeTab === 'terminal' && scrollRef.current) {
            const el = scrollRef.current;
            // Native element relative smooth scroll prevents the entire page from jumping down in the browser
            el.scrollTo({ top: el.scrollHeight, behavior: 'smooth' });
        }
    }, [logs, activeTab, isFullscreen]);

    useEffect(() => {
        setLogs([]);
        setFindings([]);
        findingsCountRef.current = 0;
        seenFindingsRef.current.clear();
        setIsRunning(false);
        setElapsed(0);
        setConfig({});
        setActiveTab('terminal');
        setIsFullscreen(false);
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

    const stats = useMemo(() => {
        const s = { total: logs.length, success: 0, warn: 0, error: 0, info: 0 };
        logs.forEach(l => {
            if (l.includes('[SUCCESS]')) s.success++;
            else if (l.includes('[WARN]')) s.warn++;
            else if (l.includes('[ERROR]') || l.includes('[FATAL]') || l.includes('[CRITICAL]')) s.error++;
            else if (l.includes('[INFO]') || l.includes('[ACTIVE]')) s.info++;
        });
        return s;
    }, [logs]);

    const handleStop = useCallback(() => {
        if (abortRef.current) abortRef.current.abort();
        setIsRunning(false);
    }, []);

    const handleClear = useCallback(() => {
        setLogs([]);
        setFindings([]);
        findingsCountRef.current = 0;
        seenFindingsRef.current.clear();
        setElapsed(0);
    }, []);

    const handleCopy = useCallback(() => {
        navigator.clipboard.writeText(logs.join('\n'));
        toast.success('Logs copied to clipboard');
    }, [logs]);

    const handleExport = useCallback(() => {
        const blob = new Blob([logs.join('\n')], { type: 'text/plain' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `authhunt-intelligence-${featureId}-${Date.now()}.log`;
        a.click();
        URL.revokeObjectURL(url);
        toast.success('Log exported securely');
    }, [logs, featureId]);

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
        // Match the highest severity token anywhere in the line. A line such as
        // "[SUCCESS] [HIGH] ..." is a high-severity finding, not a success.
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

            if (seenFindingsRef.current.has(cleanMsg)) return;
            seenFindingsRef.current.add(cleanMsg);
            findingsCountRef.current += 1;

            setFindings(prev => [...prev, {
                id: Math.random().toString(36).substring(7),
                severity,
                message: cleanMsg || line,
                raw: line,
                timestamp: new Date(),
                category: inferCategory(cleanMsg)
            }]);
            // Auto switch if finding is severe
            if (severity === 'critical' || severity === 'high') {
                if (activeTab !== 'findings') setActiveTab('findings');
            }
        }
    };

    const handleStart = async () => {
        if (!targetUrl) { toast.error('Enter a target URL'); return; }
        let url = targetUrl.trim();
        if (!url.startsWith('http://') && !url.startsWith('https://')) url = `https://${url}`;

        setIsRunning(true);
        setLogs([`[INFO] Initializing ${featureInfo.name} Engine...`, `[DEBUG] Live Target Acquired: ${url}`]);
        setFindings([]);
        findingsCountRef.current = 0;
        seenFindingsRef.current.clear();
        setActiveTab('terminal');
        const controller = new AbortController();
        abortRef.current = controller;

        try {
            const baseUrl = '/api/advanced-engine';
            const response = await fetch(baseUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ featureId, targetUrl: url, options: config }),
                signal: controller.signal,
            });
            if (!response.ok) throw new Error(`HTTP ${response.status}`);
            if (!response.body) throw new Error('Stream not supported');

            const reader = response.body.getReader();
            const decoder = new TextDecoder();
            while (true) {
                const { done, value } = await reader.read();
                if (done) break;
                const lines = decoder.decode(value, { stream: true }).split('\n').filter(l => l.trim());
                setLogs(prev => [...prev, ...lines]);
                lines.forEach(parseNewFinding);
            }
            toast.success(`Execution cycles completed.`);
            if (findingsCountRef.current > 0) setActiveTab('findings');
        } catch (error: any) {
            if (error.name === 'AbortError') {
                setLogs(prev => [...prev, `[WARN] Execution forcefully aborted by operator.`]);
            } else {
                setLogs(prev => [...prev, `[ERROR] ${error.message}`]);
                toast.error(`Execution failed: ${error.message}`);
            }
        } finally {
            setIsRunning(false);
            abortRef.current = null;
        }
    };

    const renderModuleConfig = () => {
        const wrapLabel = (text: string) => <label className="text-[10px] uppercase font-bold text-muted-foreground tracking-wider mb-1.5 flex items-center gap-1.5"><Settings2 className="w-3 h-3 text-primary/70" />{text}</label>;
        const selectClasses = "w-full bg-black/60 border border-border/40 text-[11px] font-medium rounded p-2 outline-none focus:border-primary/50 focus:bg-primary/5 text-foreground transition-all cursor-pointer [&>option]:bg-[#0a0a0a] [&>option]:text-white";
        const inputClasses = "w-full bg-background/50 border border-border/40 font-mono text-[11px] rounded p-2 outline-none focus:border-primary/50 focus:bg-primary/5 text-foreground transition-all";

        switch (featureId) {
            case 'fuzzer':
                return (
                    <div className="flex flex-col gap-3 mt-3 border-t border-border/20 pt-3">
                        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                            <div className="flex flex-col">
                                {wrapLabel('Mutation Depth')}
                                <select className={selectClasses} value={config.depth || '2'} onChange={(e) => setConfig({ ...config, depth: e.target.value })} disabled={isRunning}>
                                    <option value="1">L1 - Fast Surface (~10s)</option>
                                    <option value="2">L2 - Smart Mutation (~30s)</option>
                                    <option value="3">L3 - Deep Aggressive Mastery (~50s cap)</option>
                                </select>
                            </div>
                            <div className="flex flex-col">
                                {wrapLabel('Target Extensions')}
                                <select className={selectClasses} value={config.ext || 'common'} onChange={(e) => setConfig({ ...config, ext: e.target.value })} disabled={isRunning}>
                                    <option value="common">High Value (.php, .bak, .json, .env)</option>
                                    <option value="all">Universal (All known dev extensions)</option>
                                    <option value="none">Directories Only</option>
                                </select>
                            </div>
                            <div className="flex flex-col">
                                {wrapLabel('Throttle')}
                                <select className={selectClasses} value={config.threads || '20'} onChange={(e) => setConfig({ ...config, threads: e.target.value })} disabled={isRunning}>
                                    <option value="5">5 Threads (Stealth)</option>
                                    <option value="20">20 Threads (Balanced)</option>
                                    <option value="50">50 Threads (Loud & Aggressive)</option>
                                </select>
                            </div>
                        </div>
                        <div className="flex flex-col">
                            {wrapLabel('AI Deep Logic Instructions (Optional Wordlist Driver)')}
                            <input
                                type="text"
                                placeholder="Describe the target context... e.g. 'Hospital portal, patient records, doctor dashboard'"
                                className={inputClasses}
                                value={config.aiPrompt || ''}
                                onChange={(e) => setConfig({ ...config, aiPrompt: e.target.value })}
                                disabled={isRunning}
                            />
                        </div>
                    </div>
                );
            case '403-engine':
                return (
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mt-3 border-t border-border/20 pt-3">
                        <div className="flex flex-col col-span-2">
                            {wrapLabel('Specific Restricted Path / OriginURI')}
                            <input type="text" placeholder="/admin, /api/v1/private, /_next/data" className={inputClasses} value={config.path || ''} onChange={(e) => setConfig({ ...config, path: e.target.value })} disabled={isRunning} />
                        </div>
                        <div className="flex flex-col">
                            {wrapLabel('Bypass Strategy Protocol')}
                            <select className={selectClasses} value={config.strategy || 'all'} onChange={(e) => setConfig({ ...config, strategy: e.target.value })} disabled={isRunning}>
                                <option value="all">Full Arsenal (Encodings + Headers + Pathing)</option>
                                <option value="headers">HTTP Header Spoofing Only</option>
                                <option value="unicode">Unicode / URL Normalization Only</option>
                            </select>
                        </div>
                    </div>
                );
            case 'waf':
                return (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mt-3 border-t border-border/20 pt-3">
                        <div className="flex flex-col">
                            {wrapLabel('Semantic Provocation Level')}
                            <select className={selectClasses} value={config.level || 'active'} onChange={(e) => setConfig({ ...config, level: e.target.value })} disabled={isRunning}>
                                <option value="passive">Passive Fingerprint (No Block Logic)</option>
                                <option value="active">Active Block Trigger (XSS/SQLi injection)</option>
                            </select>
                        </div>
                        <div className="flex flex-col">
                            {wrapLabel('Primary Encoding Evasion')}
                            <select className={selectClasses} value={config.encoding || 'double'} onChange={(e) => setConfig({ ...config, encoding: e.target.value })} disabled={isRunning}>
                                <option value="double">Double URL Encoding</option>
                                <option value="unicode">Unicode Obfuscation</option>
                                <option value="null">Null Byte Encapsulation</option>
                                <option value="json">JSON Body Discrepancy Parsing</option>
                            </select>
                        </div>
                    </div>
                );
            case 'jwt':
                return (
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mt-3 border-t border-border/20 pt-3">
                        <div className="flex flex-col w-full col-span-2">
                            {wrapLabel('Static JWT / DPoP Token (Optional)')}
                            <input type="text" placeholder="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..." className={inputClasses} value={config.token || ''} onChange={(e) => setConfig({ ...config, token: e.target.value })} disabled={isRunning} />
                        </div>
                        <div className="flex flex-col">
                            {wrapLabel('Cryptographic Attack Vector')}
                            <select className={selectClasses} value={config.attack || 'all'} onChange={(e) => setConfig({ ...config, attack: e.target.value })} disabled={isRunning}>
                                <option value="all">Full Spectrum (alg:none, empty signature, confusion)</option>
                                <option value="none">alg:none & Weak Params only</option>
                                <option value="confusion">Asymmetric to Symmetric Confusion (RS-&gt;HS)</option>
                            </select>
                        </div>
                    </div>
                );
            case 'cms':
                return (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mt-3 border-t border-border/20 pt-3">
                        <div className="flex flex-col">
                            {wrapLabel('Deep Scan Aggressiveness')}
                            <select className={selectClasses} value={config.aggressiveness || 'high'} onChange={(e) => setConfig({ ...config, aggressiveness: e.target.value })} disabled={isRunning}>
                                <option value="high">Aggressive (API Leaks + Plugin Enumeration)</option>
                                <option value="low">Passive (Wappalyzer styled DOM tracing)</option>
                            </select>
                        </div>
                        <div className="flex flex-col">
                            {wrapLabel('Target Architecture Enforcement')}
                            <select className={selectClasses} value={config.framework || 'auto'} onChange={(e) => setConfig({ ...config, framework: e.target.value })} disabled={isRunning}>
                                <option value="auto">Auto-Detect Stack</option>
                                <option value="wordpress">Force WordPress Evaluation</option>
                                <option value="drupal">Force Drupal Evaluation</option>
                                <option value="joomla">Force Joomla Evaluation</option>
                            </select>
                        </div>
                    </div>
                );
            case 'logger':
                return (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mt-3 border-t border-border/20 pt-3">
                        <div className="flex flex-col">
                            {wrapLabel('Telemetry Trace Intensity')}
                            <select className={selectClasses} value={config.intensity || 'deep'} onChange={(e) => setConfig({ ...config, intensity: e.target.value })} disabled={isRunning}>
                                <option value="deep">Deep (Template Injection & CORS Audits)</option>
                                <option value="light">Light (Standard Method Enumeration Only)</option>
                            </select>
                        </div>
                        <div className="flex flex-col">
                            {wrapLabel('CORS Auditing Mode')}
                            <select className={selectClasses} value={config.cors || 'aggressive'} onChange={(e) => setConfig({ ...config, cors: e.target.value })} disabled={isRunning}>
                                <option value="aggressive">Aggressive (arbitrary & null Origin trust)</option>
                                <option value="disabled">Disabled</option>
                            </select>
                        </div>
                    </div>
                );
            case 'timestamp':
                return (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mt-3 border-t border-border/20 pt-3">
                        <div className="flex flex-col">
                            {wrapLabel('Cache Deception Tactic')}
                            <select className={selectClasses} value={config.tactic || 'unkeyed'} onChange={(e) => setConfig({ ...config, tactic: e.target.value })} disabled={isRunning}>
                                <option value="unkeyed">Unkeyed Header Poisoning</option>
                                <option value="delimiter">Path Delimiter Confusion (%00, ;, %2e)</option>
                                <option value="smuggle">Cache Smuggling (informational only; no desync simulation)</option>
                            </select>
                        </div>
                    </div>
                );
            case 'nessus':
                return (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mt-3 border-t border-border/20 pt-3">
                        <div className="flex flex-col">
                            {wrapLabel('Vulnerability Scope')}
                            <select className={selectClasses} value={config.scope || 'all'} onChange={(e) => setConfig({ ...config, scope: e.target.value })} disabled={isRunning}>
                                <option value="all">All Curated Sensitive Paths</option>
                                <option value="configs">Environment & Cloud Exposure (.env, .aws)</option>
                                <option value="repo">Unsealed Repositories (.git/.svn)</option>
                            </select>
                        </div>
                    </div>
                );
            // Default generic config if uncategorized
            default:
                return (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mt-3 border-t border-border/20 pt-3">
                        <div className="flex flex-col">
                            {wrapLabel('Execution Mode')}
                            <select className={selectClasses} value={config.mode || 'standard'} onChange={(e) => setConfig({ ...config, mode: e.target.value })} disabled={isRunning}>
                                <option value="standard">Standard Execution</option>
                                <option value="stealth">Stealth Execution (Slower)</option>
                            </select>
                        </div>
                    </div>
                );
        }
    };

    const Icon = featureInfo.icon;
    const sevColors: Record<string, string> = {
        critical: 'from-red-600/20 to-transparent border-red-500/20',
        high: 'from-orange-600/20 to-transparent border-orange-500/20',
        medium: 'from-yellow-600/20 to-transparent border-yellow-500/20',
        low: 'from-blue-600/20 to-transparent border-blue-500/20',
    };
    const sevText: Record<string, string> = { critical: 'text-red-400', high: 'text-orange-400', medium: 'text-yellow-400', low: 'text-blue-400' };
    const sevBg: Record<string, string> = { critical: 'bg-red-500/15 ring-red-500/30', high: 'bg-orange-500/15 ring-orange-500/30', medium: 'bg-yellow-500/15 ring-yellow-500/30', low: 'bg-blue-500/15 ring-blue-500/30' };

    const renderTerminal = () => (
        <div ref={scrollRef} className="absolute inset-0 overflow-y-auto custom-scrollbar font-mono text-[13px] leading-relaxed p-4 scroll-smooth"
            style={{ backgroundImage: 'radial-gradient(ellipse at 50% 0%, rgba(139,92,246,0.02) 0%, transparent 80%)' }}>
            {logs.length === 0 ? (
                <div className="h-full flex flex-col items-center justify-center text-muted-foreground/20 gap-4 select-none">
                    <div className="w-20 h-20 rounded-2xl bg-muted/5 flex items-center justify-center border border-border/10 shadow-inner">
                        <Terminal className="w-8 h-8 opacity-50" />
                    </div>
                    <div className="text-center">
                        <p className="text-sm font-semibold text-muted-foreground/40">Engine Standby</p>
                    </div>
                </div>
            ) : (
                <div className="pb-4">
                    {logs.map((log, i) => {
                        const lineType = getLineType(log);

                        // Highlight keywords by splitting the text into React
                        // nodes. Never inject target-controlled text as HTML.
                        const highlightLog = (text: string) => {
                            const parts = text.split(/(HTTP \d{3}|CRITICAL LEAK|\bFATAL\b|\bBLOCKED\b|ACCESS DENIED|\bLIVE\b)/g);
                            return parts.map((part, index) => {
                                if (/^HTTP \d{3}$/.test(part)) {
                                    return <span key={index} className="text-neutral-400 font-bold">{part}</span>;
                                }
                                if (part === 'LIVE') {
                                    return <span key={index} className="text-emerald-400 font-black animate-pulse">{part}</span>;
                                }
                                if (/^(CRITICAL LEAK|FATAL|BLOCKED|ACCESS DENIED)$/.test(part)) {
                                    return <span key={index} className="text-red-400 font-black underline decoration-red-500/50">{part}</span>;
                                }
                                return <span key={index}>{part}</span>;
                            });
                        };

                        return (
                            <div key={i} className={cn(
                                "flex gap-4 py-0.5 hover:bg-white/[0.03] transition-colors rounded px-2",
                                lineType === 'success' && "bg-emerald-500/[0.03]",
                                lineType === 'error' && "bg-red-500/[0.05]",
                            )}>
                                <span className="text-white/10 shrink-0 tabular-nums select-none w-8 text-right font-medium">
                                    {i + 1}
                                </span>
                                {lineType === 'indent' ? (
                                    <span className="text-muted-foreground/60 break-all pl-3 border-l border-white/10">{highlightLog(log)}</span>
                                ) : (
                                    <span className={cn("break-all text-[12.5px] font-medium tracking-tight", lineColors[lineType])}>
                                        {highlightLog(log)}
                                    </span>
                                )}
                            </div>
                        );
                    })}
                    {isRunning && (
                        <div className="flex gap-4 py-0.5 px-2 mt-1">
                            <span className="text-white/10 shrink-0 tabular-nums select-none w-8 text-right font-medium">
                                {logs.length + 1}
                            </span>
                            <span className="text-primary animate-pulse font-bold">_</span>
                        </div>
                    )}
                </div>
            )}
        </div>
    );

    // --- RENDER FULLSCREEN OVERLAY ---
    if (isFullscreen) {
        return (
            <div className="fixed inset-0 z-50 bg-[#050505] flex flex-col items-stretch justify-start animate-in fade-in duration-200">
                <div className="flex items-center justify-between p-4 border-b border-white/10 bg-black/80">
                    <div className="flex items-center gap-4">
                        <div className={cn("w-10 h-10 rounded-xl flex items-center justify-center ring-1", sevBg[featureInfo.severity])}>
                            <Icon className={cn("w-5 h-5", sevText[featureInfo.severity])} />
                        </div>
                        <div>
                            <h2 className="text-xl font-bold tracking-tight text-white flex items-center gap-3">
                                {featureInfo.name} <span className="text-muted-foreground font-normal text-sm">/ Mission Intelligence</span>
                            </h2>
                            <div className="flex items-center gap-2 mt-1">
                                <span className={cn("text-[10px] font-bold uppercase px-1.5 rounded bg-background/50", sevText[featureInfo.severity])}>{featureInfo.severity} Risk Potential</span>
                                <Activity className="w-3 h-3 text-muted-foreground" />
                                <span className="text-[10px] text-muted-foreground font-mono">{findings.length} Anomalies Detected</span>
                            </div>
                        </div>
                    </div>
                    <div className="flex items-center gap-3">
                        {isRunning && <div className="flex items-center gap-2 px-3 py-1 bg-primary/10 rounded border border-primary/20"><div className="w-2 h-2 rounded-full bg-primary animate-pulse" /><span className="text-xs font-mono text-primary font-bold">Scanning...</span></div>}
                        <div className="flex items-center bg-black/40 border border-white/10 rounded-lg p-1 mr-4">
                            <button onClick={() => setActiveTab('terminal')} className={cn("px-4 py-1.5 text-xs font-bold rounded-md transition-all flex items-center gap-2", activeTab === 'terminal' ? 'bg-white/10 text-white shadow-sm' : 'text-muted-foreground hover:text-white')}><Terminal className="w-3.5 h-3.5" /> Terminal</button>
                            <button onClick={() => setActiveTab('findings')} className={cn("px-4 py-1.5 text-xs font-bold rounded-md transition-all flex items-center gap-2", activeTab === 'findings' ? 'bg-white/10 text-white shadow-sm' : 'text-muted-foreground hover:text-white')}><ShieldAlert className="w-3.5 h-3.5" /> Findings {findings.length > 0 && `(${findings.length})`}</button>
                        </div>
                        <button onClick={() => setIsFullscreen(false)} className="px-4 py-2 bg-white/5 hover:bg-white/10 text-white rounded-lg flex items-center gap-2 text-sm font-semibold transition-colors border border-white/5">
                            <Minimize2 className="w-4 h-4" /> Exit Fullscreen
                        </button>
                    </div>
                </div>

                {activeTab === 'findings' ? (
                    <div className="flex-1 overflow-y-auto p-6 lg:p-10 custom-scrollbar relative">
                        <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top,_var(--tw-gradient-stops))] from-primary/5 via-background to-background pointer-events-none" />

                        <div className="max-w-7xl mx-auto relative z-10">
                            {findings.length === 0 ? (
                                <div className="flex flex-col items-center justify-center h-[50vh] text-center">
                                    <div className="w-24 h-24 rounded-3xl bg-white/5 border border-white/5 flex items-center justify-center shadow-2xl mb-6">
                                        <ShieldAlert className="w-10 h-10 text-muted-foreground/30" />
                                    </div>
                                    <h3 className="text-xl font-bold text-white mb-2">Awaiting Intelligence</h3>
                                    <p className="text-muted-foreground max-w-md">No vulnerabilities have been reported by the engine yet. Ensure your attack parameters are set correctly and execution is running.</p>
                                </div>
                            ) : (
                                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                                    {findings.slice().reverse().map(f => {
                                        const catIcons = {
                                            auth: <Key className="w-4 h-4" />, data: <Database className="w-4 h-4" />,
                                            network: <Globe className="w-4 h-4" />, code: <FileCode className="w-4 h-4" />,
                                            general: <Activity className="w-4 h-4" />
                                        };
                                        const sevMap = {
                                            critical: { bg: 'bg-red-500/[0.03]', border: 'border-red-500/20', text: 'text-red-400', label: 'CRITICAL PAYLOAD' },
                                            high: { bg: 'bg-orange-500/[0.03]', border: 'border-orange-500/20', text: 'text-orange-400', label: 'HIGH RISK EXPLOIT' },
                                            medium: { bg: 'bg-amber-500/[0.03]', border: 'border-amber-500/20', text: 'text-amber-300', label: 'MEDIUM RISK' },
                                            low: { bg: 'bg-slate-500/[0.03]', border: 'border-slate-500/20', text: 'text-slate-300', label: 'LOW RISK / OBSERVATION' },
                                            success: { bg: 'bg-emerald-500/[0.03]', border: 'border-emerald-500/20', text: 'text-emerald-400', label: 'VERIFIED OBSERVATION' },
                                            warn: { bg: 'bg-yellow-500/[0.03]', border: 'border-yellow-500/20', text: 'text-yellow-400', label: 'ARCHITECTURAL FLAW' },
                                        };
                                        const S = sevMap[f.severity] || sevMap['warn'];

                                        return (
                                            <div key={f.id} className={cn("p-5 rounded-2xl border bg-[#0a0a0a] shadow-lg flex flex-col justify-between transition-all hover:border-white/20 group relative overflow-hidden", S.bg, S.border)}>
                                                <div className="absolute top-0 right-0 p-4 opacity-5 pointer-events-none transition-opacity group-hover:opacity-20 text-white">
                                                    {catIcons[f.category]}
                                                </div>
                                                <div>
                                                    <div className="flex items-center gap-3 mb-3">
                                                        <div className={cn("p-1.5 rounded-lg bg-black/30 border", S.border)}>
                                                            {catIcons[f.category]}
                                                        </div>
                                                        <span className={cn("text-[10px] font-bold tracking-widest", S.text)}>{S.label}</span>
                                                        <span className="text-[10px] font-mono text-muted-foreground/40 ml-auto border border-white/5 bg-black/20 px-2 py-0.5 rounded">{f.timestamp.toLocaleTimeString()}</span>
                                                    </div>
                                                    <p className="text-base text-foreground font-semibold leading-relaxed tracking-wide drop-shadow-sm">
                                                        {f.message}
                                                    </p>
                                                </div>
                                                <div className="mt-5 bg-[#0a0a0a] rounded-xl p-4 overflow-x-auto border border-white/5 relative group-hover:border-white/10 transition-colors">
                                                    <div className="absolute top-0 left-0 w-1 h-full bg-gradient-to-b from-white/10 to-transparent" />
                                                    <p className="text-xs font-mono text-muted-foreground/80 whitespace-pre">{f.raw}</p>
                                                </div>
                                            </div>
                                        );
                                    })}
                                </div>
                            )}
                        </div>
                    </div>
                ) : (
                    <div className="flex-1 overflow-hidden relative bg-[#020202] min-h-[250px]">
                        {renderTerminal()}
                    </div>
                )}
            </div>
        );
    }

    // --- RENDER STANDARD INLINE UI ---
    return (
        <div className="flex-1 flex flex-col min-h-0 overflow-hidden bg-background">
            {/* Header / Config Panel */}
            <div className={cn("p-3 lg:p-4 border-b border-border/30 bg-gradient-to-br shadow-inner relative overflow-y-auto custom-scrollbar shrink-0 max-h-[40vh] lg:max-h-none", sevColors[featureInfo.severity])}>
                <div className="absolute top-0 right-0 w-64 h-64 bg-white/[0.03] rounded-full transform translate-x-1/2 -translate-y-1/2 pointer-events-none" />

                <div className="flex flex-col md:flex-row items-start justify-between relative z-10 gap-4">
                    <div className="flex items-start gap-3 w-full md:w-auto">
                        <div className={cn("w-10 h-10 lg:w-12 lg:h-12 shrink-0 rounded-xl lg:rounded-2xl flex items-center justify-center shadow-2xl ring-1 mt-1 lg:mt-0", sevBg[featureInfo.severity])}>
                            <Icon className={cn("w-5 h-5 lg:w-6 lg:h-6 drop-shadow-md", sevText[featureInfo.severity])} />
                        </div>
                        <div className="flex-1 min-w-0">
                            <div className="flex flex-wrap items-center gap-2 lg:gap-3">
                                <h3 className="text-base lg:text-xl font-extrabold text-foreground tracking-tight drop-shadow-sm truncate">{featureInfo.name}</h3>
                                <span className={cn("text-[9px] font-black uppercase px-2 py-0.5 rounded-md border shadow-sm tracking-wider shrink-0", sevBg[featureInfo.severity], sevText[featureInfo.severity])}>
                                    {featureInfo.severity} MODULE
                                </span>
                            </div>
                            <p className="text-xs lg:text-sm text-muted-foreground mt-1 font-medium max-w-xl leading-snug">{featureInfo.desc}</p>
                        </div>
                    </div>

                    <div className="flex items-center gap-3 w-full md:w-auto justify-end">
                        {isRunning && (
                            <div className="flex items-center gap-2 px-3 py-1.5 lg:px-4 lg:py-2 rounded-xl bg-primary/10 border border-primary/20 shadow-inner">
                                <div className="w-1.5 h-1.5 lg:w-2 lg:h-2 rounded-full bg-primary animate-[pulse_1s_ease-in-out_infinite]" />
                                <span className="text-xs lg:text-sm font-mono font-bold text-primary tabular-nums tracking-widest">{elapsed}s</span>
                            </div>
                        )}
                        <button
                            onClick={isRunning ? handleStop : handleStart}
                            className={cn(
                                "w-full md:w-auto px-4 py-2 lg:px-6 lg:py-2.5 text-[11px] lg:text-[13px] font-bold rounded-xl flex items-center justify-center gap-2 transition-all shadow-xl active:scale-95",
                                isRunning
                                    ? "bg-red-500/10 text-red-500 border border-red-500/30 hover:bg-red-500/20"
                                    : "bg-gradient-to-b from-primary to-primary/80 text-primary-foreground hover:brightness-110 border border-primary/50"
                            )}
                        >
                            {isRunning ? <Square className="w-3.5 h-3.5 lg:w-4 lg:h-4" /> : <Play className="w-3.5 h-3.5 lg:w-4 lg:h-4 fill-current" />}
                            {isRunning ? 'HALT MODULE' : 'EXECUTE SEQUENCE'}
                        </button>
                    </div>
                </div>

                <div className="mt-4 p-3 lg:p-4 bg-black/60 border border-white/10 rounded-xl shadow-2xl relative z-10">
                    <div className="flex items-center gap-2 mb-2">
                        <Crosshair className="w-3.5 h-3.5 text-primary drop-shadow-[0_0_8px_rgba(139,92,246,0.8)]" />
                        <span className="text-[10px] lg:text-[10.5px] font-black text-white/90 tracking-widest uppercase">Target Telemetry & Directives</span>
                    </div>

                    <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2 mt-3">
                        <div className="flex-1 flex items-center bg-[#050505] border border-white/10 rounded-lg overflow-hidden focus-within:border-primary/60 transition-all shadow-inner group">
                            <span className="text-[9px] lg:text-[10px] font-black text-muted-foreground px-3 py-2.5 lg:px-4 lg:py-3 font-mono shrink-0 border-r border-white/10 bg-white/[0.02] group-focus-within:text-primary group-focus-within:bg-primary/[0.02] transition-colors">TARGET URI</span>
                            <input
                                type="text"
                                placeholder="https://vulnerable-domain.com"
                                value={targetUrl}
                                onChange={(e) => setTargetUrl(e.target.value)}
                                onKeyDown={(e) => e.key === 'Enter' && !isRunning && handleStart()}
                                disabled={isRunning}
                                className="flex-1 bg-transparent text-sm font-bold text-foreground px-5 py-3 outline-none disabled:opacity-50 font-mono"
                            />
                        </div>
                    </div>

                    {renderModuleConfig()}
                </div>
            </div>

            {/* Results Nav Tabs */}
            <div className="flex items-center px-4 pt-4 border-b border-border/20 bg-muted/20 shrink-0 gap-6 h-[50px]">
                <button
                    onClick={() => setActiveTab('terminal')}
                    className={cn(
                        "flex items-center gap-2 pb-3 px-1 text-[13px] font-bold transition-all relative",
                        activeTab === 'terminal' ? "text-primary" : "text-muted-foreground hover:text-foreground"
                    )}
                >
                    <Terminal className="w-4 h-4" />
                    Live Terminal
                    {activeTab === 'terminal' && <div className="absolute bottom-0 left-0 w-full h-[3px] bg-primary rounded-t-full shadow-[0_-2px_10px_rgba(139,92,246,0.5)]" />}
                </button>
                <button
                    onClick={() => setActiveTab('findings')}
                    className={cn(
                        "flex items-center gap-2 pb-3 px-1 text-[13px] font-bold transition-all relative group",
                        activeTab === 'findings' ? "text-primary text-shadow-glow" : "text-muted-foreground hover:text-foreground",
                        findings.length > 0 && "text-white"
                    )}
                >
                    <ShieldAlert className={cn("w-4 h-4 transition-colors", activeTab === 'findings' ? "text-primary" : findings.length > 0 ? "text-red-400" : "")} />
                    Intelligence Findings
                    {findings.length > 0 && (
                        <span className="bg-red-500/20 text-red-400 px-2 py-0.5 rounded shadow-sm text-[10px] font-black tabular-nums border border-red-500/20">
                            {findings.length}
                        </span>
                    )}
                    {activeTab === 'findings' && <div className="absolute bottom-0 left-0 w-full h-[3px] bg-primary rounded-t-full shadow-[0_-2px_10px_rgba(139,92,246,0.5)]" />}
                </button>

                <div className="ms-auto pb-3 flex items-center gap-3">
                    <span className="text-[10px] font-mono text-muted-foreground font-semibold px-2 py-0.5 bg-black/20 rounded border border-white/5">{stats.total} Packets</span>

                    {((activeTab === 'findings' && findings.length > 0) || activeTab === 'terminal') && (
                        <button
                            onClick={() => setIsFullscreen(true)}
                            className="flex items-center gap-1.5 text-xs font-bold text-white bg-white/5 hover:bg-white/10 px-3 py-1 rounded transition-colors border border-white/10 group shadow-sm"
                        >
                            <Maximize2 className="w-3.5 h-3.5 group-hover:scale-110 transition-transform" /> Fullscreen
                        </button>
                    )}

                    <div className="w-[1px] h-4 bg-border/50 mx-1" />
                    <button onClick={handleCopy} className="text-muted-foreground hover:text-white transition-colors" title="Copy Log"><Copy className="w-4 h-4" /></button>
                    <button onClick={handleExport} className="text-muted-foreground hover:text-white transition-colors" title="Export Log"><Download className="w-4 h-4" /></button>
                    <button onClick={handleClear} className="text-muted-foreground hover:text-red-400 transition-colors" title="Clear Buffer"><Trash2 className="w-4 h-4" /></button>
                </div>
            </div>

            {/* Content Area */}
            <div className="flex-1 overflow-hidden relative bg-[#020202]">

                {/* Findings View (Inline) */}
                {activeTab === 'findings' && (
                    <div className="absolute inset-0 overflow-y-auto p-4 custom-scrollbar" style={{ backgroundImage: 'radial-gradient(ellipse at 50% 0%, rgba(139,92,246,0.03) 0%, transparent 80%)' }}>
                        {findings.length === 0 ? (
                            <div className="flex flex-col items-center justify-center h-full text-muted-foreground/30">
                                <Activity className="w-16 h-16 mb-4 opacity-20" />
                                <p className="font-semibold text-sm">Awaiting remote intelligence logic...</p>
                            </div>
                        ) : (
                            <div className="flex flex-col gap-4">
                                {findings.slice().reverse().map(f => {
                                    const catIcons = {
                                        auth: <Key className="w-4 h-4" />, data: <Database className="w-4 h-4" />,
                                        network: <Globe className="w-4 h-4" />, code: <FileCode className="w-4 h-4" />,
                                        general: <Activity className="w-4 h-4" />
                                    };
                                    const sevMap = {
                                        critical: { bg: 'bg-red-500/[0.05]', border: 'border-red-500/20', text: 'text-red-400', label: 'CRITICAL PAYLOAD' },
                                        high: { bg: 'bg-orange-500/[0.05]', border: 'border-orange-500/20', text: 'text-orange-400', label: 'HIGH RISK EXPLOIT' },
                                        medium: { bg: 'bg-amber-500/[0.05]', border: 'border-amber-500/20', text: 'text-amber-300', label: 'MEDIUM RISK' },
                                        low: { bg: 'bg-slate-500/[0.05]', border: 'border-slate-500/20', text: 'text-slate-300', label: 'LOW RISK / OBSERVATION' },
                                        success: { bg: 'bg-emerald-500/[0.05]', border: 'border-emerald-500/20', text: 'text-emerald-400', label: 'VERIFIED OBSERVATION' },
                                        warn: { bg: 'bg-yellow-500/[0.05]', border: 'border-yellow-500/20', text: 'text-yellow-400', label: 'ARCHITECTURAL FLAW' },
                                    };
                                    const S = sevMap[f.severity] || sevMap['warn'];

                                    return (
                                        <div key={f.id} className={cn("p-4 rounded-xl border bg-[#0a0a0a] transition-all hover:bg-white/[0.02] shadow-sm relative group", S.bg, S.border)}>
                                            <div className="flex items-center gap-3 mb-2">
                                                <div className={cn("p-1.5 rounded bg-black/40 border", S.border)}>
                                                    {catIcons[f.category]}
                                                </div>
                                                <span className={cn("text-[10px] font-black tracking-widest", S.text)}>{S.label}</span>
                                                <span className="text-[10px] font-mono text-muted-foreground/50 ml-auto border border-white/5 bg-black/20 px-2 py-0.5 rounded">{f.timestamp.toLocaleTimeString()}</span>
                                            </div>
                                            <p className="text-sm font-semibold leading-relaxed tracking-wide text-white/90">
                                                {f.message}
                                            </p>
                                            <div className="mt-4 bg-[#080808] rounded-lg p-3 overflow-x-auto border border-white/5">
                                                <p className="text-[11.5px] font-mono text-muted-foreground whitespace-pre">{f.raw}</p>
                                            </div>
                                        </div>
                                    );
                                })}
                            </div>
                        )}
                    </div>
                )}

                {/* Terminal View */}
                {activeTab === 'terminal' && renderTerminal()}
            </div>
        </div>
    );
}

const lineColors: Record<string, string> = {
    info: 'text-blue-400/90',
    active: 'text-violet-400',
    warn: 'text-amber-400',
    medium: 'text-amber-300',
    low: 'text-slate-300',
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
    if (/\[(?:CRITICAL(?:\s+[A-Z]+)?|FATAL)\]/.test(log)) return 'error';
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
