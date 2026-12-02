import { useState } from 'react';
import {
    Shield, Network, Fingerprint, Bug, Combine, History, GlobeLock, Lock, Clock,
    FileKey, Wrench, Search, Radar, ChevronRight
} from 'lucide-react';
import { cn } from '@/lib/utils';
import { AdvancedScan } from './AdvancedScan';

const advancedFeatures = [
    {
        id: 'fuzzer', name: 'Deep URL Fuzzer', icon: Bug, severity: 'critical',
        desc: 'AI-guided endpoint fuzzing beyond static lists',
        tags: ['robots.txt', 'sitemap', 'mutation engine']
    },
    {
        id: '403-engine', name: '403/401 Heuristic Engine', icon: Shield, severity: 'critical',
        desc: 'Behavioral detection & deep encoding bypass',
        tags: ['Path Encoding', 'Header Injection', 'Methods']
    },
    {
        id: 'csrf', name: 'CSRF Token Tracker', icon: GlobeLock, severity: 'high',
        desc: 'Differential token enforcement & CORS testing',
        tags: ['Form Parsing', 'Token Diff', 'CORS']
    },
    {
        id: 'waf', name: 'WAF Detection & Bypass', icon: Network, severity: 'high',
        desc: 'Signature discovery & block-calibrated evasion',
        tags: ['Cloudflare', 'AWS', 'Akamai', 'Imperva', 'F5']
    },
    {
        id: 'nessus', name: 'Modular Scan Loader', icon: Combine, severity: 'critical',
        desc: 'Content-validated sensitive file discovery',
        tags: ['.env', '.git', 'phpinfo', 'actuator']
    },
    {
        id: 'timestamp', name: 'Timestamp Injector', icon: Clock, severity: 'medium',
        desc: 'Cache poisoning, deception & PURGE analysis',
        tags: ['Cache Poisoning', 'Deception', 'PURGE']
    },
    {
        id: 'cookie', name: 'Cookie & Auth Fetcher', icon: FileKey, severity: 'high',
        desc: 'Session validation & attribute checking',
        tags: ['HttpOnly', 'Secure', 'SameSite', 'JWT']
    },
    {
        id: 'cms', name: 'CMS Deep Scanner', icon: Search, severity: 'medium',
        desc: 'Theme, plugin, and REST API enumeration',
        tags: ['WordPress', 'Joomla', 'Drupal', 'React']
    },
    {
        id: 'rate-limit', name: '429 Rate-Limit Bypasser', icon: Wrench, severity: 'medium',
        desc: 'Burst testing & control-paired header bypass',
        tags: ['Burst Test', '429 Detect', 'X-Forwarded-For']
    },
    {
        id: 'captcha', name: 'CAPTCHA Detection', icon: Fingerprint, severity: 'low',
        desc: 'Engine discovery & empty-token enforcement test',
        tags: ['reCAPTCHA', 'hCaptcha', 'Turnstile']
    },
    {
        id: 'jwt', name: 'DPoP/JWT/OAuth Detector', icon: Lock, severity: 'high',
        desc: 'Claim review, alg:none & confusion tests',
        tags: ['JWT', 'OAuth', 'OIDC', 'alg:none']
    },
    {
        id: 'logger', name: 'Event Logger', icon: History, severity: 'medium',
        desc: 'Method matrix, injection evaluation & CORS tracing',
        tags: ['Method Matrix', 'TRACE/XST', 'SSTI', 'Open Redirect', 'CORS']
    },
];

const severityDot: Record<string, string> = {
    critical: 'bg-red-400', high: 'bg-orange-400', medium: 'bg-yellow-400', low: 'bg-blue-400',
};

export function AdvancedPanel() {
    const [activeFeature, setActiveFeature] = useState('fuzzer');
    const activeInfo = advancedFeatures.find(f => f.id === activeFeature)!;

    return (
        <div className="h-full flex flex-col gap-3">
            {/* Header */}
            <div className="flex items-center justify-between p-4 glass-card shrink-0"
                style={{ background: 'linear-gradient(135deg, rgba(139,92,246,0.06) 0%, rgba(6,182,212,0.04) 100%)' }}>
                <div className="flex items-center gap-3">
                    <div className="w-10 h-10 rounded-xl flex items-center justify-center relative"
                        style={{ background: 'linear-gradient(135deg, rgba(139,92,246,0.15), rgba(6,182,212,0.15))' }}>
                        <Radar className="w-5 h-5 text-violet-400" />
                    </div>
                    <div>
                        <h2 className="text-lg font-bold bg-gradient-to-r from-violet-300 to-cyan-300 bg-clip-text text-transparent tracking-tight">
                            Advanced Security Engine
                        </h2>
                        <p className="text-xs text-muted-foreground">Industry & research quality offensive logic suite.</p>
                    </div>
                </div>
            </div>

            <div className="flex-1 flex flex-col lg:grid lg:grid-cols-12 gap-3 min-h-0">
                {/* Module nav */}
                <div className="lg:col-span-3 glass-card flex flex-col min-h-[100px] lg:min-h-0 overflow-hidden shrink-0">
                    <div className="px-3 py-2.5 border-b border-border/30 shrink-0">
                        <span className="text-[10px] font-semibold text-muted-foreground uppercase tracking-wider">Modules</span>
                    </div>
                    <div className="flex-1 overflow-x-auto lg:overflow-y-auto lg:overflow-x-hidden flex flex-row lg:flex-col custom-scrollbar p-1.5 gap-1.5 lg:gap-0 lg:space-y-0.5">
                        {advancedFeatures.map((feature) => {
                            const Icon = feature.icon;
                            const isActive = activeFeature === feature.id;
                            return (
                                <button key={feature.id} onClick={() => setActiveFeature(feature.id)}
                                    className={cn(
                                        "w-[160px] lg:w-full flex-shrink-0 flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-left transition-all duration-200 group relative",
                                        isActive ? "bg-gradient-to-r from-primary/12 to-primary/6 border border-primary/25"
                                            : "hover:bg-accent/20 border border-transparent"
                                    )}>
                                    {isActive && <div className="hidden lg:block absolute left-0 top-1/2 -translate-y-1/2 w-[3px] h-5 bg-primary rounded-r-full" />}
                                    {isActive && <div className="lg:hidden absolute bottom-0 left-1/2 -translate-x-1/2 w-5 h-[3px] bg-primary rounded-t-full" />}
                                    <div className={cn("w-6 h-6 rounded-md flex items-center justify-center shrink-0 transition-colors",
                                        isActive ? "bg-primary/15" : "bg-muted/30 group-hover:bg-muted/50")}>
                                        <Icon className={cn("w-3.5 h-3.5 transition-colors",
                                            isActive ? "text-primary" : "text-muted-foreground group-hover:text-foreground")} />
                                    </div>
                                    <div className="flex-1 min-w-0">
                                        <div className="flex items-center gap-1.5">
                                            <div className={cn("w-1.5 h-1.5 rounded-full shrink-0", severityDot[feature.severity])} />
                                            <h4 className={cn("text-[11px] font-semibold truncate leading-tight",
                                                isActive ? "text-primary" : "text-foreground/80")}>{feature.name}</h4>
                                        </div>
                                        <p className="text-[9px] text-muted-foreground/60 truncate mt-0.5 lg:pl-3 hidden lg:block">{feature.desc}</p>
                                    </div>
                                    <ChevronRight className={cn("w-3 h-3 shrink-0 transition-all hidden lg:block",
                                        isActive ? "text-primary opacity-100" : "text-muted-foreground/30 opacity-0 group-hover:opacity-100")} />
                                </button>
                            );
                        })}
                    </div>
                </div>

                {/* Content */}
                <div className="lg:col-span-9 glass-card min-h-0 flex flex-col overflow-hidden">
                    <AdvancedScan featureId={activeFeature} featureInfo={activeInfo} />
                </div>
            </div>
        </div>
    );
}
