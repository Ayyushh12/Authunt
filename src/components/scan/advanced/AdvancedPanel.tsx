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
        desc: 'Calibrated endpoint and hidden-parameter discovery from robots, sitemaps, links, corpus paths and mutations',
        tags: ['robots.txt', 'sitemap', 'soft-404 filter', 'parameters'],
        budget: '≤48s',
        evidence: 'Only paths with a content proof are reported. Static assets, standard metadata and soft-404 / SPA shells are filtered against a baseline. A hidden parameter must differ from two random-parameter controls, so query-echo pages are not reported.',
        note: 'The AI hint only seeds candidate paths; deterministic rules and content validation still decide what counts.',
    },
    {
        id: '403-engine', name: '403/401 Heuristic Engine', icon: Shield, severity: 'critical',
        desc: 'Authorization-boundary probing with the canonical bypass core',
        tags: ['Path Encoding', 'Header Injection', 'Methods'],
        budget: '≤45s',
        evidence: 'Delegates to the canonical bypass core. A 200 response must differ from the baseline and control, otherwise no bypass is claimed.',
        note: 'Already-public pages exit early with an explanation. Only genuinely 401/403/redirect-protected paths are attacked.',
    },
    {
        id: 'csrf', name: 'CSRF Token Tracker', icon: GlobeLock, severity: 'high',
        desc: 'Differential token enforcement, token-removal/duplication and source-validation testing',
        tags: ['Form Parsing', 'Token Diff', 'HPP', 'Origin/Referer'],
        budget: '≤45s',
        evidence: 'Enforcement is proven by comparing a valid token against randomised, blank, omitted, duplicate and literal "null" variants. A missing token alone is a review item, not a finding.',
        note: 'Destructive actions (logout, delete, revoke) are never submitted. CORS wildcard without credentials is informational.',
    },
    {
        id: 'waf', name: 'WAF Detection & Bypass', icon: Network, severity: 'high',
        desc: 'Signature discovery and block-calibrated encoding, parameter-pollution and body-encapsulation evasion',
        tags: ['Cloudflare', 'AWS', 'Akamai', 'Imperva', 'F5', 'encodings'],
        budget: '≤45s',
        evidence: 'Evasion is only tested against a rule that actually blocked the payload. A reflected payload is never called a bypass; SQL errors, canary reflection and file/command output are required for a high-severity result.',
        note: 'Passive mode only fingerprints headers and cookies; no attack payloads are sent.',
    },
    {
        id: 'nessus', name: 'Modular Scan Loader', icon: Combine, severity: 'critical',
        desc: 'Content-validated source-control, cloud-secret and management-file discovery',
        tags: ['.env', '.git', '.azure', '.docker', 'phpinfo', 'actuator'],
        budget: '≤40s',
        evidence: 'Every candidate is re-validated with the canonical content rules. A 200 response, directory listing or generic error page is not a finding.',
        note: 'robots.txt, sitemap.xml and other standard metadata are intentionally not reported.',
    },
    {
        id: 'timestamp', name: 'Timestamp Injector', icon: Clock, severity: 'medium',
        desc: 'Cache poisoning, deception, delimiter confusion and PURGE analysis',
        tags: ['Cache Poisoning', 'Unkeyed Headers', 'Deception', 'PURGE'],
        budget: '≤45s',
        evidence: 'Poisoning requires the canary to survive a same-key replay and a cache-hit signal (Age / X-Cache). Reflection alone is a warning.',
        note: 'Cache smuggling is informational only: it needs a desync-capable front end and a second request to prove.',
    },
    {
        id: 'cookie', name: 'Cookie & Auth Fetcher', icon: FileKey, severity: 'high',
        desc: 'Session attribute, entropy and fixation checks',
        tags: ['HttpOnly', 'Secure', 'SameSite', 'JWT'],
        budget: '≤20s',
        evidence: 'Only missing flags on session cookies, prefix violations and weak entropy are reported. Anonymous-session cookies are treated as observations.',
        note: 'SameSite=None is only an issue with an insecure context; analytics cookies are ignored by name and purpose.',
    },
    {
        id: 'cms', name: 'CMS Deep Scanner', icon: Search, severity: 'medium',
        desc: 'Evidence-based CMS, plugin, API and management-endpoint exposure checks',
        tags: ['WordPress', 'Joomla', 'Drupal', 'GraphQL', 'Actuator'],
        budget: '≤45s',
        evidence: 'Reuses the technology fingerprint layer. Only content-validated exposures (backup config, user API, XML-RPC, schema, management endpoint) are counted.',
        note: 'Plugin readmes and version banners are installation facts and observations, not vulnerabilities.',
    },
    {
        id: 'rate-limit', name: '429 Rate-Limit Bypasser', icon: Wrench, severity: 'medium',
        desc: 'Burst testing and control-paired client-IP header and method bypass',
        tags: ['Burst Test', '429 Detect', 'X-Forwarded-For', 'X-Real-IP'],
        budget: '≤45s',
        evidence: 'A bypass needs a still-limited control request plus a normal-page response from the spoofed request at the same moment.',
        note: 'No rate limiting observed is not a clean bill of health; distributed attacks may still be limited.',
    },
    {
        id: 'captcha', name: 'CAPTCHA Detection', icon: Fingerprint, severity: 'low',
        desc: 'Engine discovery and empty-token enforcement test',
        tags: ['reCAPTCHA', 'hCaptcha', 'Turnstile'],
        budget: '≤45s',
        evidence: 'An empty-token acceptance must return a success state. Engine presence in the page is an observation, not a weakness.',
        note: 'Destructive forms are skipped; ambiguous responses are not treated as enforcement failures.',
    },
    {
        id: 'jwt', name: 'DPoP/JWT/OAuth Detector', icon: Lock, severity: 'high',
        desc: 'Claim review, alg:none, algorithm confusion, kid injection and weak-secret recovery',
        tags: ['JWT', 'OAuth', 'OIDC', 'alg:none', 'kid'],
        budget: '≤45s',
        evidence: 'Active forgery tests only run after the valid token is proven to open a protected response. Discovered tokens are reviewed structurally only.',
        note: 'Off-origin jku/JWKS is never fetched, to avoid turning the scanner into an SSRF proxy. Weak HS256 secrets are matched offline against a curated corpus and target-derived guesses; no online brute force.',
    },
    {
        id: 'logger', name: 'Event Logger', icon: History, severity: 'medium',
        desc: 'Method matrix, evaluated injection and CORS tracing',
        tags: ['Method Matrix', 'TRACE/XST', 'SSTI', 'Open Redirect', 'CORS'],
        budget: '≤45s',
        evidence: 'TRACE needs a canary echo, SSTI needs evaluated output, and open redirect needs an off-origin Location that a control value does not produce.',
        note: 'PUT/DELETE/PATCH/POST are sent to a random non-existent path so real data cannot be modified.',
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
                        <p className="text-xs text-muted-foreground">12 calibrated modules · evidence-gated, low false positives.</p>
                    </div>
                </div>
            </div>

            <div className="flex-1 flex flex-col min-[900px]:grid min-[900px]:grid-cols-12 gap-3 min-h-0">
                {/* Module nav */}
                <div className="min-[900px]:col-span-3 glass-card flex flex-col min-h-[100px] min-[900px]:min-h-0 overflow-hidden shrink-0">
                    <div className="px-3 py-2.5 border-b border-border/30 shrink-0">
                        <span className="text-[10px] font-semibold text-muted-foreground uppercase tracking-wider">Modules</span>
                    </div>
                    <div className="flex-1 overflow-x-auto min-[900px]:overflow-y-auto min-[900px]:overflow-x-hidden flex flex-row min-[900px]:flex-col custom-scrollbar p-1.5 gap-1.5 min-[900px]:gap-0 min-[900px]:space-y-0.5">
                        {advancedFeatures.map((feature) => {
                            const Icon = feature.icon;
                            const isActive = activeFeature === feature.id;
                            return (
                                <button key={feature.id} onClick={() => setActiveFeature(feature.id)} title={feature.name}
                                    className={cn(
                                        "w-[160px] min-[900px]:w-full flex-shrink-0 flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-left transition-all duration-200 group relative",
                                        isActive ? "bg-gradient-to-r from-primary/12 to-primary/6 border border-primary/25"
                                            : "hover:bg-accent/20 border border-transparent"
                                    )}>
                                    {isActive && <div className="hidden min-[900px]:block absolute left-0 top-1/2 -translate-y-1/2 w-[3px] h-5 bg-primary rounded-r-full" />}
                                    {isActive && <div className="min-[900px]:hidden absolute bottom-0 left-1/2 -translate-x-1/2 w-5 h-[3px] bg-primary rounded-t-full" />}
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
                                        <p className="text-[9px] text-muted-foreground/60 truncate mt-0.5 min-[900px]:pl-3 hidden min-[900px]:block">{feature.desc}</p>
                                    </div>
                                    <ChevronRight className={cn("w-3 h-3 shrink-0 transition-all hidden min-[900px]:block",
                                        isActive ? "text-primary opacity-100" : "text-muted-foreground/30 opacity-0 group-hover:opacity-100")} />
                                </button>
                            );
                        })}
                    </div>
                </div>

                {/* Content */}
                <div className="min-[900px]:col-span-9 glass-card min-h-0 flex flex-col overflow-hidden">
                    <AdvancedScan featureId={activeFeature} featureInfo={activeInfo} />
                </div>
            </div>
        </div>
    );
}
