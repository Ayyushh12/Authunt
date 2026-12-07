import { ScanResult, SensitiveFileResult, RedirectHop, PathInsight } from '@/types/scan';
import {
  ExternalLink, Copy, Check, Shield, ChevronDown, ChevronUp, Lock, KeyRound,
  ArrowRight, FileText, Cpu, Brain, AlertTriangle, FileWarning, ShieldAlert,
  Eye, EyeOff, Radar
} from 'lucide-react';
import { cn } from '@/lib/utils';
import { useState, useRef, useCallback, useMemo } from 'react';
import gsap from 'gsap';
import { useGSAP } from '@gsap/react';
import { toast } from 'sonner';
import { Button } from '@/components/ui/button';
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible';
import { motion, AnimatePresence } from 'framer-motion';

interface ResultsPanelProps {
  results: ScanResult[];
  sensitiveFiles?: SensitiveFileResult[];
  scanMode?: 'admin' | 'files' | 'both';
  pathInsights?: PathInsight[];
}

// Source icon and label
function getSourceDisplay(source?: 'ai' | 'wordlist' | 'tech' | 'intel'): { icon: React.ReactNode; label: string } {
  switch (source) {
    case 'intel':
      return { icon: <Brain className="w-3 h-3" />, label: 'Intel' };
    case 'wordlist':
      return { icon: <FileText className="w-3 h-3" />, label: 'wordlist' };
    case 'tech':
      return { icon: <Cpu className="w-3 h-3" />, label: 'tech' };
    default:
      return { icon: <Cpu className="w-3 h-3" />, label: 'AI' };
  }
}

function renderRedirectChain(chain?: RedirectHop[]): React.ReactNode {
  if (!chain || chain.length <= 1) return null;

  return (
    <div className="flex items-center gap-1 flex-wrap text-[10px] mt-1">
      {chain.map((hop, i) => (
        <span key={i} className="flex items-center gap-1">
          <span className={cn(
            "px-1 py-0.5 rounded font-mono",
            hop.status >= 200 && hop.status < 300 ? "bg-success/15 text-success" :
              hop.status >= 300 && hop.status < 400 ? "bg-primary/15 text-primary" :
                hop.status >= 400 ? "bg-destructive/15 text-destructive" :
                  "bg-muted/30 text-muted-foreground"
          )}>
            {hop.status}
          </span>
          {i < chain.length - 1 && (
            <ArrowRight className="w-2.5 h-2.5 text-muted-foreground/50" />
          )}
        </span>
      ))}
    </div>
  );
}

// v4 Classification badge
function getClassificationBadge(result: ScanResult): { label: string; className: string } {
  const classification = result.finalClassification;

  switch (classification) {
    case 'VERIFIED_ADMIN':
      return { label: 'Admin Verified ✓✓', className: 'bg-success/15 text-success border border-success/20 font-bold' };
    case 'POSSIBLE_ENDPOINT':
      if (result.confidenceScore && result.confidenceScore >= 50) {
        return { label: 'Probable endpoint ✓', className: 'bg-warning/15 text-warning border border-warning/20' };
      }
      return { label: 'Possible endpoint', className: 'bg-muted/30 text-muted-foreground border border-border/30' };
    case 'PROTECTED_RESOURCE':
      return { label: 'Protected Resource', className: 'bg-amber-500/15 text-amber-500 border border-amber-500/20 shadow-[0_0_10px_rgba(245,158,11,0.2)]' };
    case 'WAF_PROTECTED':
      return { label: `WAF: ${result.wafType || 'Blocked'}`, className: 'bg-rose-500/15 text-rose-400 border border-rose-500/20' };
    case 'SOFT_404':
      return { label: 'Fake 403 / Soft 404', className: 'bg-muted/30 text-muted-foreground line-through border border-border/20' };
    case 'RATE_LIMITED':
      return { label: 'Rate Limited (429)', className: 'bg-orange-500/15 text-orange-400 border border-orange-500/20' };
    case 'ERROR_BACKEND':
      return { label: 'Backend Errored', className: 'bg-purple-500/15 text-purple-400 border border-purple-500/20' };
    case 'NETWORK_ERROR':
      return { label: 'Network Error', className: 'bg-destructive/15 text-destructive border border-destructive/20' };
    default:
      break;
  }

  // Fallback to statusBehavior
  const behavior = result.statusBehavior || `${result.statusCode}`;

  if (behavior.includes('VERIFIED')) {
    return { label: behavior.replace('→VERIFIED', ' ✓✓'), className: 'bg-success/15 text-success border border-success/20' };
  }
  if (behavior.includes('probable')) {
    return { label: behavior.replace('→probable', ' ✓'), className: 'bg-warning/15 text-warning border border-warning/20' };
  }
  if (behavior.includes('Protected')) {
    return { label: behavior, className: 'bg-warning/15 text-warning border border-warning/20' };
  }
  if (behavior.includes('Auth Required')) {
    return { label: behavior, className: 'bg-primary/15 text-primary border border-primary/20' };
  }
  if (behavior.includes('login')) {
    return { label: behavior, className: 'bg-primary/15 text-primary border border-primary/20' };
  }

  return { label: behavior, className: 'bg-muted/30 text-muted-foreground border border-border/20' };
}

// Severity badge for sensitive files
function getSeverityBadge(severity: string): { label: string; className: string } {
  switch (severity) {
    case 'critical':
      return { label: 'CRITICAL', className: 'bg-red-500/15 text-red-400 border border-red-500/20 severity-glow-critical' };
    case 'high':
      return { label: 'HIGH', className: 'bg-orange-500/15 text-orange-400 border border-orange-500/20 severity-glow-high' };
    case 'medium':
      return { label: 'MEDIUM', className: 'bg-amber-500/15 text-amber-400 border border-amber-500/20' };
    case 'low':
      return { label: 'LOW', className: 'bg-slate-500/15 text-slate-400 border border-border/20' };
    default:
      return { label: severity, className: 'bg-muted/30 text-muted-foreground border border-border/20' };
  }
}

export function ResultsPanel({ results, sensitiveFiles = [], scanMode = 'both', pathInsights = [] }: ResultsPanelProps) {
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [expandedPaths, setExpandedPaths] = useState<Set<string>>(new Set());
  const [openTiers, setOpenTiers] = useState<Set<string>>(new Set(['verified', 'probable', 'critical', 'high']));
  const [showDetails, setShowDetails] = useState(true);

  const insightByPath = useMemo(
    () => new Map(pathInsights.map(insight => [insight.path, insight])),
    [pathInsights],
  );

  const containerRef = useRef<HTMLDivElement>(null);

  useGSAP(() => {
    if (containerRef.current) {
      gsap.from(containerRef.current, {
        opacity: 0,
        y: 10,
        duration: 0.4,
        ease: 'power2.out'
      });

      // Only animate items that haven't been animated yet
      const unAnimatedItems = Array.from(containerRef.current.querySelectorAll('.result-item-anim:not([data-animated="true"])'));
      if (unAnimatedItems.length > 0) {
        gsap.to(unAnimatedItems,
          { x: 0, opacity: 1, duration: 0.3, stagger: 0.05, ease: 'power1.out', onComplete: () => {
             unAnimatedItems.forEach(el => el.setAttribute('data-animated', 'true'));
          }}
        );
      }
    }
  }, { dependencies: [results, sensitiveFiles], scope: containerRef });

  // Categorize admin results by confidence tier
  const verified = results.filter(r => r.confidenceScore && r.confidenceScore >= 80 && r.isValidAdmin);
  const probable = results.filter(r => r.confidenceScore && r.confidenceScore >= 50 && r.confidenceScore < 80 && r.isValidAdmin);
  const needsReview = results.filter(r => r.confidenceScore && r.confidenceScore < 50 && r.isValidAdmin);

  // Categorize sensitive files by severity
  const criticalFiles = sensitiveFiles.filter(f => f.severity === 'critical');
  const highFiles = sensitiveFiles.filter(f => f.severity === 'high');
  const mediumFiles = sensitiveFiles.filter(f => f.severity === 'medium');
  const lowFiles = sensitiveFiles.filter(f => f.severity === 'low');

  const copyToClipboard = (url: string, id: string) => {
    navigator.clipboard.writeText(url);
    setCopiedId(id);
    toast.success('Copied to clipboard');
    setTimeout(() => setCopiedId(null), 2000);
  };

  const toggleExpand = (path: string) => {
    setExpandedPaths(prev => {
      const next = new Set(prev);
      next.has(path) ? next.delete(path) : next.add(path);
      return next;
    });
  };

  const toggleTier = (tier: string) => {
    setOpenTiers(prev => {
      const next = new Set(prev);
      next.has(tier) ? next.delete(tier) : next.add(tier);
      return next;
    });
  };

  const renderValidationSignals = useCallback((result: ScanResult) => {
    const signals: Array<{ label: string; active: boolean }> = [
      { label: 'Tech match', active: !!(result.frameworkHints && result.frameworkHints.length > 0) },
      { label: 'Auth form', active: !!result.hasLoginForm },
      { label: 'Password', active: !!result.hasPasswordField },
      { label: 'CSRF', active: !!result.hasCsrfToken },
      { label: 'WWW-Auth', active: !!result.hasAuthHeader },
      { label: 'Auth redirect', active: !!(result.redirectUrl?.toLowerCase().includes('login')) },
      { label: 'Divergent', active: !result.matchesBaseline && (result.contentLength || 0) > 500 },
    ];

    const activeSignals = signals.filter(s => s.active);
    if (activeSignals.length === 0) return null;

    return (
      <div className="flex flex-wrap gap-1">
        {activeSignals.map((signal, idx) => (
          <span key={idx} className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md bg-success/10 text-success text-[10px] border border-success/10">
            <Check className="w-2.5 h-2.5" />
            {signal.label}
          </span>
        ))}
      </div>
    );
  }, []);

  // ─── Admin result card ─────────────────
  const renderResultCard = useCallback((result: ScanResult) => {
    const isExpanded = expandedPaths.has(result.path);
    const confidence = result.confidenceScore || 0;
    const badge = getClassificationBadge(result);
    const sourceDisplay = getSourceDisplay(result.source);
    const insight = insightByPath.get(result.path);

    return (
      <motion.div
        layout
        initial={{ opacity: 0, y: 10, scale: 0.98 }}
        animate={{ opacity: 1, y: 0, scale: 1 }}
        exit={{ opacity: 0, scale: 0.95 }}
        transition={{ duration: 0.2 }}
        key={result.path}
        className="result-item-anim p-3 rounded-xl border border-border/30 bg-background/40 hover:bg-muted/10 transition-colors duration-300 shadow-sm hover:shadow-md hover:border-border/50 group opacity-0 translate-y-2"
      >
        <div className="flex flex-col md:flex-row md:items-start justify-between gap-3">
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <span className={cn(
                "px-1.5 py-0.5 rounded-md text-[10px] font-mono font-medium whitespace-nowrap",
                badge.className
              )}>
                {badge.label}
              </span>

              <code className="text-xs font-mono text-foreground truncate">
                {result.path}
              </code>

              <span className="inline-flex items-center gap-1 px-1 py-0.5 rounded bg-muted/20 text-muted-foreground text-[9px]">
                {sourceDisplay.icon}
                {sourceDisplay.label}
              </span>

              {/* Exact transport + HTTP status (first hop → final if redirected) */}
              <span
                className="px-1 py-0.5 rounded bg-muted/20 text-muted-foreground text-[9px] font-mono"
                title={result.redirectChain && result.redirectChain.length > 1 ? 'Initial status → final status' : 'HTTP status'}
              >
                {(result.protocol || 'https').toUpperCase()} · {result.statusCode}
                {typeof result.finalStatusCode === 'number' && result.finalStatusCode !== result.statusCode
                  ? `→${result.finalStatusCode}`
                  : ''}
              </span>

              {result.hasPasswordField && (
                <span title="Password field detected">
                  <KeyRound className="w-3 h-3 text-primary" />
                </span>
              )}
              {result.hasAuthHeader && (
                <span title="Auth header present">
                  <Lock className="w-3 h-3 text-warning" />
                </span>
              )}
            </div>

            {result.title && (
              <p className="text-[10px] text-muted-foreground mt-0.5 truncate">
                {result.title}
              </p>
            )}

            {renderRedirectChain(result.redirectChain)}
          </div>

          <div className="flex items-center gap-2 shrink-0 md:flex-col md:items-end w-full md:w-auto mt-2 md:mt-0 pt-2 md:pt-0 border-t md:border-t-0 border-border/20 justify-between">
            <div className="flex items-center gap-1.5 opacity-80 group-hover:opacity-100 transition-opacity">
              <div className="w-16 h-1.5 bg-muted/30 rounded-full overflow-hidden shadow-inner">
                <div
                  className={cn(
                    "h-full rounded-full animate-confidence-fill w-full origin-left",
                    confidence >= 80 ? "bg-success" : confidence >= 50 ? "bg-warning" : "bg-muted-foreground"
                  )}
                  style={{ '--confidence-scale': confidence / 100 } as React.CSSProperties}
                />
              </div>
              <span className="text-[10px] font-mono text-muted-foreground w-8 text-right font-bold">
                {confidence}%
              </span>
            </div>

            <div className="flex items-center gap-1 opacity-70 group-hover:opacity-100 transition-opacity">
              <Button
                variant="ghost"
                size="icon"
                className="h-6 w-6 hover:bg-accent hover:text-accent-foreground rounded text-muted-foreground transition-all"
                onClick={() => copyToClipboard(result.url, result.url)}
              >
                {copiedId === result.url ? (
                  <Check className="w-2.5 h-2.5 text-success" />
                ) : (
                  <Copy className="w-2.5 h-2.5" />
                )}
              </Button>
              <Button
                variant="ghost"
                size="icon"
                className="h-6 w-6 hover:bg-accent hover:text-accent-foreground rounded text-muted-foreground transition-all"
                onClick={() => window.open(result.url, '_blank')}
              >
                <ExternalLink className="w-2.5 h-2.5" />
              </Button>
              <Button
                variant="ghost"
                size="icon"
                className="h-6 w-6 hover:bg-accent hover:text-accent-foreground rounded text-muted-foreground transition-all"
                onClick={() => toggleExpand(result.path)}
              >
                {isExpanded ? (
                  <ChevronUp className="w-3 h-3" />
                ) : (
                  <ChevronDown className="w-3 h-3" />
                )}
              </Button>
            </div>
          </div>
        </div>

        {isExpanded && (
          <div className="mt-2 pt-2 border-t border-border/30 space-y-2">
            {renderValidationSignals(result)}

            <div className="flex items-center gap-3 text-[10px] text-muted-foreground">
              <span>{result.contentLength} bytes</span>
              <span>{result.responseTime}ms</span>
              {result.frameworkHints && result.frameworkHints.length > 0 && (
                <span className="text-primary">{result.frameworkHints.join(', ')}</span>
              )}
              {result.finalClassification && (
                <span className="text-violet-400 font-mono">{result.finalClassification}</span>
              )}
            </div>

            {result.confidenceReason && (
              <div className="text-[10px] text-muted-foreground bg-muted/10 p-1.5 rounded-md border border-border/20">
                <strong>Evidence:</strong> {result.confidenceReason}
              </div>
            )}

            {result.verificationSteps && result.verificationSteps.length > 0 && showDetails && (
              <div className="text-[10px] text-muted-foreground/70 bg-muted/5 p-1.5 rounded-md space-y-0.5 border border-border/10">
                {result.verificationSteps.map((step, i) => (
                  <div key={i} className="font-mono">{step}</div>
                ))}
              </div>
            )}

            {result.validationMethod && (
              <div className="text-[10px] text-success bg-success/10 p-1.5 rounded-md border border-success/10">
                <strong>Method:</strong> {result.validationMethod}
              </div>
            )}

            {insight && (
              <div className="rounded-md border border-primary/15 bg-primary/[0.04] p-2 space-y-1">
                <div className="text-[10px] font-bold text-primary">Why it matters</div>
                <p className="text-[10px] leading-relaxed text-muted-foreground">{insight.whyItMatters}</p>
                {insight.verify.length > 0 && (
                  <div className="pt-1">
                    <div className="text-[10px] font-bold text-foreground/70">How to verify</div>
                    <ol className="mt-0.5 space-y-0.5">
                      {insight.verify.map((step, index) => (
                        <li key={index} className="flex gap-1.5 text-[10px] text-muted-foreground">
                          <span className="shrink-0 font-mono text-primary/70">{index + 1}.</span>
                          <span>{step}</span>
                        </li>
                      ))}
                    </ol>
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </motion.div>
    );
  }, [expandedPaths, copiedId, showDetails, renderValidationSignals, insightByPath]);

  // ─── Sensitive file card ─────────────────
  const renderSensitiveFileCard = (file: SensitiveFileResult) => {
    const isExpanded = expandedPaths.has(file.path);
    const badge = getSeverityBadge(file.severity);

    return (
      <motion.div
        layout
        initial={{ opacity: 0, x: -10 }}
        animate={{ opacity: 1, x: 0 }}
        exit={{ opacity: 0, x: 10 }}
        key={file.path}
        className="result-item-anim p-2.5 rounded-lg border border-border/40 bg-card/30 hover:bg-card/60 transition-all duration-200"
      >
        <div className="flex items-start justify-between gap-2">
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <span className={cn(
                "px-1.5 py-0.5 rounded-md text-[10px] font-mono font-bold whitespace-nowrap",
                badge.className
              )}>
                {badge.label}
              </span>

              <code className="text-xs font-mono text-foreground truncate">
                {file.path}
              </code>

              <span className="px-1 py-0.5 rounded bg-muted/20 text-muted-foreground text-[9px]">
                {file.category}
              </span>
            </div>

            <p className="text-[10px] text-muted-foreground mt-0.5 truncate">
              {file.validationReason}
            </p>
          </div>

          <div className="flex items-center gap-1 shrink-0">
            <span className="text-[10px] font-mono text-muted-foreground">
              {file.contentLength}b
            </span>
            <Button
              variant="ghost"
              size="icon"
              className="h-5 w-5"
              onClick={() => copyToClipboard(file.url, file.url)}
            >
              {copiedId === file.url ? (
                <Check className="w-2.5 h-2.5 text-success" />
              ) : (
                <Copy className="w-2.5 h-2.5" />
              )}
            </Button>
            <Button
              variant="ghost"
              size="icon"
              className="h-5 w-5"
              onClick={() => window.open(file.url, '_blank')}
            >
              <ExternalLink className="w-2.5 h-2.5" />
            </Button>
            <Button
              variant="ghost"
              size="icon"
              className="h-5 w-5"
              onClick={() => toggleExpand(file.path)}
            >
              {isExpanded ? <ChevronUp className="w-2.5 h-2.5" /> : <ChevronDown className="w-2.5 h-2.5" />}
            </Button>
          </div>
        </div>

        {isExpanded && (
          <div className="mt-2 pt-2 border-t border-border/30 space-y-1">
            <div className="flex items-center gap-3 text-[10px] text-muted-foreground flex-wrap">
              <span>HTTP {file.statusCode}</span>
              <span>{file.mimeType || 'unknown type'}</span>
              {file.entropy !== undefined && <span>Entropy: {file.entropy}</span>}
              {file.confidenceScore !== undefined && (
                <span className="text-success">Verified {file.confidenceScore}%</span>
              )}
              {file.validationMethod && (
                <span className="font-mono text-violet-400">{file.validationMethod}</span>
              )}
            </div>

            {file.validationSteps && file.validationSteps.length > 0 && (
              <div className="text-[10px] text-muted-foreground/70 bg-muted/5 p-1.5 rounded-md space-y-0.5 border border-border/10">
                {file.validationSteps.map((step, i) => (
                  <div key={i} className="font-mono">{step}</div>
                ))}
              </div>
            )}

            {file.preview && (
              <div className="text-[10px] text-muted-foreground bg-muted/10 p-1.5 rounded-md font-mono border border-border/10 max-h-20 overflow-hidden relative">
                {file.preview}
              </div>
            )}
            
            {(file as any).fullContent && (
              <div className="pt-1">
                <Button 
                  size="sm" 
                  variant="outline" 
                  className="w-full text-[10px] h-6 bg-primary/10 hover:bg-primary/20 text-primary border-primary/20"
                  onClick={() => {
                    const content = (file as any).fullContent || '';
                    const blob = new Blob([content], { type: file.mimeType || 'text/plain' });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = file.path.split('/').pop() || 'sensitive_leak.txt';
                    document.body.appendChild(a);
                    a.click();
                    document.body.removeChild(a);
                    URL.revokeObjectURL(url);
                  }}
                >
                  <Copy className="w-3 h-3 mr-1" />
                  Download Full Extracted File ({Math.round(((file as any).fullContent?.length || 0) / 1024)}KB)
                </Button>
              </div>
            )}
          </div>
        )}
      </motion.div>
    );
  };

  const renderTierGroup = (items: (ScanResult | SensitiveFileResult)[], tier: string, title: string, colorClass: string, icon: React.ReactNode, type: 'admin' | 'file') => {
    if (items.length === 0) return null;
    const isOpen = openTiers.has(tier);

    return (
      <Collapsible open={isOpen} onOpenChange={() => toggleTier(tier)}>
        <CollapsibleTrigger className="w-full">
          <div className={cn(
            "flex items-center justify-between px-2.5 py-1.5 rounded-lg hover:bg-accent/30 transition-colors",
            colorClass
          )}>
            <div className="flex items-center gap-2 text-xs font-medium">
              {icon}
              {title} ({items.length})
            </div>
            {isOpen ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />}
          </div>
        </CollapsibleTrigger>
        <CollapsibleContent className="space-y-1.5 mt-1.5">
          <AnimatePresence>
            {type === 'admin'
              ? (items as ScanResult[]).map(renderResultCard)
              : (items as SensitiveFileResult[]).map(renderSensitiveFileCard)}
          </AnimatePresence>
        </CollapsibleContent>
      </Collapsible>
    );
  };

  const totalValidated = verified.length + probable.length + needsReview.length;
  const totalSensitive = sensitiveFiles.length;
  const totalFindings = totalValidated + totalSensitive;

  if (totalFindings === 0) {
    return (
      <div className="glass-card p-4 shrink-0">
        <h3 className="text-xs font-medium text-foreground mb-3 flex items-center gap-2">
          <Radar className="w-3.5 h-3.5 text-primary" />
          Discovery Results
        </h3>
        <div className="flex flex-col items-center justify-center py-8 text-center">
          <div className="w-12 h-12 rounded-full bg-muted/20 flex items-center justify-center mb-3">
            <Radar className="w-6 h-6 text-muted-foreground/40" />
          </div>
          <p className="text-xs text-muted-foreground">No validated endpoints yet</p>
          <p className="text-[10px] text-muted-foreground/50 mt-1">
            Results require multi-signal validation
          </p>
        </div>
      </div>
    );
  }

  return (
    <motion.div 
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      className="glass-card p-4 flex-1 overflow-hidden flex flex-col min-h-0 relative z-10"
    >
      <div className="flex items-center justify-between mb-3 shrink-0">
        <h3 className="text-xs font-medium text-foreground flex items-center gap-2">
          <Radar className="w-3.5 h-3.5 text-primary" />
          Discovery Results
        </h3>
        <div className="flex items-center gap-2">
          <Button
            variant="ghost"
            size="icon"
            className="h-6 w-6 rounded-md bg-muted/20 hover:bg-muted/40"
            onClick={() => setShowDetails(!showDetails)}
            title={showDetails ? 'Hide verification steps' : 'Show verification steps'}
          >
            {showDetails ? <Eye className="w-3 h-3 text-muted-foreground" /> : <EyeOff className="w-3 h-3 text-muted-foreground" />}
          </Button>
          <span className="text-[10px] text-muted-foreground font-mono bg-muted/20 px-2 py-0.5 rounded-full">
            {totalFindings} findings
          </span>
        </div>
      </div>

      <div className="space-y-4 overflow-y-auto overflow-x-hidden custom-scrollbar flex-1 min-h-0 pr-1">
        {/* ADMIN DISCOVERY SECTION */}
        {(scanMode === 'admin' || scanMode === 'both') && totalValidated > 0 && (
          <div className="space-y-2">
            <div className="text-[10px] font-bold text-muted-foreground uppercase tracking-widest px-1 flex items-center gap-1.5 opacity-80">
              <ShieldAlert className="w-3 h-3" />
              Admin Entry Points
            </div>
            {renderTierGroup(verified, 'verified', 'Verified (80%+)', 'text-success bg-success/5 border border-success/10', <Check className="w-3 h-3" />, 'admin')}
            {renderTierGroup(probable, 'probable', 'Probable (50-79%)', 'text-warning bg-warning/5 border border-warning/10', <AlertTriangle className="w-3 h-3" />, 'admin')}
            {renderTierGroup(needsReview, 'review', 'Needs Review (<50%)', 'text-muted-foreground bg-muted/10 border border-border/20', <Eye className="w-3 h-3" />, 'admin')}
          </div>
        )}

        {/* SEPARATOR */}
        {totalValidated > 0 && totalSensitive > 0 && (
          <div className="border-t border-border/20 my-1" />
        )}

        {/* SENSITIVE FILES SECTION */}
        {(scanMode === 'files' || scanMode === 'both') && totalSensitive > 0 && (
          <div className="space-y-2">
            <div className="text-[10px] font-bold text-muted-foreground uppercase tracking-widest px-1 flex items-center gap-1.5 opacity-80">
              <FileWarning className="w-3 h-3" />
              Sensitive Files
            </div>
            {renderTierGroup(criticalFiles, 'critical', 'Critical', 'text-red-400 bg-red-500/5 border border-red-500/10', <AlertTriangle className="w-3 h-3" />, 'file')}
            {renderTierGroup(highFiles, 'high', 'High', 'text-orange-400 bg-orange-500/5 border border-orange-500/10', <AlertTriangle className="w-3 h-3" />, 'file')}
            {renderTierGroup(mediumFiles, 'medium', 'Medium', 'text-amber-400 bg-amber-500/5 border border-amber-500/10', <FileWarning className="w-3 h-3" />, 'file')}
            {renderTierGroup(lowFiles, 'low', 'Low', 'text-muted-foreground bg-muted/10 border border-border/20', <FileText className="w-3 h-3" />, 'file')}
          </div>
        )}
      </div>
    </motion.div>
  );
}
