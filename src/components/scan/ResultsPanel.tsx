import React, { useState, useCallback, useMemo } from 'react';
import { ScanResult, SensitiveFileResult, RedirectHop, PathInsight } from '@/types/scan';
import {
  Open16Regular,
  Copy16Regular,
  Checkmark16Regular,
  CheckmarkCircle16Filled,
  ErrorCircle16Filled,
  ChevronDown16Regular,
  ChevronUp16Regular,
  LockClosed16Regular,
  Key16Regular,
  ArrowRight16Regular,
  DocumentBulletList16Regular,
  ArrowRouting20Regular,
  WindowDevTools16Regular,
  Bot16Regular,
  DocumentLock16Regular,
  Warning16Regular,
  Warning16Filled,
  Info16Regular,
  ShieldKeyhole16Regular,
  Eye16Regular,
  EyeOff16Regular,
  RadarCheckmark20Regular,
  ArrowDownload16Regular,
} from '@fluentui/react-icons';
import { cn } from '@/lib/utils';
import { toast } from 'sonner';
import { Button } from '@/components/ui/button';
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible';

interface ResultsPanelProps {
  results: ScanResult[];
  sensitiveFiles?: SensitiveFileResult[];
  scanMode?: 'admin' | 'files' | 'both';
  pathInsights?: PathInsight[];
}

function getSourceDisplay(source?: 'ai' | 'wordlist' | 'tech' | 'intel') {
  switch (source) {
    case 'intel':
      return { icon: <ArrowRouting20Regular className="w-3.5 h-3.5" />, label: 'Crawl' };
    case 'wordlist':
      return { icon: <DocumentBulletList16Regular className="w-3.5 h-3.5" />, label: 'Wordlist' };
    case 'tech':
      return { icon: <WindowDevTools16Regular className="w-3.5 h-3.5" />, label: 'Tech' };
    default:
      return { icon: <Bot16Regular className="w-3.5 h-3.5" />, label: 'Synthesis' };
  }
}

function renderRedirectChain(chain?: RedirectHop[]) {
  if (!chain || chain.length <= 1) return null;

  return (
    <div className="flex items-center gap-1 flex-wrap text-[11.5px] mt-1.5">
      {chain.map((hop, i) => (
        <span key={i} className="inline-flex items-center gap-1">
          <span
            className={cn(
              'px-1.5 py-0.5 rounded font-mono tabular-nums text-[11.5px] border',
              hop.status >= 200 && hop.status < 300
                ? 'bg-success/10 text-success border-success/20'
                : hop.status >= 300 && hop.status < 400
                  ? 'bg-[var(--accent-tint)] text-[var(--accent-text)] border-[var(--accent-tint-border)]'
                  : hop.status >= 400
                    ? 'bg-destructive/10 text-destructive border-destructive/20'
                    : 'bg-[var(--surface-control)] text-muted-foreground border-[var(--border-card)]'
            )}
          >
            {hop.status}
          </span>
          {i < chain.length - 1 && (
            <ArrowRight16Regular className="w-3 h-3 text-muted-foreground/60" />
          )}
        </span>
      ))}
    </div>
  );
}

function getClassificationBadge(result: ScanResult): { label: string; className: string } {
  const classification = result.finalClassification;

  switch (classification) {
    case 'VERIFIED_ADMIN':
      return {
        label: 'Verified admin',
        className: 'bg-success/12 text-success border border-success/25 font-semibold',
      };
    case 'POSSIBLE_ENDPOINT':
      if (result.confidenceScore && result.confidenceScore >= 50) {
        return {
          label: 'Probable endpoint',
          className: 'bg-warning/12 text-warning border border-warning/25 font-medium',
        };
      }
      return {
        label: 'Possible endpoint',
        className: 'bg-[var(--surface-control)] text-muted-foreground border border-[var(--border-card)]',
      };
    case 'PROTECTED_RESOURCE':
      return {
        label: 'Protected resource',
        className: 'bg-warning/12 text-warning border border-warning/25 font-medium',
      };
    case 'WAF_PROTECTED':
      return {
        label: `WAF: ${result.wafType || 'Blocked'}`,
        className: 'bg-destructive/12 text-destructive border border-destructive/25',
      };
    case 'SOFT_404':
      return {
        label: 'Soft 404',
        className: 'bg-[var(--surface-control)] text-muted-foreground line-through border border-[var(--border-card)]',
      };
    case 'RATE_LIMITED':
      return {
        label: 'Rate limited (429)',
        className: 'bg-warning/12 text-warning border border-warning/25',
      };
    case 'ERROR_BACKEND':
      return {
        label: 'Backend error',
        className: 'bg-destructive/12 text-destructive border border-destructive/25',
      };
    case 'NETWORK_ERROR':
      return {
        label: 'Network error',
        className: 'bg-destructive/12 text-destructive border border-destructive/25',
      };
    default:
      break;
  }

  const behavior = result.statusBehavior || `${result.statusCode}`;
  if (behavior.includes('VERIFIED')) {
    return {
      label: behavior.replace('→VERIFIED', ' · Verified'),
      className: 'bg-success/12 text-success border border-success/25 font-semibold',
    };
  }
  if (behavior.includes('probable')) {
    return {
      label: behavior.replace('→probable', ' · Probable'),
      className: 'bg-warning/12 text-warning border border-warning/25',
    };
  }
  if (behavior.includes('Protected')) {
    return { label: behavior, className: 'bg-warning/12 text-warning border border-warning/25' };
  }
  if (behavior.includes('Auth Required') || behavior.includes('login')) {
    return {
      label: behavior,
      className: 'bg-[var(--accent-tint)] text-[var(--accent-text)] border border-[var(--accent-tint-border)]',
    };
  }
  return {
    label: behavior,
    className: 'bg-[var(--surface-control)] text-muted-foreground border border-[var(--border-card)]',
  };
}

function getSeverityBadge(severity: string): { label: string; className: string } {
  switch (severity) {
    case 'critical':
      return {
        label: 'Critical',
        className: 'bg-destructive/12 text-destructive border border-destructive/25 font-semibold',
      };
    case 'high':
      return {
        label: 'High',
        className: 'bg-warning/14 text-warning border border-warning/30 font-semibold',
      };
    case 'medium':
      return {
        label: 'Medium',
        className: 'bg-warning/10 text-warning border border-warning/20',
      };
    default:
      return {
        label: severity === 'low' ? 'Low' : severity,
        className: 'bg-[var(--surface-control)] text-muted-foreground border border-[var(--border-card)]',
      };
  }
}

const AdminResultRow = React.memo(
  ({
    result,
    insight,
    isExpanded,
    isCopied,
    showDetails,
    onCopy,
    onToggleExpand,
  }: {
    result: ScanResult;
    insight?: PathInsight;
    isExpanded: boolean;
    isCopied: boolean;
    showDetails: boolean;
    onCopy: (url: string) => void;
    onToggleExpand: (path: string) => void;
  }) => {
    const confidence = result.confidenceScore || 0;
    const badge = getClassificationBadge(result);
    const sourceDisplay = getSourceDisplay(result.source);

    const activeSignals = useMemo(() => {
      const signals = [
        { label: 'Tech match', active: !!(result.frameworkHints && result.frameworkHints.length > 0) },
        { label: 'Auth form', active: !!result.hasLoginForm },
        { label: 'Password', active: !!result.hasPasswordField },
        { label: 'CSRF', active: !!result.hasCsrfToken },
        { label: 'WWW-Auth', active: !!result.hasAuthHeader },
        { label: 'Auth redirect', active: !!result.redirectUrl?.toLowerCase().includes('login') },
        { label: 'Divergent', active: !result.matchesBaseline && (result.contentLength || 0) > 500 },
      ];
      return signals.filter((s) => s.active);
    }, [result]);

    return (
      <div className="virtual-row win-card-interactive p-3 group animate-row-enter">
        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-2.5">
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-1.5 flex-wrap">
              <span className={cn('px-2 py-0.5 rounded text-[11.5px] whitespace-nowrap', badge.className)}>
                {badge.label}
              </span>

              <code className="text-[12.5px] font-mono font-medium text-foreground wrap-safe">
                {result.path}
              </code>

              <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-[var(--surface-control)] border border-[var(--border-card)] text-muted-foreground text-[11.5px]">
                {sourceDisplay.icon}
                {sourceDisplay.label}
              </span>

              <span
                className="px-1.5 py-0.5 rounded bg-[var(--surface-control)] border border-[var(--border-card)] text-muted-foreground text-[11.5px] font-mono tabular-nums"
                title={
                  result.redirectChain && result.redirectChain.length > 1
                    ? 'Initial status to final status'
                    : 'HTTP status'
                }
              >
                {(result.protocol || 'https').toUpperCase()} · {result.statusCode}
                {typeof result.finalStatusCode === 'number' && result.finalStatusCode !== result.statusCode
                  ? `→${result.finalStatusCode}`
                  : ''}
              </span>

              {result.hasPasswordField && (
                <span title="Password field detected" className="text-[var(--accent-text)]">
                  <Key16Regular className="w-3.5 h-3.5" />
                </span>
              )}
              {result.hasAuthHeader && (
                <span title="Authentication header present" className="text-warning">
                  <LockClosed16Regular className="w-3.5 h-3.5" />
                </span>
              )}
            </div>

            {result.title && (
              <p className="text-[11.5px] text-muted-foreground mt-1 truncate">{result.title}</p>
            )}

            {renderRedirectChain(result.redirectChain)}
          </div>

          <div className="flex items-center justify-between sm:flex-col sm:items-end gap-2 shrink-0 pt-2 sm:pt-0 border-t sm:border-t-0 border-[var(--border-divider)]">
            <div className="flex items-center gap-2">
              <div className="w-14 h-1.5 bg-[var(--surface-control)] rounded-full overflow-hidden">
                <div
                  className={cn(
                    'h-full rounded-full origin-left',
                    confidence >= 80
                      ? 'bg-success'
                      : confidence >= 50
                        ? 'bg-warning'
                        : 'bg-muted-foreground'
                  )}
                  style={{ transform: `scaleX(${Math.max(0, Math.min(1, confidence / 100))})` }}
                />
              </div>
              <span className="text-[11.5px] font-mono tabular-nums font-semibold text-foreground w-9 text-right">
                {confidence}%
              </span>
            </div>

            <div className="flex items-center gap-0.5">
              <Button
                type="button"
                variant="ghost"
                size="icon"
                className="h-7 w-7 text-muted-foreground hover:text-foreground"
                onClick={() => onCopy(result.url)}
                aria-label="Copy endpoint URL"
                title="Copy URL"
              >
                {isCopied ? (
                  <Checkmark16Regular className="w-3.5 h-3.5 text-success" />
                ) : (
                  <Copy16Regular className="w-3.5 h-3.5" />
                )}
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                className="h-7 w-7 text-muted-foreground hover:text-foreground"
                onClick={() => window.open(result.url, '_blank', 'noopener,noreferrer')}
                aria-label="Open endpoint in new tab"
                title="Open URL"
              >
                <Open16Regular className="w-3.5 h-3.5" />
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                className="h-7 w-7 text-muted-foreground hover:text-foreground"
                onClick={() => onToggleExpand(result.path)}
                aria-expanded={isExpanded}
                aria-label={isExpanded ? 'Collapse details' : 'Expand details'}
              >
                {isExpanded ? (
                  <ChevronUp16Regular className="w-3.5 h-3.5" />
                ) : (
                  <ChevronDown16Regular className="w-3.5 h-3.5" />
                )}
              </Button>
            </div>
          </div>
        </div>

        {isExpanded && (
          <div className="mt-2.5 pt-2.5 border-t border-[var(--border-divider)] space-y-2">
            {activeSignals.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {activeSignals.map((signal, idx) => (
                  <span
                    key={idx}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-success/10 text-success text-[11.5px] border border-success/20"
                  >
                    <Checkmark16Regular className="w-3 h-3" />
                    {signal.label}
                  </span>
                ))}
              </div>
            )}

            <div className="flex items-center flex-wrap gap-3 text-[11.5px] text-muted-foreground font-mono tabular-nums">
              <span>{result.contentLength} bytes</span>
              <span>{result.responseTime}ms</span>
              {result.frameworkHints && result.frameworkHints.length > 0 && (
                <span className="text-[var(--accent-text)] font-sans font-medium">
                  {result.frameworkHints.join(', ')}
                </span>
              )}
              {result.finalClassification && (
                <span className="text-foreground/80">{result.finalClassification}</span>
              )}
            </div>

            {result.confidenceReason && (
              <div className="text-[12px] text-muted-foreground win-subsurface p-2.5 wrap-safe">
                <strong className="text-foreground font-medium">Evidence:</strong>{' '}
                {result.confidenceReason}
              </div>
            )}

            {result.verificationSteps && result.verificationSteps.length > 0 && showDetails && (
              <div className="text-[11.5px] text-muted-foreground win-subsurface p-2.5 space-y-0.5 font-mono wrap-safe">
                {result.verificationSteps.map((step, i) => (
                  <div key={i}>{step}</div>
                ))}
              </div>
            )}

            {result.validationMethod && (
              <div className="text-[12px] text-success bg-success/10 p-2.5 rounded-md border border-success/20 wrap-safe">
                <strong className="font-semibold">Method:</strong> {result.validationMethod}
              </div>
            )}

            {insight && (
              <div className="rounded-md border border-[var(--accent-tint-border)] bg-[var(--accent-tint)] p-2.5 space-y-1.5">
                <div className="text-[12px] font-semibold text-[var(--accent-text)]">
                  Why it matters
                </div>
                <p className="text-[12px] leading-relaxed text-foreground/85">
                  {insight.whyItMatters}
                </p>
                {insight.verify.length > 0 && (
                  <div className="pt-1">
                    <div className="text-[12px] font-semibold text-foreground">How to verify</div>
                    <ol className="mt-1 space-y-1">
                      {insight.verify.map((step, index) => (
                        <li key={index} className="flex gap-2 text-[11.5px] text-muted-foreground">
                          <span className="shrink-0 font-mono tabular-nums text-[var(--accent-text)]">
                            {index + 1}.
                          </span>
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
      </div>
    );
  }
);
AdminResultRow.displayName = 'AdminResultRow';

const SensitiveFileRow = React.memo(
  ({
    file,
    isExpanded,
    isCopied,
    onCopy,
    onToggleExpand,
  }: {
    file: SensitiveFileResult;
    isExpanded: boolean;
    isCopied: boolean;
    onCopy: (url: string) => void;
    onToggleExpand: (path: string) => void;
  }) => {
    const badge = getSeverityBadge(file.severity);

    return (
      <div className="virtual-row win-card-interactive p-3 animate-row-enter">
        <div className="flex items-start justify-between gap-2">
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-1.5 flex-wrap">
              <span className={cn('px-2 py-0.5 rounded text-[11.5px] whitespace-nowrap', badge.className)}>
                {badge.label}
              </span>
              <code className="text-[12.5px] font-mono font-medium text-foreground wrap-safe">
                {file.path}
              </code>
              <span className="px-1.5 py-0.5 rounded bg-[var(--surface-control)] border border-[var(--border-card)] text-muted-foreground text-[11.5px]">
                {file.category}
              </span>
            </div>
            <p className="text-[11.5px] text-muted-foreground mt-1 truncate">{file.validationReason}</p>
          </div>

          <div className="flex items-center gap-0.5 shrink-0">
            <span className="text-[11.5px] font-mono tabular-nums text-muted-foreground mr-1">
              {file.contentLength}B
            </span>
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="h-7 w-7 text-muted-foreground hover:text-foreground"
              onClick={() => onCopy(file.url)}
              aria-label="Copy file URL"
            >
              {isCopied ? (
                <Checkmark16Regular className="w-3.5 h-3.5 text-success" />
              ) : (
                <Copy16Regular className="w-3.5 h-3.5" />
              )}
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="h-7 w-7 text-muted-foreground hover:text-foreground"
              onClick={() => window.open(file.url, '_blank', 'noopener,noreferrer')}
              aria-label="Open file URL"
            >
              <Open16Regular className="w-3.5 h-3.5" />
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="h-7 w-7 text-muted-foreground hover:text-foreground"
              onClick={() => onToggleExpand(file.path)}
              aria-expanded={isExpanded}
              aria-label="Toggle file details"
            >
              {isExpanded ? (
                <ChevronUp16Regular className="w-3.5 h-3.5" />
              ) : (
                <ChevronDown16Regular className="w-3.5 h-3.5" />
              )}
            </Button>
          </div>
        </div>

        {isExpanded && (
          <div className="mt-2.5 pt-2.5 border-t border-[var(--border-divider)] space-y-2">
            <div className="flex items-center gap-3 text-[11.5px] text-muted-foreground flex-wrap font-mono tabular-nums">
              <span>HTTP {file.statusCode}</span>
              <span>{file.mimeType || 'unknown type'}</span>
              {file.entropy !== undefined && <span>Entropy: {file.entropy}</span>}
              {file.confidenceScore !== undefined && (
                <span className="text-success font-sans font-medium">
                  Verified {file.confidenceScore}%
                </span>
              )}
              {file.validationMethod && (
                <span className="text-foreground/80">{file.validationMethod}</span>
              )}
            </div>

            {file.validationSteps && file.validationSteps.length > 0 && (
              <div className="text-[11.5px] text-muted-foreground win-subsurface p-2.5 space-y-0.5 font-mono wrap-safe">
                {file.validationSteps.map((step, i) => (
                  <div key={i}>{step}</div>
                ))}
              </div>
            )}

            {file.preview && (
              <div className="text-[11.5px] text-muted-foreground win-subsurface p-2.5 font-mono max-h-24 overflow-auto custom-scrollbar wrap-safe">
                {file.preview}
              </div>
            )}

            {file.fullContent && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="win-press w-full text-[12px] min-h-[30px] win-control"
                onClick={() => {
                  const content = file.fullContent || '';
                  const blob = new Blob([content], { type: file.mimeType || 'text/plain' });
                  const url = URL.createObjectURL(blob);
                  const a = document.createElement('a');
                  a.href = url;
                  a.download = file.path.split('/').pop() || 'extracted_artifact.txt';
                  document.body.appendChild(a);
                  a.click();
                  document.body.removeChild(a);
                  URL.revokeObjectURL(url);
                }}
              >
                <ArrowDownload16Regular className="w-3.5 h-3.5 mr-1.5" />
                Download extracted file ({Math.round((file.fullContent.length || 0) / 1024)} KB)
              </Button>
            )}
          </div>
        )}
      </div>
    );
  }
);
SensitiveFileRow.displayName = 'SensitiveFileRow';

export function ResultsPanel({
  results,
  sensitiveFiles = [],
  scanMode = 'both',
  pathInsights = [],
}: ResultsPanelProps) {
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [expandedPaths, setExpandedPaths] = useState<Set<string>>(new Set());
  const [openTiers, setOpenTiers] = useState<Set<string>>(
    new Set(['verified', 'probable', 'critical', 'high'])
  );
  const [showDetails, setShowDetails] = useState(true);

  const insightByPath = useMemo(
    () => new Map(pathInsights.map((insight) => [insight.path, insight])),
    [pathInsights]
  );

  const verified = useMemo(
    () => results.filter((r) => r.confidenceScore && r.confidenceScore >= 80 && r.isValidAdmin),
    [results]
  );
  const probable = useMemo(
    () =>
      results.filter(
        (r) => r.confidenceScore && r.confidenceScore >= 50 && r.confidenceScore < 80 && r.isValidAdmin
      ),
    [results]
  );
  const needsReview = useMemo(
    () => results.filter((r) => r.confidenceScore && r.confidenceScore < 50 && r.isValidAdmin),
    [results]
  );

  const criticalFiles = useMemo(
    () => sensitiveFiles.filter((f) => f.severity === 'critical'),
    [sensitiveFiles]
  );
  const highFiles = useMemo(
    () => sensitiveFiles.filter((f) => f.severity === 'high'),
    [sensitiveFiles]
  );
  const mediumFiles = useMemo(
    () => sensitiveFiles.filter((f) => f.severity === 'medium'),
    [sensitiveFiles]
  );
  const lowFiles = useMemo(
    () => sensitiveFiles.filter((f) => f.severity === 'low'),
    [sensitiveFiles]
  );

  const copyToClipboard = useCallback((url: string) => {
    navigator.clipboard.writeText(url);
    setCopiedId(url);
    toast.success('Copied to clipboard');
    setTimeout(() => setCopiedId((prev) => (prev === url ? null : prev)), 1800);
  }, []);

  const toggleExpand = useCallback((path: string) => {
    setExpandedPaths((prev) => {
      const next = new Set(prev);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    });
  }, []);

  const toggleTier = useCallback((tier: string) => {
    setOpenTiers((prev) => {
      const next = new Set(prev);
      if (next.has(tier)) next.delete(tier);
      else next.add(tier);
      return next;
    });
  }, []);

  const renderTierGroup = (
    items: (ScanResult | SensitiveFileResult)[],
    tier: string,
    title: string,
    headerClass: string,
    icon: React.ReactNode,
    type: 'admin' | 'file'
  ) => {
    if (items.length === 0) return null;
    const isOpen = openTiers.has(tier);

    return (
      <Collapsible open={isOpen} onOpenChange={() => toggleTier(tier)}>
        <CollapsibleTrigger className="w-full">
          <div
            className={cn(
              'flex items-center justify-between px-3 py-2 rounded-md border transition-colors',
              headerClass
            )}
          >
            <div className="flex items-center gap-2 text-[12.5px] font-medium">
              {icon}
              <span>{title}</span>
              <span className="font-mono tabular-nums text-[11.5px] opacity-80">({items.length})</span>
            </div>
            {isOpen ? (
              <ChevronUp16Regular className="w-3.5 h-3.5" />
            ) : (
              <ChevronDown16Regular className="w-3.5 h-3.5" />
            )}
          </div>
        </CollapsibleTrigger>
        <CollapsibleContent className="space-y-1.5 mt-1.5">
          {type === 'admin'
            ? (items as ScanResult[]).map((r) => (
                <AdminResultRow
                  key={r.path}
                  result={r}
                  insight={insightByPath.get(r.path)}
                  isExpanded={expandedPaths.has(r.path)}
                  isCopied={copiedId === r.url}
                  showDetails={showDetails}
                  onCopy={copyToClipboard}
                  onToggleExpand={toggleExpand}
                />
              ))
            : (items as SensitiveFileResult[]).map((f) => (
                <SensitiveFileRow
                  key={f.path}
                  file={f}
                  isExpanded={expandedPaths.has(f.path)}
                  isCopied={copiedId === f.url}
                  onCopy={copyToClipboard}
                  onToggleExpand={toggleExpand}
                />
              ))}
        </CollapsibleContent>
      </Collapsible>
    );
  };

  const totalValidated = verified.length + probable.length + needsReview.length;
  const totalSensitive = sensitiveFiles.length;
  const totalFindings = totalValidated + totalSensitive;

  if (totalFindings === 0) {
    return (
      <section className="win-card p-4 shrink-0">
        <h2 className="text-[13.5px] font-semibold text-foreground mb-3 flex items-center gap-2">
          <RadarCheckmark20Regular className="w-4 h-4 text-[var(--accent-text)]" />
          Discovery results
        </h2>
        <div className="flex flex-col items-center justify-center py-8 text-center">
          <div className="w-10 h-10 rounded-lg bg-[var(--surface-control)] border border-[var(--border-card)] flex items-center justify-center mb-3 text-muted-foreground">
            <RadarCheckmark20Regular className="w-5 h-5" />
          </div>
          <p className="text-[13.5px] font-medium text-foreground">No validated endpoints yet</p>
          <p className="text-[12px] text-muted-foreground mt-1">
            Results appear after multi-signal baseline validation
          </p>
        </div>
      </section>
    );
  }

  return (
    <section className="win-card overflow-hidden flex flex-col min-h-[260px] xl:flex-1">
      <div className="flex items-center justify-between px-4 py-3 border-b border-[var(--border-divider)] chrome-acrylic shrink-0">
        <h2 className="text-[13.5px] font-semibold text-foreground flex items-center gap-2">
          <RadarCheckmark20Regular className="w-4 h-4 text-[var(--accent-text)]" />
          Discovery results
        </h2>
        <div className="flex items-center gap-1.5">
          <Button
            type="button"
            variant="ghost"
            size="icon"
            className="h-7 w-7 text-muted-foreground hover:text-foreground"
            onClick={() => setShowDetails((v) => !v)}
            title={showDetails ? 'Hide verification steps' : 'Show verification steps'}
            aria-label={showDetails ? 'Hide verification steps' : 'Show verification steps'}
          >
            {showDetails ? (
              <Eye16Regular className="w-3.5 h-3.5" />
            ) : (
              <EyeOff16Regular className="w-3.5 h-3.5" />
            )}
          </Button>
          <span className="text-[11.5px] text-muted-foreground font-mono tabular-nums bg-[var(--surface-control)] border border-[var(--border-card)] px-2 py-0.5 rounded">
            {totalFindings} {totalFindings === 1 ? 'finding' : 'findings'}
          </span>
        </div>
      </div>

      <div className="p-4 space-y-4 overflow-y-auto overflow-x-hidden custom-scrollbar flex-1 min-h-0">
        {(scanMode === 'admin' || scanMode === 'both') && totalValidated > 0 && (
          <div className="space-y-2">
            <div className="text-[12px] font-semibold text-muted-foreground px-0.5 flex items-center gap-1.5">
              <ShieldKeyhole16Regular className="w-3.5 h-3.5 text-[var(--accent-text)]" />
              Admin entry points
            </div>
            {renderTierGroup(
              verified,
              'verified',
              'Verified (80%+)',
              'text-success bg-success/8 border-success/20 hover:bg-success/12',
              <CheckmarkCircle16Filled className="w-3.5 h-3.5" />,
              'admin'
            )}
            {renderTierGroup(
              probable,
              'probable',
              'Probable (50–79%)',
              'text-warning bg-warning/8 border-warning/20 hover:bg-warning/12',
              <Warning16Filled className="w-3.5 h-3.5" />,
              'admin'
            )}
            {renderTierGroup(
              needsReview,
              'review',
              'Needs review (<50%)',
              'text-muted-foreground bg-[var(--surface-control)] border-[var(--border-card)] hover:bg-[var(--surface-control-hover)]',
              <Eye16Regular className="w-3.5 h-3.5" />,
              'admin'
            )}
          </div>
        )}

        {totalValidated > 0 && totalSensitive > 0 && (
          <div className="border-t border-[var(--border-divider)]" />
        )}

        {(scanMode === 'files' || scanMode === 'both') && totalSensitive > 0 && (
          <div className="space-y-2">
            <div className="text-[12px] font-semibold text-muted-foreground px-0.5 flex items-center gap-1.5">
              <DocumentLock16Regular className="w-3.5 h-3.5 text-[var(--accent-text)]" />
              Sensitive files
            </div>
            {renderTierGroup(
              criticalFiles,
              'critical',
              'Critical',
              'text-destructive bg-destructive/8 border-destructive/20 hover:bg-destructive/12',
              <ErrorCircle16Filled className="w-3.5 h-3.5" />,
              'file'
            )}
            {renderTierGroup(
              highFiles,
              'high',
              'High',
              'text-warning bg-warning/10 border-warning/25 hover:bg-warning/14',
              <Warning16Filled className="w-3.5 h-3.5" />,
              'file'
            )}
            {renderTierGroup(
              mediumFiles,
              'medium',
              'Medium',
              'text-warning bg-warning/6 border-warning/15 hover:bg-warning/10',
              <Warning16Regular className="w-3.5 h-3.5" />,
              'file'
            )}
            {renderTierGroup(
              lowFiles,
              'low',
              'Low',
              'text-muted-foreground bg-[var(--surface-control)] border-[var(--border-card)] hover:bg-[var(--surface-control-hover)]',
              <Info16Regular className="w-3.5 h-3.5" />,
              'file'
            )}
          </div>
        )}
      </div>
    </section>
  );
}
