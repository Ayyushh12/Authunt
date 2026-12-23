import { ScanAnalysis } from '@/types/scan';
import {
  ShieldCheckmark16Filled,
  ShieldTask20Regular,
  Warning16Filled,
  Warning16Regular,
  DismissCircle16Filled,
  ArrowDownload16Regular,
  SpinnerIos16Regular,
  ChevronDown16Regular,
  ChevronUp16Regular,
  Checkmark16Regular,
  Open16Regular,
  DataHistogram16Regular,
  LockClosed16Regular,
} from '@fluentui/react-icons';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import { useState } from 'react';

interface AnalysisCardProps {
  analysis: ScanAnalysis | null;
  isLoading: boolean;
  onExportPDF: () => void;
}

const riskConfig = {
  LOW: {
    icon: ShieldCheckmark16Filled,
    color: 'text-success',
    bg: 'bg-success/10',
    border: 'border-success/25',
    label: 'Low risk',
  },
  MEDIUM: {
    icon: Warning16Regular,
    color: 'text-warning',
    bg: 'bg-warning/10',
    border: 'border-warning/25',
    label: 'Medium risk',
  },
  HIGH: {
    icon: Warning16Filled,
    color: 'text-warning',
    bg: 'bg-warning/14',
    border: 'border-warning/30',
    label: 'High risk',
  },
  CRITICAL: {
    icon: DismissCircle16Filled,
    color: 'text-destructive',
    bg: 'bg-destructive/10',
    border: 'border-destructive/25',
    label: 'Critical risk',
  },
};

export function AnalysisCard({ analysis, isLoading, onExportPDF }: AnalysisCardProps) {
  const [showRecommendations, setShowRecommendations] = useState(false);
  const [showSummary, setShowSummary] = useState(false);

  if (isLoading) {
    return (
      <section className="win-card p-5 shrink-0">
        <div className="flex flex-col items-center justify-center py-6 text-center gap-2.5">
          <SpinnerIos16Regular className="w-6 h-6 text-[var(--accent-text)] animate-spin" />
          <p className="text-[13.5px] font-medium text-foreground">Generating security assessment</p>
          <p className="text-[12px] text-muted-foreground">
            Correlating admin paths, sensitive files, and stack signals
          </p>
        </div>
      </section>
    );
  }

  if (!analysis) {
    return (
      <section className="win-card p-5 shrink-0">
        <div className="flex flex-col items-center justify-center py-6 text-center gap-2">
          <div className="w-9 h-9 rounded-lg bg-[var(--surface-control)] border border-[var(--border-card)] flex items-center justify-center text-muted-foreground">
            <ShieldTask20Regular className="w-4 h-4" />
          </div>
          <p className="text-[12.5px] text-muted-foreground">
            Security analysis runs after scan completion
          </p>
        </div>
      </section>
    );
  }

  const safeRisk = analysis.riskLevel in riskConfig ? analysis.riskLevel : 'LOW';
  const risk = riskConfig[safeRisk];
  const RiskIcon = risk.icon;
  const recommendations = Array.isArray(analysis.securityRecommendations)
    ? analysis.securityRecommendations.filter((r): r is string => typeof r === 'string')
    : [];

  return (
    <section className="win-card p-4 shrink-0 space-y-3 animate-row-enter">
      {/* Header */}
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <ShieldTask20Regular className="w-4 h-4 text-[var(--accent-text)] shrink-0" />
          <h2 className="text-[13.5px] font-semibold text-foreground truncate">
            Security assessment
          </h2>
          {analysis.ai && (
            <span
              className={cn(
                'rounded px-1.5 py-0.5 text-[11.5px] font-medium border shrink-0',
                analysis.ai.assisted
                  ? 'border-[var(--accent-tint-border)] bg-[var(--accent-tint)] text-[var(--accent-text)]'
                  : 'border-[var(--border-card)] bg-[var(--surface-control)] text-muted-foreground'
              )}
              title={
                analysis.ai.assisted
                  ? `${analysis.ai.provider} · ${analysis.ai.model}`
                  : analysis.ai.reason || 'Deterministic evidence rules were used.'
              }
            >
              {analysis.ai.assisted ? 'Model-assisted' : 'Evidence-only'}
            </span>
          )}
        </div>

        <Button
          type="button"
          size="sm"
          variant="outline"
          onClick={onExportPDF}
          className="win-press min-h-[28px] text-[11.5px] px-2.5 gap-1 win-control shrink-0"
        >
          <ArrowDownload16Regular className="w-3.5 h-3.5" />
          PDF
        </Button>
      </div>

      {/* InfoBar Risk Summary */}
      <div className={cn('rounded-lg p-3 border flex items-center justify-between gap-3', risk.bg, risk.border)}>
        <div className="flex items-center gap-2.5 min-w-0">
          <RiskIcon className={cn('w-5 h-5 shrink-0', risk.color)} />
          <div className="min-w-0">
            <div className={cn('text-[13.5px] font-semibold', risk.color)}>{risk.label}</div>
            <p className="text-[11.5px] text-muted-foreground tabular-nums">
              {analysis.validatedPaths || 0} validated · {analysis.falsePositivesFiltered || 0} filtered
            </p>
          </div>
        </div>
        <div className="text-right shrink-0">
          <span className="text-[20px] font-semibold font-mono tabular-nums text-foreground">
            {analysis.confidenceScore}
          </span>
          <span className="text-[12px] text-muted-foreground ml-0.5">%</span>
        </div>
      </div>

      {analysis.ai && (
        <div className="flex flex-wrap items-center justify-between gap-1 text-[11.5px] text-muted-foreground">
          <span>
            {analysis.ai.assisted
              ? `${analysis.ai.provider} (${analysis.ai.model}) · findings enforced by code`
              : 'Evidence-only assessment'}
          </span>
          {analysis.ai.assisted && (
            <span className="font-mono tabular-nums">
              {analysis.ai.latencyMs}ms{analysis.ai.cached ? ' · cached' : ''}
            </span>
          )}
        </div>
      )}

      {/* Key Metrics */}
      <div className="grid grid-cols-3 gap-2">
        <div className="p-2.5 win-subsurface text-center">
          <div className="text-[15px] font-semibold font-mono tabular-nums text-foreground">
            {analysis.validatedPaths || 0}
          </div>
          <div className="text-[11.5px] text-muted-foreground">Validated</div>
        </div>
        <div className="p-2.5 win-subsurface text-center">
          <div className="text-[15px] font-semibold font-mono tabular-nums text-muted-foreground">
            {analysis.falsePositivesFiltered || 0}
          </div>
          <div className="text-[11.5px] text-muted-foreground">Filtered</div>
        </div>
        <div className="p-2.5 win-subsurface text-center">
          <div className="text-[13.5px] font-semibold text-[var(--accent-text)] truncate">
            {analysis.cmsDetected || '—'}
          </div>
          <div className="text-[11.5px] text-muted-foreground">Tech</div>
        </div>
      </div>

      {/* Primary Admin URL */}
      {analysis.mostLikelyAdminUrl && (
        <div className="p-2.5 rounded-lg bg-[var(--accent-tint)] border border-[var(--accent-tint-border)] space-y-1">
          <div className="flex items-center gap-1.5 text-[11.5px] font-medium text-[var(--accent-text)]">
            <LockClosed16Regular className="w-3.5 h-3.5" />
            Primary admin endpoint
          </div>
          <div className="flex items-center justify-between gap-2">
            <code className="text-[12px] font-mono text-foreground truncate flex-1">
              {analysis.mostLikelyAdminUrl}
            </code>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-6 text-[11.5px] px-2 gap-1 shrink-0"
              onClick={() => window.open(analysis.mostLikelyAdminUrl!, '_blank', 'noopener,noreferrer')}
            >
              <Open16Regular className="w-3 h-3" />
              Open
            </Button>
          </div>
        </div>
      )}

      {/* Executive Summary */}
      {analysis.summary && (
        <div className="border-t border-[var(--border-divider)] pt-2">
          <button
            type="button"
            onClick={() => setShowSummary((v) => !v)}
            aria-expanded={showSummary}
            className="flex items-center justify-between w-full text-[12.5px] font-medium text-muted-foreground hover:text-foreground transition-colors py-1"
          >
            <span className="flex items-center gap-1.5">
              <DataHistogram16Regular className="w-3.5 h-3.5" />
              Executive summary
            </span>
            {showSummary ? (
              <ChevronUp16Regular className="w-3.5 h-3.5" />
            ) : (
              <ChevronDown16Regular className="w-3.5 h-3.5" />
            )}
          </button>

          {showSummary && (
            <div className="mt-2 space-y-2">
              <p className="text-[12.5px] text-muted-foreground leading-relaxed">{analysis.summary}</p>
              {analysis.technicalExplanation && (
                <p className="text-[12px] text-muted-foreground win-subsurface p-2.5 leading-relaxed">
                  {analysis.technicalExplanation}
                </p>
              )}
            </div>
          )}
        </div>
      )}

      {/* Recommendations */}
      {recommendations.length > 0 && (
        <div className="border-t border-[var(--border-divider)] pt-2">
          <button
            type="button"
            onClick={() => setShowRecommendations((v) => !v)}
            aria-expanded={showRecommendations}
            className="flex items-center justify-between w-full text-[12.5px] font-medium text-muted-foreground hover:text-foreground transition-colors py-1"
          >
            <span className="flex items-center gap-1.5">
              <Checkmark16Regular className="w-3.5 h-3.5" />
              Recommendations ({recommendations.length})
            </span>
            {showRecommendations ? (
              <ChevronUp16Regular className="w-3.5 h-3.5" />
            ) : (
              <ChevronDown16Regular className="w-3.5 h-3.5" />
            )}
          </button>

          {showRecommendations && (
            <ol className="mt-2 space-y-1.5">
              {recommendations.map((rec, idx) => (
                <li key={idx} className="flex items-start gap-2 text-[12px] text-muted-foreground">
                  <span className="font-mono tabular-nums text-[var(--accent-text)] font-medium shrink-0">
                    {idx + 1}.
                  </span>
                  <span className="leading-relaxed">{rec}</span>
                </li>
              ))}
            </ol>
          )}
        </div>
      )}
    </section>
  );
}
