import { ScanAnalysis } from '@/types/scan';
import { Shield, AlertTriangle, CheckCircle, XCircle, Download, Loader2, ChevronDown, ChevronUp, Check, ExternalLink, TrendingUp, Lock, Sparkles } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import { useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';

interface AnalysisCardProps {
  analysis: ScanAnalysis | null;
  isLoading: boolean;
  onExportPDF: () => void;
}

const riskConfig = {
  LOW: {
    icon: CheckCircle,
    color: 'text-success',
    bg: 'bg-success/10',
    border: 'border-success/20',
    label: 'Low Risk',
    gradient: 'from-success/5 to-transparent',
  },
  MEDIUM: {
    icon: AlertTriangle,
    color: 'text-warning',
    bg: 'bg-warning/10',
    border: 'border-warning/20',
    label: 'Medium Risk',
    gradient: 'from-warning/5 to-transparent',
  },
  HIGH: {
    icon: AlertTriangle,
    color: 'text-orange-400',
    bg: 'bg-orange-500/10',
    border: 'border-orange-500/20',
    label: 'High Risk',
    gradient: 'from-orange-500/5 to-transparent',
  },
  CRITICAL: {
    icon: XCircle,
    color: 'text-destructive',
    bg: 'bg-destructive/10',
    border: 'border-destructive/20',
    label: 'Critical Risk',
    gradient: 'from-destructive/5 to-transparent',
  },
};

export function AnalysisCard({ analysis, isLoading, onExportPDF }: AnalysisCardProps) {
  const [showRecommendations, setShowRecommendations] = useState(false);
  const [showSummary, setShowSummary] = useState(false);

  if (isLoading) {
    return (
      <motion.div 
        initial={{ opacity: 0, y: 10 }}
        animate={{ opacity: 1, y: 0 }}
        exit={{ opacity: 0, y: -10 }}
        className="glass-card p-6 shrink-0 relative overflow-hidden border-primary/30"
      >
        <div className="absolute inset-0 bg-primary/5 animate-pulse" />
        <div className="flex flex-col items-center justify-center py-8 relative z-10">
          <Loader2 className="w-8 h-8 text-primary animate-spin mb-4" />
          <p className="text-sm font-medium text-primary">Running AI Analysis...</p>
          <p className="text-xs text-muted-foreground/70 mt-2">Correlating admin paths, sensitive files & tech stack</p>
        </div>
      </motion.div>
    );
  }

  if (!analysis) {
    return (
      <motion.div 
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        className="glass-card p-6 shrink-0"
      >
        <div className="flex flex-col items-center justify-center py-8 opacity-50">
          <Sparkles className="w-8 h-8 text-muted-foreground/40 mb-3" />
          <p className="text-xs text-muted-foreground font-medium">AI Analysis pending scan completion</p>
        </div>
      </motion.div>
    );
  }

  // AI output is validated server-side, but cached/history data can still be
  // malformed — never let an unexpected shape crash the results UI.
  const safeRisk = (analysis.riskLevel in riskConfig) ? analysis.riskLevel : 'LOW';
  const risk = riskConfig[safeRisk];
  const RiskIcon = risk.icon;
  const recommendations = Array.isArray(analysis.securityRecommendations)
    ? analysis.securityRecommendations.filter((r): r is string => typeof r === 'string')
    : [];

  return (
    <motion.div 
      initial={{ opacity: 0, scale: 0.95, y: 20 }}
      animate={{ opacity: 1, scale: 1, y: 0 }}
      transition={{ type: "spring", stiffness: 300, damping: 25 }}
      className="glass-card p-5 shrink-0 border-primary/20 shadow-[0_0_30px_rgba(var(--primary),0.05)] relative overflow-hidden"
    >
      <div className="absolute top-0 right-0 w-32 h-32 bg-primary/10 rounded-full blur-3xl -mr-10 -mt-10 pointer-events-none" />
      
      {/* Header */}
      <div className="flex items-center justify-between mb-4 relative z-10">
        <h3 className="text-sm font-bold text-foreground flex items-center gap-2">
          <Sparkles className="w-4 h-4 text-primary" />
          Security Analysis Report
          {analysis.ai && (
            <span
              className={cn(
                'rounded border px-1.5 py-0.5 text-[9px] font-bold uppercase tracking-wider',
                analysis.ai.assisted
                  ? 'border-primary/25 bg-primary/10 text-primary'
                  : 'border-border/40 bg-muted/20 text-muted-foreground',
              )}
              title={analysis.ai.assisted
                ? `${analysis.ai.provider} · ${analysis.ai.model}`
                : analysis.ai.reason || 'AI output was unavailable; deterministic evidence rules were used.'}
            >
              {analysis.ai.assisted ? 'AI-assisted' : 'Evidence-only'}
            </span>
          )}
        </h3>
        <Button
          size="sm"
          variant="ghost"
          onClick={onExportPDF}
          className="h-6 text-[10px] px-2 gap-1"
        >
          <Download className="w-3 h-3" />
          PDF
        </Button>
      </div>

      {/* Risk Banner — gradient background */}
      <div className={cn(
        "rounded-xl p-3 mb-3 border bg-gradient-to-r",
        risk.bg,
        risk.border,
        risk.gradient,
      )}>
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <RiskIcon className={cn("w-5 h-5", risk.color)} />
            <div>
              <span className={cn("font-bold text-sm", risk.color)}>
                {risk.label}
              </span>
              <p className="text-[10px] text-muted-foreground/70 mt-0.5">
                {analysis.validatedPaths || 0} validated • {analysis.falsePositivesFiltered || 0} filtered
              </p>
            </div>
          </div>
          <div className="text-right">
            <span className="text-2xl font-bold text-foreground">
              {analysis.confidenceScore}
            </span>
            <span className="text-xs text-muted-foreground ml-0.5">%</span>
          </div>
        </div>
      </div>

      {/* Provenance — the model is advisory; say so plainly. */}
      {analysis.ai && (
        <div className="mb-3 flex flex-wrap items-center justify-between gap-1 text-[9.5px] text-muted-foreground/60">
          <span>
            {analysis.ai.assisted
              ? `Explanation generated by ${analysis.ai.provider} (${analysis.ai.model}); findings and scores are enforced by code.`
              : 'Evidence-only assessment: the model was unavailable or its output failed validation.'}
          </span>
          <span className="font-mono">
            {analysis.ai.assisted ? `${analysis.ai.latencyMs}ms${analysis.ai.cached ? ' · cached' : ''}` : ''}
          </span>
        </div>
      )}

      {/* Key Metrics — 3 columns */}
      <div className="grid grid-cols-3 gap-2 mb-3">
        <div className="p-2.5 rounded-lg bg-muted/15 border border-border/20 text-center">
          <div className="text-sm font-bold text-foreground">{analysis.validatedPaths || 0}</div>
          <div className="text-[9px] text-muted-foreground uppercase tracking-wider mt-0.5">Validated</div>
        </div>
        <div className="p-2.5 rounded-lg bg-muted/15 border border-border/20 text-center">
          <div className="text-sm font-bold text-muted-foreground">{analysis.falsePositivesFiltered || 0}</div>
          <div className="text-[9px] text-muted-foreground uppercase tracking-wider mt-0.5">Filtered</div>
        </div>
        <div className="p-2.5 rounded-lg bg-muted/15 border border-border/20 text-center">
          <div className="text-sm font-bold text-primary truncate">
            {analysis.cmsDetected || '—'}
          </div>
          <div className="text-[9px] text-muted-foreground uppercase tracking-wider mt-0.5">Tech</div>
        </div>
      </div>

      {/* Primary Admin URL */}
      {analysis.mostLikelyAdminUrl && (
        <div className="p-2.5 rounded-lg bg-primary/5 border border-primary/15 mb-3">
          <div className="flex items-center gap-1.5 mb-1">
            <Lock className="w-3 h-3 text-primary" />
            <span className="text-[10px] text-muted-foreground font-medium">Primary Admin</span>
          </div>
          <div className="flex items-center justify-between">
            <code className="text-xs font-mono text-primary truncate flex-1">
              {analysis.mostLikelyAdminUrl}
            </code>
            <Button
              variant="ghost"
              size="sm"
              className="h-5 text-[10px] px-1.5 ml-2 gap-1"
              onClick={() => window.open(analysis.mostLikelyAdminUrl!, '_blank')}
            >
              <ExternalLink className="w-2.5 h-2.5" />
              Open
            </Button>
          </div>
        </div>
      )}

      {/* Summary (Collapsible) */}
      {analysis.summary && (
        <div className="border-t border-border/20 pt-2 mb-2">
          <button
            onClick={() => setShowSummary(!showSummary)}
            className="flex items-center justify-between w-full text-xs text-muted-foreground hover:text-foreground transition-colors py-1"
          >
            <span className="flex items-center gap-1.5">
              <TrendingUp className="w-3 h-3" />
              Executive Summary
            </span>
            {showSummary ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />}
          </button>

          {showSummary && (
            <div className="mt-2 space-y-2">
              <p className="text-[11px] text-muted-foreground leading-relaxed">
                {analysis.summary}
              </p>
              {analysis.technicalExplanation && (
                <p className="text-[10px] text-muted-foreground/70 bg-muted/10 p-2 rounded-md border border-border/10">
                  {analysis.technicalExplanation}
                </p>
              )}
            </div>
          )}
        </div>
      )}

      {/* Recommendations (Collapsible) */}
      {recommendations.length > 0 && (
        <div className="border-t border-border/20 pt-2">
          <button
            onClick={() => setShowRecommendations(!showRecommendations)}
            className="flex items-center justify-between w-full text-xs text-muted-foreground hover:text-foreground transition-colors py-1"
          >
            <span className="flex items-center gap-1.5">
              <Check className="w-3 h-3" />
              Recommendations ({recommendations.length})
            </span>
            {showRecommendations ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />}
          </button>

          {showRecommendations && (
            <ul className="mt-2 space-y-1.5">
              {recommendations.map((rec, idx) => (
                <li key={idx} className="flex items-start gap-2 text-[10px] text-muted-foreground">
                  <span className="text-primary mt-0.5 shrink-0">•</span>
                  <span className="leading-relaxed">{rec}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </motion.div>
  );
}
