import { SensitiveFileResult } from '@/types/scan';
import { cn } from '@/lib/utils';
import { FileWarning, AlertTriangle, Copy, ExternalLink, Check, XCircle } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { toast } from 'sonner';
import { useState } from 'react';
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible';

interface SensitiveFilesPanelProps {
  files: SensitiveFileResult[];
}

export function SensitiveFilesPanel({ files }: SensitiveFilesPanelProps) {
  const [openSeverities, setOpenSeverities] = useState<Set<string>>(new Set(['critical', 'high']));
  
  const criticalFiles = files.filter(f => f.severity === 'critical');
  const highFiles = files.filter(f => f.severity === 'high');
  const mediumFiles = files.filter(f => f.severity === 'medium');
  const lowFiles = files.filter(f => f.severity === 'low');

  const copyUrl = (url: string) => {
    navigator.clipboard.writeText(url);
    toast.success('URL copied to clipboard');
  };

  const toggleSeverity = (severity: string) => {
    setOpenSeverities(prev => {
      const next = new Set(prev);
      if (next.has(severity)) {
        next.delete(severity);
      } else {
        next.add(severity);
      }
      return next;
    });
  };

  const getSeverityStyles = (severity: SensitiveFileResult['severity']) => {
    switch (severity) {
      case 'critical':
        return 'bg-red-500/10 border-red-500/30 text-red-400';
      case 'high':
        return 'bg-orange-500/10 border-orange-500/30 text-orange-400';
      case 'medium':
        return 'bg-amber-500/10 border-amber-500/30 text-amber-400';
      case 'low':
        return 'bg-slate-500/10 border-slate-500/30 text-slate-400';
    }
  };

  const getSeverityHeaderStyles = (severity: SensitiveFileResult['severity']) => {
    switch (severity) {
      case 'critical': return 'text-red-400';
      case 'high': return 'text-orange-400';
      case 'medium': return 'text-amber-400';
      case 'low': return 'text-slate-400';
    }
  };

  const getCategoryIcon = (category: SensitiveFileResult['category']) => {
    switch (category) {
      case 'credentials':
      case 'git':
        return '🔐';
      case 'database':
        return '🗄️';
      case 'backup':
        return '📦';
      case 'config':
        return '⚙️';
      case 'log':
        return '📋';
      case 'source':
        return '💻';
      default:
        return '📄';
    }
  };

  // Validation display for files
  const getValidationDisplay = (file: SensitiveFileResult) => {
    const confidence = file.confidenceScore || 0;
    const checks = [
      { label: `Verified ${confidence ? `${confidence}%` : ''}`.trim(), active: file.isValid && confidence >= 45 },
      { label: `Entropy ${file.entropy?.toFixed(1) ?? '?'}`, active: (file.entropy || 0) > 3 },
      {
        label: file.mimeType ? file.mimeType.split(';')[0].replace('application/', 'app/') : 'MIME ?',
        active: !!file.mimeType && !file.mimeType.includes('text/html'),
      },
    ];
    return checks;
  };

  if (files.length === 0) {
    return (
      <div className="glass-card p-4 shrink-0">
        <h3 className="text-xs font-medium text-foreground mb-3 flex items-center gap-2">
          <FileWarning className="w-3.5 h-3.5 text-primary" />
          Sensitive Files
        </h3>
        <div className="flex flex-col items-center justify-center py-6 text-center">
          <div className="w-8 h-8 rounded-full bg-success/10 flex items-center justify-center mb-2">
            <Check className="w-4 h-4 text-success" />
          </div>
          <p className="text-xs text-muted-foreground">No exposed files detected</p>
        </div>
      </div>
    );
  }

  const renderFileCard = (file: SensitiveFileResult, idx: number) => {
    const validations = getValidationDisplay(file);
    
    return (
      <div
        key={`${file.path}-${idx}`}
        className={cn(
          "p-2.5 rounded-lg border animate-slide-up",
          getSeverityStyles(file.severity)
        )}
      >
        <div className="flex items-start justify-between gap-2">
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2">
              <span className="text-sm">{getCategoryIcon(file.category)}</span>
              <code className="text-xs font-mono truncate">{file.path}</code>
            </div>
            <p className="text-[10px] mt-1 opacity-80">{file.validationReason}</p>
            
            {/* Validation signals */}
            <div className="flex flex-wrap gap-1 mt-1.5">
              {validations.map((v, i) => (
                <span key={i} className={cn(
                  "inline-flex items-center gap-0.5 px-1 py-0.5 rounded text-[9px]",
                  v.active ? "bg-success/10 text-success" : "bg-muted/20 text-muted-foreground"
                )}>
                  {v.active ? <Check className="w-2 h-2" /> : <XCircle className="w-2 h-2" />}
                  {v.label}
                </span>
              ))}
            </div>
            
            <div className="flex items-center gap-3 mt-1.5 text-[9px] opacity-70">
              <span>HTTP {file.statusCode}</span>
              <span>{(file.contentLength / 1024).toFixed(1)} KB</span>
            </div>
          </div>
          <div className="flex items-center gap-1 shrink-0">
            <Button
              variant="ghost"
              size="icon"
              className="h-6 w-6"
              onClick={() => copyUrl(file.url)}
            >
              <Copy className="w-3 h-3" />
            </Button>
            <Button
              variant="ghost"
              size="icon"
              className="h-6 w-6"
              onClick={() => window.open(file.url, '_blank')}
            >
              <ExternalLink className="w-3 h-3" />
            </Button>
          </div>
        </div>
      </div>
    );
  };

  const renderSeverityGroup = (groupFiles: SensitiveFileResult[], severity: SensitiveFileResult['severity'], title: string) => {
    if (groupFiles.length === 0) return null;
    const isOpen = openSeverities.has(severity);
    
    return (
      <Collapsible open={isOpen} onOpenChange={() => toggleSeverity(severity)}>
        <CollapsibleTrigger className="w-full">
          <div className={cn(
            "flex items-center justify-between px-2 py-1.5 rounded-md hover:bg-accent/30 transition-colors",
            getSeverityHeaderStyles(severity)
          )}>
            <div className="flex items-center gap-2 text-xs font-medium">
              <AlertTriangle className="w-3 h-3" />
              {title} ({groupFiles.length})
            </div>
            {isOpen ? (
              <svg className="w-3 h-3" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M5 15l7-7 7 7" />
              </svg>
            ) : (
              <svg className="w-3 h-3" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19 9l-7 7-7-7" />
              </svg>
            )}
          </div>
        </CollapsibleTrigger>
        <CollapsibleContent className="space-y-1.5 mt-1.5">
          {groupFiles.map((file, idx) => renderFileCard(file, idx))}
        </CollapsibleContent>
      </Collapsible>
    );
  };

  return (
    <div className="glass-card p-4 shrink-0 max-h-[350px] overflow-hidden flex flex-col">
      <h3 className="text-xs font-medium text-foreground mb-3 flex items-center gap-2 shrink-0">
        <AlertTriangle className="w-3.5 h-3.5 text-warning" />
        Sensitive Files
        <span className={cn(
          "ml-auto px-2 py-0.5 rounded-full text-[10px] font-medium",
          criticalFiles.length > 0 ? "bg-destructive/20 text-destructive" : 
          highFiles.length > 0 ? "bg-warning/20 text-warning" :
          "bg-warning/10 text-warning"
        )}>
          {files.length} found
        </span>
      </h3>
      
      <div className="space-y-2 overflow-y-auto custom-scrollbar flex-1 min-h-0">
        {renderSeverityGroup(criticalFiles, 'critical', 'Critical')}
        {renderSeverityGroup(highFiles, 'high', 'High')}
        {renderSeverityGroup(mediumFiles, 'medium', 'Medium')}
        {renderSeverityGroup(lowFiles, 'low', 'Low')}
      </div>
    </div>
  );
}
