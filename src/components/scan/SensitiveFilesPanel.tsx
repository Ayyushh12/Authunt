import { SensitiveFileResult } from '@/types/scan';
import { cn } from '@/lib/utils';
import {
  DocumentLock20Regular,
  ErrorCircle16Filled,
  Warning16Filled,
  Warning16Regular,
  Info16Regular,
  ShieldCheckmark16Filled,
  Copy16Regular,
  Open16Regular,
  Checkmark16Regular,
  DismissCircle16Regular,
  ChevronUp16Regular,
  ChevronDown16Regular,
  Key16Regular,
  Database16Regular,
  FolderZip16Regular,
  Settings16Regular,
  DocumentText16Regular,
  Code16Regular,
  Document16Regular,
} from '@fluentui/react-icons';
import { Button } from '@/components/ui/button';
import { toast } from 'sonner';
import { useState } from 'react';
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible';

interface SensitiveFilesPanelProps {
  files: SensitiveFileResult[];
}

export function SensitiveFilesPanel({ files }: SensitiveFilesPanelProps) {
  const [openSeverities, setOpenSeverities] = useState<Set<string>>(new Set(['critical', 'high']));

  const criticalFiles = files.filter((f) => f.severity === 'critical');
  const highFiles = files.filter((f) => f.severity === 'high');
  const mediumFiles = files.filter((f) => f.severity === 'medium');
  const lowFiles = files.filter((f) => f.severity === 'low');

  const copyUrl = (url: string) => {
    navigator.clipboard.writeText(url);
    toast.success('URL copied to clipboard');
  };

  const toggleSeverity = (severity: string) => {
    setOpenSeverities((prev) => {
      const next = new Set(prev);
      if (next.has(severity)) next.delete(severity);
      else next.add(severity);
      return next;
    });
  };

  const getSeverityStyles = (severity: SensitiveFileResult['severity']) => {
    switch (severity) {
      case 'critical':
        return 'bg-destructive/8 border-destructive/25 text-destructive';
      case 'high':
        return 'bg-warning/10 border-warning/25 text-warning';
      case 'medium':
        return 'bg-warning/6 border-warning/15 text-warning';
      case 'low':
        return 'bg-[var(--surface-control)] border-[var(--border-card)] text-muted-foreground';
    }
  };

  const getSeverityHeaderStyles = (severity: SensitiveFileResult['severity']) => {
    switch (severity) {
      case 'critical':
        return 'text-destructive';
      case 'high':
      case 'medium':
        return 'text-warning';
      case 'low':
        return 'text-muted-foreground';
    }
  };

  const renderCategoryIcon = (category: SensitiveFileResult['category']) => {
    switch (category) {
      case 'credentials':
        return <Key16Regular className="w-3.5 h-3.5 shrink-0" />;
      case 'git':
      case 'source':
        return <Code16Regular className="w-3.5 h-3.5 shrink-0" />;
      case 'database':
        return <Database16Regular className="w-3.5 h-3.5 shrink-0" />;
      case 'backup':
        return <FolderZip16Regular className="w-3.5 h-3.5 shrink-0" />;
      case 'config':
        return <Settings16Regular className="w-3.5 h-3.5 shrink-0" />;
      case 'log':
        return <DocumentText16Regular className="w-3.5 h-3.5 shrink-0" />;
      default:
        return <Document16Regular className="w-3.5 h-3.5 shrink-0" />;
    }
  };

  const getValidationDisplay = (file: SensitiveFileResult) => {
    const confidence = file.confidenceScore || 0;
    return [
      { label: `Verified ${confidence ? `${confidence}%` : ''}`.trim(), active: file.isValid && confidence >= 45 },
      { label: `Entropy ${file.entropy?.toFixed(1) ?? '?'}`, active: (file.entropy || 0) > 3 },
      {
        label: file.mimeType ? file.mimeType.split(';')[0].replace('application/', 'app/') : 'MIME ?',
        active: !!file.mimeType && !file.mimeType.includes('text/html'),
      },
    ];
  };

  if (files.length === 0) {
    return (
      <section className="win-card p-4 shrink-0">
        <h2 className="text-[13px] font-semibold text-foreground mb-3 flex items-center gap-2">
          <DocumentLock20Regular className="w-4 h-4 text-[var(--accent-text)]" />
          Sensitive files
        </h2>
        <div className="flex flex-col items-center justify-center py-6 text-center">
          <div className="w-8 h-8 rounded-lg border border-success/25 bg-success/10 flex items-center justify-center mb-2">
            <ShieldCheckmark16Filled className="w-4 h-4 text-success" />
          </div>
          <p className="text-[12.5px] text-muted-foreground">No exposed files detected</p>
        </div>
      </section>
    );
  }

  const renderFileCard = (file: SensitiveFileResult, idx: number) => {
    const validations = getValidationDisplay(file);

    return (
      <div
        key={`${file.path}-${idx}`}
        className={cn('p-2.5 rounded-lg border animate-row-enter', getSeverityStyles(file.severity))}
      >
        <div className="flex items-start justify-between gap-2">
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-1.5">
              {renderCategoryIcon(file.category)}
              <code className="text-[12px] font-mono text-foreground truncate">{file.path}</code>
            </div>
            <p className="text-[11.5px] text-muted-foreground mt-1">{file.validationReason}</p>

            <div className="flex flex-wrap gap-1 mt-1.5">
              {validations.map((v, i) => (
                <span
                  key={i}
                  className={cn(
                    'inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[11.5px]',
                    v.active ? 'bg-success/10 text-success' : 'bg-[var(--surface-control)] text-muted-foreground'
                  )}
                >
                  {v.active ? (
                    <Checkmark16Regular className="w-3 h-3" />
                  ) : (
                    <DismissCircle16Regular className="w-3 h-3" />
                  )}
                  {v.label}
                </span>
              ))}
            </div>

            <div className="flex items-center gap-3 mt-1.5 text-[11.5px] font-mono tabular-nums text-muted-foreground">
              <span>HTTP {file.statusCode}</span>
              <span>{(file.contentLength / 1024).toFixed(1)} KB</span>
            </div>
          </div>

          <div className="flex items-center gap-0.5 shrink-0">
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="h-6 w-6 text-muted-foreground hover:text-foreground"
              onClick={() => copyUrl(file.url)}
              aria-label="Copy URL"
            >
              <Copy16Regular className="w-3.5 h-3.5" />
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="h-6 w-6 text-muted-foreground hover:text-foreground"
              onClick={() => window.open(file.url, '_blank', 'noopener,noreferrer')}
              aria-label="Open URL"
            >
              <Open16Regular className="w-3.5 h-3.5" />
            </Button>
          </div>
        </div>
      </div>
    );
  };

  const renderSeverityGroup = (
    groupFiles: SensitiveFileResult[],
    severity: SensitiveFileResult['severity'],
    title: string
  ) => {
    if (groupFiles.length === 0) return null;
    const isOpen = openSeverities.has(severity);

    return (
      <Collapsible open={isOpen} onOpenChange={() => toggleSeverity(severity)}>
        <CollapsibleTrigger className="w-full">
          <div
            className={cn(
              'flex items-center justify-between px-2 py-1.5 rounded-md hover:bg-[var(--surface-subtle-hover)] transition-colors',
              getSeverityHeaderStyles(severity)
            )}
          >
            <div className="flex items-center gap-2 text-[12px] font-medium">
              {severity === 'critical' ? (
                <ErrorCircle16Filled className="w-3.5 h-3.5" />
              ) : severity === 'high' ? (
                <Warning16Filled className="w-3.5 h-3.5" />
              ) : severity === 'medium' ? (
                <Warning16Regular className="w-3.5 h-3.5" />
              ) : (
                <Info16Regular className="w-3.5 h-3.5" />
              )}
              <span>{title}</span>
              <span className="font-mono tabular-nums text-[11.5px] opacity-80">({groupFiles.length})</span>
            </div>
            {isOpen ? (
              <ChevronUp16Regular className="w-3.5 h-3.5" />
            ) : (
              <ChevronDown16Regular className="w-3.5 h-3.5" />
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
    <section className="win-card p-4 shrink-0 max-h-[360px] overflow-hidden flex flex-col">
      <div className="flex items-center justify-between mb-3 shrink-0">
        <h2 className="text-[13px] font-semibold text-foreground flex items-center gap-2">
          <DocumentLock20Regular className="w-4 h-4 text-warning" />
          Sensitive files
        </h2>
        <span
          className={cn(
            'px-2 py-0.5 rounded text-[11.5px] font-mono tabular-nums font-medium border',
            criticalFiles.length > 0
              ? 'bg-destructive/10 border-destructive/25 text-destructive'
              : 'bg-warning/10 border-warning/25 text-warning'
          )}
        >
          {files.length} found
        </span>
      </div>

      <div className="space-y-2 overflow-y-auto custom-scrollbar flex-1 min-h-0">
        {renderSeverityGroup(criticalFiles, 'critical', 'Critical')}
        {renderSeverityGroup(highFiles, 'high', 'High')}
        {renderSeverityGroup(mediumFiles, 'medium', 'Medium')}
        {renderSeverityGroup(lowFiles, 'low', 'Low')}
      </div>
    </section>
  );
}
