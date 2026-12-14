import { ScanState } from '@/types/scan';
import {
  ArrowDownload16Regular,
  DocumentPdf20Regular,
  Braces20Regular,
  DataHistogram20Regular,
  Info16Regular,
} from '@fluentui/react-icons';
import { generatePDFReport, generateJSONReport } from '@/lib/pdfExport';
import { toast } from 'sonner';

interface ReportExportProps {
  state: ScanState;
}

export function ReportExport({ state }: ReportExportProps) {
  const canExport =
    state.status === 'complete' &&
    (state.foundPaths.length > 0 || (state.sensitiveFiles?.length || 0) > 0);

  const handlePDFExport = () => {
    if (!canExport) {
      toast.error('Complete a scan first to export');
      return;
    }
    try {
      generatePDFReport(state);
      toast.success('PDF report downloaded');
    } catch {
      toast.error('Failed to generate PDF');
    }
  };

  const handleJSONExport = () => {
    if (!canExport) {
      toast.error('Complete a scan first to export');
      return;
    }
    try {
      generateJSONReport(state);
      toast.success('JSON report downloaded');
    } catch {
      toast.error('Failed to generate JSON');
    }
  };

  return (
    <section className="win-card p-5 space-y-4">
      <h2 className="text-[14px] font-semibold text-foreground flex items-center gap-2">
        <DataHistogram20Regular className="w-4 h-4 text-[var(--accent-text)]" />
        Export reports
      </h2>

      <div className="space-y-2">
        <button
          type="button"
          onClick={handlePDFExport}
          disabled={!canExport}
          className="win-press w-full flex items-center gap-3.5 p-3.5 rounded-lg win-control text-left disabled:opacity-50 disabled:cursor-not-allowed group"
        >
          <div className="w-10 h-10 rounded-lg bg-destructive/10 border border-destructive/20 flex items-center justify-center shrink-0 text-destructive">
            <DocumentPdf20Regular className="w-5 h-5" />
          </div>
          <div className="flex-1 min-w-0">
            <p className="text-[13px] font-semibold text-foreground">PDF report</p>
            <p className="text-[12px] text-muted-foreground">
              Formatted executive security assessment
            </p>
          </div>
          <div className="w-8 h-8 rounded-md bg-[var(--surface-card)] border border-[var(--border-card)] flex items-center justify-center text-muted-foreground group-hover:text-foreground shrink-0">
            <ArrowDownload16Regular className="w-4 h-4" />
          </div>
        </button>

        <button
          type="button"
          onClick={handleJSONExport}
          disabled={!canExport}
          className="win-press w-full flex items-center gap-3.5 p-3.5 rounded-lg win-control text-left disabled:opacity-50 disabled:cursor-not-allowed group"
        >
          <div className="w-10 h-10 rounded-lg bg-[var(--accent-tint)] border border-[var(--accent-tint-border)] flex items-center justify-center shrink-0 text-[var(--accent-text)]">
            <Braces20Regular className="w-5 h-5" />
          </div>
          <div className="flex-1 min-w-0">
            <p className="text-[13px] font-semibold text-foreground">JSON export</p>
            <p className="text-[12px] text-muted-foreground">
              Structured machine-readable findings feed
            </p>
          </div>
          <div className="w-8 h-8 rounded-md bg-[var(--surface-card)] border border-[var(--border-card)] flex items-center justify-center text-muted-foreground group-hover:text-foreground shrink-0">
            <ArrowDownload16Regular className="w-4 h-4" />
          </div>
        </button>
      </div>

      {!canExport && (
        <div className="flex items-center gap-2 px-3 py-2 rounded-md win-subsurface text-[12px] text-muted-foreground">
          <Info16Regular className="w-4 h-4 shrink-0 text-[var(--accent-text)]" />
          <span>Complete a scan with discovered endpoints or files to unlock exports.</span>
        </div>
      )}
    </section>
  );
}
