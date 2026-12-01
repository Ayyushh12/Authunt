import { ScanState } from '@/types/scan';
import { FileText, Download, FileJson, Presentation, FilePieChart, ArrowRight } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { generatePDFReport, generateJSONReport } from '@/lib/pdfExport';
import { toast } from 'sonner';
import { useRef } from 'react';
import gsap from 'gsap';
import { useGSAP } from '@gsap/react';

interface ReportExportProps {
  state: ScanState;
}

export function ReportExport({ state }: ReportExportProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const canExport = state.status === 'complete' &&
    (state.foundPaths.length > 0 || (state.sensitiveFiles?.length || 0) > 0);

  useGSAP(() => {
    gsap.from(containerRef.current, {
      y: 15,
      opacity: 0,
      duration: 0.5,
      ease: 'power3.out'
    });
  }, { scope: containerRef });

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
    <div ref={containerRef} className="glass-card p-6 border-border/40 shadow-sm relative overflow-hidden group/container">
      <div className="absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-indigo-500/30 to-transparent"></div>

      <h3 className="text-base font-bold text-foreground mb-6 flex items-center gap-2 tracking-tight">
        <Presentation className="w-4 h-4 text-indigo-400" /> Executive Reports
      </h3>

      <div className="space-y-4">
        <button
          onClick={handlePDFExport}
          disabled={!canExport}
          className="w-full flex items-center gap-4 p-5 rounded-xl border border-border/50 hover:bg-muted/30 transition-all duration-300 disabled:opacity-50 disabled:cursor-not-allowed group relative overflow-hidden"
        >
          <div className="absolute inset-0 bg-gradient-to-r from-red-500/0 via-red-500/5 to-transparent opacity-0 group-hover:opacity-100 transition-opacity"></div>
          <div className="w-12 h-12 rounded-xl bg-red-500/10 flex items-center justify-center border border-red-500/20 group-hover:scale-110 transition-transform shadow-[0_0_15px_rgba(239,68,68,0.1)]">
            <FilePieChart className="w-6 h-6 text-red-400" />
          </div>
          <div className="text-left flex-1">
            <p className="text-sm font-bold text-foreground">PDF Report</p>
            <p className="text-[11px] text-muted-foreground font-medium">Full enterprise security assessment</p>
          </div>
          <div className="w-8 h-8 rounded-full bg-muted flex items-center justify-center group-hover:bg-red-500 group-hover:text-white transition-colors text-muted-foreground mr-1">
            <Download className="w-4 h-4" />
          </div>
        </button>

        <button
          onClick={handleJSONExport}
          disabled={!canExport}
          className="w-full flex items-center gap-4 p-5 rounded-xl border border-border/50 hover:bg-muted/30 transition-all duration-300 disabled:opacity-50 disabled:cursor-not-allowed group relative overflow-hidden"
        >
          <div className="absolute inset-0 bg-gradient-to-r from-blue-500/0 via-blue-500/5 to-transparent opacity-0 group-hover:opacity-100 transition-opacity"></div>
          <div className="w-12 h-12 rounded-xl bg-blue-500/10 flex items-center justify-center border border-blue-500/20 group-hover:scale-110 transition-transform shadow-[0_0_15px_rgba(59,130,246,0.1)]">
            <FileJson className="w-6 h-6 text-blue-400" />
          </div>
          <div className="text-left flex-1">
            <p className="text-sm font-bold text-foreground">JSON Data Dump</p>
            <p className="text-[11px] text-muted-foreground font-medium">Raw machine-readable artifact feed</p>
          </div>
          <div className="w-8 h-8 rounded-full bg-muted flex items-center justify-center group-hover:bg-blue-500 group-hover:text-white transition-colors text-muted-foreground mr-1">
            <Download className="w-4 h-4" />
          </div>
        </button>
      </div>

      {!canExport && (
        <p className="text-[11px] text-muted-foreground font-medium mt-5 text-center flex items-center justify-center gap-1.5 opacity-80">
          <ArrowRight className="w-3 h-3" /> Complete a scan to unlock artifacts
        </p>
      )}
    </div>
  );
}