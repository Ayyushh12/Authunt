import { useState } from 'react';
import { Search, Square, RotateCcw, Clock, Target, CheckCircle2, Filter, ShieldAlert, FileWarning, Layers } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { ScanState } from '@/types/scan';
import { cn } from '@/lib/utils';

export type ScanMode = 'admin' | 'files' | 'both';

interface ScanInputProps {
  onStartScan: (domain: string, mode: ScanMode) => void;
  onStopScan: () => void;
  onReset: () => void;
  isScanning: boolean;
  status: ScanState['status'];
  state: ScanState;
}

const modeConfig: Record<ScanMode, { icon: React.ReactNode; label: string; description: string; color: string }> = {
  admin: {
    icon: <ShieldAlert className="w-3.5 h-3.5" />,
    label: 'Admin',
    description: 'Discover admin panels, login pages, auth endpoints',
    color: 'border-primary/30 bg-primary/5',
  },
  files: {
    icon: <FileWarning className="w-3.5 h-3.5" />,
    label: 'Files',
    description: 'Find exposed configs, backups, credentials, logs',
    color: 'border-orange-500/30 bg-orange-500/5',
  },
  both: {
    icon: <Layers className="w-3.5 h-3.5" />,
    label: 'Both',
    description: 'Full reconnaissance — admin + files',
    color: 'border-violet-500/30 bg-violet-500/5',
  },
};

export function ScanInput({ onStartScan, onStopScan, onReset, isScanning, status, state }: ScanInputProps) {
  const [domain, setDomain] = useState('');
  const [scanMode, setScanMode] = useState<ScanMode>('both');

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (domain.trim() && !isScanning) {
      onStartScan(domain.trim(), scanMode);
    }
  };

  const showReset = status === 'complete' || status === 'error';

  const getElapsedTime = () => {
    if (!state.startTime) return '00:00';
    const end = state.endTime || new Date();
    const diff = Math.floor((end.getTime() - state.startTime.getTime()) / 1000);
    const mins = Math.floor(diff / 60);
    const secs = diff % 60;
    return `${mins.toString().padStart(2, '0')}:${secs.toString().padStart(2, '0')}`;
  };

  return (
    <div className="glass-card p-4 space-y-4">
      <form onSubmit={handleSubmit} className="space-y-3">
        <div>
          <label className="block text-[11px] font-medium text-muted-foreground mb-2 uppercase tracking-wider">
            Target Domain
          </label>
          <Input
            type="text"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            placeholder="example.com"
            disabled={isScanning}
            className="bg-background/50 border-border/50 focus:border-primary focus:ring-2 focus:ring-primary/20 h-11 md:h-10 font-mono text-sm rounded-lg transition-all"
          />
        </div>

        {/* Scan Mode Toggle */}
        <div>
          <label className="block text-[11px] font-medium text-muted-foreground mb-2 uppercase tracking-wider">
            Scan Mode
          </label>
          <div className="flex gap-1 p-1 bg-muted/20 rounded-xl">
            {(Object.keys(modeConfig) as ScanMode[]).map((mode) => {
              const config = modeConfig[mode];
              return (
                <button
                  key={mode}
                  type="button"
                  onClick={() => setScanMode(mode)}
                  disabled={isScanning}
                  className={cn(
                    "flex-1 flex items-center justify-center gap-2 h-10 md:h-9 text-xs font-medium rounded-lg transition-all duration-300",
                    scanMode === mode
                      ? "bg-primary text-primary-foreground shadow-[0_2px_10px_rgba(var(--primary),0.2)]"
                      : "text-muted-foreground hover:text-foreground hover:bg-accent/50"
                  )}
                >
                  {config.icon}
                  {config.label}
                </button>
              );
            })}
          </div>
          {/* Mode description */}
          <p className="text-[9px] text-muted-foreground/60 mt-1.5 pl-0.5">
            {modeConfig[scanMode].description}
          </p>
        </div>

        {/* Action Buttons */}
        <div className="flex gap-2 pt-2">
          {showReset ? (
            <Button
              type="button"
              onClick={onReset}
              variant="outline"
              className="flex-1 h-11 md:h-10 text-xs font-medium bg-background/50 backdrop-blur-sm"
            >
              <RotateCcw className="w-3.5 h-3.5 mr-1.5" />
              New Scan
            </Button>
          ) : isScanning ? (
            <Button
              type="button"
              onClick={onStopScan}
              variant="destructive"
              className="flex-1 h-11 md:h-10 text-xs font-medium shadow-[0_2px_15px_rgba(220,38,38,0.2)]"
            >
              <Square className="w-3.5 h-3.5 mr-1.5" />
              Stop
            </Button>
          ) : (
            <Button
              type="submit"
              disabled={!domain.trim()}
              className="flex-1 h-11 md:h-10 text-xs font-medium bg-primary hover:bg-primary/90 shadow-[0_2px_15px_rgba(var(--primary),0.3)] transition-all"
            >
              <Search className="w-3.5 h-3.5 mr-1.5" />
              Start Scan
            </Button>
          )}
        </div>
      </form>

      {/* Inline Stats */}
      <div className="grid grid-cols-2 gap-2 pt-4 mt-2 border-t border-border/30">
        <div className="flex items-center gap-2.5 p-2.5 rounded-xl bg-background/40 border border-border/40">
          <Clock className="w-4 h-4 text-muted-foreground/60" />
          <span className="text-xs font-mono text-foreground tracking-wider">{getElapsedTime()}</span>
        </div>
        <div className="flex items-center gap-2.5 p-2.5 rounded-xl bg-background/40 border border-border/40">
          <Target className="w-4 h-4 text-muted-foreground/60" />
          <span className="text-xs font-mono text-foreground tracking-wider">
            {state.scannedPaths}/{state.totalPaths || '—'}
          </span>
        </div>
        <div className="flex items-center gap-2.5 p-2.5 rounded-xl bg-background/40 border border-border/40">
          <CheckCircle2 className="w-4 h-4 text-success/70" />
          <span className="text-xs font-mono text-foreground tracking-wider">{state.foundPaths.length + state.sensitiveFiles.length}</span>
        </div>
        <div className="flex items-center gap-2.5 p-2.5 rounded-xl bg-background/40 border border-border/40">
          <Filter className="w-4 h-4 text-muted-foreground/60" />
          <span className="text-xs font-mono text-foreground tracking-wider">{state.filteredCount}</span>
        </div>
      </div>
    </div>
  );
}
