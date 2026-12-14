import { useState, useEffect } from 'react';
import {
  Search16Regular,
  Stop16Filled,
  ArrowCounterclockwise16Regular,
  Clock16Regular,
  Target16Regular,
  CheckmarkCircle16Regular,
  Filter16Regular,
  ShieldKeyhole16Regular,
  ShieldKeyhole16Filled,
  DocumentSearch16Regular,
  DocumentSearch16Filled,
  LayerDiagonal16Regular,
  LayerDiagonal16Filled,
} from '@fluentui/react-icons';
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

const modeConfig: Record<
  ScanMode,
  {
    renderIcon: (active: boolean) => React.ReactNode;
    label: string;
    description: string;
  }
> = {
  admin: {
    renderIcon: (active) =>
      active ? (
        <ShieldKeyhole16Filled className="w-4 h-4" />
      ) : (
        <ShieldKeyhole16Regular className="w-4 h-4" />
      ),
    label: 'Admin',
    description: 'Discover admin panels, login pages, and auth endpoints',
  },
  files: {
    renderIcon: (active) =>
      active ? (
        <DocumentSearch16Filled className="w-4 h-4" />
      ) : (
        <DocumentSearch16Regular className="w-4 h-4" />
      ),
    label: 'Files',
    description: 'Find exposed configs, backups, credentials, and logs',
  },
  both: {
    renderIcon: (active) =>
      active ? (
        <LayerDiagonal16Filled className="w-4 h-4" />
      ) : (
        <LayerDiagonal16Regular className="w-4 h-4" />
      ),
    label: 'Both',
    description: 'Full reconnaissance across admin panels and exposed files',
  },
};

export function ScanInput({
  onStartScan,
  onStopScan,
  onReset,
  isScanning,
  status,
  state,
}: ScanInputProps) {
  const [domain, setDomain] = useState('');
  const [scanMode, setScanMode] = useState<ScanMode>('both');
  const [nowTick, setNowTick] = useState(() => Date.now());

  useEffect(() => {
    if (!isScanning || !state.startTime) return;
    const id = setInterval(() => setNowTick(Date.now()), 1000);
    return () => clearInterval(id);
  }, [isScanning, state.startTime]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (domain.trim() && !isScanning) {
      onStartScan(domain.trim(), scanMode);
    }
  };

  const showReset = status === 'complete' || status === 'error';

  const getElapsedTime = () => {
    if (!state.startTime) return '00:00';
    const endMs = state.endTime ? state.endTime.getTime() : nowTick;
    const diff = Math.max(0, Math.floor((endMs - state.startTime.getTime()) / 1000));
    const mins = Math.floor(diff / 60);
    const secs = diff % 60;
    return `${mins.toString().padStart(2, '0')}:${secs.toString().padStart(2, '0')}`;
  };

  return (
    <section className="win-card p-4 space-y-4 shrink-0">
      <form onSubmit={handleSubmit} className="space-y-3.5">
        <div>
          <label
            htmlFor="scanner-target-domain"
            className="block text-[12px] font-medium text-muted-foreground mb-1.5"
          >
            Target domain
          </label>
          <Input
            id="scanner-target-domain"
            type="text"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            placeholder="example.com"
            disabled={isScanning}
            className="min-h-[36px] font-mono text-[13px] bg-[var(--surface-control)] border-[var(--border-control)] focus-visible:border-[var(--accent-indicator)] rounded-md"
          />
        </div>

        {/* Native Segmented Mode Selector */}
        <div>
          <span className="block text-[12px] font-medium text-muted-foreground mb-1.5">
            Scan mode
          </span>
          <div className="grid grid-cols-3 gap-1 p-1 win-subsurface">
            {(Object.keys(modeConfig) as ScanMode[]).map((mode) => {
              const config = modeConfig[mode];
              const active = scanMode === mode;
              return (
                <button
                  key={mode}
                  type="button"
                  onClick={() => setScanMode(mode)}
                  disabled={isScanning}
                  aria-pressed={active}
                  className={cn(
                    'win-press flex items-center justify-center gap-1.5 min-h-[32px] px-2 text-[12px] font-medium rounded-md transition-colors disabled:opacity-50',
                    active
                      ? 'bg-[var(--surface-card)] text-foreground shadow-sm border border-[var(--border-card)]'
                      : 'text-muted-foreground hover:text-foreground border border-transparent'
                  )}
                >
                  <span className={active ? 'text-[var(--accent-text)]' : ''}>
                    {config.renderIcon(active)}
                  </span>
                  <span className="truncate">{config.label}</span>
                </button>
              );
            })}
          </div>
          <p className="text-[11.5px] text-muted-foreground mt-1.5 leading-snug">
            {modeConfig[scanMode].description}
          </p>
        </div>

        {/* Primary Action */}
        <div className="pt-0.5">
          {showReset ? (
            <Button
              type="button"
              onClick={onReset}
              variant="outline"
              className="win-press w-full min-h-[36px] text-[13px] font-medium win-control rounded-md"
            >
              <ArrowCounterclockwise16Regular className="w-4 h-4 mr-1.5" />
              New scan
            </Button>
          ) : isScanning ? (
            <Button
              type="button"
              onClick={onStopScan}
              variant="destructive"
              className="win-press w-full min-h-[36px] text-[13px] font-medium rounded-md"
            >
              <Stop16Filled className="w-4 h-4 mr-1.5" />
              Stop scan
            </Button>
          ) : (
            <Button
              type="submit"
              disabled={!domain.trim()}
              className="win-press w-full min-h-[36px] text-[13px] font-medium rounded-md"
            >
              <Search16Regular className="w-4 h-4 mr-1.5" />
              Start scan
            </Button>
          )}
        </div>
      </form>

      {/* Telemetry Summary Grid */}
      <div className="grid grid-cols-2 gap-2 pt-3 border-t border-[var(--border-divider)]">
        <div className="flex items-center gap-2.5 px-2.5 py-2 win-subsurface">
          <Clock16Regular className="w-4 h-4 text-muted-foreground shrink-0" />
          <div className="min-w-0">
            <div className="text-[12.5px] font-mono tabular-nums font-medium text-foreground">
              {getElapsedTime()}
            </div>
            <div className="text-[11.5px] text-muted-foreground">Elapsed</div>
          </div>
        </div>
        <div className="flex items-center gap-2.5 px-2.5 py-2 win-subsurface">
          <Target16Regular className="w-4 h-4 text-muted-foreground shrink-0" />
          <div className="min-w-0">
            <div className="text-[12.5px] font-mono tabular-nums font-medium text-foreground truncate">
              {state.scannedPaths}/{state.totalPaths || '—'}
            </div>
            <div className="text-[11.5px] text-muted-foreground">Paths</div>
          </div>
        </div>
        <div className="flex items-center gap-2.5 px-2.5 py-2 win-subsurface">
          <CheckmarkCircle16Regular className="w-4 h-4 text-success shrink-0" />
          <div className="min-w-0">
            <div className="text-[12.5px] font-mono tabular-nums font-medium text-foreground">
              {state.foundPaths.length + state.sensitiveFiles.length}
            </div>
            <div className="text-[11.5px] text-muted-foreground">Found</div>
          </div>
        </div>
        <div className="flex items-center gap-2.5 px-2.5 py-2 win-subsurface">
          <Filter16Regular className="w-4 h-4 text-muted-foreground shrink-0" />
          <div className="min-w-0">
            <div className="text-[12.5px] font-mono tabular-nums font-medium text-foreground">
              {state.filteredCount}
            </div>
            <div className="text-[11.5px] text-muted-foreground">Filtered</div>
          </div>
        </div>
      </div>
    </section>
  );
}
