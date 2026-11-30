import { ScanState } from '@/types/scan';
import { cn } from '@/lib/utils';
import logoImg from '@/assets/logo.png';

interface HeaderProps {
  scanStatus: ScanState['status'];
  domain?: string;
}

const statusConfig: Record<ScanState['status'], { label: string; color: string; glow?: boolean; phase?: string }> = {
  idle: { label: 'Ready', color: 'bg-muted-foreground', phase: 'standby' },
  fingerprinting: { label: 'Fingerprinting', color: 'bg-primary', glow: true, phase: '1/7' },
  baseline: { label: 'Establishing Baseline', color: 'bg-primary', glow: true, phase: '2/7' },
  generating: { label: 'Generating Paths', color: 'bg-primary', glow: true, phase: '3/7' },
  scanning: { label: 'Active Scan', color: 'bg-primary', glow: true, phase: '4/7' },
  intel: { label: 'Deep Intelligence', color: 'bg-indigo-500', glow: true, phase: '5/7' },
  sensitive: { label: 'File Discovery', color: 'bg-orange-500', glow: true, phase: '6/7' },
  analyzing: { label: 'AI Analysis', color: 'bg-violet-500', glow: true, phase: '7/7' },
  complete: { label: 'Scan Complete', color: 'bg-success', phase: 'done' },
  error: { label: 'Error', color: 'bg-destructive', phase: 'err' },
};

export function Header({ scanStatus, domain }: HeaderProps) {
  const status = statusConfig[scanStatus];
  const isActive = status.glow;

  return (
    <header className="h-10 bg-card/80 border-b border-border/30 flex items-center justify-between px-4 shrink-0">
      <div className="flex items-center gap-3">
        <div className="flex items-center gap-2">
          <img
            src={logoImg}
            alt="AuthHunt"
            className="w-5 h-5 object-contain"
          />
          <span className="font-semibold text-foreground text-sm tracking-tight">AuthHunt</span>
          <span className="text-[8px] font-mono text-primary/60 bg-primary/8 px-1.5 py-0.5 rounded border border-primary/10">v4.1</span>
        </div>

        <div className="w-px h-3.5 bg-border/30" />

        {/* Status Indicator */}
        <div className="flex items-center gap-2">
          <div className="relative">
            <div className={cn(
              "w-2 h-2 rounded-full transition-all duration-500",
              status.color,
            )} />
            {isActive && (
              <div className={cn(
                "absolute inset-0 w-2 h-2 rounded-full animate-scan-pulse",
                status.color,
                "opacity-50"
              )} />
            )}
          </div>
          <span className="text-xs text-muted-foreground font-medium">{status.label}</span>
          {status.phase && status.phase !== 'standby' && (
            <span className="text-[9px] font-mono text-muted-foreground/50 bg-muted/20 px-1 py-0.5 rounded">
              {status.phase}
            </span>
          )}
        </div>

        {domain && (
          <>
            <div className="w-px h-3.5 bg-border/20" />
            <span className="text-xs text-muted-foreground/80 font-mono">{domain}</span>
          </>
        )}
      </div>

      <div className="flex items-center gap-3">
        <span className="text-[9px] text-muted-foreground/30 hidden sm:block tracking-widest uppercase font-medium">
          Precision Access Intelligence
        </span>
      </div>
    </header>
  );
}
