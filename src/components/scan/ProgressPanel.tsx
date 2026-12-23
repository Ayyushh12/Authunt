import { ScanState } from '@/types/scan';
import { cn } from '@/lib/utils';
import {
  WindowDevTools20Regular,
  PulseSquare20Regular,
  DocumentBulletList20Regular,
  GlobeSearch20Regular,
  ArrowRouting20Regular,
  DocumentLock20Regular,
  ShieldTask20Regular,
  Checkmark16Regular,
  SpinnerIos16Regular,
} from '@fluentui/react-icons';

interface ProgressPanelProps {
  state: ScanState;
}

const PHASE_ORDER = [
  'fingerprinting',
  'baseline',
  'generating',
  'scanning',
  'intel',
  'sensitive',
  'analyzing',
  'complete',
] as const;

const PHASE_LABELS: Record<ScanState['status'], string> = {
  idle: 'Standby',
  fingerprinting: 'Fingerprinting technology',
  baseline: 'Establishing baseline',
  generating: 'Generating wordlist',
  scanning: 'Scanning endpoints',
  intel: 'Crawling scripts and routes',
  sensitive: 'Discovering sensitive files',
  analyzing: 'Summarizing findings',
  complete: 'Complete',
  error: 'Error',
};

export function ProgressPanel({ state }: ProgressPanelProps) {
  const currentIndex = PHASE_ORDER.indexOf(state.status as (typeof PHASE_ORDER)[number]);

  const getPhaseStatus = (phase: string) => {
    const phaseIndex = PHASE_ORDER.indexOf(phase as (typeof PHASE_ORDER)[number]);
    if (state.status === 'error') return 'error';
    if (state.status === 'idle') return 'pending';
    if (state.status === 'complete' || currentIndex > phaseIndex) return 'complete';
    if (currentIndex === phaseIndex) return 'active';
    return 'pending';
  };

  const phases = [
    { id: 'fingerprinting', label: 'Phase 1 · Tech fingerprinting', icon: WindowDevTools20Regular },
    { id: 'baseline', label: 'Phase 2 · Baseline calibration', icon: PulseSquare20Regular },
    { id: 'generating', label: 'Phase 3 · Adaptive wordlist', icon: DocumentBulletList20Regular },
    { id: 'scanning', label: 'Phase 4 · Endpoint scan', icon: GlobeSearch20Regular },
    { id: 'intel', label: 'Phase 5 · Route & JS crawl', icon: ArrowRouting20Regular },
    { id: 'sensitive', label: 'Phase 6 · Sensitive files', icon: DocumentLock20Regular },
    { id: 'analyzing', label: 'Phase 7 · Security analysis', icon: ShieldTask20Regular },
  ];

  const progressPercent =
    state.status === 'idle'
      ? 0
      : state.status === 'complete'
        ? 100
        : Math.max(0, Math.round(((currentIndex + 1) / (PHASE_ORDER.length - 1)) * 100));

  return (
    <section className="win-card p-3.5 space-y-3 shrink-0">
      {/* Phase Stepper */}
      <div className="flex items-center" role="list" aria-label="Scan pipeline phases">
        {phases.map((phase, idx) => {
          const status = getPhaseStatus(phase.id);
          const Icon = phase.icon;
          const nextDone =
            idx < phases.length - 1 &&
            (getPhaseStatus(phases[idx + 1].id) === 'complete' || status === 'complete');

          return (
            <div
              key={phase.id}
              className={cn('flex items-center', idx < phases.length - 1 ? 'flex-1 min-w-0' : 'shrink-0')}
              role="listitem"
            >
              <div
                title={phase.label}
                aria-label={phase.label}
                className={cn(
                  'w-[30px] h-[30px] rounded-md flex items-center justify-center shrink-0 border transition-colors',
                  status === 'complete' && 'bg-success/12 border-success/25 text-success',
                  status === 'active' &&
                    'bg-[var(--accent-tint)] border-[var(--accent-tint-border)] text-[var(--accent-text)]',
                  status === 'pending' &&
                    'bg-[var(--surface-control)] border-[var(--border-card)] text-muted-foreground',
                  status === 'error' && 'bg-destructive/12 border-destructive/25 text-destructive'
                )}
              >
                {status === 'complete' ? (
                  <Checkmark16Regular className="w-4 h-4" />
                ) : status === 'active' ? (
                  <SpinnerIos16Regular className="w-4 h-4 animate-spin" />
                ) : (
                  <Icon className="w-4 h-4" />
                )}
              </div>

              {idx < phases.length - 1 && (
                <div
                  className={cn(
                    'flex-1 h-px mx-1 transition-colors',
                    nextDone ? 'bg-success/50' : 'bg-[var(--border-divider)]'
                  )}
                />
              )}
            </div>
          );
        })}
      </div>

      {/* Linear Progress */}
      <div className="space-y-1.5">
        <div className="h-1.5 bg-[var(--surface-control)] rounded-full overflow-hidden">
          <div
            className="h-full bg-[var(--accent-indicator)] rounded-full origin-left transition-transform duration-300 ease-fluent"
            style={{ transform: `scaleX(${Math.max(0, Math.min(1, progressPercent / 100))})` }}
          />
        </div>
        <div className="flex items-center justify-between gap-2 text-[12px]">
          <span className="text-muted-foreground truncate">{PHASE_LABELS[state.status]}</span>
          <span className="font-mono tabular-nums text-muted-foreground shrink-0">
            {progressPercent}%
          </span>
        </div>
      </div>
    </section>
  );
}
