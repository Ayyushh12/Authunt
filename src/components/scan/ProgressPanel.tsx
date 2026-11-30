import { ScanState } from '@/types/scan';
import { cn } from '@/lib/utils';
import { 
  Fingerprint,
  Database,
  Target,
  Search,
  Brain,
  FileWarning,
  Loader2,
  Check,
  Zap
} from 'lucide-react';

interface ProgressPanelProps {
  state: ScanState;
}

export function ProgressPanel({ state }: ProgressPanelProps) {
  const getPhaseStatus = (phase: string) => {
    const phaseOrder = ['fingerprinting', 'baseline', 'generating', 'scanning', 'intel', 'sensitive', 'analyzing', 'complete'];
    const currentIndex = phaseOrder.indexOf(state.status);
    const phaseIndex = phaseOrder.indexOf(phase);
    
    if (state.status === 'error') return 'error';
    if (state.status === 'idle') return 'pending';
    if (state.status === 'complete' || currentIndex > phaseIndex) return 'complete';
    if (currentIndex === phaseIndex) return 'active';
    return 'pending';
  };

  const phases = [
    { id: 'fingerprinting', label: 'Tech', icon: Fingerprint },
    { id: 'baseline', label: 'Base', icon: Database },
    { id: 'generating', label: 'Words', icon: Target },
    { id: 'scanning', label: 'Scan', icon: Search },
    { id: 'intel', label: 'Intel', icon: Zap },
    { id: 'sensitive', label: 'Files', icon: FileWarning },
    { id: 'analyzing', label: 'AI', icon: Brain },
  ];

  // Calculate progress percentage
  const phaseOrder = ['fingerprinting', 'baseline', 'generating', 'scanning', 'intel', 'sensitive', 'analyzing', 'complete'];
  const currentIndex = phaseOrder.indexOf(state.status);
  const progressPercent = state.status === 'idle' ? 0 : 
    state.status === 'complete' ? 100 : 
    Math.round(((currentIndex + 1) / (phaseOrder.length - 1)) * 100);

  return (
    <div className="glass-card p-3">
      {/* Compact Phase Indicator */}
      <div className="flex items-center gap-1">
        {phases.map((phase, idx) => {
          const status = getPhaseStatus(phase.id);
          const Icon = phase.icon;
          
          return (
            <div key={phase.id} className="flex items-center flex-1">
              <div className={cn(
                "w-7 h-7 rounded-md flex items-center justify-center transition-colors",
                status === 'complete' && "bg-success/20 text-success",
                status === 'active' && "bg-primary/20 text-primary",
                status === 'pending' && "bg-muted/50 text-muted-foreground",
                status === 'error' && "bg-destructive/20 text-destructive"
              )}>
                {status === 'complete' ? (
                  <Check className="w-3.5 h-3.5" />
                ) : status === 'active' ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Icon className="w-3.5 h-3.5" />
                )}
              </div>
              
              {idx < phases.length - 1 && (
                <div className={cn(
                  "flex-1 h-px mx-1",
                  getPhaseStatus(phases[idx + 1].id) === 'complete' || status === 'complete'
                    ? "bg-success/50" 
                    : "bg-border"
                )} />
              )}
            </div>
          );
        })}
      </div>
      
      {/* Progress Bar */}
      <div className="mt-3">
        <div className="h-1 bg-muted/30 rounded-full overflow-hidden">
          <div 
            className="h-full bg-primary transition-all duration-500 ease-out rounded-full"
            style={{ width: `${progressPercent}%` }}
          />
        </div>
        <div className="flex justify-between mt-1.5">
          <span className="text-[10px] text-muted-foreground uppercase tracking-wider">
            {state.status === 'idle' ? 'Ready' : state.status}
          </span>
          <span className="text-[10px] text-muted-foreground font-mono">
            {progressPercent}%
          </span>
        </div>
      </div>
    </div>
  );
}
