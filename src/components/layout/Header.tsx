import { ScanState } from '@/types/scan';
import { cn } from '@/lib/utils';
import { useTheme } from 'next-themes';
import {
  CheckmarkCircle16Filled,
  ErrorCircle16Filled,
  ServerPlay20Regular,
  SpinnerIos16Regular,
  WeatherMoon20Regular,
  WeatherSunny20Regular,
} from '@fluentui/react-icons';
import logoImg from '@/assets/logo.png';

interface HeaderProps {
  activeTab: string;
  scanStatus: ScanState['status'];
  progress: number;
  domain?: string;
}

const TAB_TITLES: Record<string, string> = {
  scan: 'Scanner',
  bypass: '403 Bypasser',
  intruder: 'Login Intruder',
  advanced: 'Advanced Engine',
  wordlist: 'Wordlists',
  reports: 'Reports',
  settings: 'Settings',
};

const statusConfig: Record<
  ScanState['status'],
  { label: string; active?: boolean; tone: 'neutral' | 'active' | 'success' | 'error'; phase?: string }
> = {
  idle: { label: 'Standby', tone: 'neutral' },
  fingerprinting: { label: 'Fingerprinting', active: true, tone: 'active', phase: '1/7' },
  baseline: { label: 'Establishing baseline', active: true, tone: 'active', phase: '2/7' },
  generating: { label: 'Generating paths', active: true, tone: 'active', phase: '3/7' },
  scanning: { label: 'Active scan', active: true, tone: 'active', phase: '4/7' },
  intel: { label: 'Script & route crawl', active: true, tone: 'active', phase: '5/7' },
  sensitive: { label: 'File discovery', active: true, tone: 'active', phase: '6/7' },
  analyzing: { label: 'Risk assessment', active: true, tone: 'active', phase: '7/7' },
  complete: { label: 'Scan complete', tone: 'success', phase: 'Done' },
  error: { label: 'Scan error', tone: 'error', phase: 'Error' },
};

export function Header({ activeTab, scanStatus, progress, domain }: HeaderProps) {
  const { resolvedTheme, setTheme } = useTheme();
  const status = statusConfig[scanStatus];
  const isDark = resolvedTheme !== 'light';
  const pageTitle = TAB_TITLES[activeTab] || 'AuthHunt';

  return (
    <header className="relative min-h-[48px] chrome-acrylic border-b border-[var(--border-divider)] flex items-center justify-between gap-3 px-4 shrink-0 select-none z-20">
      <div className="flex items-center gap-3 min-w-0">
        {/* Mobile Brand Mark */}
        <div className="flex md:hidden items-center gap-2 shrink-0">
          <img src={logoImg} alt="AuthHunt" className="w-5 h-5 object-contain" />
        </div>

        {/* Active View Title */}
        <h1 className="text-[15px] font-semibold text-foreground tracking-[-0.01em] truncate">
          {pageTitle}
        </h1>

        <div className="w-px h-4 bg-[var(--border-divider)] shrink-0" />

        {/* Live Telemetry */}
        <div className="flex items-center gap-2 min-w-0">
          {status.active ? (
            <SpinnerIos16Regular
              className="w-4 h-4 text-[var(--accent-text)] animate-spin shrink-0"
              aria-hidden="true"
            />
          ) : status.tone === 'success' ? (
            <CheckmarkCircle16Filled
              className="w-4 h-4 text-success shrink-0"
              aria-hidden="true"
            />
          ) : status.tone === 'error' ? (
            <ErrorCircle16Filled
              className="w-4 h-4 text-destructive shrink-0"
              aria-hidden="true"
            />
          ) : (
            <ServerPlay20Regular
              className="w-4 h-4 text-muted-foreground shrink-0"
              aria-hidden="true"
            />
          )}

          <span
            className={cn(
              'text-[12.5px] font-medium truncate',
              status.tone === 'active'
                ? 'text-foreground'
                : status.tone === 'success'
                  ? 'text-success'
                  : status.tone === 'error'
                    ? 'text-destructive'
                    : 'text-muted-foreground'
            )}
          >
            {status.label}
          </span>

          {status.phase && (
            <span className="text-[11.5px] font-mono tabular-nums text-muted-foreground bg-[var(--surface-control)] border border-[var(--border-card)] px-1.5 py-0.5 rounded shrink-0">
              {status.phase}
            </span>
          )}
        </div>

        {domain && (
          <>
            <div className="hidden sm:block w-px h-4 bg-[var(--border-divider)] shrink-0" />
            <span className="hidden sm:inline-block text-[12.5px] text-muted-foreground font-mono truncate max-w-[260px]">
              {domain}
            </span>
          </>
        )}
      </div>

      {/* Workbench Utilities */}
      <div className="flex items-center gap-2 shrink-0">
        {status.active && progress > 0 && (
          <span className="hidden sm:inline-block text-[12px] font-mono tabular-nums text-muted-foreground">
            {progress}%
          </span>
        )}
        <button
          type="button"
          onClick={() => setTheme(isDark ? 'light' : 'dark')}
          aria-label={isDark ? 'Switch to light theme' : 'Switch to dark theme'}
          title={isDark ? 'Switch to light theme' : 'Switch to dark theme'}
          className="win-press w-8 h-8 rounded-md flex items-center justify-center text-muted-foreground hover:text-foreground hover:bg-[var(--surface-subtle-hover)]"
        >
          {isDark ? (
            <WeatherSunny20Regular className="w-4 h-4" />
          ) : (
            <WeatherMoon20Regular className="w-4 h-4" />
          )}
        </button>
      </div>

      {/* Hairline Progress Bar */}
      {status.active && (
        <div
          aria-hidden="true"
          className="absolute inset-x-0 bottom-0 h-[2px] bg-transparent overflow-hidden pointer-events-none"
        >
          <div
            className="h-full bg-[var(--accent-indicator)] origin-left transition-transform duration-300 ease-fluent"
            style={{ transform: `scaleX(${Math.max(0.04, Math.min(1, progress / 100))})` }}
          />
        </div>
      )}
    </header>
  );
}
