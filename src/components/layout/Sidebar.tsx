import { Radar, Route, Database, Activity, SlidersHorizontal, Crosshair, Cpu } from 'lucide-react';
import { cn } from '@/lib/utils';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import logoImg from '@/assets/logo.png';

interface SidebarProps {
  activeTab: string;
  onTabChange: (tab: string) => void;
}

const navItems = [
  { id: 'scan', label: 'Scanner', icon: Radar },
  { id: 'bypass', label: '403 Bypasser', icon: Route },
  { id: 'intruder', label: 'Login Intruder', icon: Crosshair },
  { id: 'advanced', label: 'Advanced Engine', icon: Cpu },
  { id: 'wordlist', label: 'Wordlists', icon: Database },
  { id: 'reports', label: 'Reports', icon: Activity },
  { id: 'settings', label: 'Settings', icon: SlidersHorizontal },
];

export function Sidebar({ activeTab, onTabChange }: SidebarProps) {
  return (
    <TooltipProvider delayDuration={0}>
      <aside className="relative w-full md:w-[68px] md:h-screen bg-glass-bg/80 backdrop-blur-xl border-t md:border-t-0 md:border-r border-glass-border flex md:flex-col shrink-0 transition-all duration-300 z-50 pb-safe">
        {/* Logo (Hidden on mobile) */}
        <div className="hidden md:flex h-16 items-center justify-center border-b border-glass-border/50 shrink-0">
          <img
            src={logoImg}
            alt="AuthHunt"
            className="w-8 h-8 object-contain drop-shadow-md"
          />
        </div>

        {/* Navigation */}
        <nav className="flex-1 md:py-4 px-2 overflow-x-auto overflow-y-hidden custom-scrollbar md:overflow-x-hidden md:overflow-y-auto">
          <ul className="flex flex-row md:flex-col items-center justify-around md:justify-start space-x-1 md:space-x-0 md:space-y-2 h-16 md:h-auto min-w-max md:min-w-0 px-2 md:px-0">
            {navItems.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;

              return (
                <li key={item.id} className="shrink-0">
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <button
                        onClick={() => onTabChange(item.id)}
                        className={cn(
                          "w-12 h-12 md:w-12 md:h-12 flex items-center justify-center rounded-xl transition-all duration-300 group relative",
                          isActive
                            ? "bg-primary/20 text-primary shadow-[0_0_15px_rgba(var(--primary),0.1)] border border-primary/20"
                            : "text-muted-foreground hover:text-foreground hover:bg-accent/40 border border-transparent"
                        )}
                      >
                        <Icon className={cn(
                          "w-5 h-5 transition-transform duration-300",
                          isActive ? "scale-110" : "group-hover:scale-110"
                        )} />
                        {isActive && (
                          <span className="absolute -bottom-1 md:left-0 md:top-1/2 md:-translate-y-1/2 md:-left-1 w-1 h-1 md:w-1 md:h-6 rounded-full bg-primary shadow-[0_0_8px_var(--primary)] hidden md:block" />
                        )}
                      </button>
                    </TooltipTrigger>
                    <TooltipContent side="right" sideOffset={12} className="text-xs hidden md:block backdrop-blur-md bg-card/90 border-glass-border">
                      {item.label}
                    </TooltipContent>
                  </Tooltip>
                </li>
              );
            })}
          </ul>
        </nav>

        {/* Version */}
        <div className="hidden md:block pb-4 px-2 text-center shrink-0">
          <span className="text-[9px] text-muted-foreground/40 font-mono tracking-widest uppercase">v4.1</span>
        </div>
      </aside>
    </TooltipProvider>
  );
}
