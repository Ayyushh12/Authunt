import {
  Radar20Regular,
  Radar20Filled,
  LockOpen20Regular,
  LockOpen20Filled,
  DeveloperBoard20Regular,
  DeveloperBoard20Filled,
  Database20Regular,
  Database20Filled,
  DataHistogram20Regular,
  DataHistogram20Filled,
  Settings20Regular,
  Settings20Filled,
  PanelLeft20Regular,
  PanelLeft20Filled,
  KeyMultiple20Regular,
  KeyMultiple20Filled,
} from '@fluentui/react-icons';
import { cn } from '@/lib/utils';
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import logoImg from '@/assets/logo.png';

interface SidebarProps {
  activeTab: string;
  onTabChange: (tab: string) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
}

interface NavItem {
  id: string;
  label: string;
  group: 'discovery' | 'workspace' | 'system';
  renderIcon: (active: boolean) => React.ReactNode;
}

const navItems: NavItem[] = [
  {
    id: 'scan',
    label: 'Scanner',
    group: 'discovery',
    renderIcon: (active) =>
      active ? <Radar20Filled className="w-5 h-5" /> : <Radar20Regular className="w-5 h-5" />,
  },
  {
    id: 'bypass',
    label: '403 Bypasser',
    group: 'discovery',
    renderIcon: (active) =>
      active ? <LockOpen20Filled className="w-5 h-5" /> : <LockOpen20Regular className="w-5 h-5" />,
  },
  {
    id: 'intruder',
    label: 'Login Intruder',
    group: 'discovery',
    renderIcon: (active) =>
      active ? (
        <KeyMultiple20Filled className="w-5 h-5" />
      ) : (
        <KeyMultiple20Regular className="w-5 h-5" />
      ),
  },
  {
    id: 'advanced',
    label: 'Advanced Engine',
    group: 'discovery',
    renderIcon: (active) =>
      active ? (
        <DeveloperBoard20Filled className="w-5 h-5" />
      ) : (
        <DeveloperBoard20Regular className="w-5 h-5" />
      ),
  },
  {
    id: 'wordlist',
    label: 'Wordlists',
    group: 'workspace',
    renderIcon: (active) =>
      active ? <Database20Filled className="w-5 h-5" /> : <Database20Regular className="w-5 h-5" />,
  },
  {
    id: 'reports',
    label: 'Reports',
    group: 'workspace',
    renderIcon: (active) =>
      active ? (
        <DataHistogram20Filled className="w-5 h-5" />
      ) : (
        <DataHistogram20Regular className="w-5 h-5" />
      ),
  },
  {
    id: 'settings',
    label: 'Settings',
    group: 'system',
    renderIcon: (active) =>
      active ? <Settings20Filled className="w-5 h-5" /> : <Settings20Regular className="w-5 h-5" />,
  },
];

export function Sidebar({
  activeTab,
  onTabChange,
  collapsed,
  onToggleCollapse,
}: SidebarProps) {
  const discoveryItems = navItems.filter((item) => item.group === 'discovery');
  const workspaceItems = navItems.filter((item) => item.group === 'workspace');
  const systemItems = navItems.filter((item) => item.group === 'system');

  const renderDesktopNavButton = (item: NavItem) => {
    const isActive = activeTab === item.id;

    const button = (
      <button
        type="button"
        onClick={() => onTabChange(item.id)}
        aria-current={isActive ? 'page' : undefined}
        aria-label={item.label}
        className={cn(
          'win-press relative w-full min-h-[36px] py-1.5 rounded-md flex items-center text-[13.5px] transition-colors',
          collapsed ? 'justify-center px-0' : 'gap-3 px-3',
          isActive
            ? 'bg-[var(--surface-subtle-active)] text-foreground font-semibold'
            : 'text-muted-foreground hover:text-foreground hover:bg-[var(--surface-subtle-hover)] font-normal'
        )}
      >
        {isActive && (
          <span
            aria-hidden="true"
            className="absolute left-0 top-1/2 -translate-y-1/2 w-[3px] h-4 rounded-r-sm bg-[var(--accent-indicator)]"
          />
        )}
        <span
          className={cn(
            'shrink-0 flex items-center justify-center w-5 h-5',
            isActive ? 'text-[var(--accent-text)]' : 'text-current'
          )}
        >
          {item.renderIcon(isActive)}
        </span>
        {!collapsed && <span className="truncate">{item.label}</span>}
      </button>
    );

    if (collapsed) {
      return (
        <Tooltip key={item.id}>
          <TooltipTrigger asChild>{button}</TooltipTrigger>
          <TooltipContent side="right" sideOffset={10} className="win-flyout text-xs font-medium">
            {item.label}
          </TooltipContent>
        </Tooltip>
      );
    }

    return <div key={item.id}>{button}</div>;
  };

  return (
    <>
      {/* Desktop NavigationView Rail */}
      <aside
        aria-label="Primary navigation"
        className={cn(
          'hidden md:flex md:flex-col shrink-0 h-full select-none border-r border-[var(--border-divider)] chrome-acrylic z-30 transition-[width] duration-150 ease-fluent',
          collapsed ? 'w-[60px]' : 'w-[228px]'
        )}
      >
        {/* App Identity & Pane Toggle */}
        <div
          className={cn(
            'min-h-[48px] flex items-center shrink-0 px-2.5 border-b border-[var(--border-divider)]',
            collapsed ? 'justify-center' : 'justify-between'
          )}
        >
          {!collapsed && (
            <div className="flex items-center gap-2.5 pl-1 min-w-0">
              <img
                src={logoImg}
                alt="AuthHunt"
                className="w-5 h-5 object-contain shrink-0"
              />
              <span className="text-[14px] font-semibold text-foreground tracking-[-0.01em] truncate">
                AuthHunt
              </span>
              <span className="text-[11.5px] font-mono text-muted-foreground tabular-nums">
                4.1
              </span>
            </div>
          )}

          <Tooltip>
            <TooltipTrigger asChild>
              <button
                type="button"
                onClick={onToggleCollapse}
                aria-label={collapsed ? 'Expand navigation pane' : 'Collapse navigation pane'}
                className="win-press w-8 h-8 rounded-md flex items-center justify-center text-muted-foreground hover:text-foreground hover:bg-[var(--surface-subtle-hover)] shrink-0"
              >
                {collapsed ? (
                  <PanelLeft20Regular className="w-4 h-4" />
                ) : (
                  <PanelLeft20Filled className="w-4 h-4" />
                )}
              </button>
            </TooltipTrigger>
            <TooltipContent side="right" sideOffset={8} className="win-flyout text-xs">
              {collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            </TooltipContent>
          </Tooltip>
        </div>

        {/* Navigation Groups */}
        <nav className="flex-1 overflow-y-auto custom-scrollbar px-2 py-3 space-y-5">
          <div className="space-y-0.5">
            {!collapsed && (
              <div className="px-3 pb-1.5 text-[11.5px] font-medium text-muted-foreground">
                Discovery
              </div>
            )}
            {discoveryItems.map(renderDesktopNavButton)}
          </div>

          <div className="space-y-0.5">
            {!collapsed && (
              <div className="px-3 pb-1.5 text-[11.5px] font-medium text-muted-foreground">
                Workspace
              </div>
            )}
            {workspaceItems.map(renderDesktopNavButton)}
          </div>
        </nav>

        {/* Bottom-Pinned Settings */}
        <div className="shrink-0 p-2 border-t border-[var(--border-divider)]">
          {systemItems.map(renderDesktopNavButton)}
        </div>
      </aside>

      {/* Mobile Bottom Navigation Bar */}
      <nav
        aria-label="Mobile navigation"
        className="md:hidden shrink-0 chrome-acrylic border-t border-[var(--border-divider)] z-40 pb-safe"
      >
        <ul className="flex items-center justify-around min-h-[56px] px-1 overflow-x-auto custom-scrollbar">
          {navItems.map((item) => {
            const isActive = activeTab === item.id;
            return (
              <li key={item.id} className="shrink-0">
                <button
                  type="button"
                  onClick={() => onTabChange(item.id)}
                  aria-current={isActive ? 'page' : undefined}
                  aria-label={item.label}
                  className={cn(
                    'win-press relative flex flex-col items-center justify-center gap-0.5 min-w-[54px] min-h-[44px] px-2 py-1 rounded-md text-[11.5px] transition-colors',
                    isActive
                      ? 'text-[var(--accent-text)] font-medium bg-[var(--surface-subtle-active)]'
                      : 'text-muted-foreground hover:text-foreground'
                  )}
                >
                  {item.renderIcon(isActive)}
                  <span className="truncate max-w-[64px]">
                    {item.id === 'advanced'
                      ? 'Engine'
                      : item.id === 'bypass'
                        ? 'Bypass'
                        : item.id === 'intruder'
                          ? 'Intruder'
                          : item.label}
                  </span>
                </button>
              </li>
            );
          })}
        </ul>
      </nav>
    </>
  );
}
