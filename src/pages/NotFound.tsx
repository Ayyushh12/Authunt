import { useLocation, Link } from 'react-router-dom';
import { useEffect } from 'react';
import { Button } from '@/components/ui/button';
import { ErrorCircle16Regular } from '@fluentui/react-icons';

const NotFound = () => {
  const location = useLocation();

  useEffect(() => {
    console.error('404 Error: User attempted to access non-existent route:', location.pathname);
  }, [location.pathname]);

  return (
    <div className="flex min-h-screen items-center justify-center mica-shell p-6">
      <div className="win-card max-w-sm w-full p-6 text-center space-y-4">
        <div className="w-10 h-10 rounded-lg bg-[var(--surface-control)] border border-[var(--border-card)] flex items-center justify-center mx-auto text-muted-foreground">
          <ErrorCircle16Regular className="w-5 h-5" />
        </div>
        <div className="space-y-1">
          <h1 className="text-[20px] font-semibold text-foreground tabular-nums">404</h1>
          <p className="text-[13px] text-muted-foreground">
            The requested route could not be found.
          </p>
        </div>
        <Button asChild size="sm" className="win-press">
          <Link to="/">Return to workbench</Link>
        </Button>
      </div>
    </div>
  );
};

export default NotFound;
