import { useState, useCallback } from 'react';
import {
  ArrowUpload20Regular,
  DocumentText16Regular,
  Dismiss16Regular,
  Add16Regular,
  ErrorCircle16Regular,
} from '@fluentui/react-icons';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { toast } from 'sonner';
import { cn } from '@/lib/utils';

interface WordlistUploadProps {
  onWordlistChange: (paths: string[]) => void;
  customPaths: string[];
}

function parseWordlist(content: string): string[] {
  const paths: string[] = [];

  const tokens = content
    .split(/[\n\r,\s]+/)
    .map((token) => token.trim())
    .filter((token) => token.length > 0)
    .filter((token) => !token.startsWith('#'));

  for (const token of tokens) {
    let path = token.replace(/\/+$/, '').replace(/^\/+/, '');
    if (!path || path.includes('://')) continue;
    path = `/${path}`;
    paths.push(path);
  }

  return paths;
}

function deduplicatePaths(paths: string[]): string[] {
  const seen = new Set<string>();
  const result: string[] = [];

  for (const path of paths) {
    const normalized = path.toLowerCase();
    if (!seen.has(normalized)) {
      seen.add(normalized);
      result.push(path);
    }
  }

  return result;
}

export function WordlistUpload({ onWordlistChange, customPaths }: WordlistUploadProps) {
  const [isDragging, setIsDragging] = useState(false);
  const [manualPath, setManualPath] = useState('');
  const [parseError, setParseError] = useState<string | null>(null);

  const processFile = useCallback(
    (file: File) => {
      if (!file.name.endsWith('.txt')) {
        toast.error('Please upload a .txt file');
        setParseError('Invalid file type. Only .txt files are supported.');
        return;
      }

      setParseError(null);

      const reader = new FileReader();
      reader.onload = (e) => {
        const content = e.target?.result as string;

        try {
          const parsed = parseWordlist(content);

          if (parsed.length === 0) {
            setParseError('No valid paths found in file');
            toast.error('No valid paths found in file');
            return;
          }

          const merged = deduplicatePaths([...customPaths, ...parsed]);
          const newCount = merged.length - customPaths.length;

          onWordlistChange(merged);
          toast.success(
            `Added ${newCount} paths from ${file.name} (${parsed.length} parsed, ${parsed.length - newCount} duplicates removed)`
          );
        } catch {
          setParseError('Failed to parse wordlist file');
          toast.error('Failed to parse wordlist file');
        }
      };

      reader.onerror = () => {
        setParseError('Failed to read file');
        toast.error('Failed to read file');
      };

      reader.readAsText(file);
    },
    [customPaths, onWordlistChange]
  );

  const handleDrop = useCallback(
    (e: React.DragEvent) => {
      e.preventDefault();
      setIsDragging(false);

      const file = e.dataTransfer.files[0];
      if (file) processFile(file);
    },
    [processFile]
  );

  const handleFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) processFile(file);
    e.target.value = '';
  };

  const addManualPath = () => {
    if (!manualPath.trim()) return;

    const parsed = parseWordlist(manualPath);
    if (parsed.length === 0) {
      toast.error('Invalid path format');
      return;
    }

    const merged = deduplicatePaths([...customPaths, ...parsed]);
    const newCount = merged.length - customPaths.length;

    if (newCount === 0) {
      toast.error('Path already exists');
      return;
    }

    onWordlistChange(merged);
    setManualPath('');
    toast.success(`Added ${newCount} path(s)`);
  };

  const removePath = (path: string) => {
    onWordlistChange(customPaths.filter((p) => p !== path));
  };

  const clearAll = () => {
    onWordlistChange([]);
    setParseError(null);
    toast.success('All custom paths cleared');
  };

  return (
    <section className="win-card p-5 space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="text-[14px] font-semibold text-foreground flex items-center gap-2">
          <DocumentText16Regular className="w-4 h-4 text-[var(--accent-text)]" />
          Custom wordlist
        </h2>
        {customPaths.length > 0 && (
          <Button
            type="button"
            size="sm"
            variant="ghost"
            onClick={clearAll}
            className="h-7 text-[12px] text-muted-foreground hover:text-foreground"
          >
            Clear all
          </Button>
        )}
      </div>

      {parseError && (
        <div className="flex items-center gap-2 p-2.5 rounded-md bg-destructive/10 border border-destructive/25 text-[12px] text-destructive">
          <ErrorCircle16Regular className="w-4 h-4 shrink-0" />
          <span>{parseError}</span>
        </div>
      )}

      {/* Drop Zone */}
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setIsDragging(true);
        }}
        onDragLeave={() => setIsDragging(false)}
        onDrop={handleDrop}
        className={cn(
          'border border-dashed rounded-lg p-7 text-center transition-colors',
          isDragging
            ? 'border-[var(--accent-indicator)] bg-[var(--accent-tint)]'
            : 'border-[var(--border-card-strong)] bg-[var(--surface-control)] hover:border-[var(--accent-tint-border)]'
        )}
      >
        <input
          type="file"
          accept=".txt"
          onChange={handleFileSelect}
          className="hidden"
          id="wordlist-upload"
        />
        <label htmlFor="wordlist-upload" className="cursor-pointer flex flex-col items-center gap-2">
          <div className="w-10 h-10 rounded-lg bg-[var(--surface-card)] border border-[var(--border-card)] flex items-center justify-center text-[var(--accent-text)]">
            <ArrowUpload20Regular className="w-5 h-5" />
          </div>
          <p className="text-[13px] font-medium text-foreground">
            Drop a .txt file or <span className="text-[var(--accent-text)] hover:underline">browse files</span>
          </p>
          <p className="text-[12px] text-muted-foreground">
            Supports newline, comma, or space-separated paths
          </p>
        </label>
      </div>

      {/* Manual Entry */}
      <div className="flex gap-2">
        <div className="relative flex-1">
          <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
            <span className="text-muted-foreground text-[12px] font-mono">/</span>
          </div>
          <Input
            value={manualPath}
            onChange={(e) => setManualPath(e.target.value)}
            placeholder="admin/custom-path"
            className="pl-6 h-9 font-mono text-[13px] bg-[var(--surface-control)] border-[var(--border-control)]"
            onKeyDown={(e) => e.key === 'Enter' && addManualPath()}
          />
        </div>
        <Button
          type="button"
          size="sm"
          onClick={addManualPath}
          disabled={!manualPath.trim()}
          className="win-press h-9 px-3.5 text-[12.5px] font-medium"
        >
          <Add16Regular className="w-4 h-4 mr-1" />
          Add
        </Button>
      </div>

      {/* Custom Paths List */}
      {customPaths.length > 0 && (
        <div className="max-h-48 overflow-y-auto custom-scrollbar space-y-1 pr-0.5">
          {customPaths.map((path) => (
            <div
              key={path}
              className="flex items-center justify-between px-3 py-2 rounded-md win-subsurface group"
            >
              <div className="flex items-center gap-2.5 min-w-0">
                <DocumentText16Regular className="w-3.5 h-3.5 text-muted-foreground shrink-0" />
                <code className="text-[12.5px] font-mono text-foreground truncate">{path}</code>
              </div>
              <button
                type="button"
                onClick={() => removePath(path)}
                aria-label={`Remove ${path}`}
                className="p-1 text-muted-foreground hover:text-destructive opacity-0 group-hover:opacity-100 focus:opacity-100 transition-opacity"
              >
                <Dismiss16Regular className="w-3.5 h-3.5" />
              </button>
            </div>
          ))}
        </div>
      )}

      <p className="text-[11.5px] text-muted-foreground tabular-nums">
        {customPaths.length} custom {customPaths.length === 1 ? 'path' : 'paths'} queued separately from generated wordlists
      </p>
    </section>
  );
}
