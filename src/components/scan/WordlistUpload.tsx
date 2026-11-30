import { useState, useCallback, useRef } from 'react';
import { Upload, FileText, X, Plus, AlertCircle } from 'lucide-react';
import gsap from 'gsap';
import { useGSAP } from '@gsap/react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { toast } from 'sonner';
import { cn } from '@/lib/utils';

interface WordlistUploadProps {
  onWordlistChange: (paths: string[]) => void;
  customPaths: string[];
}

// Parse wordlist with multiple format support
function parseWordlist(content: string): string[] {
  const paths: string[] = [];

  // Split by newlines, commas, or spaces
  const tokens = content
    .split(/[\n\r,\s]+/)
    .map(token => token.trim())
    .filter(token => token.length > 0)
    .filter(token => !token.startsWith('#')); // Remove comments

  for (const token of tokens) {
    let path = token;

    // Remove trailing slashes
    path = path.replace(/\/+$/, '');

    // Remove leading slashes for normalization, then add single leading slash
    path = path.replace(/^\/+/, '');

    // Skip empty or invalid paths
    if (!path || path.includes('://')) continue;

    // Add leading slash
    path = `/${path}`;

    paths.push(path);
  }

  return paths;
}

// Deduplicate paths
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

  const containerRef = useRef<HTMLDivElement>(null);
  const listRef = useRef<HTMLDivElement>(null);

  useGSAP(() => {
    gsap.from(containerRef.current, {
      y: 20,
      opacity: 0,
      duration: 0.5,
      ease: 'power3.out'
    });
  }, { scope: containerRef });

  useGSAP(() => {
    if (listRef.current && customPaths.length > 0) {
      gsap.fromTo(listRef.current.children,
        { x: -10, opacity: 0 },
        { x: 0, opacity: 1, duration: 0.3, stagger: 0.05, ease: 'power2.out', clearProps: 'all' }
      );
    }
  }, [customPaths.length]);

  const processFile = useCallback((file: File) => {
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

        // Merge with existing and deduplicate
        const merged = deduplicatePaths([...customPaths, ...parsed]);
        const newCount = merged.length - customPaths.length;

        onWordlistChange(merged);
        toast.success(`Added ${newCount} paths from ${file.name} (${parsed.length} parsed, ${parsed.length - newCount} duplicates removed)`);
      } catch (error) {
        setParseError('Failed to parse wordlist file');
        toast.error('Failed to parse wordlist file');
      }
    };

    reader.onerror = () => {
      setParseError('Failed to read file');
      toast.error('Failed to read file');
    };

    reader.readAsText(file);
  }, [customPaths, onWordlistChange]);

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);

    const file = e.dataTransfer.files[0];
    if (file) processFile(file);
  }, [processFile]);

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
    onWordlistChange(customPaths.filter(p => p !== path));
  };

  const clearAll = () => {
    onWordlistChange([]);
    setParseError(null);
    toast.success('All custom paths cleared');
  };

  return (
    <div ref={containerRef} className="glass-card p-6 space-y-5 border-border/40 shadow-sm relative overflow-hidden">
      <div className="absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-primary/30 to-transparent"></div>

      <div className="flex items-center justify-between">
        <h3 className="text-base font-bold text-foreground tracking-tight flex items-center gap-2">
          <FileText className="w-4 h-4 text-primary" /> Custom Wordlist
        </h3>
        {customPaths.length > 0 && (
          <Button
            size="sm"
            variant="ghost"
            onClick={clearAll}
            className="h-7 text-xs text-muted-foreground"
          >
            Clear all
          </Button>
        )}
      </div>

      {/* Error display */}
      {parseError && (
        <div className="flex items-center gap-2 p-2 rounded bg-destructive/10 border border-destructive/20">
          <AlertCircle className="w-4 h-4 text-destructive shrink-0" />
          <span className="text-xs text-destructive">{parseError}</span>
        </div>
      )}

      {/* Drop Zone */}
      <div
        onDragOver={(e) => { e.preventDefault(); setIsDragging(true); }}
        onDragLeave={() => setIsDragging(false)}
        onDrop={handleDrop}
        className={cn(
          "border-2 border-dashed rounded-xl p-8 text-center transition-all duration-300 relative group overflow-hidden",
          isDragging
            ? "border-primary bg-primary/10 shadow-[0_0_20px_rgba(var(--primary),0.15)] scale-[1.02]"
            : "border-border/60 hover:border-primary/50 bg-background/40 hover:bg-background/80"
        )}
      >
        <div className="absolute inset-0 bg-gradient-to-b from-transparent to-background/20 pointer-events-none group-hover:opacity-100 opacity-0 transition-opacity"></div>

        <input
          type="file"
          accept=".txt"
          onChange={handleFileSelect}
          className="hidden"
          id="wordlist-upload"
        />
        <label htmlFor="wordlist-upload" className="cursor-pointer relative z-10 flex flex-col items-center">
          <div className="w-12 h-12 rounded-full bg-primary/10 flex items-center justify-center mb-3 group-hover:scale-110 transition-transform group-hover:bg-primary/20">
            <Upload className="w-6 h-6 text-primary" />
          </div>
          <p className="text-sm font-semibold text-foreground mb-1">
            Drop .txt file or <span className="text-primary hover:underline">browse files</span>
          </p>
          <p className="text-[11px] text-muted-foreground font-medium">
            Supports newline, comma, or space separated paths
          </p>
        </label>
      </div>

      {/* Manual Entry */}
      <div className="flex gap-3 relative z-10 w-full mb-6">
        <div className="relative flex-1">
          <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
            <span className="text-muted-foreground text-xs font-mono">/</span>
          </div>
          <Input
            value={manualPath}
            onChange={(e) => setManualPath((e as any).target.value)}
            placeholder="admin/custom-path"
            className="pl-7 bg-background/80 focus:bg-background border-border/50 hover:border-border h-11 font-mono text-sm transition-all shadow-sm w-full"
            onKeyDown={(e: any) => e.key === 'Enter' && addManualPath()}
          />
        </div>
        <Button
          size="sm"
          onClick={addManualPath}
          disabled={!manualPath.trim()}
          className="h-11 px-5 shadow-sm font-bold tracking-wide transition-all overflow-hidden relative group"
        >
          <div className="absolute inset-0 bg-gradient-to-r from-primary/80 to-primary opacity-90 group-hover:opacity-100 transition-opacity"></div>
          <Plus className="w-4 h-4 mr-1.5 relative z-10" />
          <span className="relative z-10">Add</span>
        </Button>
      </div>

      {/* Custom Paths List */}
      {
        customPaths.length > 0 && (
          <div ref={listRef} className="max-h-40 overflow-y-auto custom-scrollbar space-y-1 mt-4">
            {customPaths.map((path) => (
              <div
                key={path}
                className="flex items-center justify-between p-2 rounded bg-muted/50 group border border-border/50 shadow-sm"
              >
                <div className="flex items-center gap-3 min-w-0">
                  <FileText className="w-4 h-4 text-primary shrink-0 opacity-70" />
                  <code className="text-[13px] font-semibold text-foreground truncate">{path}</code>
                  <span className="text-[9px] text-muted-foreground bg-muted hover:bg-muted/80 px-1.5 py-0.5 rounded font-bold uppercase tracking-widest border border-border/30">Target</span>
                </div>
                <button
                  onClick={() => removePath(path)}
                  className="p-1 text-muted-foreground hover:text-destructive opacity-0 group-hover:opacity-100 transition-opacity"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        )
      }

      <p className="text-xs text-muted-foreground text-center font-medium opacity-80 mt-2">
        {customPaths.length} custom paths will be scanned separately from AI wordlist
      </p>
    </div>
  );
}
