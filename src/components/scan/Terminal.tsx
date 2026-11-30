import { useRef, useEffect, useMemo, useState, useCallback } from 'react';
import { TerminalLog } from '@/types/scan';
import { cn } from '@/lib/utils';
import { Maximize2, Minimize2, Copy, Check } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { motion, AnimatePresence } from 'framer-motion';

interface TerminalProps {
  logs: TerminalLog[];
  isActive: boolean;
}

const MAX_VISIBLE_LOGS = 500;

import { createPortal } from 'react-dom';

export function Terminal({ logs, isActive }: TerminalProps) {
// ... (I will need to replace the entire return block, so let's do it below)
  const containerRef = useRef<HTMLDivElement>(null);
  const shouldAutoScroll = useRef(true);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [copied, setCopied] = useState(false);

  const visibleLogs = useMemo(() => {
    return logs.slice(-MAX_VISIBLE_LOGS);
  }, [logs]);

  useEffect(() => {
    if (containerRef.current && shouldAutoScroll.current) {
      containerRef.current.scrollTop = containerRef.current.scrollHeight;
    }
  }, [visibleLogs]);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && isFullscreen) {
        setIsFullscreen(false);
      }
    };

    if (isFullscreen) {
      document.addEventListener('keydown', handleKeyDown);
      return () => document.removeEventListener('keydown', handleKeyDown);
    }
  }, [isFullscreen]);

  const handleScroll = () => {
    if (!containerRef.current) return;
    const { scrollTop, scrollHeight, clientHeight } = containerRef.current;
    shouldAutoScroll.current = scrollHeight - scrollTop - clientHeight < 50;
  };

  const copyLogs = useCallback(() => {
    const logText = logs.map(log =>
      `[${formatTime(log.timestamp)}] ${getLogPrefix(log.type)} ${log.message}`
    ).join('\n');
    navigator.clipboard.writeText(logText);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }, [logs]);

  const getLogColor = (type: TerminalLog['type']) => {
    switch (type) {
      case 'success': return 'text-emerald-400';
      case 'error': return 'text-red-400';
      case 'warning': return 'text-amber-400';
      case 'baseline': return 'text-sky-400';
      case 'validation': return 'text-emerald-300';
      case 'tech': return 'text-violet-400';
      case 'sensitive': return 'text-orange-400';
      case 'scan': return 'text-slate-300';
      case 'request': return 'text-cyan-400';
      case 'redirect': return 'text-blue-400';
      case 'analysis': return 'text-purple-400';
      case 'result': return 'text-slate-200';
      case 'intel': return 'text-indigo-400';
      case 'js': return 'text-yellow-400';
      case 'recursive': return 'text-teal-400';
      case 'waf': return 'text-rose-400';
      case 'evidence': return 'text-sky-300';
      case 'classification': return 'text-violet-300';
      default: return 'text-slate-500';
    }
  };

  const getLogPrefix = (type: TerminalLog['type']) => {
    switch (type) {
      case 'tech': return '[TECH]';
      case 'baseline': return '[BASE]';
      case 'scan': return '[SCAN]';
      case 'validation': return '[VERIFY]';
      case 'success': return '[OK]';
      case 'error': return '[ERR]';
      case 'warning': return '[WARN]';
      case 'sensitive': return '[FILE]';
      case 'request': return '[REQ]';
      case 'redirect': return '[REDIR]';
      case 'analysis': return '[ANLY]';
      case 'result': return '[RSLT]';
      case 'intel': return '[INTEL]';
      case 'js': return '[JS]';
      case 'recursive': return '[RECUR]';
      case 'waf': return '[WAF]';
      case 'evidence': return '[EVID]';
      case 'classification': return '[CLASS]';
      default: return '[INFO]';
    }
  };

  const getPrefixColor = (type: TerminalLog['type']) => {
    switch (type) {
      case 'request': return 'text-cyan-500/70';
      case 'redirect': return 'text-blue-500/70';
      case 'analysis': return 'text-purple-500/70';
      case 'success': return 'text-emerald-400';
      case 'warning': return 'text-yellow-400';
      case 'info': return 'text-blue-400';
      default: return 'text-slate-400';
    }
  };

  const formatTime = (date: Date) => {
    return date.toLocaleTimeString('en-US', {
      hour12: false,
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit'
    });
  };

  const isSubDetail = (msg: string) => msg.startsWith('  ') || msg.startsWith('└');

  const terminalNode = (
    <>
      {isFullscreen && (
        <div 
          className="fixed inset-0 bg-background/95 backdrop-blur-sm z-[90]"
          onClick={() => setIsFullscreen(false)}
        />
      )}
      <motion.div 
        key={isFullscreen ? "fullscreen" : "inline"}
        initial={{ opacity: 0, scale: 0.98 }}
        animate={{ opacity: 1, scale: 1 }}
        exit={{ opacity: 0, scale: 0.98 }}
        transition={{ duration: 0.2 }}
        className={cn(
        "bg-black border border-border/50 overflow-hidden flex flex-col transition-all duration-300 rounded-xl",
        isFullscreen
          ? "fixed inset-4 z-[100] shadow-2xl shadow-emerald-500/10"
          : "flex-1 min-h-0 shadow-[inset_0_0_30px_rgba(16,185,129,0.03)]"
      )}
    >
      <div className="flex items-center justify-between px-3 py-2 border-b border-glass-border bg-[#101010] shrink-0 rounded-t-xl">
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-1.5 opacity-80 hover:opacity-100 transition-opacity">
            <div className="w-2.5 h-2.5 rounded-full bg-red-500" />
            <div className="w-2.5 h-2.5 rounded-full bg-yellow-500" />
            <div className="w-2.5 h-2.5 rounded-full bg-green-500" />
          </div>
          <div className="w-[1px] h-3 bg-border/50 mx-1" />
          <span className="text-[10px] font-bold text-muted-foreground font-mono tracking-widest uppercase">terminal</span>
          {isActive && (
            <span className="text-[10px] text-primary/80 font-mono animate-pulse">LIVE</span>
          )}
        </div>
        <div className="flex items-center gap-1.5">
          <span className="text-[10px] text-muted-foreground font-mono mr-2">
            {logs.length} entries
          </span>
          <Button
            variant="ghost"
            size="icon"
            className="h-6 w-6 hover:bg-accent/50"
            onClick={copyLogs}
          >
            {copied ? (
              <Check className="w-3 h-3 text-emerald-400" />
            ) : (
              <Copy className="w-3 h-3 text-muted-foreground" />
            )}
          </Button>
          <Button
            variant="ghost"
            size="icon"
            className="h-6 w-6 hover:bg-accent/50"
            onClick={() => setIsFullscreen(!isFullscreen)}
          >
            {isFullscreen ? (
              <Minimize2 className="w-3 h-3 text-muted-foreground" />
            ) : (
              <Maximize2 className="w-3 h-3 text-muted-foreground" />
            )}
          </Button>
        </div>
      </div>
      <div
        ref={containerRef}
        onScroll={handleScroll}
        className="flex-1 overflow-y-auto terminal custom-scrollbar p-3 font-mono text-xs bg-black text-emerald-500/90 selection:bg-emerald-500/30"
      >
        {visibleLogs.length === 0 ? (
          <div className="text-muted-foreground/60 flex flex-col items-center justify-center h-full gap-2">
            <span className="text-2xl opacity-20">▸</span>
            <span>Ready to scan. Enter a target domain to begin.</span>
          </div>
        ) : (
          visibleLogs.map((log) => {
            const isSub = isSubDetail(log.message);
            return (
              <div
                key={log.id}
                className={cn(
                  "terminal-line flex gap-2 leading-relaxed",
                  isSub ? "pl-4 opacity-80" : "",
                  getLogColor(log.type)
                )}
              >
                <span className="text-slate-700 shrink-0 select-none text-[10px]">
                  {formatTime(log.timestamp)}
                </span>
                {!isSub && (
                  <span className={cn("shrink-0 font-semibold text-[10px] w-[46px] text-right", getPrefixColor(log.type))}>
                    {getLogPrefix(log.type)}
                  </span>
                )}
                {isSub && <span className="w-[46px] shrink-0" />}
                <span className="break-all whitespace-pre-wrap">{log.message}</span>
                {log.redirectChain && (
                  <span className="text-blue-400/60 ml-2">→ {log.redirectChain}</span>
                )}
              </div>
            );
          })
        )}
        {isActive && (
          <div className="terminal-line flex gap-2 text-primary/60 mt-1">
            <span className="text-slate-600 shrink-0 select-none text-[10px]">
              {formatTime(new Date())}
            </span>
            <span className="animate-pulse text-emerald-400">█</span>
          </div>
        )}
      </div>
      {isFullscreen && (
        <div className="absolute bottom-4 right-4 text-[10px] text-muted-foreground/50 bg-card/80 px-2 py-1 rounded border border-border/30">
          ESC to exit
        </div>
      )}
    </motion.div>
    </>
  );

  return terminalNode;
}
