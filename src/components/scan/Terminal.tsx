import React, { useRef, useEffect, useMemo, useState, useCallback } from 'react';
import { createPortal } from 'react-dom';
import { TerminalLog } from '@/types/scan';
import { cn } from '@/lib/utils';
import {
  WindowConsole20Regular,
  Copy16Regular,
  Checkmark16Regular,
  FullScreenMaximize16Regular,
  FullScreenMinimize16Regular,
  ArrowDown16Regular,
} from '@fluentui/react-icons';
import { Button } from '@/components/ui/button';

interface TerminalProps {
  logs: TerminalLog[];
  isActive: boolean;
}

const MAX_VISIBLE_LOGS = 500;

function formatTime(date: Date): string {
  return date.toLocaleTimeString('en-US', {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function getLogColor(type: TerminalLog['type']): string {
  switch (type) {
    case 'success':
      return 'text-emerald-400';
    case 'error':
      return 'text-red-400';
    case 'warning':
      return 'text-amber-300';
    case 'baseline':
      return 'text-sky-300';
    case 'validation':
      return 'text-emerald-300';
    case 'tech':
      return 'text-sky-400';
    case 'sensitive':
      return 'text-orange-300';
    case 'scan':
      return 'text-zinc-300';
    case 'request':
      return 'text-cyan-300';
    case 'redirect':
      return 'text-blue-300';
    case 'analysis':
      return 'text-zinc-300';
    case 'result':
      return 'text-zinc-100';
    case 'intel':
      return 'text-sky-300';
    case 'js':
      return 'text-amber-200';
    case 'recursive':
      return 'text-teal-300';
    case 'waf':
      return 'text-rose-400';
    case 'evidence':
      return 'text-zinc-400';
    case 'classification':
      return 'text-sky-200';
    default:
      return 'text-zinc-400';
  }
}

function getLogPrefix(type: TerminalLog['type']): string {
  switch (type) {
    case 'tech':
      return 'TECH';
    case 'baseline':
      return 'BASE';
    case 'scan':
      return 'SCAN';
    case 'validation':
      return 'VERIFY';
    case 'success':
      return 'OK';
    case 'error':
      return 'ERR';
    case 'warning':
      return 'WARN';
    case 'sensitive':
      return 'FILE';
    case 'request':
      return 'REQ';
    case 'redirect':
      return 'REDIR';
    case 'analysis':
      return 'ANLY';
    case 'result':
      return 'RSLT';
    case 'intel':
      return 'INTEL';
    case 'js':
      return 'JS';
    case 'recursive':
      return 'RECUR';
    case 'waf':
      return 'WAF';
    case 'evidence':
      return 'EVID';
    case 'classification':
      return 'CLASS';
    default:
      return 'INFO';
  }
}

const TerminalRow = React.memo(({ log }: { log: TerminalLog }) => {
  const isSub = log.message.startsWith('  ') || log.message.startsWith('└');
  return (
    <div
      className={cn(
        'flex items-baseline gap-2.5 leading-[1.55] py-[1px]',
        isSub && 'pl-3 opacity-85',
        getLogColor(log.type)
      )}
    >
      <span className="text-zinc-600 shrink-0 select-none text-[11.5px] font-mono tabular-nums">
        {formatTime(log.timestamp)}
      </span>
      {!isSub ? (
        <span className="shrink-0 font-mono text-[11.5px] font-semibold w-[54px] text-right text-zinc-500 select-none">
          [{getLogPrefix(log.type)}]
        </span>
      ) : (
        <span className="w-[54px] shrink-0" />
      )}
      <span className="break-all whitespace-pre-wrap">{log.message}</span>
      {log.redirectChain && (
        <span className="text-sky-400/75 ml-1.5 shrink-0">→ {log.redirectChain}</span>
      )}
    </div>
  );
});
TerminalRow.displayName = 'TerminalRow';

export function Terminal({ logs, isActive }: TerminalProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const shouldAutoScroll = useRef(true);
  const rafRef = useRef<number | null>(null);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [copied, setCopied] = useState(false);
  const [pinned, setPinned] = useState(true);

  const visibleLogs = useMemo(() => logs.slice(-MAX_VISIBLE_LOGS), [logs]);

  useEffect(() => {
    if (!containerRef.current || !shouldAutoScroll.current) return;
    if (rafRef.current) cancelAnimationFrame(rafRef.current);
    rafRef.current = requestAnimationFrame(() => {
      if (containerRef.current) {
        containerRef.current.scrollTop = containerRef.current.scrollHeight;
      }
    });
    return () => {
      if (rafRef.current) cancelAnimationFrame(rafRef.current);
    };
  }, [visibleLogs, isFullscreen]);

  useEffect(() => {
    if (!isFullscreen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setIsFullscreen(false);
    };
    document.addEventListener('keydown', handleKeyDown);
    return () => document.removeEventListener('keydown', handleKeyDown);
  }, [isFullscreen]);

  const handleScroll = useCallback(() => {
    if (!containerRef.current) return;
    const { scrollTop, scrollHeight, clientHeight } = containerRef.current;
    const nearBottom = scrollHeight - scrollTop - clientHeight < 48;
    shouldAutoScroll.current = nearBottom;
    setPinned((prev) => (prev === nearBottom ? prev : nearBottom));
  }, []);

  const jumpToBottom = useCallback(() => {
    if (!containerRef.current) return;
    containerRef.current.scrollTop = containerRef.current.scrollHeight;
    shouldAutoScroll.current = true;
    setPinned(true);
  }, []);

  const copyLogs = useCallback(() => {
    const logText = logs
      .map((log) => `[${formatTime(log.timestamp)}] [${getLogPrefix(log.type)}] ${log.message}`)
      .join('\n');
    navigator.clipboard.writeText(logText);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }, [logs]);

  const content = (
    <div
      className={cn(
        'flex flex-col overflow-hidden terminal-surface',
        isFullscreen
          ? 'fixed inset-4 z-[100] rounded-xl border border-white/15 shadow-2xl animate-view-enter'
          : 'flex-1 h-full min-h-0'
      )}
    >
      {/* Windows Terminal-inspired Header */}
      <div
        className="flex items-center justify-between px-3 h-9 border-b border-white/10 shrink-0 select-none"
        style={{ backgroundColor: 'var(--surface-terminal-bar)' }}
      >
        <div className="flex items-center gap-2 min-w-0">
          <WindowConsole20Regular className="w-4 h-4 text-zinc-400 shrink-0" />
          <span className="text-[12px] font-medium text-zinc-200">Output</span>
          {isActive && (
            <span className="px-1.5 py-0.5 rounded text-[11.5px] font-mono font-medium bg-sky-500/15 text-sky-300 border border-sky-400/25">
              Streaming
            </span>
          )}
        </div>

        <div className="flex items-center gap-1 shrink-0">
          <span className="text-[11.5px] font-mono tabular-nums text-zinc-500 mr-1.5">
            {logs.length} {logs.length === 1 ? 'line' : 'lines'}
          </span>
          <Button
            type="button"
            variant="ghost"
            size="icon"
            onClick={copyLogs}
            aria-label="Copy terminal output"
            title="Copy output"
            className="h-7 w-7 text-zinc-400 hover:text-zinc-100 hover:bg-white/10"
          >
            {copied ? (
              <Checkmark16Regular className="w-3.5 h-3.5 text-emerald-400" />
            ) : (
              <Copy16Regular className="w-3.5 h-3.5" />
            )}
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="icon"
            onClick={() => setIsFullscreen((v) => !v)}
            aria-label={isFullscreen ? 'Exit fullscreen' : 'Fullscreen terminal'}
            title={isFullscreen ? 'Exit fullscreen (Esc)' : 'Fullscreen'}
            className="h-7 w-7 text-zinc-400 hover:text-zinc-100 hover:bg-white/10"
          >
            {isFullscreen ? (
              <FullScreenMinimize16Regular className="w-3.5 h-3.5" />
            ) : (
              <FullScreenMaximize16Regular className="w-3.5 h-3.5" />
            )}
          </Button>
        </div>
      </div>

      {/* Log Stream */}
      <div className="relative flex-1 min-h-0">
        <div
          ref={containerRef}
          onScroll={handleScroll}
          className="h-full overflow-y-auto custom-scrollbar p-3 font-mono text-[12px] selection:bg-sky-500/30"
        >
          {visibleLogs.length === 0 ? (
            <div className="h-full flex flex-col items-center justify-center text-center px-6 gap-2 text-zinc-500">
              <WindowConsole20Regular className="w-6 h-6 opacity-50" />
              <p className="text-[12px] font-sans text-zinc-400">
                Enter a target domain and start a scan to stream telemetry.
              </p>
            </div>
          ) : (
            visibleLogs.map((log) => <TerminalRow key={log.id} log={log} />)
          )}
        </div>

        {!pinned && visibleLogs.length > 0 && (
          <button
            type="button"
            onClick={jumpToBottom}
            className="win-press absolute bottom-3 right-3 inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[11.5px] font-medium bg-zinc-800/95 text-zinc-100 border border-white/15 shadow-lg hover:bg-zinc-700"
          >
            <ArrowDown16Regular className="w-3.5 h-3.5" />
            Latest
          </button>
        )}
      </div>
    </div>
  );

  if (isFullscreen) {
    return createPortal(
      <>
        <div
          className="fixed inset-0 bg-black/65 z-[95]"
          onClick={() => setIsFullscreen(false)}
        />
        {content}
      </>,
      document.body
    );
  }

  return content;
}
