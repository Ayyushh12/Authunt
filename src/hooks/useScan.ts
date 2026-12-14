import { useState, useCallback, useRef, useEffect } from 'react';
import {
  ScanState,
  TerminalLog,
  ScanResult,
  WordlistGeneration,
  ScanAnalysis,
  BaselineFingerprint,
  TechFingerprint,
  SensitiveFileResult,
  DeepIntelResult,
  DetectedTechnology
} from '@/types/scan';
import { localApi } from '@/lib/api';
import { saveScanHistory } from '@/lib/supabase';
import { useSettingsStore } from '@/store/settings';

// Extract error message from various error formats (Error objects, API error responses, strings)
function getErrorMessage(err: unknown): string {
  if (!err) return 'Unknown error';
  if (typeof err === 'string') return err;
  if (err instanceof Error) return err.message;
  if (typeof err === 'object') {
    const obj = err as Record<string, unknown>;
    return (obj.message as string) || (obj.error as string) || JSON.stringify(err);
  }
  return String(err);
}

// Parse a wordlist file content into array of paths
function parseWordlistContent(content: string): string[] {
  return content
    .split(/[\n\r]+/)
    .map(line => line.trim())
    .filter(line => line.length > 0 && !line.startsWith('#') && !line.startsWith('//'))
    .map(path => path.startsWith('/') ? path : `/${path}`);
}

// The terminal renders only the last 500 lines, but state used to retain every
// log forever. A file scan emits one line per probed path (often ~900), so
// repeated scans would grow the array and copy it on every append. Keep a
// bounded window that is comfortably larger than what the terminal shows.
const MAX_RETAINED_LOGS = 2000;

const initialState: ScanState = {
  status: 'idle',
  domain: '',
  progress: 0,
  totalPaths: 0,
  scannedPaths: 0,
  foundPaths: [],
  logs: [],
  wordlist: null,
  analysis: null,
  error: null,
  startTime: null,
  endTime: null,
  baseline: null,
  techFingerprint: null,
  sensitiveFiles: [],
  validatedCount: 0,
  filteredCount: 0,
  customWordlistPaths: [],
  deepIntel: null,
  intelPathsScanned: 0,
  scanMode: 'both',
  loadedWordlists: undefined,
};

export function useScan() {
  const [state, setState] = useState<ScanState>(initialState);
  const abortControllerRef = useRef<AbortController | null>(null);
  const isAbortedRef = useRef(false);
  const wordlistsLoadedRef = useRef(false);

  // Load wordlists from public folder on mount
  useEffect(() => {
    if (wordlistsLoadedRef.current) return;
    wordlistsLoadedRef.current = true;

    const loadWordlists = async () => {
      try {
        const wordlistFiles = [
          { key: 'cgiFiles', path: '/wordlists/cgi-files.txt' },
          { key: 'logFiles', path: '/wordlists/log-files.txt' },
          { key: 'backupFiles', path: '/wordlists/backup-files.txt' },
          { key: 'backupPaths', path: '/wordlists/backup-paths.txt' },
          { key: 'sensitiveFiles', path: '/wordlists/sensitive-files.txt' },
        ];

        const loaded: Record<string, string[]> = {};

        await Promise.all(
          wordlistFiles.map(async ({ key, path }) => {
            try {
              const response = await fetch(path);
              if (response.ok) {
                const content = await response.text();
                loaded[key] = parseWordlistContent(content);
              } else {
                loaded[key] = [];
              }
            } catch {
              loaded[key] = [];
            }
          })
        );

        setState(prev => ({
          ...prev,
          loadedWordlists: loaded as ScanState['loadedWordlists'],
        }));

        console.log('[AuthHunt] Wordlists loaded:', {
          cgi: loaded.cgiFiles?.length || 0,
          log: loaded.logFiles?.length || 0,
          backup: loaded.backupFiles?.length || 0,
          paths: loaded.backupPaths?.length || 0,
          sensitive: loaded.sensitiveFiles?.length || 0,
        });
      } catch (error) {
        console.error('[AuthHunt] Failed to load wordlists:', error);
      }
    };

    loadWordlists();
  }, []);

  const addLog = useCallback((
    message: string,
    type: TerminalLog['type'],
    statusCode?: number,
    confidence?: number,
    redirectChain?: string
  ) => {
    const log: TerminalLog = {
      id: (typeof crypto !== 'undefined' && crypto.randomUUID) ? crypto.randomUUID() : Math.random().toString(36).substring(2) + Date.now().toString(36),
      timestamp: new Date(),
      message,
      type,
      statusCode,
      confidence,
      redirectChain,
    };
    setState(prev => {
      const next = [...prev.logs, log];
      return {
        ...prev,
        logs: next.length > MAX_RETAINED_LOGS ? next.slice(-MAX_RETAINED_LOGS) : next,
      };
    });
  }, []);

  const setCustomWordlistPaths = useCallback((paths: string[]) => {
    setState(prev => ({ ...prev, customWordlistPaths: paths }));
  }, []);

  const resetScan = useCallback(() => {
    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
    }
    isAbortedRef.current = false;
    setState(prev => ({
      ...initialState,
      customWordlistPaths: prev.customWordlistPaths,
      loadedWordlists: prev.loadedWordlists,
    }));
  }, []);

  const startScan = useCallback(async (domain: string, customPaths: string[] = [], scanMode: 'admin' | 'files' | 'both' = 'both') => {
    resetScan();
    abortControllerRef.current = new AbortController();
    isAbortedRef.current = false;

    // Normalise to a bare host[:port]. Users often paste a full URL with a path
    // or query; keeping it would build broken probe URLs.
    const normalizedDomain = domain
      .trim()
      .replace(/^[a-z][a-z0-9+.-]*:\/\//i, '')
      .split(/[\/?#]/)[0]
      .replace(/\/+$/, '')
      .toLowerCase();

    const modeLabels = {
      admin: '🛡 Admin Panels Only',
      files: '📁 Sensitive Files Only',
      both: '🔀 Full Reconnaissance'
    };

    const startTime = new Date();

    setState(prev => ({
      ...prev,
      status: 'fingerprinting',
      domain: normalizedDomain,
      startTime,
      scanMode,
    }));

    addLog(`╔══════════════════════════════════════════════════════════╗`, 'info');
    addLog(`║  AuthHunt v4.0 — Enterprise Security Intelligence      ║`, 'info');
    addLog(`║  Multi-Step Validation Pipeline                         ║`, 'info');
    addLog(`╚══════════════════════════════════════════════════════════╝`, 'info');
    addLog(``, 'info');
    addLog(`[TARGET] ${normalizedDomain}`, 'info');
    addLog(`[MODE] ${modeLabels[scanMode]}`, 'info');
    const pipelineLabel = scanMode === 'files'
      ? '[PIPELINE] Fingerprint → Baseline → File Discovery → Analyze'
      : '[PIPELINE] Fingerprint → Baseline → Wordlist → Scan → Intel → Analyze';
    addLog(pipelineLabel, 'info');
    addLog(``, 'info');

    try {
      // ─── PHASE 1: Technology Fingerprinting ────────────────────
      addLog('[PHASE 1] Technology Fingerprinting', 'tech');
      addLog('─'.repeat(56), 'info');
      addLog('[REQUEST] GET / → Analyzing headers, cookies, HTML signatures...', 'request');

      const { data: techData, error: techError } = await localApi.invoke('fingerprint-tech', {
        body: { domain: normalizedDomain },
      });

      if (isAbortedRef.current) return;
      if (techError) throw new Error(getErrorMessage(techError));

      const techFingerprint: TechFingerprint = techData.fingerprint;
      const homepageHtml = techData.html || '';
      setState(prev => ({ ...prev, techFingerprint }));

      // Show evidence-based detection results
      if (techFingerprint.detectedStack && techFingerprint.detectedStack.length > 0) {
        for (const tech of techFingerprint.detectedStack as DetectedTechnology[]) {
          addLog(`[DETECTED] ${tech.name} (${tech.confidence}% confidence)`, 'evidence');
          for (const ev of tech.evidence.slice(0, 3)) {
            addLog(`  └─ ${ev.source}: ${ev.detail}`, 'evidence');
          }
        }
      } else {
        addLog('[ANALYSIS] No specific technology detected — using broad reconnaissance', 'warning');
      }

      if (techFingerprint.server) addLog(`[RESULT] Server: ${techFingerprint.server}`, 'result');
      if (techFingerprint.backend) addLog(`[RESULT] Backend: ${techFingerprint.backend}`, 'result');
      if (techFingerprint.cms) addLog(`[RESULT] CMS: ${techFingerprint.cms}`, 'success');
      if (techFingerprint.framework) addLog(`[RESULT] Framework: ${techFingerprint.framework}`, 'success');

      if (techData.robotsHints?.length > 0) {
        addLog(`[ANALYSIS] robots.txt: ${techData.robotsHints.length} restricted paths found`, 'analysis');
      }

      addLog('', 'info');

      // ─── PHASE 2: Baseline Fingerprint ──────────────────────
      setState(prev => ({ ...prev, status: 'baseline' }));
      addLog('[PHASE 2] Baseline Fingerprint Establishment', 'baseline');
      addLog('─'.repeat(56), 'info');
      addLog('[REQUEST] Testing 5 non-existent paths for 404 signature...', 'request');

      const { data: baselineData, error: baselineError } = await localApi.invoke('establish-baseline', {
        body: { domain: normalizedDomain },
      });

      if (isAbortedRef.current) return;
      let baseline: BaselineFingerprint | null = null;
      if (baselineError) {
        addLog(`[WARNING] Baseline establishment failed: ${getErrorMessage(baselineError)}`, 'warning');
        addLog('[FALLBACK] Continuing with reduced accuracy — no baseline filtering', 'warning');
      } else {
        baseline = baselineData.baseline;
      }
      setState(prev => ({ ...prev, baseline }));

      if (baseline) {
        if (baseline.isCustom404) {
          addLog(`[WARNING] Custom 404 detected: HTTP ${baseline.statusCode} with ${baseline.contentLength} bytes`, 'warning');
          addLog(`[BASELINE] Title: "${baseline.title || 'none'}" | Consistency: ${baselineData.consistencyRate}%`, 'baseline');
          addLog('[CLASSIFICATION] Matching responses → SOFT_404 (auto-filtered)', 'classification');
        } else {
          addLog(`[RESULT] Standard 404 behavior (HTTP ${baseline.statusCode})`, 'success');
          addLog(`[BASELINE] Consistency: ${baselineData.consistencyRate}% across ${baselineData.samplesChecked} samples`, 'baseline');
        }
      }

      addLog('', 'info');

      // ─── PHASE 3: Adaptive Wordlist Generation ──────────────
      let wordlist: WordlistGeneration | null = null;
      let aiPaths: string[] = [];

      if (scanMode === 'admin' || scanMode === 'both') {
        setState(prev => ({ ...prev, status: 'generating' }));
        addLog('[PHASE 3] Adaptive Wordlist Generation', 'info');
        addLog('─'.repeat(56), 'info');
        addLog('[AI] Generating contextual paths — no artificial limits', 'intel');

        const { data: wordlistData, error: wordlistError } = await localApi.invoke('generate-wordlist', {
          body: {
            domain: normalizedDomain,
            techFingerprint,
            apiKeys: {
              gemini: useSettingsStore.getState().geminiApiKey,
              groq: useSettingsStore.getState().groqApiKey,
              nvidia: useSettingsStore.getState().nvidiaApiKey,
            },
          },
        });

        if (isAbortedRef.current) return;
        if (wordlistError) throw new Error(getErrorMessage(wordlistError));

        wordlist = wordlistData;

        // Merge adaptive paths from tech fingerprint
        const adaptiveWordlist = techData.adaptiveWordlist;
        if (adaptiveWordlist) {
          const mergeUnique = (arr1: string[], arr2: string[]): string[] => {
            const combined = [...arr1, ...arr2];
            return [...new Set(combined)];
          };

          wordlist.highProbability = mergeUnique(adaptiveWordlist.high, wordlist.highProbability);
          wordlist.mediumProbability = mergeUnique(adaptiveWordlist.medium, wordlist.mediumProbability);
          wordlist.lowProbability = mergeUnique(adaptiveWordlist.low, wordlist.lowProbability);
          wordlist.totalPaths = wordlist.highProbability.length + wordlist.mediumProbability.length + wordlist.lowProbability.length;
        }

        setState(prev => ({ ...prev, wordlist }));

        const tierInfo = wordlist.tiers
          ? `T1=${wordlist.tiers.tier1} | T2=${wordlist.tiers.tier2} | T3=${wordlist.tiers.tier3} | T4=${wordlist.tiers.tier4}`
          : `High=${wordlist.highProbability.length} | Med=${wordlist.mediumProbability.length} | Low=${wordlist.lowProbability.length}`;

        addLog(`[RESULT] ${wordlist.totalPaths} unique paths generated`, 'success');
        addLog(`[RESULT] ${tierInfo}`, 'result');
        if (wordlist.detectedTechnologies?.length) {
          addLog(`[AI] Tech-based expansion: ${wordlist.detectedTechnologies.join(', ')}`, 'intel');
        }
        addLog(`[AI] Stop condition: ${wordlist.stopCondition || 'entropy-exhaustion'}`, 'intel');

        aiPaths = [
          ...wordlist.highProbability,
          ...wordlist.mediumProbability,
          ...wordlist.lowProbability,
          ...(wordlist.experimentalProbability || []),
        ];
      } else {
        // Files-only mode: skip wordlist generation, jump straight to file discovery
        addLog('[PHASE 3] Wordlist Generation — Skipped (Files-only mode)', 'info');
        addLog('─'.repeat(56), 'info');
        addLog('[FAST TRACK] Jumping directly to Sensitive File Discovery...', 'intel');
        setState(prev => ({ ...prev, progress: 40 }));
      }

      addLog('', 'info');

      const foundPaths: ScanResult[] = [];
      let totalValidated = 0;
      let totalFiltered = 0;
      let wafDetections = 0;
      const batchSize = Math.max(1, Math.min(20, useSettingsStore.getState().concurrency || 5));

      // ─── PHASE 4: Admin Panel Discovery ─────────────────────
      if (scanMode === 'admin' || scanMode === 'both') {
        setState(prev => ({
          ...prev,
          status: 'scanning',
          totalPaths: aiPaths.length + customPaths.length,
        }));

        addLog('[PHASE 4] Admin Panel Discovery', 'info');
        addLog('─'.repeat(56), 'info');
        addLog('[PIPELINE] Request → Redirect → Baseline → WAF → Content → Classify', 'analysis');

        // Scan AI-generated paths
        if (aiPaths.length > 0) {
          addLog(`[REQUEST] Scanning ${aiPaths.length} AI-generated paths...`, 'request');

          for (let i = 0; i < aiPaths.length; i += batchSize) {
            if (isAbortedRef.current) break;

            const batch = aiPaths.slice(i, i + batchSize);

            try {
              const { data: scanResults, error: scanError } = await localApi.invoke('scan-paths', {
                body: { domain: normalizedDomain, paths: batch, baseline, source: 'ai', scanMode },
              });

              if (isAbortedRef.current) break;
              if (scanError) {
                addLog(`[ERROR] Batch error: ${getErrorMessage(scanError)}`, 'error');
                continue;
              }

              for (const result of scanResults.results || []) {
                processResult(result, 'ai', foundPaths, addLog);
                if (result.matchesBaseline) totalFiltered++;
                if (result.isValidAdmin) totalValidated++;
                if (result.wafDetected) wafDetections++;
              }

              setState(prev => ({
                ...prev,
                scannedPaths: Math.min(i + batchSize, aiPaths.length),
                progress: Math.round((Math.min(i + batchSize, aiPaths.length) / (aiPaths.length + customPaths.length)) * 50),
                foundPaths: [...foundPaths],
                validatedCount: totalValidated,
                filteredCount: totalFiltered,
              }));

            } catch (batchError) {
              console.error('Batch scan error:', batchError);
            }

            await new Promise(resolve => setTimeout(resolve, 30));
          }
        }

        // Scan custom wordlist paths — stream line by line, adaptive concurrency
        if (customPaths.length > 0 && !isAbortedRef.current) {
          addLog('', 'info');
          addLog(`[REQUEST] Scanning ${customPaths.length} custom wordlist paths...`, 'request');
          addLog('[ANALYSIS] Adaptive concurrency: adjusting based on host response', 'analysis');

          let adaptiveBatchSize = batchSize;
          let consecutiveErrors = 0;

          for (let i = 0; i < customPaths.length; i += adaptiveBatchSize) {
            if (isAbortedRef.current) break;

            const batch = customPaths.slice(i, i + adaptiveBatchSize);

            try {
              const { data: scanResults, error: scanError } = await localApi.invoke('scan-paths', {
                body: { domain: normalizedDomain, paths: batch, baseline, source: 'wordlist', scanMode },
              });

              if (isAbortedRef.current) break;
              if (scanError) {
                consecutiveErrors++;
                if (consecutiveErrors >= 3) {
                  adaptiveBatchSize = Math.max(2, adaptiveBatchSize - 1);
                  addLog(`[THROTTLE] Reducing concurrency to ${adaptiveBatchSize} (errors detected)`, 'warning');
                  consecutiveErrors = 0;
                }
                continue;
              }

              consecutiveErrors = 0;

              // Check for WAF rate limiting
              const wafInBatch = (scanResults.results || []).filter((r: ScanResult) => r.wafDetected).length;
              if (wafInBatch > batch.length / 2) {
                adaptiveBatchSize = Math.max(2, adaptiveBatchSize - 1);
                addLog(`[THROTTLE] WAF throttling detected — reducing to ${adaptiveBatchSize} concurrent`, 'waf');
                await new Promise(resolve => setTimeout(resolve, 500));
              } else if (adaptiveBatchSize < batchSize) {
                adaptiveBatchSize = Math.min(batchSize, adaptiveBatchSize + 1);
              }

              for (const result of scanResults.results || []) {
                processResult(result, 'wordlist', foundPaths, addLog);
                if (result.matchesBaseline) totalFiltered++;
                if (result.isValidAdmin) totalValidated++;
                if (result.wafDetected) wafDetections++;
              }

              setState(prev => ({
                ...prev,
                scannedPaths: aiPaths.length + Math.min(i + adaptiveBatchSize, customPaths.length),
                progress: Math.round(((aiPaths.length + Math.min(i + adaptiveBatchSize, customPaths.length)) / (aiPaths.length + customPaths.length)) * 50),
                foundPaths: [...foundPaths],
                validatedCount: totalValidated,
                filteredCount: totalFiltered,
              }));

            } catch (batchError) {
              console.error('Custom wordlist batch error:', batchError);
              consecutiveErrors++;
            }

            await new Promise(resolve => setTimeout(resolve, 30));
          }
        }

        if (!isAbortedRef.current) {
          addLog('', 'info');
          addLog(`[RESULT] Admin: ${totalValidated} validated, ${totalFiltered} soft-404 filtered, ${wafDetections} WAF-blocked`, 'success');
        }
      }

      if (isAbortedRef.current) {
        addLog('[ANALYSIS] Scan aborted by user', 'warning');
        setState(prev => ({ ...prev, status: 'complete', endTime: new Date() }));
        return;
      }

      // ─── PHASE 5: Deep Intelligence Mode ────────────────────
      // Runs in every mode: even a files-only scan needs the site's real
      // directories (from robots, sitemaps, links and JS) so it does not rely
      // on a static wordlist alone.
      let deepIntel: DeepIntelResult | null = null;
      let intelPathsScanned = 0;

      {
        addLog('', 'info');
        setState(prev => ({ ...prev, status: 'intel', progress: scanMode === 'files' ? 32 : 55 }));
        const intelPhaseLabel = scanMode === 'files'
          ? '[PHASE 3] Deep Intelligence Mining'
          : '[PHASE 5] Deep Intelligence Mining';
        addLog(intelPhaseLabel, 'intel');
        addLog('─'.repeat(56), 'info');
        addLog('[CRAWL] robots.txt, sitemap.xml, security.txt, same-origin links...', 'intel');
        addLog('[JS] Parsing JavaScript files for hidden endpoints...', 'js');
        addLog('[RECURSIVE] Analyzing validated paths for expansion...', 'recursive');

        try {
          const validatedPaths = foundPaths.map(p => p.path);

          const { data: intelData, error: intelError } = await localApi.invoke('deep-intel', {
            body: {
              domain: normalizedDomain,
              html: homepageHtml,
              validatedPaths,
            },
          });

          if (!intelError && intelData) {
            deepIntel = intelData;
            setState(prev => ({ ...prev, deepIntel }));

            addLog(`[JS] ${intelData.stats.jsFilesParsed} scripts parsed`, 'js');
            addLog(`[AI] ${intelData.stats.endpointsExtracted} endpoints extracted`, 'intel');
            addLog(`[CRAWL] ${intelData.stats.pagesCrawled ?? 0} pages crawled, ${intelData.stats.discoveredPaths ?? 0} real paths discovered`, 'intel');
            addLog(`[RECURSIVE] ${intelData.recursiveExpansions?.length || 0} expansion paths`, 'recursive');
            addLog(`[FILES] ${intelData.stats.backupVariantsGenerated} backup/config variants`, 'sensitive');

            // Scan the crawl output too, not just JS-mined endpoints: real
            // links, robots rules, sitemap URLs and admin candidates are the
            // highest-signal paths a site can expose.
            const intelPaths = [...new Set([
              ...(intelData.adminCandidates || []),
              ...(intelData.discoveredPaths || []),
              ...(intelData.extractedEndpoints || []),
              ...(intelData.hiddenPaths || []),
              ...(intelData.apiRoutes || []),
            ])].slice(0, 150);

            if (intelPaths.length > 0 && !isAbortedRef.current && (scanMode === 'admin' || scanMode === 'both')) {
              addLog(`[REQUEST] Scanning ${intelPaths.length} intelligence-extracted paths...`, 'request');

              for (let i = 0; i < intelPaths.length; i += batchSize) {
                if (isAbortedRef.current) break;

                const batch = intelPaths.slice(i, i + batchSize);

                try {
                  const { data: scanResults, error: scanError } = await localApi.invoke('scan-paths', {
                    body: { domain: normalizedDomain, paths: batch, baseline, source: 'intel', scanMode },
                  });

                  if (!scanError) {
                    for (const result of scanResults.results || []) {
                      result.source = 'intel';
                      processResult(result, 'intel', foundPaths, addLog);
                      if (result.matchesBaseline) totalFiltered++;
                      if (result.isValidAdmin) totalValidated++;
                      intelPathsScanned++;
                    }
                  }

                  setState(prev => ({
                    ...prev,
                    progress: 55 + Math.round((i / intelPaths.length) * 15),
                    foundPaths: [...foundPaths],
                    validatedCount: totalValidated,
                    filteredCount: totalFiltered,
                    intelPathsScanned,
                  }));

                } catch { /* ignore */ }

                await new Promise(resolve => setTimeout(resolve, 30));
              }
            }

            addLog(`[RESULT] Intel: ${intelPathsScanned} paths scanned, ${foundPaths.filter(p => p.source === 'intel').length} validated`, 'success');
          }
        } catch (intelError) {
          addLog(`[WARNING] Deep intelligence skipped: ${intelError instanceof Error ? intelError.message : 'Unknown error'}`, 'warning');
        }
      }

      let sensitiveFiles: SensitiveFileResult[] = [];

      // ─── PHASE 6: Sensitive File Discovery ──────────────────
      if (scanMode === 'files' || scanMode === 'both') {
        addLog('', 'info');
        const filePhaseLabel = scanMode === 'files' ? '[PHASE 3] Sensitive File Discovery' : '[PHASE 6] Sensitive File Discovery';
        const fileProgress = scanMode === 'files' ? 35 : 75;
        setState(prev => ({ ...prev, status: 'sensitive', progress: fileProgress }));
        addLog(filePhaseLabel, 'sensitive');
        addLog('─'.repeat(56), 'info');
        addLog('[PIPELINE] Request → Redirect → Baseline → Signature → Confidence', 'analysis');

        const additionalPaths: string[] = [];
        const loadedWordlists = state.loadedWordlists;

        // In files-only mode the admin engine never runs, so user-supplied
        // custom paths must be handed to the file scanner directly.
        if (scanMode === 'files' && customPaths.length > 0) {
          additionalPaths.push(...customPaths.slice(0, 1000));
        }

        if (loadedWordlists) {
          if (loadedWordlists.logFiles) additionalPaths.push(...loadedWordlists.logFiles.slice(0, 150));
          if (loadedWordlists.backupFiles) additionalPaths.push(...loadedWordlists.backupFiles.slice(0, 300));
          if (loadedWordlists.sensitiveFiles) additionalPaths.push(...loadedWordlists.sensitiveFiles.slice(0, 300));
          if (loadedWordlists.cgiFiles) additionalPaths.push(...loadedWordlists.cgiFiles.slice(0, 200));
          if (loadedWordlists.backupPaths) additionalPaths.push(...loadedWordlists.backupPaths.slice(0, 200));

          if (additionalPaths.length > 0) {
            addLog(`[WORDLIST] ${additionalPaths.length} paths from bundled wordlists (logs, backups, sensitive, cgi, paths)`, 'intel');
          }
        }

        // Feed the crawl output into the file scanner. These are paths the site
        // itself exposed (sitemap, robots, links, JS, comments) plus generated
        // backup/config variants — far higher signal than a generic wordlist.
        let discoveredSitePaths: string[] = [];
        if (deepIntel) {
          const siteDiscovered = [
            ...(deepIntel.fileCandidates || []),
            ...(deepIntel.backupVariants || []),
            ...(deepIntel.configVariants || []),
            ...(deepIntel.discoveredPaths || []).filter(p => !/\.(?:css|js|mjs|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|eot|map|mp4|webm|mp3|wav)$/i.test(p)),
          ];
          const uniqueDiscovered = [...new Set(siteDiscovered)].slice(0, 400);
          discoveredSitePaths = uniqueDiscovered;
          if (uniqueDiscovered.length > 0) {
            additionalPaths.push(...uniqueDiscovered);
            addLog(`[CRAWL] ${uniqueDiscovered.length} site-discovered paths added to file scan`, 'intel');
          }
        }

        const { data: sensitiveData, error: sensitiveError } = await (async () => {
          try {
            const response = await fetch('/api/scan-sensitive-files', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ domain: normalizedDomain, customPaths, additionalPaths, discoveredPaths: discoveredSitePaths }),
              signal: abortControllerRef.current?.signal,
            });

            if (!response.ok) {
              const errText = await response.text();
              let errMsg = `HTTP ${response.status}`;
              try { errMsg = JSON.parse(errText).error || errMsg; } catch { /* ignore */ }
              return { data: null, error: new Error(errMsg) };
            }

            const contentType = response.headers.get('content-type') || '';

            if (contentType.includes('text/event-stream') && response.body) {
              // SSE streaming — process live results
              const reader = response.body.getReader();
              const decoder = new TextDecoder();
              let buffer = '';
              let currentEvent = '';
              let finalData: unknown = null;
              let streamError: string | null = null;
              let reportedTotal = 0;

              while (true) {
                const { done, value } = await reader.read();
                if (value) {
                  buffer += decoder.decode(value, { stream: !done });
                }

                const lines = buffer.split(/\r?\n/);
                buffer = lines.pop() || '';

                for (const line of lines) {
                  if (line.startsWith('event: ')) {
                    currentEvent = line.slice(7).trim();
                  } else if (line.startsWith('data: ')) {
                    try {
                      const data = JSON.parse(line.slice(6));

                      if (currentEvent === 'progress') {
                        const msg = data.message || '';
                        if (data.phase === 'baseline') {
                          addLog(`[BASELINE] ${msg}`, 'info');
                        } else if (data.phase === 'scanning') {
                          if (typeof data.total === 'number') reportedTotal = data.total;
                          // Update the corpus counters immediately (even at
                          // tested=0) so files-only mode never sits at 0/—.
                          const tested = typeof data.tested === 'number' ? data.tested : 0;
                          setState(prev => ({
                            ...prev,
                            ...(scanMode === 'files'
                              ? {
                                scannedPaths: typeof data.tested === 'number' ? data.tested : prev.scannedPaths,
                                totalPaths: typeof data.total === 'number' ? data.total : prev.totalPaths,
                              }
                              : {}),
                            ...(tested > 0
                              ? {
                                progress: scanMode === 'files'
                                  ? 35 + Math.round((tested / Math.max(1, data.total)) * 55)
                                  : 75 + Math.round((tested / Math.max(1, data.total)) * 15),
                              }
                              : {}),
                          }));
                          if (tested > 0 && (tested % 40 === 0 || tested === data.total)) {
                            addLog(`[SCAN] ${msg}`, 'info');
                          }
                        }
                      } else if (currentEvent === 'probe') {
                        // Per-path outcome — the real request stream, including
                        // misses and rejections, so "not found" is explainable.
                        const path = String(data.path || '?');
                        const status = typeof data.status === 'number' && data.status > 0 ? `HTTP ${data.status}` : 'no response';
                        const mime = String(data.contentType || '').split(';')[0].trim();
                        const size = typeof data.bytes === 'number' && data.bytes > 0 ? `${data.bytes} B` : '';
                        const detail = [status, mime, size].filter(Boolean).join(' · ');
                        const reason = data.reason ? ` — ${data.reason}` : '';

                        if (data.verdict === 'found') {
                          addLog(`[FILE] ${path} → ${detail}${reason}`, 'sensitive',
                            typeof data.status === 'number' ? data.status : undefined,
                            typeof data.confidence === 'number' ? data.confidence : undefined);
                        } else if (data.verdict === 'missing') {
                          addLog(`[MISS] ${path} → ${detail}`, 'info');
                        } else if (data.verdict === 'blocked') {
                          addLog(`[PROTECTED] ${path} → ${detail}${reason}`, 'warning');
                        } else if (data.verdict === 'rejected') {
                          addLog(`[REJECT] ${path} → ${detail}${reason}`, 'validation');
                        } else if (data.verdict === 'redirect') {
                          addLog(`[REDIRECT] ${path} → ${detail}${reason}`, 'redirect');
                        } else if (data.verdict === 'throttled') {
                          addLog(`[THROTTLE] ${path} → ${detail}${reason}`, 'waf');
                        } else {
                          addLog(`[ERROR] ${path} → ${detail}${reason}`, 'error');
                        }
                      } else if (currentEvent === 'result') {
                        // Live result — add to state immediately
                        sensitiveFiles.push(data);
                        setState(prev => ({
                          ...prev,
                          sensitiveFiles: [...prev.sensitiveFiles, data],
                        }));

                        const severityIcon = data.severity === 'critical' ? '🔴' :
                          data.severity === 'high' ? '🟠' :
                            data.severity === 'medium' ? '🟡' : '🟢';
                        addLog(`${severityIcon} ${data.path} [${data.severity?.toUpperCase()}] (${data.contentLength} bytes)`,
                          data.severity === 'critical' || data.severity === 'high' ? 'error' : 'warning');
                        if (data.validationReason) {
                          addLog(`  └─ ${data.validationReason}`, 'evidence');
                        }
                      } else if (currentEvent === 'complete') {
                        finalData = data;
                      } else if (currentEvent === 'error') {
                        streamError = data.error || 'Sensitive file scan failed';
                        addLog(`[ERROR] ${streamError}`, 'error');
                      }
                    } catch { /* ignore parse errors */ }
                  }
                }

                if (done) {
                  // Process remaining buffer
                  if (buffer.trim()) {
                    const remaining = buffer.split(/\r?\n/);
                    for (const line of remaining) {
                      if (line.startsWith('event: ')) {
                        currentEvent = line.slice(7).trim();
                      } else if (line.startsWith('data: ')) {
                        try {
                          const data = JSON.parse(line.slice(6));
                          if (currentEvent === 'complete') finalData = data;
                        } catch { /* ignore */ }
                      }
                    }
                  }
                  break;
                }
              }

              if (!finalData && streamError) {
                return { data: null, error: new Error(streamError) };
              }
              const completed = finalData as { results?: SensitiveFileResult[]; scannedCount?: number } | null;
              return {
                data: completed
                  ? { ...completed, scannedCount: completed.scannedCount ?? reportedTotal }
                  : { results: sensitiveFiles, scannedCount: reportedTotal },
                error: null,
              };
            } else {
              // JSON fallback
              const data = await response.json();
              if (data.error) return { data: null, error: new Error(data.error) };
              return { data, error: null };
            }
          } catch (err: unknown) {
            if (err instanceof Error && err.name === 'AbortError') return { data: null, error: null };
            return { data: null, error: err };
          }
        })();

        if (sensitiveError) {
          addLog(`[WARNING] Sensitive file scan issue: ${getErrorMessage(sensitiveError)}`, 'warning');
        } else if (sensitiveData) {
          // Final reconciliation — the `complete` event is authoritative.
          const finalResults = (sensitiveData.results as SensitiveFileResult[] | undefined) || sensitiveFiles;
          sensitiveFiles = finalResults;

          const scannedTotal = sensitiveData.scannedCount || 0;
          const totalTested = (sensitiveData as { totalPaths?: number }).totalPaths || scannedTotal;
          const scanOrigin = (sensitiveData as { origin?: string }).origin;

          setState(prev => ({
            ...prev,
            sensitiveFiles: finalResults,
            ...(scanMode === 'files'
              ? { scannedPaths: scannedTotal, totalPaths: totalTested }
              : {}),
          }));

          if (scanOrigin) {
            addLog(`[SCOPE] Canonical origin: ${scanOrigin}`, 'info');
          }
          addLog(`[SCAN] Scanned ${scannedTotal} file paths across all categories`, 'info');
          const summary = (sensitiveData as { summary?: Record<string, number> }).summary;
          if (summary) {
            addLog(
              `[SUMMARY] found ${summary.found || 0} · missing ${summary.missing || 0} · protected ${summary.blocked || 0} · rejected ${summary.rejected || 0} · redirects ${summary.redirect || 0} · throttled ${summary.throttled || 0} · errors ${summary.error || 0}`,
              'info'
            );
            if (sensitiveFiles.length === 0 && (summary.rejected || 0) > (summary.missing || 0)) {
              addLog('[HINT] Most paths answered with content that failed proof (soft-404 / HTML / generic page). Only verified sensitive content is reported as a finding.', 'analysis');
            }
          }

          if (sensitiveFiles.length > 0) {
            const critCount = sensitiveFiles.filter(f => f.severity === 'critical').length;
            const highCount = sensitiveFiles.filter(f => f.severity === 'high').length;
            const medCount = sensitiveFiles.filter(f => f.severity === 'medium').length;
            const lowCount = sensitiveFiles.filter(f => f.severity === 'low').length;
            addLog(`[RESULT] Found ${sensitiveFiles.length} exposed files — 🔴${critCount} Critical | 🟠${highCount} High | 🟡${medCount} Medium | 🟢${lowCount} Low`, 'warning');
          } else {
            addLog('[RESULT] No exposed sensitive files detected', 'success');
          }
        }

        if (scanMode === 'files') {
          setState(prev => ({ ...prev, progress: 90 }));
        }
      }

      addLog('', 'info');

      // ─── AI Security Analysis ──────────────────────
      // For files-only mode, skip AI analysis — results are evidence-based
      let analysis: ScanAnalysis;

      if (scanMode === 'files') {
        // Files-only: build a direct summary without calling AI
        addLog('[PHASE 4] Results Summary', 'info');
        addLog('─'.repeat(56), 'info');

        const critFiles = sensitiveFiles.filter(f => f.severity === 'critical');
        const highFiles = sensitiveFiles.filter(f => f.severity === 'high');
        const riskLevel = critFiles.length > 0 ? 'CRITICAL' : highFiles.length > 0 ? 'HIGH' : sensitiveFiles.length > 0 ? 'MEDIUM' : 'LOW';
        const score = critFiles.length > 0 ? 90 : highFiles.length > 0 ? 70 : sensitiveFiles.length > 0 ? 40 : 10;

        analysis = {
          riskLevel,
          confidenceScore: score,
          mostLikelyAdminUrl: null,
          cmsDetected: techFingerprint.cms || null,
          securityRecommendations: [
            sensitiveFiles.length > 0 ? 'Immediately restrict access to all exposed sensitive files' : 'No sensitive files exposed — good security posture',
            critFiles.length > 0 ? 'URGENT: Critical credential/database files are publicly accessible' : 'No critical credential files found',
            'Implement proper .htaccess/nginx rules to block access to backup and config files',
          ],
          technicalExplanation: `File Discovery scan found ${sensitiveFiles.length} exposed files (${critFiles.length} critical, ${highFiles.length} high). Each file was validated using MIME type checking, entropy analysis, keyword matching, and baseline comparison.`,
          summary: `Sensitive file scan of ${normalizedDomain} discovered ${sensitiveFiles.length} exposed files. Risk: ${riskLevel}.`,
          validatedPaths: 0,
          falsePositivesFiltered: 0,
        };
      } else {
        // Admin or Both mode: call AI for full analysis
        const analysisPhaseLabel = '[PHASE 7] AI Security Analysis';
        setState(prev => ({ ...prev, status: 'analyzing', progress: 90 }));
        addLog(analysisPhaseLabel, 'info');
        addLog('─'.repeat(56), 'info');

        const settings = useSettingsStore.getState();
        const apiKeys = {
          gemini: settings.geminiApiKey,
          groq: settings.groqApiKey,
          nvidia: settings.nvidiaApiKey
        };

        // Counts must reflect unique validated endpoints, not per-attempt
        // duplicates created by overlapping scan phases.
        totalValidated = foundPaths.filter(r => r.isValidAdmin).length;

        const { data: analysisData, error: analysisError } = await localApi.invoke('analyze-results', {
          body: {
            domain: normalizedDomain,
            results: foundPaths,
            wordlist,
            baseline,
            techFingerprint,
            sensitiveFiles,
            deepIntel,
            apiKeys,
            scanStats: {
              scanned: aiPaths.length + customPaths.length + intelPathsScanned,
              filtered: totalFiltered,
              validated: totalValidated,
              wafBlocked: wafDetections,
              sensitiveFound: sensitiveFiles.length,
            },
          },
        });

        if (analysisError) throw new Error(getErrorMessage(analysisError));
        analysis = analysisData;
      }

      // Summary
      addLog('', 'info');
      addLog('╔══════════════════════════════════════════════════════════╗', 'info');
      addLog('║  SCAN COMPLETE — AuthHunt v4.1                          ║', 'info');
      addLog('╚══════════════════════════════════════════════════════════╝', 'info');

      addLog(`[RESULT] Technology: ${techFingerprint.cms || techFingerprint.framework || 'Unknown'}`, 'result');
      if (scanMode !== 'files') {
        addLog(`[RESULT] Paths scanned: ${aiPaths.length + customPaths.length}`, 'result');
        addLog(`[RESULT] Intel paths: ${intelPathsScanned}`, 'result');
        addLog(`[RESULT] Soft-404 filtered: ${totalFiltered}`, 'result');
        addLog(`[RESULT] WAF blocks: ${wafDetections}`, wafDetections > 0 ? 'waf' : 'result');
        addLog(`[RESULT] Validated admin endpoints: ${totalValidated}`, 'result');
      }
      if (scanMode !== 'admin') {
        addLog(`[RESULT] Sensitive files found: ${sensitiveFiles.length}`, sensitiveFiles.length > 0 ? 'warning' : 'result');
      }

      const riskLogType = analysis.riskLevel === 'CRITICAL' ? 'error' :
        analysis.riskLevel === 'HIGH' ? 'error' :
          analysis.riskLevel === 'MEDIUM' ? 'warning' : 'success';
      addLog(`[CLASSIFICATION] Risk: ${analysis.riskLevel} (${analysis.confidenceScore}% confidence)`, riskLogType);

      if (analysis.mostLikelyAdminUrl) {
        addLog(`[RESULT] Primary Admin: ${analysis.mostLikelyAdminUrl}`, 'success');
      }

      addLog('─'.repeat(56), 'info');
      addLog('[✓] Assessment completed.', 'success');

      const endTime = new Date();

      setState(prev => ({
        ...prev,
        status: 'complete',
        analysis,
        progress: 100,
        endTime,
        deepIntel,
        intelPathsScanned,
      }));

      // Persist scan history (optional, non-blocking)
      saveScanHistory({
        domain: normalizedDomain,
        scanMode,
        status: 'complete',
        validatedCount: totalValidated,
        filteredCount: totalFiltered,
        sensitiveFilesCount: sensitiveFiles.length,
        riskLevel: analysis.riskLevel,
        confidenceScore: analysis.confidenceScore,
        durationMs: endTime.getTime() - (startTime.getTime() || endTime.getTime()),
        technologies: techFingerprint?.technologies || [],
      }).catch(() => { /* silently ignore */ });

    } catch (error) {
      const errorMessage = error instanceof Error ? error.message : 'Unknown error occurred';
      addLog(`[ERROR] ${errorMessage}`, 'error');
      setState(prev => ({
        ...prev,
        status: 'error',
        error: errorMessage,
        endTime: new Date(),
      }));
    }
  }, [addLog, resetScan, state.loadedWordlists]);

  const stopScan = useCallback(() => {
    isAbortedRef.current = true;
    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
    }
    setState(prev => ({
      ...prev,
      status: 'complete',
      endTime: new Date(),
    }));
  }, []);

  return {
    state,
    startScan,
    stopScan,
    resetScan,
    setCustomWordlistPaths,
    isScanning: ['fingerprinting', 'baseline', 'generating', 'scanning', 'intel', 'sensitive', 'analyzing'].includes(state.status),
  };
}

// Process a single result with evidence-based logging
function resultKey(path: string): string {
  return (path || '').split('?')[0].replace(/\/+$/, '').toLowerCase() || '/';
}

// Global de-duplication: the same endpoint can surface from AI, custom, intel,
// and recursive phases. Keep one row per path, preferring the highest
// confidence version so counts and UI cards stay accurate.
function pushUniqueResult(list: ScanResult[], result: ScanResult): void {
  const key = resultKey(result.path);
  const idx = list.findIndex(r => resultKey(r.path) === key);
  if (idx === -1) {
    list.push(result);
  } else if ((result.confidenceScore || 0) > (list[idx].confidenceScore || 0)) {
    list[idx] = result;
  }
}

function processResult(
  result: ScanResult,
  source: 'ai' | 'wordlist' | 'tech' | 'intel',
  foundPaths: ScanResult[],
  addLog: (message: string, type: TerminalLog['type'], statusCode?: number, confidence?: number, redirectChain?: string) => void
) {
  const chainDisplay = result.redirectChain && result.redirectChain.length > 1
    ? result.redirectChain.map(h => `${h.status}`).join('→')
    : '';

  // QUALITY GATE: Silently filter baseline matches
  if (result.matchesBaseline) {
    return;
  }

  // WAF detection logging
  if (result.wafDetected) {
    addLog(`[WAF] ${result.path} → blocked by ${result.wafType || 'WAF'}`, 'waf');
    return;
  }

  // Show verified results with evidence
  if (result.isValidAdmin && result.confidenceScore && result.confidenceScore >= 80) {
    addLog(`[REQUEST] ${result.path}`, 'request');
    if (chainDisplay) {
      addLog(`  [REDIRECT] ${chainDisplay}`, 'redirect');
    }
    addLog(`  [CLASSIFICATION] ${result.finalClassification || 'VERIFIED'}`, 'classification');
    addLog(`  [EVIDENCE] ${result.confidenceReason}`, 'evidence');
    addLog(`  [RESULT] ✓✓ VERIFIED (${result.confidenceScore}%) [${source}]`, 'success', result.statusCode, result.confidenceScore);
    pushUniqueResult(foundPaths, result);
  } else if (result.isValidAdmin && result.confidenceScore && result.confidenceScore >= 50) {
    addLog(`[REQUEST] ${result.path}`, 'request');
    if (chainDisplay) {
      addLog(`  [REDIRECT] ${chainDisplay}`, 'redirect');
    }
    addLog(`  [EVIDENCE] ${result.confidenceReason}`, 'evidence');
    addLog(`  [RESULT] ✓ PROBABLE (${result.confidenceScore}%) [${source}]`, 'warning', result.statusCode, result.confidenceScore);
    pushUniqueResult(foundPaths, result);
  } else if (result.isValidAdmin) {
    addLog(`[REQUEST] ${result.path} → REVIEW (${result.confidenceScore}%) [${source}]`, 'scan', result.statusCode, result.confidenceScore);
    pushUniqueResult(foundPaths, result);
  }
}
