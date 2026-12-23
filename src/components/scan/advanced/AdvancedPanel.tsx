import { useState } from 'react';
import {
  ShieldTask20Filled,
  GlobeSearch20Regular,
  GlobeSearch20Filled,
  ShieldKeyhole20Regular,
  ShieldKeyhole20Filled,
  WindowShield20Regular,
  WindowShield20Filled,
  GlobeShield20Regular,
  GlobeShield20Filled,
  AppsShield20Regular,
  AppsShield20Filled,
  ArchiveClock20Regular,
  ArchiveClock20Filled,
  Cookies20Regular,
  Cookies20Filled,
  WindowDevTools20Regular,
  WindowDevTools20Filled,
  Gauge20Regular,
  Gauge20Filled,
  Bot20Regular,
  Bot20Filled,
  DocumentKey20Regular,
  DocumentKey20Filled,
  ArrowRouting20Regular,
  ArrowRouting20Filled,
  Code20Regular,
  Code20Filled,
  ChevronRight16Regular,
} from '@fluentui/react-icons';
import { cn } from '@/lib/utils';
import { AdvancedScan, type FeatureInfo } from './AdvancedScan';

const advancedFeatures: FeatureInfo[] = [
  {
    id: 'fuzzer',
    name: 'Deep URL Fuzzer',
    icon: GlobeSearch20Regular,
    activeIcon: GlobeSearch20Filled,
    category: 'Discovery',
    desc: 'Calibrated endpoint and hidden-parameter discovery from robots, sitemaps, links, corpus paths and mutations',
    tags: ['robots.txt', 'sitemap', 'soft-404 filter', 'parameters'],
    budget: '≤48s',
    evidence:
      'Only paths with a content proof are reported. Static assets, standard metadata and soft-404 / SPA shells are filtered against a baseline. A hidden parameter must differ from two random-parameter controls, so query-echo pages are not reported.',
    note: 'The optional hint only seeds candidate paths; deterministic rules and content validation still decide what counts.',
  },
  {
    id: '403-engine',
    name: '403/401 Heuristic Engine',
    icon: ShieldKeyhole20Regular,
    activeIcon: ShieldKeyhole20Filled,
    category: 'Authorization',
    desc: 'Authorization-boundary probing with the canonical bypass core',
    tags: ['Path Encoding', 'Header Injection', 'Methods'],
    budget: '≤45s',
    evidence:
      'Delegates to the canonical bypass core. A 200 response must differ from the baseline and control, otherwise no bypass is claimed.',
    note: 'Already-public pages exit early with an explanation. Only genuinely 401/403/redirect-protected paths are attacked.',
  },
  {
    id: 'csrf',
    name: 'CSRF Token Tracker',
    icon: WindowShield20Regular,
    activeIcon: WindowShield20Filled,
    category: 'Request Integrity',
    desc: 'Differential token enforcement, token-removal/duplication and source-validation testing',
    tags: ['Form Parsing', 'Token Diff', 'HPP', 'Origin/Referer'],
    budget: '≤45s',
    evidence:
      'Enforcement is proven by comparing a valid token against randomised, blank, omitted, duplicate and literal "null" variants. A missing token alone is a review item, not a finding.',
    note: 'Destructive actions (logout, delete, revoke) are never submitted. CORS wildcard without credentials is informational.',
  },
  {
    id: 'waf',
    name: 'WAF Detection & Bypass',
    icon: GlobeShield20Regular,
    activeIcon: GlobeShield20Filled,
    category: 'WAF & Evasion',
    desc: 'Signature discovery and block-calibrated encoding, parameter-pollution and body-encapsulation evasion',
    tags: ['Cloudflare', 'AWS', 'Akamai', 'Imperva', 'F5', 'encodings'],
    budget: '≤45s',
    evidence:
      'Evasion is only tested against a rule that actually blocked the payload. A reflected payload is never called a bypass; SQL errors, canary reflection and file/command output are required for a confirmed result.',
    note: 'Passive mode only fingerprints headers and cookies; no attack payloads are sent.',
  },
  {
    id: 'nessus',
    name: 'Modular Scan Loader',
    icon: AppsShield20Regular,
    activeIcon: AppsShield20Filled,
    category: 'Exposure Audit',
    desc: 'Content-validated source-control, cloud-secret and management-file discovery',
    tags: ['.env', '.git', '.azure', '.docker', 'phpinfo', 'actuator'],
    budget: '≤40s',
    evidence:
      'Every candidate is re-validated with the canonical content rules. A 200 response, directory listing or generic error page is not a finding.',
    note: 'robots.txt, sitemap.xml and other standard metadata are intentionally not reported.',
  },
  {
    id: 'timestamp',
    name: 'Timestamp Injector',
    icon: ArchiveClock20Regular,
    activeIcon: ArchiveClock20Filled,
    category: 'Cache & Desync',
    desc: 'Cache poisoning, deception, delimiter confusion and PURGE analysis',
    tags: ['Cache Poisoning', 'Unkeyed Headers', 'Deception', 'PURGE'],
    budget: '≤45s',
    evidence:
      'Poisoning requires the canary to survive a same-key replay and a cache-hit signal (Age / X-Cache). Reflection alone is a warning.',
    note: 'Cache smuggling is informational only: it needs a desync-capable front end and a second request to prove.',
  },
  {
    id: 'cookie',
    name: 'Cookie & Auth Fetcher',
    icon: Cookies20Regular,
    activeIcon: Cookies20Filled,
    category: 'Session Cookies',
    desc: 'Session attribute, entropy and fixation checks',
    tags: ['HttpOnly', 'Secure', 'SameSite', 'JWT'],
    budget: '≤20s',
    evidence:
      'Only missing flags on session cookies, prefix violations and weak entropy are reported. Anonymous-session cookies are treated as observations.',
    note: 'SameSite=None is only an issue with an insecure context; analytics cookies are ignored by name and purpose.',
  },
  {
    id: 'cms',
    name: 'CMS Deep Scanner',
    icon: WindowDevTools20Regular,
    activeIcon: WindowDevTools20Filled,
    category: 'Stack & APIs',
    desc: 'Evidence-based CMS, plugin, API and management-endpoint exposure checks',
    tags: ['WordPress', 'Joomla', 'Drupal', 'GraphQL', 'Actuator'],
    budget: '≤45s',
    evidence:
      'Reuses the technology fingerprint layer. Only content-validated exposures (backup config, user API, XML-RPC, schema, management endpoint) are counted.',
    note: 'Plugin readmes and version banners are installation facts and observations, not vulnerabilities.',
  },
  {
    id: 'rate-limit',
    name: '429 Rate-Limit Bypasser',
    icon: Gauge20Regular,
    activeIcon: Gauge20Filled,
    category: 'Rate Control',
    desc: 'Burst testing and control-paired client-IP header and method bypass',
    tags: ['Burst Test', '429 Detect', 'X-Forwarded-For', 'X-Real-IP'],
    budget: '≤45s',
    evidence:
      'A bypass needs a still-limited control request plus a normal-page response from the spoofed request at the same moment.',
    note: 'No rate limiting observed is not a clean bill of health; distributed attacks may still be limited.',
  },
  {
    id: 'captcha',
    name: 'CAPTCHA Detection',
    icon: Bot20Regular,
    activeIcon: Bot20Filled,
    category: 'Anti-Bot Checks',
    desc: 'Engine discovery and empty-token enforcement test',
    tags: ['reCAPTCHA', 'hCaptcha', 'Turnstile'],
    budget: '≤45s',
    evidence:
      'An empty-token acceptance must return a success state. Engine presence in the page is an observation, not a weakness.',
    note: 'Destructive forms are skipped; ambiguous responses are not treated as enforcement failures.',
  },
  {
    id: 'jwt',
    name: 'DPoP/JWT/OAuth Detector',
    icon: DocumentKey20Regular,
    activeIcon: DocumentKey20Filled,
    category: 'Token & OAuth',
    desc: 'Claim review, alg:none, algorithm confusion, kid injection and weak-secret recovery',
    tags: ['JWT', 'OAuth', 'OIDC', 'alg:none', 'kid'],
    budget: '≤45s',
    evidence:
      'Active forgery tests only run after the valid token is proven to open a protected response. Discovered tokens are reviewed structurally only.',
    note: 'Off-origin jku/JWKS is never fetched, to avoid turning the scanner into an SSRF proxy. Weak HS256 secrets are matched offline against a curated corpus and target-derived guesses; no online brute force.',
  },
  {
    id: 'logger',
    name: 'Event Logger',
    icon: ArrowRouting20Regular,
    activeIcon: ArrowRouting20Filled,
    category: 'Method & CORS',
    desc: 'Method matrix, evaluated injection and CORS tracing',
    tags: ['Method Matrix', 'TRACE/XST', 'SSTI', 'Open Redirect', 'CORS'],
    budget: '≤45s',
    evidence:
      'TRACE needs a canary echo, SSTI needs evaluated output, and open redirect needs an off-origin Location that a control value does not produce.',
    note: 'PUT/DELETE/PATCH/POST are sent to a random non-existent path so real data cannot be modified.',
  },
  {
    id: 'injection',
    name: 'SQLi & File Disclosure',
    icon: Code20Regular,
    activeIcon: Code20Filled,
    category: 'Injection',
    desc: 'Database-error and known-file-content proof on URL parameters and GET form fields',
    tags: ['SQL error', 'LFI', 'Traversal', 'GET forms'],
    budget: '≤45s',
    evidence:
      'A database error must be absent from the untouched baseline and a random-parameter control. File disclosure must return a known OS-file marker. Reflected payloads, generic 500 pages and WAF blocks do not count.',
    note: 'Time-based blind probes are opt-in only and require two delayed probes plus a SLEEP(0) control. Destructive POST forms are never submitted.',
  },
];

export function AdvancedPanel() {
  const [activeFeature, setActiveFeature] = useState('fuzzer');
  const activeInfo = advancedFeatures.find((f) => f.id === activeFeature) || advancedFeatures[0];

  return (
    <div className="h-full flex flex-col gap-3 min-h-0">
      {/* Header */}
      <div className="flex items-center justify-between px-4 py-3 win-card shrink-0">
        <div className="flex items-center gap-3 min-w-0">
          <div className="w-9 h-9 rounded-lg win-subsurface flex items-center justify-center shrink-0 text-[var(--accent-text)]">
            <ShieldTask20Filled className="w-5 h-5" />
          </div>
          <div className="min-w-0">
            <h2 className="text-[15px] font-semibold text-foreground tracking-[-0.01em] truncate">
              Advanced Security Engine
            </h2>
            <p className="text-[12px] text-muted-foreground truncate">
              13 calibrated modules · evidence-gated validation
            </p>
          </div>
        </div>
      </div>

      {/* Master-Detail Split */}
      <div className="flex-1 flex flex-col min-[960px]:grid min-[960px]:grid-cols-[264px_minmax(0,1fr)] gap-3 min-h-0">
        {/* Module List */}
        <div className="win-card flex flex-col min-h-[96px] min-[960px]:min-h-0 overflow-hidden shrink-0">
          <div className="px-3.5 py-2.5 border-b border-[var(--border-divider)] shrink-0 flex items-center justify-between">
            <span className="text-[12.5px] font-semibold text-foreground">Modules</span>
            <span className="text-[11.5px] font-mono tabular-nums text-muted-foreground">
              {advancedFeatures.length}
            </span>
          </div>
          <div className="flex-1 overflow-x-auto min-[960px]:overflow-y-auto min-[960px]:overflow-x-hidden flex flex-row min-[960px]:flex-col custom-scrollbar p-1.5 gap-1.5 min-[960px]:gap-0.5">
            {advancedFeatures.map((feature) => {
              const Icon = feature.icon;
              const ActiveIcon = feature.activeIcon;
              const isActive = activeFeature === feature.id;

              return (
                <button
                  key={feature.id}
                  type="button"
                  onClick={() => setActiveFeature(feature.id)}
                  title={feature.name}
                  aria-current={isActive ? 'true' : undefined}
                  className={cn(
                    'win-press w-[200px] min-[960px]:w-full shrink-0 flex items-center gap-2.5 px-2.5 py-2 rounded-md text-left transition-colors group relative',
                    isActive
                      ? 'bg-[var(--surface-subtle-active)] text-foreground'
                      : 'text-muted-foreground hover:text-foreground hover:bg-[var(--surface-subtle-hover)]'
                  )}
                >
                  {isActive && (
                    <span
                      aria-hidden="true"
                      className="hidden min-[960px]:block absolute left-0 top-1/2 -translate-y-1/2 w-[3px] h-4 bg-[var(--accent-indicator)] rounded-r-sm"
                    />
                  )}
                  {isActive && (
                    <span
                      aria-hidden="true"
                      className="min-[960px]:hidden absolute bottom-0 left-1/2 -translate-x-1/2 w-6 h-[2px] bg-[var(--accent-indicator)] rounded-t-sm"
                    />
                  )}

                  <div
                    className={cn(
                      'w-7 h-7 rounded-md flex items-center justify-center shrink-0 border transition-colors',
                      isActive
                        ? 'bg-[var(--accent-tint)] border-[var(--accent-tint-border)] text-[var(--accent-text)]'
                        : 'bg-[var(--surface-control)] border-[var(--border-card)] text-muted-foreground group-hover:text-foreground'
                    )}
                  >
                    {isActive ? <ActiveIcon className="w-4 h-4" /> : <Icon className="w-4 h-4" />}
                  </div>

                  <div className="flex-1 min-w-0">
                    <div className="flex items-center justify-between gap-1.5">
                      <span
                        className={cn(
                          'text-[12.5px] truncate leading-tight',
                          isActive ? 'font-semibold text-foreground' : 'font-medium text-foreground/90'
                        )}
                      >
                        {feature.name}
                      </span>
                    </div>
                    <div className="flex items-center gap-1.5 mt-0.5 min-w-0">
                      <span className="text-[11.5px] font-medium text-muted-foreground truncate">
                        {feature.category}
                      </span>
                      <span className="text-[11.5px] text-muted-foreground/50 hidden min-[960px]:inline">
                        ·
                      </span>
                      <span className="text-[11.5px] font-mono tabular-nums text-muted-foreground/85 shrink-0 hidden min-[960px]:inline">
                        {feature.budget}
                      </span>
                    </div>
                  </div>

                  <ChevronRight16Regular
                    className={cn(
                      'w-3.5 h-3.5 shrink-0 transition-opacity hidden min-[960px]:block',
                      isActive
                        ? 'text-[var(--accent-text)] opacity-100'
                        : 'text-muted-foreground opacity-0 group-hover:opacity-70'
                    )}
                  />
                </button>
              );
            })}
          </div>
        </div>

        {/* Active Module Workbench */}
        <div className="win-card min-h-0 flex-1 flex flex-col overflow-hidden min-w-0">
          <AdvancedScan featureId={activeFeature} featureInfo={activeInfo} />
        </div>
      </div>
    </div>
  );
}
