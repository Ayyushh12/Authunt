// Technology fingerprint for adaptive scanning — v4
export interface TechEvidence {
  signal: string;
  source: 'header' | 'html' | 'cookie' | 'js' | 'directory' | 'behavior';
  detail: string;
}

export interface DetectedTechnology {
  name: string;
  confidence: number;
  evidence: TechEvidence[];
  category: 'cms' | 'framework' | 'server' | 'language' | 'hosting' | 'waf' | 'panel';
  version?: string;
}

export interface TechFingerprint {
  server: string | null;
  backend: string | null;
  cms: string | null;
  framework: string | null;
  adminFramework: string | null;
  confidence: number;
  headers: Record<string, string>;
  technologies: string[];
  recommendedPaths: string[];
  detectedStack?: DetectedTechnology[];
}

// Baseline fingerprint for detecting fake 404s
export interface BaselineFingerprint {
  statusCode: number;
  contentLength: number;
  title: string;
  htmlHash: string;
  headers: Record<string, string>;
  isCustom404: boolean;
  bodySignature?: string;
  commonPatterns?: string[];
  // v5 soft-404 / catch-all metadata
  firstStatusCode?: number;
  finalStatusCode?: number;
  isSoft404?: boolean;
  redirectLocation?: string | null;
  isCatchAllRedirect?: boolean;
  catchAllAuthRedirect?: boolean;
  notFoundTokens?: string[];
}

// Redirect hop in chain resolution
export interface RedirectHop {
  url: string;
  status: number;
  statusText: string;
  rfcMeaning?: string;
}

// Sensitive file discovery result
export interface SensitiveFileResult {
  url: string;
  path: string;
  statusCode: number;
  contentLength: number;
  mimeType: string;
  category: 'config' | 'backup' | 'git' | 'log' | 'database' | 'credentials' | 'source' | 'cgi' | 'leak';
  severity: 'critical' | 'high' | 'medium' | 'low';
  isValid: boolean;
  validationReason: string;
  validationSteps?: string[];
  entropy?: number;
  preview?: string;
  fullContent?: string;
  confidenceScore?: number;
  validationMethod?: string;
  finalUrl?: string;
}

// Deep Intelligence result
export interface DeepIntelResult {
  extractedEndpoints: string[];
  jsFiles: string[];
  hiddenPaths: string[];
  apiRoutes: string[];
  internalLinks: string[];
  backupVariants: string[];
  configVariants: string[];
  discoveredPaths: string[];
  adminCandidates: string[];
  fileCandidates: string[];
  robotsPaths: string[];
  sitemapPaths: string[];
  securityTxt: string | null;
  recursiveExpansions: string[];
  totalIntelPaths: number;
  stats: {
    jsFilesParsed: number;
    endpointsExtracted: number;
    backupVariantsGenerated: number;
    apiRoutesFound: number;
    pagesCrawled: number;
    discoveredPaths: number;
  };
}

// Enhanced scan result with full redirect chain and RFC classification — v4
export interface ScanResult {
  url: string;
  path: string;
  statusCode: number;
  finalStatusCode?: number;
  responseTime: number;
  contentLength: number;
  redirectUrl?: string;
  redirectChain?: RedirectHop[];
  headers?: Record<string, string>;
  // Fingerprinting fields
  title?: string;
  hasLoginForm?: boolean;
  hasPasswordField?: boolean;
  hasCsrfToken?: boolean;
  hasAuthHeader?: boolean;
  frameworkHints?: string[];
  matchesBaseline?: boolean;
  confidenceScore?: number;
  confidenceReason?: string;
  isValidAdmin?: boolean;
  // Enhanced status behavior
  statusBehavior?: string;
  validationMethod?: string;
  source?: 'ai' | 'wordlist' | 'tech' | 'intel';
  protocol?: 'http' | 'https';
  // RFC-accurate classification
  rfcClassification?: string;
  cacheValidated?: boolean;
  // WAF detection
  wafDetected?: boolean;
  wafType?: string;
  isSoft404?: boolean;
  // Verification trail
  verificationSteps?: string[];
  // Result categorization
  category?: 'admin' | 'auth' | 'api' | 'file' | 'internal' | 'info';
  // v4 final classification
  finalClassification?: 'VERIFIED_ADMIN' | 'PROTECTED_RESOURCE' | 'POSSIBLE_ENDPOINT' | 'SOFT_404' | 'RATE_LIMITED' | 'ERROR_BACKEND' | 'WAF_PROTECTED' | 'NETWORK_ERROR';
  mimeType?: string;
  downloadHeaders?: boolean;
  contentPreview?: string;
}

export interface PathInsight {
  path: string;
  whyItMatters: string;
  verify: string[];
}

export interface AnalysisAiMeta {
  assisted: boolean;
  provider: string;
  model: string;
  latencyMs: number;
  cached: boolean;
  degraded: boolean;
  reason?: string;
}

export interface ScanAnalysis {
  riskLevel: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  confidenceScore: number;
  mostLikelyAdminUrl: string | null;
  cmsDetected: string | null;
  securityRecommendations: string[];
  technicalExplanation: string;
  summary: string;
  baselineInfo?: string;
  validatedPaths?: number;
  falsePositivesFiltered?: number;
  attackSurfaceScore?: number;
  vulnerabilityChains?: string[];
  zeroDay?: string[];
  pathInsights?: PathInsight[];
  ai?: AnalysisAiMeta;
}

export interface WordlistGeneration {
  highProbability: string[];
  mediumProbability: string[];
  lowProbability: string[];
  experimentalProbability?: string[];
  totalPaths: number;
  tiers?: {
    tier1: number;
    tier2: number;
    tier3: number;
    tier4: number;
  };
  detectedTechnologies?: string[];
  reasoning: string;
  generationMethod?: string;
  stopCondition?: string;
}

export interface TerminalLog {
  id: string;
  timestamp: Date;
  message: string;
  type: 'info' | 'success' | 'warning' | 'error' | 'scan' | 'baseline' | 'validation' | 'tech' | 'sensitive' | 'request' | 'redirect' | 'analysis' | 'result' | 'intel' | 'js' | 'recursive' | 'waf' | 'evidence' | 'classification';
  statusCode?: number;
  confidence?: number;
  redirectChain?: string;
}

export interface ScanState {
  status: 'idle' | 'fingerprinting' | 'baseline' | 'generating' | 'scanning' | 'intel' | 'sensitive' | 'analyzing' | 'complete' | 'error';
  domain: string;
  progress: number;
  totalPaths: number;
  scannedPaths: number;
  foundPaths: ScanResult[];
  logs: TerminalLog[];
  wordlist: WordlistGeneration | null;
  analysis: ScanAnalysis | null;
  error: string | null;
  startTime: Date | null;
  endTime: Date | null;
  baseline: BaselineFingerprint | null;
  techFingerprint: TechFingerprint | null;
  sensitiveFiles: SensitiveFileResult[];
  validatedCount: number;
  filteredCount: number;
  customWordlistPaths: string[];
  deepIntel: DeepIntelResult | null;
  intelPathsScanned: number;
  scanMode: 'admin' | 'files' | 'both';
  // Loaded wordlists from public folder
  loadedWordlists?: {
    cgiFiles: string[];
    logFiles: string[];
    backupFiles: string[];
    backupPaths: string[];
    sensitiveFiles: string[];
  };
}
