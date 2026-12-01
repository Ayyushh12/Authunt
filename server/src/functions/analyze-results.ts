
import { callAI, extractJSON } from '../ai-provider.js';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, content-type',
};

function clampInt(value: unknown, min: number, max: number, fallback: number): number {
  const n = typeof value === 'number' ? value : Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.round(n)));
}

function asStringArray(value: unknown, max: number): string[] {
  if (!Array.isArray(value)) return [];
  return value
    .filter((v): v is string => typeof v === 'string')
    .map(v => v.trim())
    .filter(Boolean)
    .slice(0, max);
}

function sameUrl(a: string, b: string): boolean {
  try {
    const ua = new URL(a);
    const ub = new URL(b);
    return ua.host === ub.host && ua.pathname.replace(/\/+$/, '') === ub.pathname.replace(/\/+$/, '');
  } catch {
    return a.replace(/\/+$/, '') === b.replace(/\/+$/, '');
  }
}

/**
 * The LLM is advisory. This function enforces deterministic guardrails so the
 * final report can never claim HIGH/CRITICAL risk without concrete evidence,
 * cannot invent admin URLs that were not validated, and always returns a
 * well-formed object for the UI.
 */
function sanitizeAnalysis(raw: any, ctx: {
  validatedPaths: any[];
  criticalFiles: any[];
  highFiles: any[];
  sensitiveFiles: any[];
  results: any[];
  falsePositiveCount: number;
  techFingerprint: any;
}) {
  const RISK_ORDER = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
  const hasValidated = ctx.validatedPaths.length > 0;
  const hasCritical = ctx.criticalFiles.length > 0;
  const hasHigh = ctx.highFiles.length > 0;
  const hasSensitive = ctx.sensitiveFiles.length > 0;

  let riskLevel = RISK_ORDER.includes(String(raw?.riskLevel || '').toUpperCase())
    ? String(raw.riskLevel).toUpperCase()
    : 'LOW';

  // Deterministic risk floor/ceiling based on evidence, not model opinion.
  if (!hasValidated && !hasCritical && !hasHigh) {
    riskLevel = 'LOW';
  } else if (!hasValidated && !hasCritical) {
    riskLevel = 'MEDIUM';
  }
  if (riskLevel === 'CRITICAL' && !hasCritical) riskLevel = hasValidated ? 'HIGH' : hasHigh ? 'MEDIUM' : 'LOW';

  const maxConfidence = hasCritical ? 100 : hasValidated ? 90 : hasHigh ? 60 : 30;
  let confidenceScore = clampInt(raw?.confidenceScore, 0, 100, hasValidated ? 60 : hasCritical ? 80 : 20);
  confidenceScore = Math.min(confidenceScore, maxConfidence);

  // Keep risk and confidence coherent.
  if (riskLevel === 'CRITICAL' && confidenceScore < 70) riskLevel = 'HIGH';
  if (riskLevel === 'HIGH' && confidenceScore < 50) riskLevel = 'MEDIUM';
  if (riskLevel === 'MEDIUM' && confidenceScore < 25) riskLevel = 'LOW';

  const rankedValidated = [...ctx.validatedPaths].sort(
    (a, b) => (b.confidenceScore || 0) - (a.confidenceScore || 0)
  );

  // Never trust a model-invented URL. It must match a validated finding.
  let mostLikelyAdminUrl: string | null = null;
  const requestedUrl = typeof raw?.mostLikelyAdminUrl === 'string' ? raw.mostLikelyAdminUrl.trim() : '';
  if (requestedUrl && /^https?:\/\//i.test(requestedUrl)) {
    const match = rankedValidated.find(r =>
      (typeof r.url === 'string' && sameUrl(r.url, requestedUrl)) ||
      (typeof r.path === 'string' && requestedUrl.endsWith(r.path))
    );
    if (match) mostLikelyAdminUrl = match.url || requestedUrl;
  }
  if (!mostLikelyAdminUrl && rankedValidated.length > 0) {
    const top = rankedValidated[0];
    mostLikelyAdminUrl = top.url || null;
    if (!mostLikelyAdminUrl) riskLevel = riskLevel === 'CRITICAL' && !hasCritical ? 'HIGH' : riskLevel;
  }

  const fallbackRecommendations = hasCritical
    ? [
      'URGENT: Remove publicly accessible credential, database, or backup files',
      'Rotate any secrets that may have been exposed',
      'Block dotfiles and backup extensions at the reverse proxy',
    ]
    : hasValidated
      ? [
        'Review access controls on all discovered endpoints',
        'Enforce MFA and rate limiting on authentication surfaces',
        'Remove technology/version banners that aid reconnaissance',
      ]
      : hasHigh
        ? [
          'Restrict access to exposed configuration/version-control files',
          'Review file-system and web-server permissions',
          'Schedule periodic exposure audits',
        ]
        : [
          'Maintain current security controls',
          'Continue periodic monitoring',
        ];

  const recommendations = asStringArray(raw?.securityRecommendations, 8);
  const explanation = typeof raw?.technicalExplanation === 'string' && raw.technicalExplanation.trim()
    ? raw.technicalExplanation.trim().slice(0, 4000)
    : (hasValidated
      ? `Validated ${ctx.validatedPaths.length} admin/auth endpoint(s) after filtering false positives.` +
      (hasSensitive ? ` Additionally found ${ctx.sensitiveFiles.length} exposed file(s).` : '')
      : hasSensitive
        ? `No admin interfaces were validated. ${ctx.sensitiveFiles.length} exposed file(s) were confirmed, including ${ctx.criticalFiles.length} critical.`
        : `No admin interfaces or exposed files were confirmed. ${ctx.falsePositiveCount} false positive(s) filtered.`);

  const summary = typeof raw?.summary === 'string' && raw.summary.trim()
    ? raw.summary.trim().slice(0, 800)
    : (hasValidated
      ? `${ctx.validatedPaths.length} validated admin-related endpoint(s) found.`
      : hasSensitive
        ? `${ctx.sensitiveFiles.length} exposed file(s) found (${ctx.criticalFiles.length} critical).`
        : 'No confirmed admin interfaces or exposed files detected.');

  return {
    riskLevel,
    confidenceScore,
    attackSurfaceScore: clampInt(raw?.attackSurfaceScore, 0, 100, confidenceScore),
    mostLikelyAdminUrl,
    cmsDetected: typeof raw?.cmsDetected === 'string' && raw.cmsDetected.trim()
      ? raw.cmsDetected.trim()
      : (ctx.techFingerprint?.cms || null),
    vulnerabilityChains: asStringArray(raw?.vulnerabilityChains, 6),
    zeroDay: asStringArray(raw?.zeroDay, 6),
    securityRecommendations: recommendations.length > 0 ? recommendations : fallbackRecommendations,
    technicalExplanation: explanation,
    summary,
    validatedPaths: ctx.validatedPaths.length,
    falsePositivesFiltered: ctx.falsePositiveCount,
  };
}

export const handler = async (req: Request): Promise<Response> => {
  if (req.method === 'OPTIONS') {
    return new Response(null, { headers: corsHeaders });
  }

  try {
    const { domain, results, wordlist, baseline, techFingerprint, sensitiveFiles, deepIntel, apiKeys, scanStats } = await req.json();

    if (!domain) {
      return new Response(
        JSON.stringify({ error: 'Domain is required' }),
        { status: 400, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
      );
    }

    // AI analysis handled by centralized ai-provider module

    console.log(`[AuthHunt] Analyzing results for ${domain}`);

    // Filter to only validated admin paths
    const validatedPaths = results.filter((r: any) => r.isValidAdmin === true);
    // Align AI-facing tiers with the UI: >=80 verified, >=50 probable.
    const highConfidence = validatedPaths.filter((r: any) => r.confidenceScore >= 80);
    const mediumConfidence = validatedPaths.filter((r: any) => r.confidenceScore >= 50 && r.confidenceScore < 80);
    const falsePositives = results.filter((r: any) => r.matchesBaseline === true);
    // The frontend tracks how many responses actually got filtered during the
    // scan; `results` only contains survivors, so prefer the real statistic.
    const falsePositiveCount = Number.isFinite(Number(scanStats?.filtered))
      ? Math.max(0, Math.round(Number(scanStats.filtered)))
      : falsePositives.length;

    const criticalFiles = (sensitiveFiles || []).filter((f: any) => f.severity === 'critical');
    const highFiles = (sensitiveFiles || []).filter((f: any) => f.severity === 'high');

    // Build technology evidence section
    let techSection = 'No technology fingerprint available.';
    if (techFingerprint) {
      const techs = techFingerprint.technologies || [];
      const detectedStack = techFingerprint.detectedStack || [];
      techSection = `Detected technologies: ${techs.join(', ') || 'none'}
Server: ${techFingerprint.server || 'unknown'} | Backend: ${techFingerprint.backend || 'unknown'}
CMS: ${techFingerprint.cms || 'none'} | Framework: ${techFingerprint.framework || 'none'}
Detection confidence: ${techFingerprint.confidence}%
${detectedStack.slice(0, 5).map((t: any) =>
        `  • ${t.name} (${t.confidence}%) — ${t.evidence.slice(0, 2).map((e: any) => e.detail).join(', ')}`
      ).join('\n')}`;
    }

    // Build sensitive files section
    let sensitiveSection = 'No sensitive files discovered.';
    if (sensitiveFiles && sensitiveFiles.length > 0) {
      sensitiveSection = `${sensitiveFiles.length} sensitive files found:
${criticalFiles.length} CRITICAL, ${highFiles.length} HIGH severity
${sensitiveFiles.slice(0, 8).map((f: any) =>
        `  • ${f.path} [${f.severity.toUpperCase()}] — ${f.validationReason}`
      ).join('\n')}`;
    }

    // Build deep intel section  
    let intelSection = '';
    if (deepIntel) {
      intelSection = `\nDEEP INTELLIGENCE:
- JS files parsed: ${deepIntel.stats?.jsFilesParsed || 0}
- Endpoints extracted: ${deepIntel.stats?.endpointsExtracted || 0}
- API routes found: ${deepIntel.stats?.apiRoutesFound || 0}
- Total intel paths: ${deepIntel.totalIntelPaths || 0}`;
    }

    const prompt = `You are a SENIOR OFFENSIVE SECURITY ANALYST performing a thorough attack surface assessment for "${domain}".

TECHNOLOGY FINGERPRINT:
${techSection}

BASELINE DETECTION:
${baseline ? `- Status: ${baseline.statusCode} | Custom 404: ${baseline.isCustom404}
- Content length: ${baseline.contentLength} bytes | Title: "${baseline.title || 'none'}"
- Responses matching this fingerprint were filtered as false positives.` : 'No baseline established'}

VALIDATED ADMIN FINDINGS (passed multi-step fingerprint analysis):
${validatedPaths.length > 0 ? JSON.stringify(validatedPaths.map((r: any) => ({
      path: r.path,
      status: r.finalStatusCode || r.statusCode,
      content_length: r.contentLength || 0,
      baseline_length: baseline?.contentLength || 0,
      title: r.title || null,
      redirect: r.redirectChain && r.redirectChain.length > 0 ? r.redirectChain.map((h: any) => h.status).join('->') : null,
      form_detected: r.hasLoginForm || r.hasPasswordField,
      classification: r.finalClassification || 'N/A',
      confidence_score: r.confidenceScore,
      frameworks: r.frameworkHints || [],
      headers: {
        auth: r.hasAuthHeader,
        waf: r.wafType || null
      }
    })), null, 2) : '[]'}

SENSITIVE FILE EXPOSURE:
${sensitiveSection}
${intelSection}

STATISTICS:
- Total paths scanned: ${Number.isFinite(Number(scanStats?.scanned)) ? scanStats.scanned : results.length}
- Validated admin endpoints: ${validatedPaths.length}
- High confidence (80%+): ${highConfidence.length}
- Medium confidence (50-79%): ${mediumConfidence.length}
- False positives filtered: ${falsePositiveCount}
- Sensitive files: ${(sensitiveFiles || []).length} (${criticalFiles.length} critical)

DEEP ANALYSIS REQUIREMENTS:
1. ATTACK SURFACE SCORING: Rate the attack surface from 0-100. 
   - CRITICAL RULE: If there are 0 validated admin endpoints and 0 CRITICAL sensitive files, the risk MUST be LOW, regardless of how many 403 Forbidden or low-severity files exist. 403s on static assets (/static/js) do NOT constitute a high risk.
   - High scores require proven exposed credentials, SQL dumps, or highly confident admin portals.

2. EVIDENCE-BASED ASSESSMENT ONLY:
   - Do NOT hallucinate. You must cite evidence.
   - 200 status alone does NOT confirm admin access.

3. WEB SEARCH & DEEP RESEARCH (if available):
   - Analyze the detected Technology Stack and identify any known CVEs or common misconfigurations associated with them.

4. STRICT GROUNDING RULES (outputs are validated in code):
   - "mostLikelyAdminUrl" MUST be exactly one of the validated finding URLs above, or null. Never invent a URL.
   - If there are 0 validated admin endpoints, do not describe any endpoint as confirmed.
   - Distinguish "confirmed/exposed" from "exists but protected" (403/401).

You MUST think step-by-step before answering. Wrap your reasoning in a <thought> XML block, analyzing the true risk level, discarding false positives (like 403s on common dirs), and determining the final score. After the </thought> block, respond with ONLY valid JSON matching this schema:

{
  "riskLevel": "LOW|MEDIUM|HIGH|CRITICAL",
  "confidenceScore": 0-100,
  "attackSurfaceScore": 0-100,
  "mostLikelyAdminUrl": "URL or null",
  "cmsDetected": "detected CMS or null",
  "vulnerabilityChains": ["chain1 description", "chain2 description"],
  "zeroDay": ["potential zero-day or misconfiguration finding"],
  "securityRecommendations": ["rec1", "rec2", "rec3"],
  "technicalExplanation": "detailed technical analysis with evidence citations",
  "summary": "executive summary",
  "validatedPaths": ${validatedPaths.length},
  "falsePositivesFiltered": ${falsePositiveCount}
}`;

    // Call AI with automatic provider cascade
    const aiResult = await callAI({
      purpose: 'Security Analysis',
      maxTokens: 4096,
      temperature: 0.2,
      apiKeys,
      messages: [
        { role: 'system', content: 'You are a senior offensive security analyst. Analyze the scan data and provide an accurate risk assessment. Output a <thought> block with your reasoning, then pure valid JSON. No markdown fences around the JSON.' },
        { role: 'user', content: prompt }
      ],
    });

    const content = aiResult.success ? aiResult.content : '';
    if (aiResult.success) {
      console.log(`[AuthHunt] AI analysis via ${aiResult.provider}/${aiResult.model}`);
    }

    let analysis;
    try {
      if (!content) throw new Error('Empty AI response');
      const extractedJson = extractJSON(content);
      if (!extractedJson) throw new Error('Could not extract JSON');
      analysis = JSON.parse(extractedJson);
    } catch (parseError) {
      console.warn('[AuthHunt] AI invalid/empty JSON, using static analysis fallback');
      // Fallback based on actual data
      const hasValidated = validatedPaths.length > 0;
      const hasHighConfidence = highConfidence.length > 0;
      const hasCriticalFiles = criticalFiles.length > 0;
      const hasSensitiveFiles = (sensitiveFiles || []).length > 0;

      let riskLevel = 'LOW';
      let confidenceScore = 15;

      if (hasHighConfidence && hasCriticalFiles) {
        riskLevel = 'CRITICAL';
        confidenceScore = 92;
      } else if (hasHighConfidence) {
        riskLevel = 'HIGH';
        confidenceScore = 85;
      } else if (hasCriticalFiles) {
        riskLevel = 'HIGH';
        confidenceScore = 80;
      } else if (hasValidated) {
        riskLevel = 'MEDIUM';
        confidenceScore = 60;
      } else if (hasSensitiveFiles) {
        // Only mark medium if we have actual HIGH severity files, not just generic 403s
        if (highFiles.length > 0) {
            riskLevel = 'MEDIUM';
            confidenceScore = 55;
        } else {
            riskLevel = 'LOW';
            confidenceScore = 30;
        }
      }

      analysis = {
        riskLevel,
        confidenceScore,
        mostLikelyAdminUrl: highConfidence[0]?.url || validatedPaths[0]?.url || null,
        cmsDetected: techFingerprint?.cms || validatedPaths.find((p: any) => p.frameworkHints?.length)?.frameworkHints?.[0] || null,
        securityRecommendations: hasValidated ? [
          'Review access controls on discovered endpoints',
          'Implement rate limiting on authentication endpoints',
          'Consider using non-standard admin paths',
          'Enable multi-factor authentication',
          ...(hasCriticalFiles ? ['URGENT: Remove exposed credential and configuration files'] : []),
        ] : hasSensitiveFiles ? [
          'Remove exposed sensitive files immediately',
          'Review file system permissions',
          'Implement proper .htaccess rules',
          'Schedule periodic sensitive file audits',
        ] : [
          'Continue security monitoring',
          'Maintain current configurations',
          'Schedule periodic assessments'
        ],
        technicalExplanation: hasValidated
          ? `Discovered ${validatedPaths.length} potential admin endpoints after filtering ${falsePositives.length} false positives.${hasSensitiveFiles ? ` Additionally found ${(sensitiveFiles || []).length} exposed sensitive files.` : ''}`
          : hasSensitiveFiles
            ? `No exposed admin interfaces detected, but found ${(sensitiveFiles || []).length} sensitive files (${criticalFiles.length} critical). ${falsePositives.length} false positives filtered.`
            : `No exposed admin interfaces detected. ${falsePositives.length} false positives filtered using baseline fingerprinting.`,
        summary: hasValidated
          ? `Security assessment found ${validatedPaths.length} accessible admin-related endpoints${hasSensitiveFiles ? ` and ${(sensitiveFiles || []).length} exposed sensitive files` : ''} requiring attention.`
          : hasSensitiveFiles
            ? `No admin interfaces exposed, but ${(sensitiveFiles || []).length} sensitive files were discovered including ${criticalFiles.length} critical findings.`
            : 'Site appears well-protected with no exposed admin interfaces or sensitive files detected.',
        validatedPaths: validatedPaths.length,
        falsePositivesFiltered: falsePositives.length
      };
    }

    // Advisory AI output is always passed through deterministic guardrails.
    const sanitized = sanitizeAnalysis(analysis, {
      validatedPaths,
      criticalFiles,
      highFiles,
      sensitiveFiles: sensitiveFiles || [],
      results,
      falsePositiveCount: falsePositiveCount,
      techFingerprint,
    });

    return new Response(
      JSON.stringify(sanitized),
      { headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    );

  } catch (error) {
    console.error('[AuthHunt] Analysis error:', error);
    return new Response(
      JSON.stringify({ error: error instanceof Error ? error.message : 'Analysis failed' }),
      { status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    );
  }
}