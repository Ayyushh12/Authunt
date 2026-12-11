
import { callAI, extractJSON } from '../ai-provider.js';
import { stripUngroundedReferences } from '../lib/ai-sanitize.js';
import { ANALYSIS_SCHEMA, SECURITY_SYSTEM_PROMPT } from '../lib/ai-schemas.js';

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

  // ── Per-path explanations, strictly limited to validated findings ──
  const evidenceGrounding = [
    ...ctx.validatedPaths.map((r: any) => `${r.path || ''} ${r.url || ''} ${r.title || ''} ${r.finalClassification || ''}`),
    ...ctx.sensitiveFiles.map((f: any) => `${f.path || ''} ${f.validationReason || ''}`),
  ].join('\n');

  const insightFor = (result: any) => {
    const classification = String(result.finalClassification || '');
    if (classification === 'VERIFIED_ADMIN') {
      return {
        whyItMatters: 'This endpoint returned admin-style content without a login challenge. Verify that authorization is enforced server-side, not only hidden in the UI.',
        verify: [
          'Open the URL from a clean, unauthenticated session and compare it with the baseline response.',
          'Confirm the response contains real administrative functionality or data, not a soft-404.',
        ],
      };
    }
    if (classification === 'PROTECTED_RESOURCE') {
      return {
        whyItMatters: 'The path exists but is protected. It maps the attack surface and may be useful for credential or bypass testing, but it is not a confirmed exposure.',
        verify: [
          'Compare the 401/403 body with the calibrated forbidden baseline.',
          'Only test bypasses with explicit authorization; a block is not a finding by itself.',
        ],
      };
    }
    if (classification === 'POSSIBLE_ENDPOINT') {
      return {
        whyItMatters: 'The response differs from the calibrated baseline, which makes this a probable endpoint. Confirm its purpose and intended authentication before reporting it.',
        verify: [
          'Fetch the URL in a clean session and confirm the content is unique to that path.',
          'Check whether the endpoint exposes data or actions unavailable to the public site.',
        ],
      };
    }
    return {
      whyItMatters: 'Review the evidence before assigning impact; the classification does not confirm an exposure on its own.',
      verify: ['Reproduce with a clean session and compare against the calibrated baseline.'],
    };
  };

  const pathInsights: Array<{ path: string; whyItMatters: string; verify: string[] }> = [];
  const seenInsightPaths = new Set<string>();
  const addInsight = (result: any, whyItMatters: string, verify: string[]) => {
    const path = typeof result?.path === 'string' ? result.path : '';
    if (!path || seenInsightPaths.has(path)) return;
    const cleanWhy = stripUngroundedReferences(whyItMatters.trim().slice(0, 420), evidenceGrounding);
    const cleanVerify = verify
      .map(step => stripUngroundedReferences(String(step || '').trim().slice(0, 220), evidenceGrounding))
      .filter(Boolean)
      .slice(0, 4);
    if (!cleanWhy || cleanVerify.length === 0) return;
    seenInsightPaths.add(path);
    pathInsights.push({ path, whyItMatters: cleanWhy, verify: cleanVerify });
  };

  // Model-provided insights are accepted only for a validated path. Anything
  // else is discarded; the model cannot introduce a new finding.
  const rawInsights = Array.isArray(raw?.pathInsights) ? raw.pathInsights : [];
  for (const insight of rawInsights.slice(0, 12)) {
    const requested = typeof insight?.path === 'string' ? insight.path.trim() : '';
    if (!requested) continue;
    const match = rankedValidated.find(result => {
      if (typeof result.path === 'string' && (requested === result.path || requested.endsWith(result.path))) return true;
      if (typeof result.url === 'string') {
        try { return sameUrl(result.url, requested); } catch { return false; }
      }
      return false;
    });
    if (!match) continue;
    const verify = asStringArray(insight?.verify, 4);
    addInsight(match, String(insight?.whyItMatters || ''), verify);
  }
  // Deterministic coverage for the highest-confidence findings.
  for (const result of rankedValidated.slice(0, 10)) {
    if (seenInsightPaths.has(result.path)) continue;
    const fallback = insightFor(result);
    addInsight(result, fallback.whyItMatters, fallback.verify);
  }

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

  const cleanList = (value: unknown, max: number, maxLength: number) =>
    asStringArray(value, max)
      .map(item => stripUngroundedReferences(item.slice(0, maxLength), evidenceGrounding))
      .filter(Boolean);

  const recommendations = Array.from(new Set(cleanList(raw?.securityRecommendations, 8, 220)));

  // Never let the model introduce a CMS that the fingerprint did not detect.
  const knownTechs = new Set<string>();
  for (const tech of (ctx.techFingerprint?.technologies || [])) {
    if (typeof tech === 'string') knownTechs.add(tech.toLowerCase());
  }
  for (const tech of (ctx.techFingerprint?.detectedStack || [])) {
    if (tech && typeof tech.name === 'string') knownTechs.add(tech.name.toLowerCase());
  }
  for (const primary of [ctx.techFingerprint?.cms, ctx.techFingerprint?.framework, ctx.techFingerprint?.backend, ctx.techFingerprint?.server]) {
    if (typeof primary === 'string' && primary) knownTechs.add(primary.toLowerCase());
  }
  const fingerprintCms = typeof ctx.techFingerprint?.cms === 'string' && ctx.techFingerprint.cms.trim()
    ? ctx.techFingerprint.cms.trim()
    : null;
  const requestedCms = typeof raw?.cmsDetected === 'string' ? raw.cmsDetected.trim() : '';
  const normalizedRequestedCms = requestedCms.toLowerCase();
  const requestedCmsKnown = !!normalizedRequestedCms && [...knownTechs].some(tech =>
    tech === normalizedRequestedCms
    || tech.includes(normalizedRequestedCms)
    || normalizedRequestedCms.includes(tech),
  );
  const cmsDetected = fingerprintCms
    || (requestedCms && requestedCmsKnown ? requestedCms : null);

  // Attack-surface score is bounded by evidence, not model optimism.
  const surfaceCeiling = hasCritical ? 100 : hasValidated ? 85 : hasHigh ? 55 : 35;
  const attackSurfaceScore = Math.min(
    clampInt(raw?.attackSurfaceScore, 0, 100, confidenceScore),
    surfaceCeiling,
  );
  const explanation = typeof raw?.technicalExplanation === 'string' && raw.technicalExplanation.trim()
    ? stripUngroundedReferences(raw.technicalExplanation.trim().slice(0, 4000), evidenceGrounding)
    : (hasValidated
      ? `Validated ${ctx.validatedPaths.length} admin/auth endpoint(s) after filtering false positives.` +
      (hasSensitive ? ` Additionally found ${ctx.sensitiveFiles.length} exposed file(s).` : '')
      : hasSensitive
        ? `No admin interfaces were validated. ${ctx.sensitiveFiles.length} exposed file(s) were confirmed, including ${ctx.criticalFiles.length} critical.`
        : `No admin interfaces or exposed files were confirmed. ${ctx.falsePositiveCount} false positive(s) filtered.`);

  const summary = typeof raw?.summary === 'string' && raw.summary.trim()
    ? stripUngroundedReferences(raw.summary.trim().slice(0, 800), evidenceGrounding)
    : (hasValidated
      ? `${ctx.validatedPaths.length} validated admin-related endpoint(s) found.`
      : hasSensitive
        ? `${ctx.sensitiveFiles.length} exposed file(s) found (${ctx.criticalFiles.length} critical).`
        : 'No confirmed admin interfaces or exposed files detected.');

  // Chains and hypotheses need at least one concrete anchor. Without it they
  // are speculation dressed as analysis, so they are dropped.
  const hasAnchor = hasValidated || hasCritical || hasHigh;
  const vulnerabilityChains = hasAnchor ? cleanList(raw?.vulnerabilityChains, 6, 300) : [];
  const zeroDay = hasAnchor ? cleanList(raw?.zeroDay, 6, 300) : [];

  return {
    riskLevel,
    confidenceScore,
    attackSurfaceScore,
    mostLikelyAdminUrl,
    cmsDetected,
    vulnerabilityChains,
    zeroDay,
    pathInsights,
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

3. CVE / EXTERNAL-KNOWLEDGE DISCIPLINE:
   - You do not have live web access in this request. Do not claim that you searched the web.
   - Do not cite a CVE unless the exact affected version AND the CVE identifier both appear in the evidence above. In practice that almost never happens; say "version not confirmed" instead of guessing.
   - You may name a class of weakness (for example "missing authorization check") without naming a CVE.

4. STRICT GROUNDING RULES (outputs are validated in code):
   - "mostLikelyAdminUrl" MUST be exactly one of the validated finding URLs above, or an empty string. Never invent a URL.
   - "cmsDetected" must be a technology that appears in the fingerprint above, or an empty string.
   - If there are 0 validated admin endpoints, do not describe any endpoint as confirmed.
   - Distinguish "confirmed/exposed" from "exists but protected" (403/401). A 403 is attack-surface context, not an exposure.
   - "zeroDay" entries are misconfiguration hypotheses, not confirmed vulnerabilities. Label them as hypotheses and never invent a CVE.
   - "vulnerabilityChains" require at least one validated finding or one critical/high sensitive file. If neither exists, return an empty array.

5. PER-FINDING EXPLANATIONS:
   - "pathInsights" must only reference a path from the validated findings list above. Any other path will be discarded.
   - Explain why the finding matters and give 1-3 concrete verification steps an operator can run.
   - For a protected path, say plainly that it is not a confirmed exposure.

6. ADVERSARIAL SELF-CHECK (do this silently):
   - For every claim, ask what benign explanation could produce the same observation (soft-404, generic login page, CDN error, cached static asset).
   - If the benign explanation is plausible, lower confidenceScore and attackSurfaceScore instead of overstating risk.

Respond with only the JSON object required by the schema. Use an empty string for unknown text fields and an empty array when a list has no grounded items.`;

    // Call AI with automatic provider cascade
    const aiResult = await callAI({
      purpose: 'Security Analysis',
      maxTokens: 4096,
      temperature: 0.2,
      apiKeys,
      json: true,
      jsonSchema: ANALYSIS_SCHEMA,
      reasoning: criticalFiles.length > 0 || highConfidence.length > 0 ? 'high' : 'medium',
      overallMs: 35000,
      messages: [
        { role: 'system', content: SECURITY_SYSTEM_PROMPT },
        { role: 'user', content: prompt }
      ],
    });

    const content = aiResult.success ? aiResult.content : '';
    let aiUsed = false;
    if (aiResult.success) {
      console.log(`[AuthHunt] AI analysis via ${aiResult.provider}/${aiResult.model}`);
    }

    let analysis;
    try {
      if (!content) throw new Error('Empty AI response');
      const extractedJson = extractJSON(content);
      if (!extractedJson) throw new Error('Could not extract JSON');
      analysis = JSON.parse(extractedJson);
      aiUsed = true;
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
      JSON.stringify({
        ...sanitized,
        ai: {
          assisted: aiUsed,
          provider: aiResult.provider,
          model: aiResult.model,
          latencyMs: aiResult.latencyMs,
          cached: !!aiResult.cached,
          degraded: !aiUsed,
          reason: aiUsed ? undefined : (aiResult.error || 'AI output could not be validated'),
        },
      }),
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