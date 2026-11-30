import { serve } from "https://deno.land/std@0.168.0/http/server.ts";

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version',
};

serve(async (req) => {
  if (req.method === 'OPTIONS') {
    return new Response(null, { headers: corsHeaders });
  }

  try {
    const { domain, results, wordlist, baseline, techFingerprint, sensitiveFiles, deepIntel } = await req.json();

    if (!domain) {
      return new Response(
        JSON.stringify({ error: 'Domain is required' }),
        { status: 400, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
      );
    }

    const LOVABLE_API_KEY = Deno.env.get('LOVABLE_API_KEY');
    if (!LOVABLE_API_KEY) {
      throw new Error('LOVABLE_API_KEY is not configured');
    }

    console.log(`[AuthHunt] Analyzing results for ${domain}`);

    // Filter to only validated admin paths
    const validatedPaths = results.filter((r: any) => r.isValidAdmin === true);
    const highConfidence = validatedPaths.filter((r: any) => r.confidenceScore >= 70);
    const mediumConfidence = validatedPaths.filter((r: any) => r.confidenceScore >= 40 && r.confidenceScore < 70);
    const falsePositives = results.filter((r: any) => r.matchesBaseline === true);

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

    const prompt = `You are a senior cybersecurity analyst. Analyze comprehensive discovery results for "${domain}".

TECHNOLOGY FINGERPRINT:
${techSection}

BASELINE DETECTION:
${baseline ? `- Status: ${baseline.statusCode} | Custom 404: ${baseline.isCustom404}
- Content length: ${baseline.contentLength} bytes | Title: "${baseline.title || 'none'}"
- Responses matching this fingerprint were filtered as false positives.` : 'No baseline established'}

VALIDATED ADMIN FINDINGS (passed fingerprint analysis):
${validatedPaths.length > 0 ? validatedPaths.map((r: any) =>
      `• ${r.path}: HTTP ${r.statusCode} | Classification: ${r.finalClassification || 'N/A'} | Confidence: ${r.confidenceScore}%
   Reason: ${r.confidenceReason}
   ${r.title ? `Title: "${r.title}"` : ''}
   ${r.hasPasswordField ? '[Password field]' : ''} ${r.hasLoginForm ? '[Login form]' : ''} ${r.hasCsrfToken ? '[CSRF token]' : ''} ${r.wafDetected ? `[WAF: ${r.wafType}]` : ''}
   ${r.frameworkHints?.length ? `Framework: ${r.frameworkHints.join(', ')}` : ''}`
    ).join('\n') : 'No validated admin paths found.'}

SENSITIVE FILE EXPOSURE:
${sensitiveSection}
${intelSection}

STATISTICS:
- Total scanned: ${results.length}
- Validated admin endpoints: ${validatedPaths.length}
- High confidence (70%+): ${highConfidence.length}
- Medium confidence (40-69%): ${mediumConfidence.length}
- False positives filtered: ${falsePositives.length}
- Sensitive files: ${(sensitiveFiles || []).length} (${criticalFiles.length} critical)

Based on VERIFIED evidence only, provide:
1. Risk level — consider BOTH admin exposure AND sensitive file exposure
2. Overall confidence score (based on strongest finding)
3. Most likely admin URL (from validated paths only, or null)
4. CMS/Framework detection (use tech fingerprint evidence)
5. Security recommendations (specific to findings)
6. Technical explanation

RULES:
- Do NOT hallucinate or assume
- 200 alone does NOT mean admin
- Critical sensitive files (credentials, database) elevate risk
- Only conclusions supported by evidence above

Respond with ONLY valid JSON:
{
  "riskLevel": "LOW|MEDIUM|HIGH|CRITICAL",
  "confidenceScore": 0-100,
  "mostLikelyAdminUrl": "URL or null",
  "cmsDetected": "detected CMS or null",
  "securityRecommendations": ["rec1", "rec2"],
  "technicalExplanation": "analysis based on findings",
  "summary": "executive summary",
  "validatedPaths": ${validatedPaths.length},
  "falsePositivesFiltered": ${falsePositives.length}
}`;

    const response = await fetch('https://ai.gateway.lovable.dev/v1/chat/completions', {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${LOVABLE_API_KEY}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        model: 'google/gemini-3-flash-preview',
        messages: [
          { role: 'system', content: 'You are a cybersecurity expert. Analyze ONLY provided validated data. Never hallucinate. Respond with valid JSON only, no markdown.' },
          { role: 'user', content: prompt }
        ],
        temperature: 0.2,
      }),
    });

    if (!response.ok) {
      const errorText = await response.text();
      console.error('[AuthHunt] AI API error:', response.status, errorText);
      throw new Error(`AI API error: ${response.status}`);
    }

    const aiData = await response.json();
    let content = aiData.choices?.[0]?.message?.content || '';

    content = content.replace(/```json\n?/g, '').replace(/```\n?/g, '').trim();

    console.log('[AuthHunt] AI response:', content);

    let analysis;
    try {
      analysis = JSON.parse(content);
    } catch (parseError) {
      console.error('[AuthHunt] Parse error:', parseError);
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
        riskLevel = 'MEDIUM';
        confidenceScore = 55;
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

    return new Response(
      JSON.stringify(analysis),
      { headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    );

  } catch (error) {
    console.error('[AuthHunt] Analysis error:', error);
    return new Response(
      JSON.stringify({ error: error instanceof Error ? error.message : 'Analysis failed' }),
      { status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    );
  }
});
