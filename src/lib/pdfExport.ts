import jsPDF from 'jspdf';
import autoTable from 'jspdf-autotable';
import { ScanState } from '@/types/scan';

export function generatePDFReport(state: ScanState): void {
  const doc = new jsPDF();
  const { domain, foundPaths, analysis, startTime, endTime, scannedPaths, totalPaths, validatedCount, filteredCount, baseline, techFingerprint, sensitiveFiles, deepIntel } = state;

  const colors = {
    primary: [59, 130, 246] as [number, number, number],
    secondary: [99, 102, 241] as [number, number, number],
    success: [34, 197, 94] as [number, number, number],
    warning: [234, 179, 8] as [number, number, number],
    danger: [239, 68, 68] as [number, number, number],
    orange: [251, 146, 60] as [number, number, number],
    dark: [12, 18, 32] as [number, number, number],
    darkAlt: [26, 35, 52] as [number, number, number],
    light: [226, 232, 240] as [number, number, number],
    muted: [100, 116, 139] as [number, number, number],
    white: [255, 255, 255] as [number, number, number],
  };

  let yPos = 0;

  // ============================================
  // COVER PAGE
  // ============================================
  doc.setFillColor(...colors.dark);
  doc.rect(0, 0, 210, 297, 'F');

  // Accent gradient bar
  doc.setFillColor(...colors.primary);
  doc.rect(0, 82, 210, 3, 'F');
  doc.setFillColor(...colors.secondary);
  doc.rect(0, 85, 210, 1, 'F');

  // Brand
  doc.setTextColor(255, 255, 255);
  doc.setFontSize(44);
  doc.setFont('helvetica', 'bold');
  doc.text('AuthHunt', 105, 50, { align: 'center' });

  doc.setFontSize(11);
  doc.setFont('helvetica', 'normal');
  doc.setTextColor(...colors.muted);
  doc.text('ENTERPRISE SECURITY ASSESSMENT  ·  v4.0', 105, 65, { align: 'center' });

  // Report title
  doc.setTextColor(255, 255, 255);
  doc.setFontSize(22);
  doc.setFont('helvetica', 'bold');
  doc.text('Security Scan Report', 105, 115, { align: 'center' });

  doc.setFontSize(15);
  doc.setFont('helvetica', 'normal');
  doc.setTextColor(...colors.light);
  doc.text(domain, 105, 132, { align: 'center' });

  // Report metadata box
  doc.setFillColor(...colors.darkAlt);
  doc.roundedRect(35, 150, 140, 65, 3, 3, 'F');

  doc.setFontSize(10);
  const metaItems = [
    { label: 'Generated', value: new Date().toLocaleString() },
    { label: 'Duration', value: startTime && endTime ? `${Math.round((endTime.getTime() - startTime.getTime()) / 1000)} seconds` : 'N/A' },
    { label: 'Paths Scanned', value: `${scannedPaths}/${totalPaths}` },
    { label: 'Findings', value: `${foundPaths.length} admin, ${sensitiveFiles?.length || 0} files` },
    { label: 'Scan Mode', value: state.scanMode?.toUpperCase() || 'BOTH' },
  ];

  metaItems.forEach((item, i) => {
    doc.setTextColor(...colors.muted);
    doc.text(item.label + ':', 45, 165 + (i * 11));
    doc.setTextColor(255, 255, 255);
    doc.text(item.value, 100, 165 + (i * 11));
  });

  // Risk badge
  if (analysis) {
    const riskColors: Record<string, [number, number, number]> = {
      'LOW': colors.success,
      'MEDIUM': colors.warning,
      'HIGH': colors.orange,
      'CRITICAL': colors.danger
    };

    const riskColor = riskColors[analysis.riskLevel] || colors.muted;
    doc.setFillColor(...riskColor);
    doc.roundedRect(72, 228, 66, 28, 4, 4, 'F');

    doc.setTextColor(255, 255, 255);
    doc.setFontSize(16);
    doc.setFont('helvetica', 'bold');
    doc.text(analysis.riskLevel, 105, 244, { align: 'center' });

    doc.setFontSize(8);
    doc.setFont('helvetica', 'normal');
    doc.text(`${analysis.confidenceScore}% CONFIDENCE`, 105, 252, { align: 'center' });
  }

  // Footer
  doc.setTextColor(...colors.muted);
  doc.setFontSize(7);
  doc.text('CONFIDENTIAL — For authorized recipients only', 105, 285, { align: 'center' });

  // ============================================
  // EXECUTIVE SUMMARY
  // ============================================
  doc.addPage();
  yPos = 20;

  doc.setFillColor(...colors.dark);
  doc.rect(0, 0, 210, 35, 'F');
  doc.setFillColor(...colors.primary);
  doc.rect(0, 35, 210, 2, 'F');

  doc.setTextColor(255, 255, 255);
  doc.setFontSize(18);
  doc.setFont('helvetica', 'bold');
  doc.text('Executive Summary', 20, 24);

  yPos = 50;

  // Stats cards
  const stats = [
    { label: 'Validated', value: validatedCount.toString(), color: colors.success },
    { label: 'Filtered', value: filteredCount.toString(), color: colors.muted },
    { label: 'Files', value: (sensitiveFiles?.length || 0).toString(), color: colors.orange },
    { label: 'Confidence', value: `${analysis?.confidenceScore || 0}%`, color: colors.primary },
  ];

  const statsWidth = 40;
  const statsGap = 7;

  stats.forEach((stat, i) => {
    const x = 20 + (i * (statsWidth + statsGap));
    doc.setFillColor(...colors.darkAlt);
    doc.roundedRect(x, yPos, statsWidth, 28, 2, 2, 'F');

    doc.setTextColor(...stat.color);
    doc.setFontSize(18);
    doc.setFont('helvetica', 'bold');
    doc.text(stat.value, x + statsWidth / 2, yPos + 13, { align: 'center' });

    doc.setTextColor(...colors.muted);
    doc.setFontSize(7);
    doc.setFont('helvetica', 'normal');
    doc.text(stat.label.toUpperCase(), x + statsWidth / 2, yPos + 22, { align: 'center' });
  });

  yPos += 42;

  // Analysis paragraphs
  if (analysis) {
    doc.setTextColor(...colors.primary);
    doc.setFontSize(13);
    doc.setFont('helvetica', 'bold');
    doc.text('Risk Assessment', 20, yPos);
    yPos += 10;

    doc.setTextColor(60, 60, 60);
    doc.setFontSize(9.5);
    doc.setFont('helvetica', 'normal');
    const summaryLines = doc.splitTextToSize(analysis.summary || 'No summary available.', 170);
    doc.text(summaryLines, 20, yPos);
    yPos += summaryLines.length * 4.5 + 10;

    doc.setTextColor(...colors.primary);
    doc.setFontSize(13);
    doc.setFont('helvetica', 'bold');
    doc.text('Technical Analysis', 20, yPos);
    yPos += 10;

    doc.setTextColor(60, 60, 60);
    doc.setFontSize(9);
    doc.setFont('helvetica', 'normal');
    const techLines = doc.splitTextToSize(analysis.technicalExplanation || 'No details available.', 170);
    doc.text(techLines, 20, yPos);
    yPos += techLines.length * 4.5 + 12;
  }

  // ============================================
  // TECHNOLOGY EVIDENCE
  // ============================================
  if (techFingerprint && techFingerprint.technologies.length > 0) {
    if (yPos > 200) {
      doc.addPage();
      yPos = 45;
      drawPageHeader(doc, 'Technology Evidence', colors);
    }

    doc.setTextColor(...colors.primary);
    doc.setFontSize(13);
    doc.setFont('helvetica', 'bold');
    doc.text('Technology Fingerprint', 20, yPos);
    yPos += 8;

    // Tech stack summary
    doc.setFillColor(...colors.darkAlt);
    const techItems = [
      techFingerprint.server && `Server: ${techFingerprint.server}`,
      techFingerprint.backend && `Backend: ${techFingerprint.backend}`,
      techFingerprint.cms && `CMS: ${techFingerprint.cms}`,
      techFingerprint.framework && `Framework: ${techFingerprint.framework}`,
      techFingerprint.adminFramework && `Panel: ${techFingerprint.adminFramework}`,
    ].filter(Boolean);

    const boxHeight = Math.max(30, 10 + techItems.length * 7);
    doc.roundedRect(20, yPos, 170, boxHeight, 2, 2, 'F');

    doc.setTextColor(255, 255, 255);
    doc.setFontSize(9);
    techItems.forEach((item, i) => {
      if (item) doc.text('• ' + item, 28, yPos + 8 + (i * 7));
    });

    doc.setTextColor(...colors.muted);
    doc.setFontSize(8);
    doc.text(`Overall Confidence: ${techFingerprint.confidence}%`, 28, yPos + boxHeight - 4);

    yPos += boxHeight + 10;

    // Evidence detail for top detections
    if (techFingerprint.detectedStack && techFingerprint.detectedStack.length > 0) {
      doc.setTextColor(60, 60, 60);
      doc.setFontSize(9);
      doc.setFont('helvetica', 'bold');
      doc.text('Detection Evidence:', 20, yPos);
      yPos += 6;
      doc.setFont('helvetica', 'normal');

      for (const tech of techFingerprint.detectedStack.slice(0, 5)) {
        if (yPos > 270) break;
        doc.setTextColor(...colors.primary);
        doc.setFontSize(9);
        doc.text(`${tech.name} (${tech.confidence}%)`, 24, yPos);
        yPos += 5;

        doc.setTextColor(...colors.muted);
        doc.setFontSize(8);
        for (const ev of tech.evidence.slice(0, 2)) {
          doc.text(`  └─ ${ev.source}: ${ev.detail}`, 28, yPos);
          yPos += 4;
        }
        yPos += 3;
      }
    }

    yPos += 8;
  }

  // Baseline
  if (baseline) {
    if (yPos > 240) {
      doc.addPage();
      yPos = 45;
      drawPageHeader(doc, 'Baseline Information', colors);
    }

    doc.setTextColor(...colors.primary);
    doc.setFontSize(13);
    doc.setFont('helvetica', 'bold');
    doc.text('Baseline Fingerprint', 20, yPos);
    yPos += 8;

    doc.setTextColor(60, 60, 60);
    doc.setFontSize(9);
    doc.setFont('helvetica', 'normal');
    doc.text(`• Baseline Status: HTTP ${baseline.statusCode}`, 25, yPos); yPos += 5;
    doc.text(`• Content Length: ${baseline.contentLength} bytes`, 25, yPos); yPos += 5;
    doc.text(`• Custom 404: ${baseline.isCustom404 ? 'Yes — soft 404s auto-filtered' : 'No — standard behavior'}`, 25, yPos); yPos += 5;
    if (baseline.title) {
      doc.text(`• Page Title: "${baseline.title}"`, 25, yPos); yPos += 5;
    }
    yPos += 10;
  }

  // ============================================
  // CONFIDENCE LEGEND
  // ============================================
  if (yPos > 230) {
    doc.addPage();
    yPos = 45;
    drawPageHeader(doc, 'Scoring Methodology', colors);
  }

  doc.setTextColor(...colors.primary);
  doc.setFontSize(13);
  doc.setFont('helvetica', 'bold');
  doc.text('Confidence Scoring Legend', 20, yPos);
  yPos += 10;

  const legendItems = [
    { range: '90–100%', label: 'Verified', color: colors.success, desc: 'Multiple strong signals confirmed (password field, auth header, framework match)' },
    { range: '70–89%', label: 'Likely', color: colors.warning, desc: 'Significant indicators present (login form, redirect to auth, admin keywords)' },
    { range: '40–69%', label: 'Possible', color: colors.orange, desc: 'Some indicators detected but requires manual verification' },
    { range: '<40%', label: 'Informational', color: colors.muted, desc: 'Minimal indicators — content diverged from baseline but lacks strong signals' },
  ];

  legendItems.forEach((item) => {
    doc.setFillColor(...item.color);
    doc.circle(25, yPos - 1, 3, 'F');

    doc.setTextColor(60, 60, 60);
    doc.setFontSize(10);
    doc.setFont('helvetica', 'bold');
    doc.text(`${item.range} — ${item.label}`, 32, yPos);
    yPos += 5;

    doc.setFontSize(8);
    doc.setFont('helvetica', 'normal');
    doc.setTextColor(...colors.muted);
    doc.text(item.desc, 32, yPos);
    yPos += 10;
  });

  yPos += 5;

  // ============================================
  // ADMIN PATHS TABLE
  // ============================================
  if (foundPaths.length > 0) {
    doc.addPage();
    drawPageHeader(doc, 'Validated Admin Endpoints', colors, colors.success);

    doc.setFontSize(10);
    doc.setFont('helvetica', 'normal');
    doc.setTextColor(...colors.muted);
    doc.text(`${foundPaths.length} endpoints discovered and validated`, 145, 24);

    autoTable(doc, {
      startY: 45,
      head: [['Path', 'Classification', 'Confidence', 'Response', 'Signals', 'Source']],
      body: foundPaths.map(p => [
        p.path,
        p.finalClassification || p.statusBehavior || p.statusCode.toString(),
        `${p.confidenceScore || 0}%`,
        `${p.responseTime}ms`,
        [
          p.hasLoginForm ? 'Login' : '',
          p.hasPasswordField ? 'PWD' : '',
          p.hasCsrfToken ? 'CSRF' : '',
          p.hasAuthHeader ? 'Auth' : '',
        ].filter(Boolean).join(', ') || '—',
        p.source || '—',
      ]),
      headStyles: {
        fillColor: colors.primary,
        textColor: colors.white,
        fontStyle: 'bold',
        fontSize: 8,
        cellPadding: 4,
      },
      bodyStyles: {
        textColor: colors.dark,
        fontSize: 7.5,
        cellPadding: 3,
      },
      alternateRowStyles: {
        fillColor: [245, 247, 250],
      },
      columnStyles: {
        0: { cellWidth: 42 },
        1: { cellWidth: 35 },
        2: { cellWidth: 18 },
        3: { cellWidth: 18 },
        4: { cellWidth: 42 },
        5: { cellWidth: 18 },
      },
      styles: {
        lineColor: [220, 220, 220],
        lineWidth: 0.1,
        overflow: 'ellipsize',
      },
      theme: 'grid',
      didParseCell: function (data) {
        if (data.section === 'body' && data.column.index === 2) {
          const confidence = parseInt(data.cell.raw?.toString() || '0');
          if (confidence >= 80) {
            data.cell.styles.textColor = colors.success;
            data.cell.styles.fontStyle = 'bold';
          } else if (confidence >= 50) {
            data.cell.styles.textColor = colors.warning;
          } else {
            data.cell.styles.textColor = colors.muted;
          }
        }
      }
    });
  }

  // ============================================
  // SENSITIVE FILES TABLE
  // ============================================
  if (sensitiveFiles && sensitiveFiles.length > 0) {
    doc.addPage();
    drawPageHeader(doc, 'Sensitive Files Discovered', colors, colors.orange);

    const criticalCount = sensitiveFiles.filter(f => f.severity === 'critical').length;
    const highCount = sensitiveFiles.filter(f => f.severity === 'high').length;

    doc.setFontSize(10);
    doc.setFont('helvetica', 'normal');
    doc.setTextColor(...colors.muted);
    doc.text(`${criticalCount} critical · ${highCount} high severity`, 140, 24);

    autoTable(doc, {
      startY: 45,
      head: [['Path', 'Severity', 'Category', 'Size', 'Validation']],
      body: sensitiveFiles.map(f => [
        f.path,
        f.severity.toUpperCase(),
        f.category,
        `${f.contentLength}b`,
        f.validationReason,
      ]),
      headStyles: {
        fillColor: colors.orange,
        textColor: colors.white,
        fontStyle: 'bold',
        fontSize: 8,
        cellPadding: 4,
      },
      bodyStyles: {
        textColor: colors.dark,
        fontSize: 7.5,
        cellPadding: 3,
      },
      alternateRowStyles: {
        fillColor: [255, 251, 235],
      },
      columnStyles: {
        0: { cellWidth: 48 },
        1: { cellWidth: 20 },
        2: { cellWidth: 22 },
        3: { cellWidth: 20 },
        4: { cellWidth: 63 },
      },
      styles: {
        lineColor: [220, 220, 220],
        lineWidth: 0.1,
        overflow: 'ellipsize',
      },
      theme: 'grid',
      didParseCell: function (data) {
        if (data.section === 'body' && data.column.index === 1) {
          const severity = data.cell.raw?.toString().toLowerCase() || '';
          if (severity === 'critical') {
            data.cell.styles.textColor = colors.danger;
            data.cell.styles.fontStyle = 'bold';
          } else if (severity === 'high') {
            data.cell.styles.textColor = colors.orange;
            data.cell.styles.fontStyle = 'bold';
          } else if (severity === 'medium') {
            data.cell.styles.textColor = colors.warning;
          }
        }
      }
    });
  }

  // ============================================
  // RECOMMENDATIONS
  // ============================================
  if (analysis?.securityRecommendations && analysis.securityRecommendations.length > 0) {
    doc.addPage();
    drawPageHeader(doc, 'Security Recommendations', colors, colors.secondary);

    yPos = 50;

    analysis.securityRecommendations.forEach((rec, i) => {
      if (yPos > 270) {
        doc.addPage();
        yPos = 30;
      }

      doc.setFillColor(245, 247, 250);
      const recLines = doc.splitTextToSize(rec, 145);
      const cardHeight = Math.max(16, 6 + recLines.length * 4);
      doc.roundedRect(20, yPos, 170, cardHeight, 2, 2, 'F');

      doc.setFillColor(...colors.primary);
      doc.circle(30, yPos + cardHeight / 2, 5, 'F');
      doc.setTextColor(255, 255, 255);
      doc.setFontSize(9);
      doc.setFont('helvetica', 'bold');
      doc.text((i + 1).toString(), 30, yPos + cardHeight / 2 + 3, { align: 'center' });

      doc.setTextColor(60, 60, 60);
      doc.setFontSize(9);
      doc.setFont('helvetica', 'normal');
      doc.text(recLines, 42, yPos + 6);

      yPos += cardHeight + 5;
    });
  }

  // ============================================
  // DEEP INTELLIGENCE STATS
  // ============================================
  if (deepIntel) {
    doc.addPage();
    drawPageHeader(doc, 'Deep Intelligence Analysis', colors, colors.secondary);

    yPos = 50;

    const intelStats = [
      { label: 'JavaScript Files Parsed', value: deepIntel.stats.jsFilesParsed.toString() },
      { label: 'Endpoints Extracted', value: deepIntel.stats.endpointsExtracted.toString() },
      { label: 'API Routes Found', value: deepIntel.stats.apiRoutesFound.toString() },
      { label: 'Backup/Config Variants', value: deepIntel.stats.backupVariantsGenerated.toString() },
      { label: 'Total Intelligence Paths', value: deepIntel.totalIntelPaths.toString() },
    ];

    intelStats.forEach((stat, i) => {
      doc.setFillColor(i % 2 === 0 ? 245 : 250, 247, 250);
      doc.rect(20, yPos, 170, 12, 'F');

      doc.setTextColor(60, 60, 60);
      doc.setFontSize(9);
      doc.text(stat.label, 25, yPos + 8);

      doc.setTextColor(...colors.primary);
      doc.setFont('helvetica', 'bold');
      doc.text(stat.value, 180, yPos + 8, { align: 'right' });
      doc.setFont('helvetica', 'normal');

      yPos += 12;
    });
  }

  // ============================================
  // PAGE NUMBERS
  // ============================================
  const pageCount = doc.getNumberOfPages();
  for (let i = 1; i <= pageCount; i++) {
    doc.setPage(i);
    if (i === 1) continue;

    doc.setFillColor(...colors.dark);
    doc.rect(0, 287, 210, 10, 'F');

    doc.setTextColor(...colors.muted);
    doc.setFontSize(7);
    doc.text(`AuthHunt v4.0 — ${domain}`, 20, 293);
    doc.text(`Page ${i} of ${pageCount}`, 190, 293, { align: 'right' });
  }

  const filename = `authhunt-${domain.replace(/[^a-z0-9]/gi, '-')}-${new Date().toISOString().split('T')[0]}.pdf`;
  doc.save(filename);
}

// Helper: draw consistent page header
function drawPageHeader(
  doc: jsPDF,
  title: string,
  colors: Record<string, [number, number, number]>,
  accentColor?: [number, number, number]
) {
  doc.setFillColor(...colors.dark);
  doc.rect(0, 0, 210, 35, 'F');
  doc.setFillColor(...(accentColor || colors.primary));
  doc.rect(0, 35, 210, 2, 'F');

  doc.setTextColor(255, 255, 255);
  doc.setFontSize(18);
  doc.setFont('helvetica', 'bold');
  doc.text(title, 20, 24);
}

export function generateJSONReport(state: ScanState): void {
  const { domain, foundPaths, analysis, startTime, endTime, scannedPaths, totalPaths, validatedCount, filteredCount, baseline, techFingerprint, sensitiveFiles, deepIntel } = state;

  const reportData = {
    metadata: {
      generatedAt: new Date().toISOString(),
      tool: 'AuthHunt',
      version: '4.0',
      domain,
      scanMode: state.scanMode,
      scanDuration: startTime && endTime
        ? Math.round((endTime.getTime() - startTime.getTime()) / 1000)
        : 0,
      pathsTested: scannedPaths,
      totalPaths,
      validatedCount,
      filteredCount,
    },
    riskAssessment: analysis ? {
      riskLevel: analysis.riskLevel,
      confidenceScore: analysis.confidenceScore,
      summary: analysis.summary,
      technicalExplanation: analysis.technicalExplanation,
    } : null,
    techFingerprint: techFingerprint ? {
      server: techFingerprint.server,
      backend: techFingerprint.backend,
      cms: techFingerprint.cms,
      framework: techFingerprint.framework,
      adminFramework: techFingerprint.adminFramework,
      technologies: techFingerprint.technologies,
      confidence: techFingerprint.confidence,
      detectedStack: techFingerprint.detectedStack,
    } : null,
    baseline: baseline ? {
      statusCode: baseline.statusCode,
      contentLength: baseline.contentLength,
      isCustom404: baseline.isCustom404,
      title: baseline.title,
    } : null,
    deepIntelligence: deepIntel ? {
      jsFilesParsed: deepIntel.stats.jsFilesParsed,
      endpointsExtracted: deepIntel.stats.endpointsExtracted,
      apiRoutesFound: deepIntel.stats.apiRoutesFound,
      backupVariantsGenerated: deepIntel.stats.backupVariantsGenerated,
      totalIntelPaths: deepIntel.totalIntelPaths,
    } : null,
    adminPaths: foundPaths.map(p => ({
      path: p.path,
      url: p.url,
      statusCode: p.statusCode,
      finalStatusCode: p.finalStatusCode,
      statusBehavior: p.statusBehavior,
      finalClassification: p.finalClassification,
      responseTime: p.responseTime,
      contentLength: p.contentLength,
      redirectUrl: p.redirectUrl,
      title: p.title,
      hasLoginForm: p.hasLoginForm,
      hasPasswordField: p.hasPasswordField,
      hasCsrfToken: p.hasCsrfToken,
      confidenceScore: p.confidenceScore,
      confidenceReason: p.confidenceReason,
      rfcClassification: p.rfcClassification,
      verificationSteps: p.verificationSteps,
      frameworkHints: p.frameworkHints,
      category: p.category,
      source: p.source,
      isValidAdmin: p.isValidAdmin,
      wafDetected: p.wafDetected,
      wafType: p.wafType,
    })),
    sensitiveFiles: sensitiveFiles ? sensitiveFiles.map(f => ({
      path: f.path,
      url: f.url,
      severity: f.severity,
      category: f.category,
      statusCode: f.statusCode,
      contentLength: f.contentLength,
      mimeType: f.mimeType,
      validationReason: f.validationReason,
      validationSteps: f.validationSteps,
      entropy: f.entropy,
    })) : [],
    securityRecommendations: analysis?.securityRecommendations || [],
  };

  const blob = new Blob([JSON.stringify(reportData, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `authhunt-${domain.replace(/[^a-z0-9]/gi, '-')}-${new Date().toISOString().split('T')[0]}.json`;
  a.click();
  URL.revokeObjectURL(url);
}
