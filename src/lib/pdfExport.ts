import jsPDF from 'jspdf';
import autoTable, { CellHookData } from 'jspdf-autotable';
import { ScanState } from '@/types/scan';

type RGB = [number, number, number];
export type ReportPalette = 'windows' | 'apple' | 'monochrome';

interface PaletteTokens {
  paper: RGB;
  ink: RGB;
  body: RGB;
  muted: RGB;
  rule: RGB;
  ruleStrong: RGB;
  surface: RGB;
  surfaceAlt: RGB;
  accent: RGB;
  accentSoft: RGB;
  accentBorder: RGB;
  white: RGB;
  critical: { ink: RGB; bg: RGB; border: RGB };
  high: { ink: RGB; bg: RGB; border: RGB };
  medium: { ink: RGB; bg: RGB; border: RGB };
  ok: { ink: RGB; bg: RGB; border: RGB };
}

type JsPDFWithAutoTable = jsPDF & {
  lastAutoTable?: { finalY: number };
};

const PAGE_W = 210;
const PAGE_H = 297;
const MARGIN_X = 18;
const CONTENT_W = PAGE_W - MARGIN_X * 2; // 174mm
const TOP_Y = 26;
const BOTTOM_LIMIT = 274;
const VERSION = '4.1.0';

function detectActivePalette(explicit?: ReportPalette): ReportPalette {
  if (explicit) return explicit;
  if (typeof document !== 'undefined') {
    const attr = document.documentElement.getAttribute('data-palette');
    if (attr === 'apple' || attr === 'monochrome' || attr === 'windows') {
      return attr;
    }
  }
  return 'windows';
}

function getPaletteTokens(palette: ReportPalette): PaletteTokens {
  const accentMap: Record<ReportPalette, { accent: RGB; soft: RGB; border: RGB }> = {
    windows: {
      accent: [204, 70, 25], // Print-safe Burnt Burp Orange (#CC4619)
      soft: [254, 244, 240],
      border: [244, 206, 190],
    },
    apple: {
      accent: [20, 88, 198], // Restrained Apple Technical Blue
      soft: [240, 245, 253],
      border: [196, 215, 246],
    },
    monochrome: {
      accent: [24, 24, 27], // Obsidian Ink (#18181B)
      soft: [244, 244, 245],
      border: [212, 212, 216],
    },
  };

  const themeAccent = accentMap[palette];

  return {
    paper: [255, 255, 255],
    ink: [17, 18, 20],
    body: [56, 58, 64],
    muted: [104, 107, 115],
    rule: [226, 228, 232],
    ruleStrong: [201, 205, 212],
    surface: [246, 247, 249],
    surfaceAlt: [250, 251, 252],
    accent: themeAccent.accent,
    accentSoft: themeAccent.soft,
    accentBorder: themeAccent.border,
    white: [255, 255, 255],
    critical: { ink: [153, 27, 27], bg: [254, 242, 242], border: [244, 199, 199] },
    high: { ink: [154, 52, 18], bg: [255, 247, 237], border: [245, 211, 178] },
    medium: { ink: [133, 77, 14], bg: [254, 252, 232], border: [236, 216, 146] },
    ok: { ink: [22, 101, 52], bg: [240, 253, 244], border: [187, 239, 204] },
  };
}

function formatDurationText(startTime: Date | null, endTime: Date | null): string {
  if (!startTime || !endTime) return 'N/A';
  const secs = Math.max(0, Math.round((endTime.getTime() - startTime.getTime()) / 1000));
  if (secs < 60) return `${secs}s`;
  const mins = Math.floor(secs / 60);
  const rem = secs % 60;
  return `${mins}m ${rem}s`;
}

function formatScanMode(mode?: ScanState['scanMode']): string {
  switch (mode) {
    case 'admin':
      return 'Admin Entry Discovery';
    case 'files':
      return 'Sensitive Artifacts Audit';
    default:
      return 'Combined (Admin + Sensitive Files)';
  }
}

function formatClassification(raw?: string): string {
  switch (raw) {
    case 'VERIFIED_ADMIN':
      return 'Verified Admin';
    case 'POSSIBLE_ENDPOINT':
      return 'Possible Endpoint';
    case 'PROTECTED_RESOURCE':
      return 'Protected Resource';
    case 'WAF_PROTECTED':
      return 'WAF Protected';
    case 'RATE_LIMITED':
      return 'Rate Limited';
    case 'SOFT_404':
      return 'Soft 404';
    case 'ERROR_BACKEND':
      return 'Backend Error';
    default:
      return raw || 'Observed';
  }
}

function sanitizePdfText(input?: string | null): string {
  if (!input) return '';
  return input
    .replace(/\r\n?/g, '\n')
    .replace(/\t/g, '  ')
    .replace(/→/g, '->')
    .replace(/←/g, '<-')
    .replace(/≤/g, '<=')
    .replace(/≥/g, '>=')
    .replace(/[•◦▪▫●○]/g, '-')
    .replace(/[^\x20-\x7E\xA0-\xFF\n—–‘’“”…]/g, '')
    .trim();
}

function buildReportId(domain: string, now: Date): string {
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, '0');
  const d = String(now.getDate()).padStart(2, '0');
  const slug = domain.replace(/[^a-z0-9]/gi, '').slice(0, 6).toUpperCase() || 'TARGET';
  return `AH-${y}${m}${d}-${slug}`;
}

export function generatePDFReport(
  state: ScanState,
  options?: { palette?: ReportPalette; skipSave?: boolean }
): jsPDF {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' }) as JsPDFWithAutoTable;
  const paletteName = detectActivePalette(options?.palette);
  const t = getPaletteTokens(paletteName);

  const {
    domain: rawDomain,
    foundPaths,
    analysis,
    startTime,
    endTime,
    scannedPaths,
    totalPaths,
    validatedCount,
    filteredCount,
    baseline,
    techFingerprint,
    sensitiveFiles,
    deepIntel,
  } = state;

  const domain = sanitizePdfText(rawDomain) || 'Target Origin';
  const generatedAt = new Date();
  const safeFiles = sensitiveFiles ?? [];
  const criticalFilesCount = safeFiles.filter((f) => f.severity === 'critical').length;
  const highFilesCount = safeFiles.filter((f) => f.severity === 'high').length;
  const recommendations = (analysis?.securityRecommendations ?? [])
    .filter((rec): rec is string => typeof rec === 'string' && rec.trim().length > 0)
    .map((rec) => sanitizePdfText(rec))
    .filter((rec) => rec.length > 0);

  let y = TOP_Y;

  const ensureSpace = (neededHeight: number) => {
    if (y + neededHeight > BOTTOM_LIMIT) {
      doc.addPage();
      y = TOP_Y;
    }
  };

  const drawSectionHeader = (
    index: string,
    title: string,
    subtitle?: string,
    minFollowHeight = 28
  ) => {
    ensureSpace((subtitle ? 24 : 18) + minFollowHeight);
    doc.setFont('courier', 'bold');
    doc.setFontSize(8.5);
    doc.setTextColor(...t.accent);
    doc.text(index, MARGIN_X, y);

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(14);
    doc.setTextColor(...t.ink);
    doc.text(title, MARGIN_X + 10, y);

    y += 2.5;
    doc.setDrawColor(...t.accent);
    doc.setLineWidth(0.55);
    doc.line(MARGIN_X, y, MARGIN_X + 14, y);
    doc.setDrawColor(...t.rule);
    doc.setLineWidth(0.25);
    doc.line(MARGIN_X + 14, y, MARGIN_X + CONTENT_W, y);
    y += 6;

    if (subtitle) {
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8.5);
      doc.setTextColor(...t.muted);
      const subLines = doc.splitTextToSize(subtitle, CONTENT_W) as string[];
      doc.text(subLines, MARGIN_X, y);
      y += subLines.length * 4 + 4;
    }
  };

  const drawSubheading = (label: string, minFollowHeight = 22) => {
    ensureSpace(12 + minFollowHeight);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10.5);
    doc.setTextColor(...t.ink);
    doc.text(label, MARGIN_X, y);
    y += 5.5;
  };

  const drawWrappedProse = (text: string, fontSize = 9.5, lineHeight = 4.6) => {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(fontSize);
    doc.setTextColor(...t.body);
    const cleaned = sanitizePdfText(text);
    const paragraphs = cleaned.split(/\n+/).filter((p) => p.trim().length > 0);
    for (const para of paragraphs) {
      const lines = doc.splitTextToSize(para, CONTENT_W) as string[];
      for (const line of lines) {
        ensureSpace(lineHeight + 2);
        doc.text(line, MARGIN_X, y);
        y += lineHeight;
      }
      y += 2.5;
    }
  };

  const baseTableStyles = {
    font: 'helvetica',
    fontSize: 8,
    cellPadding: { top: 3, right: 3, bottom: 3, left: 3 },
    lineColor: t.rule,
    lineWidth: 0.2,
    textColor: t.body,
    overflow: 'linebreak' as const,
    valign: 'top' as const,
  };

  // =========================================================================
  // COVER PAGE (Editorial Institutional Whitepaper Layout)
  // =========================================================================
  doc.setFillColor(...t.paper);
  doc.rect(0, 0, PAGE_W, PAGE_H, 'F');

  // Top inset architectural rule
  doc.setFillColor(...t.accent);
  doc.rect(MARGIN_X, 16, CONTENT_W, 0.9, 'F');

  // Masthead row
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(...t.ink);
  const brandTitle = 'AuthHunt';
  doc.text(brandTitle, MARGIN_X, 26);
  const brandW = doc.getTextWidth(brandTitle);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  doc.setTextColor(...t.muted);
  doc.text('·  Attack Surface Assessment', MARGIN_X + brandW + 3, 26);

  // Boxed classification tag (sharp rectangular tag, no pill/dot)
  const tagText = 'CONFIDENTIAL';
  doc.setFont('courier', 'bold');
  doc.setFontSize(7.5);
  const tagW = 26;
  doc.setFillColor(...t.surface);
  doc.setDrawColor(...t.ruleStrong);
  doc.setLineWidth(0.25);
  doc.roundedRect(MARGIN_X + CONTENT_W - tagW, 20.5, tagW, 6.5, 1, 1, 'FD');
  doc.setTextColor(...t.body);
  doc.text(tagText, MARGIN_X + CONTENT_W - tagW / 2, 24.8, { align: 'center' });

  // Cover main title block
  let cy = 54;
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.5);
  doc.setTextColor(...t.accent);
  doc.text('SECURITY ASSESSMENT REPORT', MARGIN_X, cy);
  cy += 9;

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(24);
  doc.setTextColor(...t.ink);
  const domainLines = doc.splitTextToSize(domain || 'Target Origin', CONTENT_W) as string[];
  doc.text(domainLines, MARGIN_X, cy);
  cy += domainLines.length * 9.5 + 2;

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10.5);
  doc.setTextColor(...t.muted);
  const subtitleLines = doc.splitTextToSize(
    'Administrative endpoint verification, exposed artifact analysis, and baseline telemetry.',
    CONTENT_W
  ) as string[];
  doc.text(subtitleLines, MARGIN_X, cy);
  cy += subtitleLines.length * 5 + 10;

  // 4-Column Executive KPI Strip
  const kpiGap = 3.5;
  const kpiW = (CONTENT_W - kpiGap * 3) / 4;
  const kpiH = 26;

  const riskLevel = analysis?.riskLevel || 'UNASSESSED';
  const riskStyle =
    riskLevel === 'CRITICAL'
      ? t.critical
      : riskLevel === 'HIGH'
        ? t.high
        : riskLevel === 'MEDIUM'
          ? t.medium
          : riskLevel === 'LOW'
            ? t.ok
            : { ink: t.ink, bg: t.surface, border: t.ruleStrong };

  const coveragePct =
    totalPaths > 0 ? Math.min(100, Math.round((scannedPaths / totalPaths) * 100)) : 0;

  const kpiCards = [
    {
      label: 'RISK RATING',
      value: riskLevel,
      sub: analysis ? `${analysis.confidenceScore}% model confidence` : 'Awaiting assessment',
      stripe: riskStyle.ink,
      bg: riskStyle.bg,
      border: riskStyle.border,
      valColor: riskStyle.ink,
    },
    {
      label: 'ADMIN ENDPOINTS',
      value: `${foundPaths.length}`,
      sub: `${validatedCount} baseline validated`,
      stripe: t.accent,
      bg: t.surface,
      border: t.rule,
      valColor: t.ink,
    },
    {
      label: 'SENSITIVE FILES',
      value: `${safeFiles.length}`,
      sub:
        criticalFilesCount + highFilesCount > 0
          ? `${criticalFilesCount} critical, ${highFilesCount} high`
          : 'No critical exposures',
      stripe: criticalFilesCount > 0 ? t.critical.ink : highFilesCount > 0 ? t.high.ink : t.accent,
      bg: t.surface,
      border: t.rule,
      valColor: t.ink,
    },
    {
      label: 'PROBE COVERAGE',
      value: `${coveragePct}%`,
      sub: `${scannedPaths}/${totalPaths} paths · ${filteredCount} filtered`,
      stripe: t.accent,
      bg: t.surface,
      border: t.rule,
      valColor: t.ink,
    },
  ];

  kpiCards.forEach((card, idx) => {
    const x = MARGIN_X + idx * (kpiW + kpiGap);
    doc.setFillColor(...card.bg);
    doc.setDrawColor(...card.border);
    doc.setLineWidth(0.25);
    doc.roundedRect(x, cy, kpiW, kpiH, 1.2, 1.2, 'FD');

    // Left structural bar inside KPI card (replaces circles/dots)
    doc.setFillColor(...card.stripe);
    doc.rect(x, cy, 1.2, kpiH, 'F');

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7);
    doc.setTextColor(...t.muted);
    doc.text(card.label, x + 4.2, cy + 6);

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(card.label === 'RISK RATING' ? 12.5 : 15);
    doc.setTextColor(...card.valColor);
    doc.text(card.value, x + 4.2, cy + 15);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7);
    doc.setTextColor(...t.muted);
    const subTrunc = doc.splitTextToSize(card.sub, kpiW - 6) as string[];
    doc.text(subTrunc[0] || '', x + 4.2, cy + 21.5);
  });

  cy += kpiH + 12;

  // Assessment Specification Grid
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.5);
  doc.setTextColor(...t.ink);
  doc.text('ASSESSMENT SPECIFICATION', MARGIN_X, cy);
  cy += 3.5;

  const specRows: Array<[string, string]> = [
    ['Target Origin', domain || 'N/A'],
    ['Report ID', buildReportId(domain || 'target', generatedAt)],
    ['Generated At', generatedAt.toISOString().replace('T', ' ').slice(0, 19) + ' UTC'],
    ['Scan Mode', formatScanMode(state.scanMode)],
    ['Elapsed Time', formatDurationText(startTime, endTime)],
    [
      'Baseline Calibration',
      baseline
        ? `HTTP ${baseline.statusCode} · ${baseline.contentLength} B · ${baseline.isCustom404 ? 'Soft-404 Filter Active' : 'Standard 404'}`
        : 'Not recorded',
    ],
    ['Engine Release', `AuthHunt v${VERSION}`],
  ];

  autoTable(doc, {
    startY: cy,
    margin: { left: MARGIN_X, right: MARGIN_X },
    tableWidth: CONTENT_W,
    body: specRows,
    theme: 'plain',
    styles: {
      fontSize: 8.5,
      cellPadding: { top: 2.6, right: 3, bottom: 2.6, left: 0 },
      textColor: t.body,
    },
    columnStyles: {
      0: { cellWidth: 46, fontStyle: 'bold', textColor: t.muted },
      1: { cellWidth: CONTENT_W - 46, font: 'courier', textColor: t.ink },
    },
    didDrawCell: (data: CellHookData) => {
      doc.setDrawColor(...t.rule);
      doc.setLineWidth(0.2);
      doc.line(
        data.cell.x,
        data.cell.y + data.cell.height,
        data.cell.x + data.cell.width,
        data.cell.y + data.cell.height
      );
    },
  });

  // Dynamic Table of Contents on Cover Page
  const tocEntries: Array<{ num: string; title: string }> = [
    { num: '01', title: 'Executive Summary & Risk Analysis' },
    { num: '02', title: 'Scoring & Verification Methodology' },
  ];
  let nextIdx = 3;
  const pushToc = (title: string) => {
    tocEntries.push({ num: String(nextIdx).padStart(2, '0'), title });
    nextIdx += 1;
  };
  if ((techFingerprint && techFingerprint.technologies.length > 0) || baseline) {
    pushToc('Technology Stack & Baseline Calibration');
  }
  if (foundPaths.length > 0) pushToc(`Validated Admin Endpoints (${foundPaths.length})`);
  if (safeFiles.length > 0) pushToc(`Exposed Sensitive Artifacts (${safeFiles.length})`);
  if (recommendations.length > 0) pushToc(`Remediation Recommendations (${recommendations.length})`);
  if (deepIntel) pushToc('Intelligence & Script Extraction Telemetry');

  let tocY = (doc.lastAutoTable?.finalY ?? cy + 56) + 12;
  if (tocY < 252) {
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(8.5);
    doc.setTextColor(...t.ink);
    doc.text('INCLUDED SECTIONS', MARGIN_X, tocY);
    tocY += 5;

    const half = Math.ceil(tocEntries.length / 2);
    const colW = (CONTENT_W - 8) / 2;
    tocEntries.forEach((entry, idx) => {
      const col = idx < half ? 0 : 1;
      const row = idx < half ? idx : idx - half;
      const x = MARGIN_X + col * (colW + 8);
      const ey = tocY + row * 5.8;
      if (ey > 272) return;

      doc.setFont('courier', 'bold');
      doc.setFontSize(8);
      doc.setTextColor(...t.accent);
      doc.text(entry.num, x, ey);

      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8.5);
      doc.setTextColor(...t.body);
      doc.text(entry.title, x + 7.5, ey);
    });
  }

  // Cover footer
  doc.setDrawColor(...t.rule);
  doc.setLineWidth(0.25);
  doc.line(MARGIN_X, 281, MARGIN_X + CONTENT_W, 281);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(7.5);
  doc.setTextColor(...t.muted);
  doc.text(`AuthHunt Security Engine v${VERSION}`, MARGIN_X, 286);
  doc.text('CONFIDENTIAL — FOR AUTHORIZED RECIPIENTS ONLY', MARGIN_X + CONTENT_W, 286, {
    align: 'right',
  });

  // =========================================================================
  // SECTION 01: EXECUTIVE SUMMARY & ANALYSIS
  // =========================================================================
  doc.addPage();
  y = TOP_Y;

  drawSectionHeader(
    '01',
    'Executive Summary & Analysis',
    `Assessment summary and technical interpretation for ${domain}`
  );

  if (analysis) {
    drawSubheading('Risk Assessment');
    drawWrappedProse(analysis.summary || 'No summary narrative generated for this run.');
    y += 3;

    drawSubheading('Technical Analysis');
    drawWrappedProse(
      analysis.technicalExplanation || 'No additional technical explanation recorded.'
    );
    y += 4;
  } else {
    drawWrappedProse('Automated analysis summary was unavailable at export time.');
    y += 4;
  }

  // =========================================================================
  // SECTION 02: SCORING & VERIFICATION METHODOLOGY
  // =========================================================================
  drawSectionHeader(
    '02',
    'Scoring & Verification Methodology',
    'Multi-signal validation bands filtered against target HTTP soft-404 and structural baselines'
  );

  const legendRows = [
    [
      '90–100%',
      'Verified',
      'Multiple strong signals confirmed: password input fields, WWW-Authenticate challenges, or framework login signatures.',
    ],
    [
      '70–89%',
      'Likely',
      'Substantial administrative indicators matched: login form DOM structure, authentication redirects, or admin keywords.',
    ],
    [
      '40–69%',
      'Possible',
      'Moderate response divergence paired with partial signals; manual endpoint verification recommended.',
    ],
    [
      '< 40%',
      'Informational',
      'Low signal strength; response diverged from baseline without conclusive authentication markers.',
    ],
  ];

  const tierStripeColors: RGB[] = [t.ok.ink, t.medium.ink, t.high.ink, t.muted];

  autoTable(doc, {
    startY: y,
    margin: { left: MARGIN_X, right: MARGIN_X, top: TOP_Y, bottom: 24 },
    tableWidth: CONTENT_W,
    head: [['Band', 'Classification', 'Verification Criteria']],
    body: legendRows,
    theme: 'grid',
    styles: baseTableStyles,
    headStyles: {
      fillColor: t.surface,
      textColor: t.ink,
      fontStyle: 'bold',
      fontSize: 8,
      lineColor: t.ruleStrong,
      lineWidth: 0.25,
    },
    columnStyles: {
      0: { cellWidth: 24, font: 'courier', fontStyle: 'bold', textColor: t.ink },
      1: { cellWidth: 32, fontStyle: 'bold' },
      2: { cellWidth: CONTENT_W - 56 },
    },
    didParseCell: (data: CellHookData) => {
      if (data.section === 'body' && data.column.index === 1) {
        data.cell.styles.textColor = tierStripeColors[data.row.index] ?? t.body;
      }
    },
    didDrawCell: (data: CellHookData) => {
      if (data.section === 'body' && data.column.index === 0) {
        const stripe = tierStripeColors[data.row.index] ?? t.muted;
        doc.setFillColor(...stripe);
        doc.rect(data.cell.x, data.cell.y, 1.1, data.cell.height, 'F');
      }
    },
  });

  y = (doc.lastAutoTable?.finalY ?? y) + 10;

  let sectionCounter = 3;

  // =========================================================================
  // SECTION 03: TECHNOLOGY STACK & BASELINE CALIBRATION
  // =========================================================================
  if ((techFingerprint && techFingerprint.technologies.length > 0) || baseline) {
    const secIdx = String(sectionCounter).padStart(2, '0');
    sectionCounter += 1;

    drawSectionHeader(
      secIdx,
      'Technology Stack & Baseline Calibration',
      'Fingerprinted runtime stack and reference HTTP behavior used to eliminate false positives'
    );

    if (techFingerprint && techFingerprint.technologies.length > 0) {
      const stackPairs: Array<[string, string]> = [
        ['Web Server', techFingerprint.server || 'Not identified'],
        ['Backend Runtime', techFingerprint.backend || 'Not identified'],
        ['CMS Platform', techFingerprint.cms || 'None detected'],
        ['Framework', techFingerprint.framework || 'None detected'],
        ['Admin Interface', techFingerprint.adminFramework || 'None detected'],
        ['Fingerprint Confidence', `${techFingerprint.confidence}% (${techFingerprint.technologies.length} components)`],
      ];

      autoTable(doc, {
        startY: y,
        margin: { left: MARGIN_X, right: MARGIN_X, top: TOP_Y, bottom: 24 },
        tableWidth: CONTENT_W,
        head: [['Technology Attribute', 'Detected Value']],
        body: stackPairs,
        theme: 'grid',
        styles: baseTableStyles,
        headStyles: {
          fillColor: t.surface,
          textColor: t.ink,
          fontStyle: 'bold',
          fontSize: 8,
          lineColor: t.ruleStrong,
        },
        alternateRowStyles: { fillColor: t.surfaceAlt },
        columnStyles: {
          0: { cellWidth: 52, fontStyle: 'bold', textColor: t.muted },
          1: { cellWidth: CONTENT_W - 52, font: 'courier', textColor: t.ink },
        },
      });
      y = (doc.lastAutoTable?.finalY ?? y) + 7;

      if (techFingerprint.detectedStack && techFingerprint.detectedStack.length > 0) {
        autoTable(doc, {
          startY: y,
          margin: { left: MARGIN_X, right: MARGIN_X, top: TOP_Y, bottom: 24 },
          tableWidth: CONTENT_W,
          head: [['Detected Component', 'Confidence', 'Observed Evidence']],
          body: techFingerprint.detectedStack.slice(0, 8).map((tech) => [
            sanitizePdfText(tech.name),
            `${tech.confidence}%`,
            tech.evidence
              .slice(0, 3)
              .map((ev) => `${sanitizePdfText(ev.source)}: ${sanitizePdfText(ev.detail)}`)
              .join('\n') || 'Signature match',
          ]),
          theme: 'grid',
          styles: baseTableStyles,
          headStyles: {
            fillColor: t.surface,
            textColor: t.ink,
            fontStyle: 'bold',
            fontSize: 8,
            lineColor: t.ruleStrong,
          },
          alternateRowStyles: { fillColor: t.surfaceAlt },
          columnStyles: {
            0: { cellWidth: 44, fontStyle: 'bold', textColor: t.ink },
            1: { cellWidth: 24, font: 'courier', textColor: t.accent, fontStyle: 'bold' },
            2: { cellWidth: CONTENT_W - 68, font: 'courier', fontSize: 7.5 },
          },
        });
        y = (doc.lastAutoTable?.finalY ?? y) + 8;
      }
    }

    if (baseline) {
      drawSubheading('HTTP Baseline Calibration', 34);
      autoTable(doc, {
        startY: y,
        margin: { left: MARGIN_X, right: MARGIN_X, top: TOP_Y, bottom: 24 },
        tableWidth: CONTENT_W,
        body: [
          ['Reference HTTP Status', `HTTP ${baseline.statusCode}`],
          ['Reference Payload Size', `${baseline.contentLength} bytes`],
          [
            'Custom 404 Detection',
            baseline.isCustom404 ? 'Enabled (soft-404 shells auto-filtered)' : 'Standard 404 response',
          ],
          ...(baseline.title
            ? [['Reference Page Title', sanitizePdfText(baseline.title)] as [string, string]]
            : []),
        ],
        theme: 'grid',
        styles: baseTableStyles,
        alternateRowStyles: { fillColor: t.surfaceAlt },
        columnStyles: {
          0: { cellWidth: 52, fontStyle: 'bold', textColor: t.muted },
          1: { cellWidth: CONTENT_W - 52, font: 'courier', textColor: t.ink },
        },
      });
      y = (doc.lastAutoTable?.finalY ?? y) + 10;
    }
  }

  // =========================================================================
  // SECTION 04: VALIDATED ADMIN ENDPOINTS
  // =========================================================================
  if (foundPaths.length > 0) {
    const secIdx = String(sectionCounter).padStart(2, '0');
    sectionCounter += 1;

    if (y > 190) {
      doc.addPage();
      y = TOP_Y;
    }

    drawSectionHeader(
      secIdx,
      'Validated Administrative Endpoints',
      `${foundPaths.length} endpoint${foundPaths.length === 1 ? '' : 's'} surfaced after baseline deduplication and signal scoring`
    );

    autoTable(doc, {
      startY: y,
      margin: { left: MARGIN_X, right: MARGIN_X, top: TOP_Y, bottom: 24 },
      tableWidth: CONTENT_W,
      showHead: 'everyPage',
      head: [['Endpoint Path', 'Classification', 'Score', 'HTTP / Latency', 'Signals', 'Source']],
      body: foundPaths.map((p) => [
        sanitizePdfText(p.path),
        formatClassification(p.finalClassification || p.statusBehavior),
        `${p.confidenceScore || 0}%`,
        `${p.finalStatusCode ?? p.statusCode} · ${p.responseTime}ms`,
        [
          p.hasLoginForm ? 'Login' : '',
          p.hasPasswordField ? 'Password' : '',
          p.hasCsrfToken ? 'CSRF' : '',
          p.hasAuthHeader ? 'Auth' : '',
        ]
          .filter(Boolean)
          .join(', ') || 'Divergence',
        sanitizePdfText(p.source) || 'wordlist',
      ]),
      theme: 'grid',
      styles: baseTableStyles,
      headStyles: {
        fillColor: t.accent,
        textColor: t.white,
        fontStyle: 'bold',
        fontSize: 8,
        lineColor: t.accent,
        cellPadding: { top: 3.5, right: 3, bottom: 3.5, left: 3 },
      },
      alternateRowStyles: { fillColor: t.surfaceAlt },
      columnStyles: {
        0: { cellWidth: 48, font: 'courier', fontSize: 7.5, textColor: t.ink },
        1: { cellWidth: 34 },
        2: { cellWidth: 16, font: 'courier', halign: 'right' },
        3: { cellWidth: 26, font: 'courier', fontSize: 7.5 },
        4: { cellWidth: 32 },
        5: { cellWidth: 18, font: 'courier', fontSize: 7.5, textColor: t.muted },
      },
      didParseCell: (data: CellHookData) => {
        if (data.section === 'body' && data.column.index === 2) {
          const confidence = parseInt(String(data.cell.raw ?? '0'), 10);
          if (confidence >= 80) {
            data.cell.styles.textColor = t.ok.ink;
            data.cell.styles.fontStyle = 'bold';
          } else if (confidence >= 50) {
            data.cell.styles.textColor = t.high.ink;
            data.cell.styles.fontStyle = 'bold';
          } else {
            data.cell.styles.textColor = t.muted;
          }
        }
      },
    });

    y = (doc.lastAutoTable?.finalY ?? y) + 10;
  }

  // =========================================================================
  // SECTION 05: SENSITIVE FILES DISCOVERED
  // =========================================================================
  if (safeFiles.length > 0) {
    const secIdx = String(sectionCounter).padStart(2, '0');
    sectionCounter += 1;

    if (y > 190) {
      doc.addPage();
      y = TOP_Y;
    }

    drawSectionHeader(
      secIdx,
      'Exposed Sensitive Artifacts',
      `${safeFiles.length} file${safeFiles.length === 1 ? '' : 's'} discovered (${criticalFilesCount} critical, ${highFilesCount} high severity)`
    );

    autoTable(doc, {
      startY: y,
      margin: { left: MARGIN_X, right: MARGIN_X, top: TOP_Y, bottom: 24 },
      tableWidth: CONTENT_W,
      showHead: 'everyPage',
      head: [['Artifact Path', 'Severity', 'Category', 'Size', 'Validation Evidence']],
      body: safeFiles.map((f) => [
        sanitizePdfText(f.path),
        f.severity.toUpperCase(),
        sanitizePdfText(f.category),
        f.contentLength >= 1024
          ? `${(f.contentLength / 1024).toFixed(1)} KB`
          : `${f.contentLength} B`,
        sanitizePdfText(f.validationReason) || 'Content verified',
      ]),
      theme: 'grid',
      styles: baseTableStyles,
      headStyles: {
        fillColor: t.ink,
        textColor: t.white,
        fontStyle: 'bold',
        fontSize: 8,
        lineColor: t.ink,
        cellPadding: { top: 3.5, right: 3, bottom: 3.5, left: 3 },
      },
      alternateRowStyles: { fillColor: t.surfaceAlt },
      columnStyles: {
        0: { cellWidth: 48, font: 'courier', fontSize: 7.5, textColor: t.ink },
        1: { cellWidth: 20, font: 'courier', fontStyle: 'bold', fontSize: 7.5 },
        2: { cellWidth: 22 },
        3: { cellWidth: 18, font: 'courier', halign: 'right', fontSize: 7.5 },
        4: { cellWidth: CONTENT_W - 108 },
      },
      didParseCell: (data: CellHookData) => {
        if (data.section === 'body' && data.column.index === 1) {
          const sev = String(data.cell.raw ?? '').toLowerCase();
          if (sev === 'critical') {
            data.cell.styles.textColor = t.critical.ink;
            data.cell.styles.fillColor = t.critical.bg;
          } else if (sev === 'high') {
            data.cell.styles.textColor = t.high.ink;
            data.cell.styles.fillColor = t.high.bg;
          } else if (sev === 'medium') {
            data.cell.styles.textColor = t.medium.ink;
            data.cell.styles.fillColor = t.medium.bg;
          } else {
            data.cell.styles.textColor = t.muted;
          }
        }
      },
    });

    y = (doc.lastAutoTable?.finalY ?? y) + 10;
  }

  // =========================================================================
  // SECTION 06: SECURITY RECOMMENDATIONS
  // =========================================================================
  if (recommendations.length > 0) {
    const secIdx = String(sectionCounter).padStart(2, '0');
    sectionCounter += 1;

    if (y > 205) {
      doc.addPage();
      y = TOP_Y;
    }

    drawSectionHeader(
      secIdx,
      'Remediation Recommendations',
      'Prioritized hardening steps grounded in confirmed findings and detected stack characteristics'
    );

    recommendations.forEach((rec, i) => {
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(9);
      const recLines = doc.splitTextToSize(rec, CONTENT_W - 18) as string[];
      const cardH = Math.max(13, 6 + recLines.length * 4.4);

      ensureSpace(cardH + 4);

      // Card container (architectural surface card + sharp index box, zero circles)
      doc.setFillColor(...t.surface);
      doc.setDrawColor(...t.rule);
      doc.setLineWidth(0.25);
      doc.roundedRect(MARGIN_X, y, CONTENT_W, cardH, 1.2, 1.2, 'FD');

      const badgeSize = 8;
      doc.setFillColor(...t.accentSoft);
      doc.setDrawColor(...t.accentBorder);
      doc.roundedRect(MARGIN_X + 3.5, y + 2.8, badgeSize, 6.2, 0.8, 0.8, 'FD');

      doc.setFont('courier', 'bold');
      doc.setFontSize(8);
      doc.setTextColor(...t.accent);
      doc.text(String(i + 1).padStart(2, '0'), MARGIN_X + 3.5 + badgeSize / 2, y + 7, {
        align: 'center',
      });

      doc.setFont('helvetica', 'normal');
      doc.setFontSize(9);
      doc.setTextColor(...t.body);
      doc.text(recLines, MARGIN_X + 15, y + 6.4);

      y += cardH + 3.5;
    });

    y += 5;
  }

  // =========================================================================
  // SECTION 07: DEEP INTELLIGENCE TELEMETRY
  // =========================================================================
  if (deepIntel) {
    const secIdx = String(sectionCounter).padStart(2, '0');
    if (y > 205) {
      doc.addPage();
      y = TOP_Y;
    }

    drawSectionHeader(
      secIdx,
      'Intelligence & Extraction Telemetry',
      'Endpoints, API routes, and artifact hints extracted from JavaScript bundles and crawl discovery'
    );

    autoTable(doc, {
      startY: y,
      margin: { left: MARGIN_X, right: MARGIN_X, top: TOP_Y, bottom: 24 },
      tableWidth: CONTENT_W,
      head: [['Extraction Metric', 'Observed Count']],
      body: [
        ['JavaScript Files Parsed', deepIntel.stats.jsFilesParsed.toString()],
        ['Endpoints Extracted', deepIntel.stats.endpointsExtracted.toString()],
        ['API Routes Discovered', deepIntel.stats.apiRoutesFound.toString()],
        ['Backup / Config Variants Generated', deepIntel.stats.backupVariantsGenerated.toString()],
        ['Total Intelligence Candidate Paths', deepIntel.totalIntelPaths.toString()],
      ],
      theme: 'grid',
      styles: baseTableStyles,
      headStyles: {
        fillColor: t.surface,
        textColor: t.ink,
        fontStyle: 'bold',
        fontSize: 8,
        lineColor: t.ruleStrong,
      },
      alternateRowStyles: { fillColor: t.surfaceAlt },
      columnStyles: {
        0: { cellWidth: CONTENT_W - 40, fontStyle: 'bold', textColor: t.body },
        1: { cellWidth: 40, font: 'courier', fontStyle: 'bold', halign: 'right', textColor: t.accent },
      },
    });
  }

  // =========================================================================
  // RUNNING HEADER & FOOTER STAMP (Pages 2..N)
  // =========================================================================
  const pageCount = doc.getNumberOfPages();
  for (let i = 2; i <= pageCount; i++) {
    doc.setPage(i);

    // Top running header
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7.5);
    doc.setTextColor(...t.muted);
    doc.text('AUTHHUNT  ·  SECURITY ASSESSMENT', MARGIN_X, 13);

    doc.setFont('courier', 'normal');
    doc.setFontSize(7.5);
    doc.setTextColor(...t.muted);
    doc.text(domain || 'Target Origin', MARGIN_X + CONTENT_W, 13, { align: 'right' });

    doc.setDrawColor(...t.rule);
    doc.setLineWidth(0.25);
    doc.line(MARGIN_X, 16.5, MARGIN_X + CONTENT_W, 16.5);

    // Bottom running footer
    doc.setDrawColor(...t.rule);
    doc.setLineWidth(0.25);
    doc.line(MARGIN_X, 281, MARGIN_X + CONTENT_W, 281);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.5);
    doc.setTextColor(...t.muted);
    doc.text(`Confidential  ·  AuthHunt v${VERSION}`, MARGIN_X, 286);

    doc.setFont('courier', 'normal');
    doc.text(`Page ${i} of ${pageCount}`, MARGIN_X + CONTENT_W, 286, { align: 'right' });
  }

  const filename = `authhunt-${(domain || 'report').replace(/[^a-z0-9]/gi, '-')}-${generatedAt.toISOString().split('T')[0]}.pdf`;
  if (!options?.skipSave) {
    doc.save(filename);
  }
  return doc;
}

export function generateJSONReport(state: ScanState): void {
  const {
    domain,
    foundPaths,
    analysis,
    startTime,
    endTime,
    scannedPaths,
    totalPaths,
    validatedCount,
    filteredCount,
    baseline,
    techFingerprint,
    sensitiveFiles,
    deepIntel,
  } = state;

  const reportData = {
    metadata: {
      generatedAt: new Date().toISOString(),
      tool: 'AuthHunt',
      version: VERSION,
      domain,
      scanMode: state.scanMode,
      scanDuration:
        startTime && endTime ? Math.round((endTime.getTime() - startTime.getTime()) / 1000) : 0,
      pathsTested: scannedPaths,
      totalPaths,
      validatedCount,
      filteredCount,
    },
    riskAssessment: analysis
      ? {
          riskLevel: analysis.riskLevel,
          confidenceScore: analysis.confidenceScore,
          summary: analysis.summary,
          technicalExplanation: analysis.technicalExplanation,
        }
      : null,
    techFingerprint: techFingerprint
      ? {
          server: techFingerprint.server,
          backend: techFingerprint.backend,
          cms: techFingerprint.cms,
          framework: techFingerprint.framework,
          adminFramework: techFingerprint.adminFramework,
          technologies: techFingerprint.technologies,
          confidence: techFingerprint.confidence,
          detectedStack: techFingerprint.detectedStack,
        }
      : null,
    baseline: baseline
      ? {
          statusCode: baseline.statusCode,
          contentLength: baseline.contentLength,
          isCustom404: baseline.isCustom404,
          title: baseline.title,
        }
      : null,
    deepIntelligence: deepIntel
      ? {
          jsFilesParsed: deepIntel.stats.jsFilesParsed,
          endpointsExtracted: deepIntel.stats.endpointsExtracted,
          apiRoutesFound: deepIntel.stats.apiRoutesFound,
          backupVariantsGenerated: deepIntel.stats.backupVariantsGenerated,
          totalIntelPaths: deepIntel.totalIntelPaths,
        }
      : null,
    adminPaths: foundPaths.map((p) => ({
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
    sensitiveFiles: sensitiveFiles
      ? sensitiveFiles.map((f) => ({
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
        }))
      : [],
    securityRecommendations: analysis?.securityRecommendations || [],
  };

  const blob = new Blob([JSON.stringify(reportData, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `authhunt-${(domain || 'report').replace(/[^a-z0-9]/gi, '-')}-${new Date().toISOString().split('T')[0]}.json`;
  a.click();
  URL.revokeObjectURL(url);
}
