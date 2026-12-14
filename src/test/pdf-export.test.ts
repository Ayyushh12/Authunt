import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { generatePDFReport, generateJSONReport, ReportPalette } from "@/lib/pdfExport";
import { ScanState } from "@/types/scan";

function buildMockScanState(): ScanState {
  const startTime = new Date("2026-12-09T00:10:00Z");
  const endTime = new Date("2026-12-09T00:11:14Z");

  return {
    domain: "portal.example-corp.internal",
    status: "complete",
    progress: 100,
    totalPaths: 140,
    scannedPaths: 140,
    validatedCount: 3,
    filteredCount: 112,
    logs: [],
    wordlist: null,
    error: null,
    customWordlistPaths: [],
    intelPathsScanned: 48,
    scanMode: "both",
    startTime,
    endTime,
    baseline: {
      statusCode: 404,
      contentLength: 1842,
      title: "Page Not Found",
      htmlHash: "a1b2c3d4",
      headers: { server: "nginx" },
      isCustom404: true,
    },
    techFingerprint: {
      server: "nginx/1.24",
      backend: "Node.js",
      cms: null,
      framework: "Next.js",
      adminFramework: "Custom Portal",
      technologies: ["nginx", "Node.js", "Next.js"],
      confidence: 92,
      headers: { "x-powered-by": "Next.js" },
      recommendedPaths: ["/admin/login"],
      detectedStack: [
        {
          name: "Next.js",
          category: "framework",
          confidence: 94,
          evidence: [
            { signal: "header", source: "header", detail: "x-powered-by: Next.js" },
            { signal: "js", source: "js", detail: "/_next/static/chunks detected" },
          ],
        },
      ],
    },
    foundPaths: [
      {
        path: "/admin/login",
        url: "https://portal.example-corp.internal/admin/login",
        statusCode: 200,
        finalStatusCode: 200,
        responseTime: 138,
        contentLength: 4280,
        hasLoginForm: true,
        hasPasswordField: true,
        hasCsrfToken: true,
        hasAuthHeader: false,
        confidenceScore: 95,
        finalClassification: "VERIFIED_ADMIN",
        isValidAdmin: true,
        source: "wordlist",
      },
      {
        path: "/api/internal/v2/health/extended-status-diagnostics-endpoint",
        url: "https://portal.example-corp.internal/api/internal/v2/health/extended-status-diagnostics-endpoint",
        statusCode: 401,
        finalStatusCode: 401,
        responseTime: 82,
        contentLength: 312,
        hasLoginForm: false,
        hasPasswordField: false,
        hasCsrfToken: false,
        hasAuthHeader: true,
        confidenceScore: 76,
        finalClassification: "PROTECTED_RESOURCE",
        isValidAdmin: true,
        source: "intel",
      },
    ],
    sensitiveFiles: [
      {
        path: "/.env.production",
        url: "https://portal.example-corp.internal/.env.production",
        severity: "critical",
        category: "credentials",
        statusCode: 200,
        contentLength: 2450,
        mimeType: "text/plain",
        isValid: true,
        validationReason: "Contains key=value secret assignments (DATABASE_URL, JWT_SECRET)",
        validationSteps: ["Non-HTML text/plain MIME", "Baseline hash mismatch"],
        confidenceScore: 98,
        entropy: 4.7,
      },
    ],
    analysis: {
      riskLevel: "CRITICAL",
      confidenceScore: 94,
      mostLikelyAdminUrl: "https://portal.example-corp.internal/admin/login",
      cmsDetected: null,
      summary:
        "Critical administrative authentication entry points and exposed environment configuration artifacts were confirmed during calibrated scanning.",
      technicalExplanation:
        "All findings diverged cleanly from the calibrated 1842-byte soft-404 baseline and satisfied structural and entropy validation gates.",
      securityRecommendations: [
        "Block public HTTP access to .env files at the reverse proxy layer and rotate exposed credentials immediately.",
        "Restrict administrative portals behind SSO and VPN / allowlisted corporate egress networks.",
      ],
    },
    deepIntel: {
      extractedEndpoints: ["/api/internal/v2/health/extended-status-diagnostics-endpoint"],
      jsFiles: ["/_next/static/chunks/main.js"],
      hiddenPaths: [],
      apiRoutes: ["/api/internal/v2/health"],
      internalLinks: [],
      backupVariants: [],
      configVariants: [],
      discoveredPaths: [],
      adminCandidates: [],
      fileCandidates: ["/.env.production"],
      robotsPaths: [],
      sitemapPaths: [],
      securityTxt: null,
      recursiveExpansions: [],
      totalIntelPaths: 48,
      stats: {
        jsFilesParsed: 12,
        endpointsExtracted: 31,
        apiRoutesFound: 14,
        backupVariantsGenerated: 18,
        pagesCrawled: 9,
        discoveredPaths: 48,
      },
    },
  };
}

function readBlobAsText(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result ?? ""));
    reader.onerror = () => reject(reader.error);
    reader.readAsText(blob);
  });
}

describe("PDF & JSON report generation", () => {
  let capturedBlobs: Blob[] = [];
  const origCreateObjectURL = URL.createObjectURL;
  const origRevokeObjectURL = URL.revokeObjectURL;

  beforeEach(() => {
    capturedBlobs = [];
    URL.createObjectURL = vi.fn((obj: Blob | MediaSource) => {
      if (obj instanceof Blob) capturedBlobs.push(obj);
      return "blob:mock-report";
    });
    URL.revokeObjectURL = vi.fn();
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  });

  afterEach(() => {
    URL.createObjectURL = origCreateObjectURL;
    URL.revokeObjectURL = origRevokeObjectURL;
    vi.restoreAllMocks();
  });

  it("generates clean multi-page editorial PDF across windows, apple, and monochrome palettes", () => {
    const sample = buildMockScanState();
    const palettes: ReportPalette[] = ["windows", "apple", "monochrome"];

    for (const palette of palettes) {
      const doc = generatePDFReport(sample, { palette, skipSave: true });
      expect(doc.getNumberOfPages()).toBeGreaterThanOrEqual(3);
      const rawPdf = doc.output();
      expect(rawPdf.startsWith("%PDF-")).toBe(true);
      expect(rawPdf).toContain("AuthHunt");
      expect(rawPdf).toContain("portal.example-corp.internal");
    }
  });

  it("contains zero circle calls or bullet dot characters in pdfExport.ts", () => {
    const sourcePath = path.resolve(process.cwd(), "src/lib/pdfExport.ts");
    const src = fs.readFileSync(sourcePath, "utf8");
    expect(src).not.toMatch(/\.circle\s*\(/);
    expect(src).not.toMatch(/•\s/);
    expect(src).toContain("AuthHunt");
    expect(src).toContain("4.1.0");
  });

  it("exports valid JSON report with updated engine version", async () => {
    generateJSONReport(buildMockScanState());

    expect(capturedBlobs).toHaveLength(1);
    expect(capturedBlobs[0].type).toBe("application/json");
    const text = await readBlobAsText(capturedBlobs[0]);
    const parsed = JSON.parse(text);
    expect(parsed.metadata.version).toBe("4.1.0");
    expect(parsed.metadata.domain).toBe("portal.example-corp.internal");
    expect(parsed.adminPaths).toHaveLength(2);
    expect(parsed.sensitiveFiles).toHaveLength(1);
  });
});
