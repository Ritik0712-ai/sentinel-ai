import { PdfCanvas } from "./pdf/design-system.js";

export { buildPdfFilename } from "./pdf/types.js";
export type {
  IncidentPdfReportData,
  ReportMetadata,
  SecurityAssessmentReportData,
} from "./pdf/types.js";
export { renderIncidentReportPdf, renderSecurityAssessmentPdf } from "./pdf/renderers.js";
export { buildAssessmentReportData, buildIncidentReportDataFromPayload } from "./pdf/data-builder.js";

type ReportSection = { heading: string; lines: string[] };

/** Backward-compatible upgraded generic report renderer backed by the Sentinel AI PDF design system. */
export async function reportPdf(title: string, sections: ReportSection[]): Promise<Buffer> {
  const c = new PdfCanvas({
    reportId: "rpt-generic",
    title,
    assessmentType: "Security Report",
    organisationName: "Sentinel AI",
    scopeLabel: "Exported Summary",
    generatedAt: new Date().toISOString(),
    timezone: "UTC",
    classification: "CONFIDENTIAL",
  });
  c.drawHeaderBanner();
  sections.forEach((section, idx) => {
    c.drawSectionHeading(String(idx + 1).padStart(2, "0"), section.heading, undefined, 48);
    if (section.lines.length > 0) {
      c.drawCallout("neutral", section.heading, section.lines);
    }
  });
  return c.finalize();
}
