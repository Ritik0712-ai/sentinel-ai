import PDFDocument from "pdfkit";
import { buffer } from "node:stream/consumers";

type ReportSection = { heading: string; lines: string[] };

export async function reportPdf(title: string, sections: ReportSection[]): Promise<Buffer> {
  const doc = new PDFDocument({ size: "A4", autoFirstPage: false, margins: { top: 54, right: 52, bottom: 54, left: 52 }, info: { Title: title } });
  const result = buffer(doc);
  doc.on("pageAdded", () => {
    doc.save().rect(0, 0, doc.page.width, doc.page.height).fill("#FFFFFF").restore();
  });
  doc.addPage();
  doc.font("Helvetica-Bold").fontSize(11).fillColor("#146966").text("SENTINEL AI");
  doc.moveDown(0.6).fontSize(24).fillColor("#12282B").text(title);
  doc.moveDown(0.6);
  for (const section of sections) {
    if (doc.y > 700) doc.addPage();
    doc.font("Helvetica-Bold").fontSize(13).fillColor("#146966").text(section.heading);
    doc.moveDown(0.25).font("Helvetica").fontSize(10).fillColor("#12282B");
    for (const line of section.lines) doc.text(line, { lineGap: 3 });
    doc.moveDown(0.8);
  }
  doc.end();
  return result;
}
