import PDFDocument from "pdfkit";
import { buffer } from "node:stream/consumers";
import type { MetricCardItem, PostureSnapshotPoint, ReportMetadata, SeverityLevel, TimelineEntry } from "./types.js";

// A4 dimensions in points (72 pt = 1 in)
export const PAGE_W = 595.28;
export const PAGE_H = 841.89;
export const MARGIN_L = 42;
export const MARGIN_R = 42;
export const MARGIN_T = 56;
export const MARGIN_B = 50;
export const CONTENT_W = PAGE_W - MARGIN_L - MARGIN_R; // 511.28pt

export const PALETTE = {
  navy: "#0B1220",
  navyLight: "#162238",
  teal: "#0D9488",
  tealDark: "#0F766E",
  tealSoft: "#ECFDF9",
  tealBorder: "#99F6E4",
  ink: "#0F172A",
  inkSecondary: "#334155",
  muted: "#64748B",
  line: "#E2E8F0",
  lineStrong: "#CBD5E1",
  surface: "#F8FAFC",
  zebra: "#F8FAFC",
  white: "#FFFFFF",
  crit: "#B91C1C",
  critBg: "#FEF2F2",
  critBorder: "#FECACA",
  high: "#C2410C",
  highBg: "#FFF7ED",
  highBorder: "#FED7AA",
  med: "#B45309",
  medBg: "#FFFBEB",
  medBorder: "#FDE68A",
  low: "#0369A1",
  lowBg: "#F0F9FF",
  lowBorder: "#BAE6FD",
  ok: "#047857",
  okBg: "#ECFDF5",
  okBorder: "#A7F3D0",
  neutral: "#475569",
  neutralBg: "#F1F5F9",
  neutralBorder: "#CBD5E1",
};

export function severityColors(sev: string): { fg: string; bg: string; border: string } {
  const s = (sev || "info").toLowerCase();
  if (s === "critical" || s === "p0") return { fg: PALETTE.crit, bg: PALETTE.critBg, border: PALETTE.critBorder };
  if (s === "high" || s === "p1") return { fg: PALETTE.high, bg: PALETTE.highBg, border: PALETTE.highBorder };
  if (s === "medium" || s === "p2") return { fg: PALETTE.med, bg: PALETTE.medBg, border: PALETTE.medBorder };
  if (s === "low" || s === "p3") return { fg: PALETTE.low, bg: PALETTE.lowBg, border: PALETTE.lowBorder };
  return { fg: PALETTE.neutral, bg: PALETTE.neutralBg, border: PALETTE.neutralBorder };
}

export function statusColors(status: string): { fg: string; bg: string; border: string } {
  const s = (status || "unknown").toLowerCase();
  if (["active", "healthy", "resolved", "completed", "verified", "valid", "mitigated", "approved", "executed"].includes(s)) {
    return { fg: PALETTE.ok, bg: PALETTE.okBg, border: PALETTE.okBorder };
  }
  if (["open", "detected", "investigating", "in_progress", "pending_approval", "stale", "paused", "incomplete", "acknowledged", "recommendation_only"].includes(s)) {
    return { fg: PALETTE.med, bg: PALETTE.medBg, border: PALETTE.medBorder };
  }
  if (["offline", "failed", "revoked", "rejected", "rejected_citations", "error", "overdue"].includes(s)) {
    return { fg: PALETTE.crit, bg: PALETTE.critBg, border: PALETTE.critBorder };
  }
  return { fg: PALETTE.neutral, bg: PALETTE.neutralBg, border: PALETTE.neutralBorder };
}

/** Normalize Unicode characters to crisp WinAnsi-safe ASCII equivalents for PDFKit Helvetica/Courier. */
export function sanitizePdfText(raw: unknown): string {
  if (raw === null || raw === undefined) return "—";
  let s = String(raw)
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "")
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/[\u2013\u2014]/g, "-")
    .replace(/\u2026/g, "...")
    .replace(/\u2022|\u00B7/g, " | ")
    .replace(/\u2192/g, "->")
    .replace(/\u2190/g, "<-")
    .replace(/\u2265/g, ">=")
    .replace(/\u2264/g, "<=")
    .replace(/\u20B9/g, "INR ")
    .replace(/\u2713|\u2714/g, "[OK]")
    .replace(/\u2717|\u2718/g, "[X]")
    .replace(/\u00A0/g, " ")
    // Strip any remaining non-WinAnsi chars safely
    .replace(/[^\x09\x0A\x20-\x7E\xA1-\xFF]/g, "");
  // Collapse excessive blank lines
  s = s.replace(/\r\n/g, "\n").replace(/\n{3,}/g, "\n\n").trim();
  return s || "—";
}

/** Force-break any single unbroken token wider than maxWidth so cells & paragraphs never overflow. */
export function breakLongTokens(doc: PDFKit.PDFDocument, text: string, maxWidth: number): string {
  const safeMax = Math.max(20, maxWidth);
  const lines = text.split("\n");
  return lines
    .map((line) => {
      const words = line.split(" ");
      const out: string[] = [];
      for (const word of words) {
        if (!word) {
          out.push("");
          continue;
        }
        if (doc.widthOfString(word) <= safeMax) {
          out.push(word);
          continue;
        }
        // Chunk character-by-character within safeMax
        let chunk = "";
        for (const ch of word) {
          const next = chunk + ch;
          if (doc.widthOfString(next) > safeMax && chunk.length > 0) {
            out.push(chunk);
            chunk = ch;
          } else {
            chunk = next;
          }
        }
        if (chunk) out.push(chunk);
      }
      return out.join(" ");
    })
    .join("\n");
}

export interface TableColumn {
  key: string;
  label: string;
  width: number;
  type?: "text" | "mono" | "severity" | "status";
  align?: "left" | "right" | "center";
}

export interface DonutSlice {
  label: string;
  value: number;
  color: string;
}

export interface BarChartItem {
  label: string;
  value: number;
  color: string;
}

export class PdfCanvas {
  readonly doc: PDFKit.PDFDocument;
  readonly meta: ReportMetadata;
  private readonly outPromise: Promise<Buffer>;
  private pageCount = 0;

  constructor(meta: ReportMetadata) {
    this.meta = meta;
    this.doc = new PDFDocument({
      size: "A4",
      autoFirstPage: false,
      bufferPages: true,
      margins: { top: MARGIN_T, right: MARGIN_R, bottom: MARGIN_B, left: MARGIN_L },
      info: {
        Title: sanitizePdfText(meta.title),
        Author: "Sentinel AI",
        Subject: sanitizePdfText(`${meta.assessmentType} - ${meta.organisationName}`),
        Creator: "Sentinel AI PDF Engine (PDFKit)",
        Producer: "Sentinel AI",
      },
    });
    this.outPromise = buffer(this.doc);
    this.addPage();
  }

  get y(): number {
    return this.doc.y;
  }

  set y(val: number) {
    this.doc.y = val;
  }

  get bottomLimit(): number {
    return PAGE_H - MARGIN_B;
  }

  remaining(): number {
    return this.bottomLimit - this.doc.y;
  }

  addPage(): void {
    this.doc.addPage();
    this.pageCount += 1;
    // Crisp white print background
    this.doc.save().rect(0, 0, PAGE_W, PAGE_H).fill(PALETTE.white).restore();
    this.doc.y = MARGIN_T;
    this.doc.x = MARGIN_L;
  }

  ensureSpace(height: number): boolean {
    if (this.doc.y + height > this.bottomLimit && this.doc.y > MARGIN_T + 10) {
      this.addPage();
      return true;
    }
    return false;
  }

  drawBrandShield(x: number, y: number, size: number, light = true): void {
    const s = size / 24;
    const stroke = light ? "#2DD4BF" : PALETTE.teal;
    const fill = light ? "rgba(13,148,136,0.22)" : PALETTE.tealSoft;
    this.doc.save();
    this.doc
      .moveTo(x + 12 * s, y + 1.5 * s)
      .lineTo(x + 21 * s, y + 5.2 * s)
      .lineTo(x + 21 * s, y + 12.2 * s)
      .bezierCurveTo(x + 21 * s, y + 17.8 * s, x + 16.5 * s, y + 21.2 * s, x + 12 * s, y + 22.8 * s)
      .bezierCurveTo(x + 7.5 * s, y + 21.2 * s, x + 3 * s, y + 17.8 * s, x + 3 * s, y + 12.2 * s)
      .lineTo(x + 3 * s, y + 5.2 * s)
      .closePath();
    this.doc.fillColor(light ? "#115E59" : fill).fill();
    this.doc.lineWidth(Math.max(1, 1.4 * s)).strokeColor(stroke).stroke();
    // Subtle pulse check inside shield
    this.doc
      .moveTo(x + 7.2 * s, y + 12.4 * s)
      .lineTo(x + 9.8 * s, y + 12.4 * s)
      .lineTo(x + 11.4 * s, y + 8.8 * s)
      .lineTo(x + 13.4 * s, y + 15.2 * s)
      .lineTo(x + 14.9 * s, y + 12.4 * s)
      .lineTo(x + 17 * s, y + 12.4 * s)
      .lineWidth(Math.max(0.9, 1.3 * s))
      .strokeColor(light ? "#5EEAD4" : PALETTE.tealDark)
      .stroke();
    this.doc.restore();
  }

  /** Integrated executive navy header banner for Page 1 (no wasted empty cover page). */
  drawHeaderBanner(): void {
    const bannerH = 114;
    const d = this.doc;
    d.save();
    // Full-bleed navy header block
    d.rect(0, 0, PAGE_W, bannerH).fill(PALETTE.navy);
    // Crisp teal bottom accent strip
    d.rect(0, bannerH - 3, PAGE_W, 3).fill(PALETTE.teal);
    // Subtle architectural grid accent lines on right
    d.strokeColor("#1E293B").lineWidth(0.5);
    for (let gx = PAGE_W - 180; gx < PAGE_W; gx += 24) {
      d.moveTo(gx, 0).lineTo(gx, bannerH - 3).stroke();
    }
    for (let gy = 22; gy < bannerH - 3; gy += 22) {
      d.moveTo(PAGE_W - 180, gy).lineTo(PAGE_W, gy).stroke();
    }
    d.restore();

    // Brand mark + wordmark
    this.drawBrandShield(MARGIN_L, 18, 22, true);
    d.font("Helvetica-Bold").fontSize(11).fillColor("#FFFFFF")
      .text("SENTINEL AI", MARGIN_L + 29, 20, { lineBreak: false });
    d.font("Helvetica").fontSize(7.5).fillColor("#94A3B8")
      .text("SECURITY INTELLIGENCE PLATFORM", MARGIN_L + 29, 32, { lineBreak: false });

    // Assessment type pill on right
    const badgeText = sanitizePdfText(this.meta.assessmentType).toUpperCase();
    d.font("Helvetica-Bold").fontSize(7);
    const bw = Math.min(200, d.widthOfString(badgeText) + 18);
    const bx = PAGE_W - MARGIN_R - bw;
    d.save();
    d.roundedRect(bx, 20, bw, 18, 9).fillColor("#134E4A").fill();
    d.roundedRect(bx, 20, bw, 18, 9).lineWidth(0.7).strokeColor("#14B8A6").stroke();
    d.restore();
    d.fillColor("#5EEAD4").text(badgeText, bx + 9, 26, { width: bw - 18, align: "center", lineBreak: false });

    // Report title
    const safeTitle = sanitizePdfText(this.meta.title);
    d.font("Helvetica-Bold").fontSize(19).fillColor("#FFFFFF");
    d.text(breakLongTokens(d, safeTitle, CONTENT_W), MARGIN_L, 48, { width: CONTENT_W, lineBreak: false, ellipsis: true });

    // Metadata strip across bottom of banner
    const metaItems: Array<{ label: string; value: string; w: number }> = [
      { label: "WORKSPACE", value: sanitizePdfText(this.meta.organisationName), w: 145 },
      { label: "SCOPE", value: sanitizePdfText(this.meta.scopeLabel), w: 135 },
      { label: "GENERATED", value: sanitizePdfText(`${this.meta.generatedAt.slice(0, 16).replace("T", " ")} ${this.meta.timezone}`), w: 130 },
      { label: "REPORT ID", value: sanitizePdfText(this.meta.reportId.slice(0, 18)), w: CONTENT_W - 410 },
    ];
    let mx = MARGIN_L;
    for (const mi of metaItems) {
      d.font("Helvetica-Bold").fontSize(6.2).fillColor("#5EEAD4")
        .text(mi.label, mx, 79, { width: mi.w - 6, height: 10, lineBreak: false });
      d.font("Helvetica").fontSize(7.8).fillColor("#E2E8F0")
        .text(mi.value, mx, 89, { width: mi.w - 6, height: 12, lineBreak: false, ellipsis: true });
      mx += mi.w;
    }

    d.y = bannerH + 16;
    d.x = MARGIN_L;
  }

  drawSectionHeading(num: string, title: string, subtitle?: string, minBodyHeight = 68): void {
    const needed = 28 + (subtitle ? 15 : 0) + minBodyHeight;
    this.ensureSpace(needed);
    const y = this.doc.y;
    const d = this.doc;

    // Teal index chip
    d.save();
    d.roundedRect(MARGIN_L, y + 1, 22, 16, 3).fillColor(PALETTE.tealSoft).fill();
    d.roundedRect(MARGIN_L, y + 1, 22, 16, 3).lineWidth(0.6).strokeColor(PALETTE.tealBorder).stroke();
    d.restore();
    d.font("Helvetica-Bold").fontSize(8).fillColor(PALETTE.tealDark)
      .text(num, MARGIN_L, y + 5.5, { width: 22, align: "center", lineBreak: false });

    d.font("Helvetica-Bold").fontSize(12.5).fillColor(PALETTE.ink)
      .text(sanitizePdfText(title), MARGIN_L + 29, y + 2, { width: CONTENT_W - 29, lineBreak: false, ellipsis: true });

    let nextY = y + 21;
    if (subtitle) {
      d.font("Helvetica").fontSize(8).fillColor(PALETTE.muted)
        .text(sanitizePdfText(subtitle), MARGIN_L, nextY, { width: CONTENT_W, lineGap: 1.5 });
      nextY = d.y + 4;
    }
    d.save().moveTo(MARGIN_L, nextY).lineTo(MARGIN_L + CONTENT_W, nextY).lineWidth(0.8).strokeColor(PALETTE.line).stroke().restore();
    d.y = nextY + 9;
    d.x = MARGIN_L;
  }

  drawSubHeading(title: string): void {
    this.ensureSpace(44);
    const d = this.doc;
    d.font("Helvetica-Bold").fontSize(9).fillColor(PALETTE.inkSecondary)
      .text(sanitizePdfText(title), MARGIN_L, d.y, { width: CONTENT_W });
    d.y += 4;
  }

  drawMetricGrid(cards: MetricCardItem[], cols = 4): void {
    const gap = 8;
    const cardW = (CONTENT_W - gap * (cols - 1)) / cols;
    const cardH = 48;
    const rows = Math.ceil(cards.length / cols);
    this.ensureSpace(rows * cardH + Math.max(0, rows - 1) * gap + 10);

    const toneAccent: Record<string, string> = {
      default: PALETTE.lineStrong,
      teal: PALETTE.teal,
      ok: PALETTE.ok,
      warn: PALETTE.med,
      high: PALETTE.high,
      crit: PALETTE.crit,
    };

    const startY = this.doc.y;
    const d = this.doc;
    for (let i = 0; i < cards.length; i++) {
      const card = cards[i]!;
      const col = i % cols;
      const row = Math.floor(i / cols);
      const x = MARGIN_L + col * (cardW + gap);
      const y = startY + row * (cardH + gap);
      const accent = toneAccent[card.tone ?? "default"] ?? PALETTE.lineStrong;

      d.save();
      d.roundedRect(x, y, cardW, cardH, 4).fillColor(PALETTE.surface).fill();
      d.roundedRect(x, y, cardW, cardH, 4).lineWidth(0.6).strokeColor(PALETTE.line).stroke();
      d.rect(x, y, cardW, 2.5).fillColor(accent).fill();
      d.restore();

      d.font("Helvetica-Bold").fontSize(6.5).fillColor(PALETTE.muted)
        .text(sanitizePdfText(card.label).toUpperCase(), x + 8, y + 8, { width: cardW - 16, lineBreak: false, ellipsis: true });
      const valColor = card.tone === "teal" ? PALETTE.tealDark : card.tone === "crit" ? PALETTE.crit : card.tone === "high" ? PALETTE.high : card.tone === "warn" ? PALETTE.med : card.tone === "ok" ? PALETTE.ok : PALETTE.ink;
      const valText = sanitizePdfText(card.value);
      const maxValW = cardW - 16;
      let valSize = 15;
      d.font("Helvetica-Bold").fontSize(valSize);
      while (valSize > 8.2 && d.widthOfString(valText) > maxValW) {
        valSize -= 0.7;
        d.fontSize(valSize);
      }
      const valY = y + 18 + (15 - valSize) * 0.45;
      d.fillColor(valColor)
        .text(valText, x + 8, valY, { width: maxValW, height: 16, lineBreak: false, ellipsis: true });
      if (card.subtext) {
        d.font("Helvetica").fontSize(6.8).fillColor(PALETTE.muted)
          .text(sanitizePdfText(card.subtext), x + 8, y + 36, { width: maxValW, height: 10, lineBreak: false, ellipsis: true });
      }
    }
    this.doc.y = startY + rows * cardH + Math.max(0, rows - 1) * gap + 12;
    this.doc.x = MARGIN_L;
  }

  /** Vector 220-degree radial gauge for security posture score. Handles null honestly. */
  drawPostureGauge(x: number, y: number, w: number, h: number, score: number | null, grade: string | null): void {
    const d = this.doc;
    d.save();
    d.roundedRect(x, y, w, h, 5).fillColor(PALETTE.surface).fill();
    d.roundedRect(x, y, w, h, 5).lineWidth(0.6).strokeColor(PALETTE.line).stroke();
    d.restore();

    d.font("Helvetica-Bold").fontSize(7.5).fillColor(PALETTE.inkSecondary)
      .text("OPERATIONAL POSTURE SCORE", x + 10, y + 9, { width: w - 20, lineBreak: false });

    const cx = x + w / 2;
    const cy = y + h / 2 + 12;
    const r = Math.min(w, h) * 0.31;
    const startDeg = 160;
    const sweepDeg = 220;
    const steps = 40;

    const arcPoints = (fromDeg: number, toDeg: number): Array<[number, number]> => {
      const pts: Array<[number, number]> = [];
      for (let i = 0; i <= steps; i++) {
        const deg = fromDeg + ((toDeg - fromDeg) * i) / steps;
        const rad = (deg * Math.PI) / 180;
        pts.push([cx + r * Math.cos(rad), cy + r * Math.sin(rad)]);
      }
      return pts;
    };

    const drawArc = (pts: Array<[number, number]>, color: string, lw: number) => {
      if (pts.length < 2) return;
      d.save().lineWidth(lw).lineCap("round").strokeColor(color);
      d.moveTo(pts[0]![0], pts[0]![1]);
      for (let i = 1; i < pts.length; i++) d.lineTo(pts[i]![0], pts[i]![1]);
      d.stroke().restore();
    };

    drawArc(arcPoints(startDeg, startDeg + sweepDeg), PALETTE.line, 9);

    if (score !== null && Number.isFinite(score)) {
      const clamped = Math.max(0, Math.min(100, score));
      const color = clamped >= 75 ? PALETTE.teal : clamped >= 50 ? PALETTE.med : PALETTE.crit;
      if (clamped > 0) {
        drawArc(arcPoints(startDeg, startDeg + (sweepDeg * clamped) / 100), color, 9);
      }
      d.font("Helvetica-Bold").fontSize(22).fillColor(PALETTE.ink)
        .text(`${Math.round(clamped)}`, x, cy - 15, { width: w, align: "center", lineBreak: false });
      d.font("Helvetica").fontSize(7.5).fillColor(PALETTE.muted)
        .text("out of 100", x, cy + 8, { width: w, align: "center", lineBreak: false });
      const gradeLabel = grade ? `Grade ${grade}` : "Assessed";
      const riskLabel = clamped >= 90 ? "Strong baseline" : clamped >= 75 ? "Good baseline" : clamped >= 60 ? "Moderate risk" : "Elevated risk";
      d.font("Helvetica-Bold").fontSize(8).fillColor(color)
        .text(`${gradeLabel} | ${riskLabel}`, x + 8, y + h - 22, { width: w - 16, align: "center", lineBreak: false });
    } else {
      d.font("Helvetica-Bold").fontSize(13).fillColor(PALETTE.muted)
        .text("Unassessed", x, cy - 8, { width: w, align: "center", lineBreak: false });
      d.font("Helvetica").fontSize(7).fillColor(PALETTE.muted)
        .text("Insufficient telemetry in scope", x + 8, y + h - 22, { width: w - 16, align: "center", lineBreak: false });
    }
  }

  drawHorizontalBarChart(x: number, y: number, w: number, h: number, title: string, items: BarChartItem[]): void {
    const d = this.doc;
    d.save();
    d.roundedRect(x, y, w, h, 5).fillColor(PALETTE.surface).fill();
    d.roundedRect(x, y, w, h, 5).lineWidth(0.6).strokeColor(PALETTE.line).stroke();
    d.restore();

    d.font("Helvetica-Bold").fontSize(7.5).fillColor(PALETTE.inkSecondary)
      .text(sanitizePdfText(title).toUpperCase(), x + 10, y + 9, { width: w - 20, lineBreak: false });

    const maxVal = Math.max(1, ...items.map((i) => i.value));
    const total = items.reduce((acc, i) => acc + i.value, 0);
    const labelW = 54;
    const countW = 28;
    const barX = x + 10 + labelW;
    const barW = Math.max(40, w - 20 - labelW - countW);
    const innerTop = y + 25;
    const rowH = Math.min(18, (h - (total === 0 ? 44 : 36)) / Math.max(1, items.length));

    items.forEach((it, idx) => {
      const ry = innerTop + idx * rowH;
      d.font("Helvetica").fontSize(7.6).fillColor(PALETTE.inkSecondary)
        .text(sanitizePdfText(it.label), x + 10, ry + 2, { width: labelW - 4, lineBreak: false });
      d.save().roundedRect(barX, ry + 3, barW, 7.5, 3).fillColor(PALETTE.line).fill().restore();
      if (it.value > 0) {
        const fw = Math.max(4, (it.value / maxVal) * barW);
        d.save().roundedRect(barX, ry + 3, fw, 7.5, 3).fillColor(it.color).fill().restore();
      }
      d.font("Helvetica-Bold").fontSize(7.8).fillColor(it.value > 0 ? PALETTE.ink : PALETTE.muted)
        .text(String(it.value), barX + barW + 4, ry + 1.5, { width: countW - 4, align: "right", lineBreak: false });
    });

    if (total === 0) {
      d.font("Helvetica").fontSize(6.8).fillColor(PALETTE.muted)
        .text("Zero recorded items across all categories in this scope.", x + 10, y + h - 13, { width: w - 20, lineBreak: false });
    }
  }

  drawDonutChart(x: number, y: number, w: number, h: number, title: string, slices: DonutSlice[]): void {
    const d = this.doc;
    d.save();
    d.roundedRect(x, y, w, h, 5).fillColor(PALETTE.surface).fill();
    d.roundedRect(x, y, w, h, 5).lineWidth(0.6).strokeColor(PALETTE.line).stroke();
    d.restore();

    d.font("Helvetica-Bold").fontSize(7.5).fillColor(PALETTE.inkSecondary)
      .text(sanitizePdfText(title).toUpperCase(), x + 10, y + 9, { width: w - 20, lineBreak: false });

    const total = slices.reduce((acc, s) => acc + Math.max(0, s.value), 0);
    const rOuter = Math.min(34, (h - 36) / 2);
    const rInner = rOuter * 0.58;
    const cx = x + 16 + rOuter;
    const cy = y + 24 + (h - 30) / 2;

    if (total <= 0) {
      d.save().lineWidth(rOuter - rInner).strokeColor(PALETTE.line)
        .circle(cx, cy, (rOuter + rInner) / 2).stroke().restore();
      d.font("Helvetica-Bold").fontSize(10).fillColor(PALETTE.muted)
        .text("0", cx - rInner, cy - 5, { width: rInner * 2, align: "center", lineBreak: false });
    } else {
      let curAngle = -Math.PI / 2;
      const rMid = (rOuter + rInner) / 2;
      const strokeW = rOuter - rInner;
      for (const sl of slices) {
        if (sl.value <= 0) continue;
        const frac = sl.value / total;
        const endAngle = curAngle + frac * Math.PI * 2;
        const segs = Math.max(6, Math.ceil(frac * 48));
        d.save().lineWidth(strokeW).strokeColor(sl.color);
        for (let i = 0; i <= segs; i++) {
          const a = curAngle + ((endAngle - curAngle) * i) / segs;
          const px = cx + rMid * Math.cos(a);
          const py = cy + rMid * Math.sin(a);
          if (i === 0) d.moveTo(px, py);
          else d.lineTo(px, py);
        }
        d.stroke().restore();
        curAngle = endAngle;
      }
      d.font("Helvetica-Bold").fontSize(12).fillColor(PALETTE.ink)
        .text(String(total), cx - rInner, cy - 6, { width: rInner * 2, align: "center", lineBreak: false });
    }

    // Legend
    const lx = cx + rOuter + 14;
    const lw = Math.max(40, x + w - lx - 10);
    let ly = y + 28;
    for (const sl of slices) {
      d.save().rect(lx, ly + 1.5, 6.5, 6.5).fillColor(sl.color).fill().restore();
      d.font("Helvetica").fontSize(7.5).fillColor(PALETTE.inkSecondary)
        .text(sanitizePdfText(sl.label), lx + 10, ly, { width: lw - 28, lineBreak: false, ellipsis: true });
      d.font("Helvetica-Bold").fontSize(7.5).fillColor(PALETTE.ink)
        .text(String(sl.value), lx + lw - 24, ly, { width: 24, align: "right", lineBreak: false });
      ly += 14;
    }
  }

  /** Draws trend line chart ONLY when >= 2 real historical points exist. */
  drawTrendChart(x: number, y: number, w: number, h: number, history: PostureSnapshotPoint[]): void {
    const d = this.doc;
    d.save();
    d.roundedRect(x, y, w, h, 5).fillColor(PALETTE.surface).fill();
    d.roundedRect(x, y, w, h, 5).lineWidth(0.6).strokeColor(PALETTE.line).stroke();
    d.restore();

    d.font("Helvetica-Bold").fontSize(7.5).fillColor(PALETTE.inkSecondary)
      .text("POSTURE TREND (VERIFIED SNAPSHOTS)", x + 10, y + 8, { width: w - 20, lineBreak: false });

    if (history.length < 2) {
      d.font("Helvetica").fontSize(7.8).fillColor(PALETTE.muted)
        .text(
          history.length === 1
            ? `Single baseline snapshot recorded (${history[0]!.score}/100, Grade ${history[0]!.grade} on ${history[0]!.recordedAt.slice(0, 10)}). Historical trend plotting begins after a second snapshot is captured.`
            : "No historical posture snapshots recorded yet. Snapshot history is never fabricated.",
          x + 10,
          y + 24,
          { width: w - 20, lineGap: 2 },
        );
      return;
    }

    const padL = 28;
    const padR = 14;
    const padT = 24;
    const padB = 18;
    const pw = w - padL - padR;
    const ph = h - padT - padB;
    const px = (i: number) => x + padL + (i / (history.length - 1)) * pw;
    const py = (score: number) => y + padT + ph - (Math.max(0, Math.min(100, score)) / 100) * ph;

    // Horizontal gridlines
    for (const tick of [0, 50, 100]) {
      const gy = py(tick);
      d.save().moveTo(x + padL, gy).lineTo(x + w - padR, gy).lineWidth(0.5).strokeColor(PALETTE.line).stroke().restore();
      d.font("Helvetica").fontSize(6.5).fillColor(PALETTE.muted)
        .text(String(tick), x + 6, gy - 3, { width: 18, align: "right", lineBreak: false });
    }

    // Area fill
    d.save();
    d.moveTo(px(0), y + padT + ph);
    history.forEach((pt, i) => d.lineTo(px(i), py(pt.score)));
    d.lineTo(px(history.length - 1), y + padT + ph).closePath();
    d.fillOpacity(0.12).fillColor(PALETTE.teal).fill();
    d.restore();

    // Line stroke
    d.save().lineWidth(1.6).strokeColor(PALETTE.teal);
    history.forEach((pt, i) => {
      if (i === 0) d.moveTo(px(i), py(pt.score));
      else d.lineTo(px(i), py(pt.score));
    });
    d.stroke().restore();

    // Dots & edge dates
    history.forEach((pt, i) => {
      d.save().circle(px(i), py(pt.score), 2.5).fillColor(PALETTE.tealDark).fill().restore();
    });
    d.font("Helvetica").fontSize(6.5).fillColor(PALETTE.muted)
      .text(history[0]!.recordedAt.slice(0, 10), x + padL, y + h - 12, { width: 70, lineBreak: false });
    d.text(history[history.length - 1]!.recordedAt.slice(0, 10), x + w - padR - 70, y + h - 12, { width: 70, align: "right", lineBreak: false });
  }

  drawCallout(tone: "info" | "warn" | "teal" | "neutral", title: string, lines: string[]): void {
    const cleanLines = lines.map((l) => sanitizePdfText(l)).filter((l) => l && l !== "—");
    if (cleanLines.length === 0) return;
    const styleMap = {
      info: { bg: PALETTE.lowBg, border: PALETTE.lowBorder, accent: PALETTE.low, fg: PALETTE.ink },
      warn: { bg: PALETTE.medBg, border: PALETTE.medBorder, accent: PALETTE.med, fg: PALETTE.ink },
      teal: { bg: PALETTE.tealSoft, border: PALETTE.tealBorder, accent: PALETTE.tealDark, fg: PALETTE.ink },
      neutral: { bg: PALETTE.surface, border: PALETTE.line, accent: PALETTE.muted, fg: PALETTE.inkSecondary },
    };
    const st = styleMap[tone];
    const d = this.doc;
    const textW = CONTENT_W - 22;
    d.font("Helvetica-Bold").fontSize(8);
    const titleH = d.heightOfString(sanitizePdfText(title), { width: textW });
    d.font("Helvetica").fontSize(7.8);
    const wrapped = cleanLines.map((l) => breakLongTokens(d, l, textW));
    const bodyH = wrapped.reduce((acc, l) => acc + d.heightOfString(l, { width: textW, lineGap: 1.5 }) + 2.5, 0);
    const boxH = titleH + bodyH + 14;

    this.ensureSpace(Math.min(boxH, 120));
    if (this.y + boxH > this.bottomLimit && this.y > MARGIN_T + 10) {
      this.addPage();
    }
    const y = this.doc.y;
    d.save();
    d.roundedRect(MARGIN_L, y, CONTENT_W, boxH, 4).fillColor(st.bg).fill();
    d.roundedRect(MARGIN_L, y, CONTENT_W, boxH, 4).lineWidth(0.5).strokeColor(st.border).stroke();
    d.rect(MARGIN_L, y, 3, boxH).fillColor(st.accent).fill();
    d.restore();

    let cy = y + 7;
    d.font("Helvetica-Bold").fontSize(8).fillColor(st.accent)
      .text(sanitizePdfText(title), MARGIN_L + 11, cy, { width: textW });
    cy = d.y + 3;
    d.font("Helvetica").fontSize(7.8).fillColor(st.fg);
    for (const wl of wrapped) {
      d.text(wl, MARGIN_L + 11, cy, { width: textW, lineGap: 1.5 });
      cy = d.y + 2.5;
    }
    d.y = y + boxH + 10;
    d.x = MARGIN_L;
  }

  drawParagraph(text: string, opts?: { size?: number; color?: string; bold?: boolean }): void {
    const d = this.doc;
    d.font(opts?.bold ? "Helvetica-Bold" : "Helvetica").fontSize(opts?.size ?? 8.2).fillColor(opts?.color ?? PALETTE.inkSecondary);
    const safe = breakLongTokens(d, sanitizePdfText(text), CONTENT_W);
    const h = d.heightOfString(safe, { width: CONTENT_W, lineGap: 2 });
    this.ensureSpace(Math.min(h + 4, 90));
    d.text(safe, MARGIN_L, d.y, { width: CONTENT_W, lineGap: 2 });
    d.y += 6;
    d.x = MARGIN_L;
  }

  drawPill(x: number, y: number, w: number, text: string, colors: { fg: string; bg: string; border: string }): void {
    const d = this.doc;
    const label = sanitizePdfText(text).toUpperCase().slice(0, 18);
    d.save();
    d.roundedRect(x, y, w, 12.5, 6).fillColor(colors.bg).fill();
    d.roundedRect(x, y, w, 12.5, 6).lineWidth(0.5).strokeColor(colors.border).stroke();
    d.restore();
    d.font("Helvetica-Bold").fontSize(5.7).fillColor(colors.fg)
      .text(label, x + 2, y + 3.6, { width: w - 4, align: "center", lineBreak: false, ellipsis: true });
  }

  drawTable(
    columns: TableColumn[],
    rows: Array<Record<string, unknown>>,
    emptyText = "No records in this scope.",
    opts?: { keepTogether?: boolean },
  ): void {
    const d = this.doc;
    const headerH = 20;
    const cellPadX = 6;
    const cellPadY = 5.5;

    const drawHeader = () => {
      const y = d.y;
      d.save().rect(MARGIN_L, y, CONTENT_W, headerH).fillColor(PALETTE.navyLight).fill().restore();
      let cx = MARGIN_L;
      for (const col of columns) {
        d.font("Helvetica-Bold").fontSize(6.5).fillColor("#E2E8F0")
          .text(sanitizePdfText(col.label).toUpperCase(), cx + cellPadX, y + 6.5, {
            width: col.width - cellPadX * 2,
            height: 10,
            align: col.align ?? "left",
            lineBreak: false,
            ellipsis: true,
          });
        cx += col.width;
      }
      d.y = y + headerH;
    };

    if (rows.length === 0) {
      this.ensureSpace(headerH + 26);
      drawHeader();
      const y = d.y;
      d.save().rect(MARGIN_L, y, CONTENT_W, 24).fillColor(PALETTE.surface).fill();
      d.moveTo(MARGIN_L, y + 24).lineTo(MARGIN_L + CONTENT_W, y + 24).lineWidth(0.5).strokeColor(PALETTE.line).stroke().restore();
      d.font("Helvetica").fontSize(7.8).fillColor(PALETTE.muted)
        .text(sanitizePdfText(emptyText), MARGIN_L + 8, y + 8, { width: CONTENT_W - 16, lineBreak: false });
      d.y = y + 32;
      return;
    }

    // Pre-measure rows so small tables can stay intact (never split 1 row off onto a page alone)
    const measured = rows.map((row) => {
      const prepared: Array<{ col: TableColumn; text: string }> = [];
      let rowH = 18;
      for (const col of columns) {
        const rawText = sanitizePdfText(row[col.key]);
        if (col.type === "severity" || col.type === "status") {
          prepared.push({ col, text: rawText });
          continue;
        }
        d.font(col.type === "mono" ? "Courier" : "Helvetica").fontSize(col.type === "mono" ? 6.5 : 7.3);
        const text = breakLongTokens(d, rawText, col.width - cellPadX * 2 + 1);
        const h = d.heightOfString(text, { width: col.width - cellPadX * 2, lineGap: 1.2 });
        rowH = Math.max(rowH, h + cellPadY * 2);
        prepared.push({ col, text });
      }
      const maxRowH = PAGE_H - MARGIN_T - MARGIN_B - headerH - 8;
      return { prepared, rowH: Math.min(rowH, maxRowH) };
    });

    const totalH = headerH + measured.reduce((acc, m) => acc + m.rowH, 0);
    if ((opts?.keepTogether || rows.length <= 5) && totalH <= PAGE_H - MARGIN_T - MARGIN_B) {
      this.ensureSpace(totalH + 6);
    } else {
      this.ensureSpace(headerH + 28);
    }
    drawHeader();

    measured.forEach(({ prepared, rowH }, rIdx) => {
      if (d.y + rowH > this.bottomLimit) {
        this.addPage();
        drawHeader();
      }

      const ry = d.y;
      if (rIdx % 2 === 1) {
        d.save().rect(MARGIN_L, ry, CONTENT_W, rowH).fillColor(PALETTE.zebra).fill().restore();
      }
      d.save().moveTo(MARGIN_L, ry + rowH).lineTo(MARGIN_L + CONTENT_W, ry + rowH).lineWidth(0.45).strokeColor(PALETTE.line).stroke().restore();

      let cx = MARGIN_L;
      for (const cell of prepared) {
        const { col, text } = cell;
        if (col.type === "severity") {
          const pw = Math.min(col.width - 8, 52);
          this.drawPill(cx + (col.width - pw) / 2, ry + (rowH - 12.5) / 2, pw, text, severityColors(text));
        } else if (col.type === "status") {
          const pw = Math.min(col.width - 6, 66);
          this.drawPill(cx + (col.width - pw) / 2, ry + (rowH - 12.5) / 2, pw, text.replace(/_/g, " "), statusColors(text));
        } else {
          d.font(col.type === "mono" ? "Courier" : "Helvetica")
            .fontSize(col.type === "mono" ? 6.5 : 7.3)
            .fillColor(col.type === "mono" ? PALETTE.inkSecondary : PALETTE.ink);
          d.text(text, cx + cellPadX, ry + cellPadY, {
            width: col.width - cellPadX * 2,
            height: rowH - cellPadY * 2 + 2,
            align: col.align ?? "left",
            lineGap: 1.2,
            ellipsis: true,
          });
        }
        cx += col.width;
      }
      d.y = ry + rowH;
    });
    d.y += 12;
    d.x = MARGIN_L;
  }

  drawTimeline(entries: TimelineEntry[]): void {
    const d = this.doc;
    if (entries.length === 0) {
      this.drawParagraph("No timeline entries recorded.", { color: PALETTE.muted });
      return;
    }
    for (let i = 0; i < entries.length; i++) {
      const e = entries[i]!;
      const textW = CONTENT_W - 118;
      d.font("Helvetica-Bold").fontSize(7.8);
      const tSafe = breakLongTokens(d, sanitizePdfText(e.title), textW);
      const th = d.heightOfString(tSafe, { width: textW });
      d.font("Helvetica").fontSize(7.3);
      const dSafe = breakLongTokens(d, sanitizePdfText(e.detail), textW);
      const dh = e.detail ? d.heightOfString(dSafe, { width: textW, lineGap: 1.2 }) : 0;
      const itemH = Math.max(24, th + dh + 10);
      this.ensureSpace(itemH + 4);

      const y = d.y;
      const railX = MARGIN_L + 98;
      const dotColor = e.kind === "ai" ? "#6366F1" : e.kind === "status" ? PALETTE.med : PALETTE.teal;

      if (i < entries.length - 1) {
        d.save().moveTo(railX, y + 6).lineTo(railX, y + itemH).lineWidth(0.9).strokeColor(PALETTE.lineStrong).stroke().restore();
      }
      d.save().circle(railX, y + 6, 3.3).fillColor(dotColor).fill().restore();

      d.font("Courier").fontSize(6.6).fillColor(PALETTE.muted)
        .text(sanitizePdfText(e.timestamp.slice(0, 19).replace("T", " ")), MARGIN_L, y + 2.5, { width: 88, align: "right", lineBreak: false });
      d.font("Helvetica-Bold").fontSize(7.8).fillColor(PALETTE.ink)
        .text(tSafe, railX + 12, y, { width: textW });
      if (e.detail) {
        d.font("Helvetica").fontSize(7.3).fillColor(PALETTE.inkSecondary)
          .text(dSafe, railX + 12, d.y + 1, { width: textW, lineGap: 1.2 });
      }
      d.y = y + itemH;
    }
    d.y += 8;
    d.x = MARGIN_L;
  }

  /** Stamp running headers (pages 2..N) and footers + Page X of Y on all pages, then finalize PDF stream. */
  async finalize(): Promise<Buffer> {
    const range = this.doc.bufferedPageRange();
    const totalPages = range.count;
    const d = this.doc;

    for (let i = 0; i < totalPages; i++) {
      d.switchToPage(range.start + i);
      const prevBottom = d.page.margins.bottom;
      d.page.margins.bottom = 0;

      // Running header on continuation pages only
      if (i > 0) {
        d.save();
        d.moveTo(MARGIN_L, 36).lineTo(PAGE_W - MARGIN_R, 36).lineWidth(0.6).strokeColor(PALETTE.line).stroke();
        d.restore();
        this.drawBrandShield(MARGIN_L, 17, 13, false);
        d.font("Helvetica-Bold").fontSize(7.2).fillColor(PALETTE.tealDark)
          .text("SENTINEL AI", MARGIN_L + 17, 20.5, { lineBreak: false });
        d.font("Helvetica").fontSize(7.2).fillColor(PALETTE.muted)
          .text(sanitizePdfText(`${this.meta.title}  |  ${this.meta.organisationName}`), MARGIN_L + 74, 20.5, {
            width: CONTENT_W - 150,
            lineBreak: false,
            ellipsis: true,
          });
        d.font("Helvetica-Bold").fontSize(6.5).fillColor(PALETTE.muted)
          .text(sanitizePdfText(this.meta.assessmentType).toUpperCase(), PAGE_W - MARGIN_R - 110, 21, {
            width: 110,
            align: "right",
            lineBreak: false,
          });
      }

      // Branded footer on every page
      const fy = PAGE_H - 36;
      d.save().moveTo(MARGIN_L, fy).lineTo(PAGE_W - MARGIN_R, fy).lineWidth(0.5).strokeColor(PALETTE.line).stroke().restore();
      d.font("Helvetica").fontSize(6.6).fillColor(PALETTE.muted)
        .text(
          sanitizePdfText(`${this.meta.classification ?? "CONFIDENTIAL"}  |  Operational Security Assessment (not a compliance certification)  |  ID: ${this.meta.reportId.slice(0, 18)}`),
          MARGIN_L,
          fy + 8,
          { width: CONTENT_W - 80, lineBreak: false, ellipsis: true },
        );
      d.font("Helvetica-Bold").fontSize(6.8).fillColor(PALETTE.inkSecondary)
        .text(`Page ${i + 1} of ${totalPages}`, PAGE_W - MARGIN_R - 72, fy + 8, {
          width: 72,
          align: "right",
          lineBreak: false,
        });

      d.page.margins.bottom = prevBottom;
    }

    d.end();
    return this.outPromise;
  }
}

export function severityTone(sev: SeverityLevel): "default" | "teal" | "ok" | "warn" | "high" | "crit" {
  if (sev === "critical") return "crit";
  if (sev === "high") return "high";
  if (sev === "medium") return "warn";
  return "default";
}
