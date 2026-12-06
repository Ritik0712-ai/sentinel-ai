"use client";
import React from "react";

export interface CitationRef {
  ref: string;
  id: string;
  kind: string;
  label: string;
  href: string;
  snippet: string;
}

function renderInline(text: string, byRef: Map<string, CitationRef>, onInspect: (c: CitationRef) => void): React.ReactNode[] {
  // Split on [REF-N], `code`, **bold**
  const tokenRe = /(\[(?:INC|AL|EV|DOC|APP|INT|POL|RES|AUD|REP)-\d+\]|`[^`]+`|\*\*[^*]+\*\*)/g;
  const parts = text.split(tokenRe);
  return parts.map((part, i) => {
    if (!part) return null;
    if (part.startsWith("[") && part.endsWith("]")) {
      const ref = part.slice(1, -1);
      const cite = byRef.get(ref);
      if (cite) {
        return (
          <button
            key={i}
            type="button"
            className="cite-pill"
            style={{ marginTop: 0 }}
            onClick={() => onInspect(cite)}
            title={cite.snippet}
          >
            {cite.label}
          </button>
        );
      }
      return <span key={i}>{part}</span>;
    }
    if (part.startsWith("`") && part.endsWith("`") && part.length > 2) {
      return <code key={i} style={{ background: "var(--elev)", padding: "1px 5px", borderRadius: 4 }}>{part.slice(1, -1)}</code>;
    }
    if (part.startsWith("**") && part.endsWith("**") && part.length > 4) {
      return <strong key={i}>{part.slice(2, -2)}</strong>;
    }
    return <React.Fragment key={i}>{part}</React.Fragment>;
  });
}

export function CopilotMarkdown({
  content,
  citations,
  onInspect,
}: {
  content: string;
  citations: CitationRef[];
  onInspect: (c: CitationRef) => void;
}) {
  const byRef = new Map((citations ?? []).map((c) => [c.ref, c]));
  const blocks: React.ReactNode[] = [];
  const lines = content.split("\n");
  let i = 0;

  while (i < lines.length) {
    const line = lines[i]!;

    // Fenced code block
    if (line.trim().startsWith("```")) {
      const lang = line.trim().slice(3).trim();
      const codeLines: string[] = [];
      i++;
      while (i < lines.length && !lines[i]!.trim().startsWith("```")) {
        codeLines.push(lines[i]!);
        i++;
      }
      i++; // consume closing ```
      blocks.push(
        <div key={`code-${i}`} className="md-code">
          {lang && <div style={{ fontSize: 11, color: "var(--mut)", marginBottom: 4 }}>{lang}</div>}
          <pre style={{ margin: 0, whiteSpace: "pre-wrap" }}>{codeLines.join("\n")}</pre>
        </div>,
      );
      continue;
    }

    // Markdown table
    if (line.includes("|") && i + 1 < lines.length && /^\s*\|?[\s:-]+\|[\s|:-]*$/.test(lines[i + 1]!)) {
      const parseCells = (r: string) => r.trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
      const headers = parseCells(line);
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length && lines[i]!.includes("|") && lines[i]!.trim() !== "") {
        rows.push(parseCells(lines[i]!));
        i++;
      }
      blocks.push(
        <div key={`tbl-${i}`} style={{ overflowX: "auto", margin: "8px 0" }}>
          <table>
            <thead><tr>{headers.map((h, hi) => <th key={hi}>{h}</th>)}</tr></thead>
            <tbody>
              {rows.map((r, ri) => (
                <tr key={ri}>{r.map((cell, ci) => <td key={ci}>{renderInline(cell, byRef, onInspect)}</td>)}</tr>
              ))}
            </tbody>
          </table>
        </div>,
      );
      continue;
    }

    // Headings
    const hMatch = line.match(/^(#{1,4})\s+(.+)$/);
    if (hMatch) {
      const level = hMatch[1]!.length;
      const text = hMatch[2]!;
      const style = { margin: "12px 0 6px", fontSize: level === 1 ? 19 : level === 2 ? 17 : 15 };
      blocks.push(<h3 key={`h-${i}`} style={style}>{renderInline(text, byRef, onInspect)}</h3>);
      i++;
      continue;
    }

    // Bullet / numbered lists
    if (/^\s*([-*]|\d+\.)\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*([-*]|\d+\.)\s+/.test(lines[i]!)) {
        items.push(lines[i]!.replace(/^\s*([-*]|\d+\.)\s+/, ""));
        i++;
      }
      blocks.push(
        <ul key={`ul-${i}`} style={{ margin: "6px 0", paddingLeft: 20 }}>
          {items.map((it, idx) => <li key={idx} style={{ marginBottom: 4 }}>{renderInline(it, byRef, onInspect)}</li>)}
        </ul>,
      );
      continue;
    }

    if (!line.trim()) {
      i++;
      continue;
    }

    blocks.push(<p key={`p-${i}`} style={{ margin: "6px 0" }}>{renderInline(line, byRef, onInspect)}</p>);
    i++;
  }

  return <div>{blocks}</div>;
}
