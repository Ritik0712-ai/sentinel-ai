"use client";

export function PostureTrendChart({
  history,
  currentScore,
}: {
  history: { score: number; recorded_at: string }[];
  currentScore: number;
}) {
  const clamped = Math.max(0, Math.min(100, currentScore));

  // Honest single-point rendering: never fabricate historical trend lines when < 2 snapshots exist.
  if (history.length < 2) {
    return (
      <div
        style={{
          padding: "14px 16px",
          borderRadius: "var(--radius-md)",
          background: "var(--elev)",
          border: "1px solid var(--line)",
          display: "flex",
          flexDirection: "column",
          gap: 10,
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", gap: 8 }}>
          <span style={{ fontSize: 12.5, color: "var(--mut)", fontWeight: 500 }}>Current Snapshot</span>
          <span style={{ fontSize: 22, fontWeight: 700, fontVariantNumeric: "tabular-nums", color: "var(--acc)" }}>
            {clamped}<span style={{ fontSize: 13, color: "var(--mut)", fontWeight: 500 }}>/100</span>
          </span>
        </div>
        <div style={{ height: 8, borderRadius: 99, background: "var(--card)", border: "1px solid var(--line)", overflow: "hidden" }}>
          <div style={{ width: `${clamped}%`, height: "100%", background: "var(--acc)", borderRadius: 99 }} />
        </div>
        <div style={{ fontSize: 11.5, color: "var(--mut)" }}>
          {history.length === 1
            ? `Recorded ${new Date(history[0]!.recorded_at).toLocaleDateString()}. Capture more snapshots to plot historical trend.`
            : "Single baseline evaluation — additional snapshots will plot the historical trend."}
        </div>
      </div>
    );
  }

  const pts = history.map((h) => Math.max(0, Math.min(100, h.score)));
  const w = 360;
  const h = 112;
  const padL = 28;
  const padR = 10;
  const padT = 10;
  const padB = 18;
  const innerW = w - padL - padR;
  const innerH = h - padT - padB;
  const step = innerW / (pts.length - 1);

  const coords = pts.map((v, i) => ({
    x: padL + i * step,
    y: padT + (1 - v / 100) * innerH,
    v,
  }));
  const line = coords.map((c) => `${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(" ");
  const area = `${padL},${padT + innerH} ${line} ${padL + innerW},${padT + innerH}`;

  return (
    <div
      style={{
        padding: "12px 14px",
        borderRadius: "var(--radius-md)",
        background: "var(--elev)",
        border: "1px solid var(--line)",
      }}
    >
      <svg
        viewBox={`0 0 ${w} ${h}`}
        width="100%"
        height={h}
        role="img"
        aria-label="Security posture score trend"
        style={{ display: "block" }}
      >
        <defs>
          <linearGradient id="postureGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--acc)" stopOpacity="0.28" />
            <stop offset="100%" stopColor="var(--acc)" stopOpacity="0.01" />
          </linearGradient>
        </defs>
        {[0, 50, 100].map((tick) => {
          const y = padT + (1 - tick / 100) * innerH;
          return (
            <g key={tick}>
              <line x1={padL} y1={y} x2={w - padR} y2={y} stroke="var(--line)" strokeDasharray="3 3" />
              <text x={padL - 6} y={y + 3.5} fontSize="9.5" fill="var(--mut)" textAnchor="end">
                {tick}
              </text>
            </g>
          );
        })}
        <polygon points={area} fill="url(#postureGrad)" />
        <polyline points={line} fill="none" stroke="var(--acc)" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
        {coords.map((c, idx) => (
          <circle key={idx} cx={c.x} cy={c.y} r="3" fill="var(--card)" stroke="var(--acc)" strokeWidth="1.8" />
        ))}
      </svg>
    </div>
  );
}

export function SeverityBarChart({
  counts,
}: {
  counts: { critical: number; high: number; medium: number; low: number };
}) {
  const items = [
    { label: "Critical", val: counts.critical, color: "var(--crit)" },
    { label: "High", val: counts.high, color: "var(--high)" },
    { label: "Medium", val: counts.medium, color: "var(--med)" },
    { label: "Low", val: counts.low, color: "var(--low)" },
  ];
  const total = counts.critical + counts.high + counts.medium + counts.low;
  const max = Math.max(1, ...items.map((i) => i.val));

  return (
    <div
      style={{
        padding: "14px 16px",
        borderRadius: "var(--radius-md)",
        background: "var(--elev)",
        border: "1px solid var(--line)",
        display: "grid",
        gap: 9,
      }}
    >
      {items.map((i) => (
        <div
          key={i.label}
          style={{
            display: "grid",
            gridTemplateColumns: "62px 1fr 28px",
            alignItems: "center",
            gap: 10,
            fontSize: 12.5,
          }}
        >
          <span style={{ color: "var(--mut)", fontWeight: 500 }}>{i.label}</span>
          <div style={{ height: 8, borderRadius: 99, background: "var(--card)", border: "1px solid var(--line)", overflow: "hidden" }}>
            <div
              style={{
                width: `${i.val === 0 ? 0 : Math.max(4, Math.round((i.val / max) * 100))}%`,
                height: "100%",
                background: i.color,
                borderRadius: 99,
                transition: "width 240ms ease",
              }}
            />
          </div>
          <strong style={{ textAlign: "right", fontVariantNumeric: "tabular-nums" }}>{i.val}</strong>
        </div>
      ))}
      {total === 0 && (
        <div style={{ fontSize: 11.5, color: "var(--mut)", marginTop: 2 }}>
          No open incidents recorded across severity levels.
        </div>
      )}
    </div>
  );
}
