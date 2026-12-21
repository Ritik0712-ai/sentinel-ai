"use client";

export function PostureTrendChart({ history, currentScore }: { history: { score: number; recorded_at: string }[]; currentScore: number }) {
  const pts = history.length >= 2
    ? history.map((h) => h.score)
    : [currentScore, currentScore];
  const w = 280;
  const h = 72;
  const step = pts.length > 1 ? w / (pts.length - 1) : w;
  const coords = pts.map((v, i) => `${(i * step).toFixed(1)},${(h - (Math.max(0, Math.min(100, v)) / 100) * (h - 12) - 6).toFixed(1)}`);
  const area = `0,${h} ${coords.join(" ")} ${w},${h}`;

  return (
    <svg viewBox={`0 0 ${w} ${h}`} width="100%" height={h} aria-label="Security posture score trend" style={{ display: "block" }}>
      <defs>
        <linearGradient id="postureGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#10b981" stopOpacity="0.35" />
          <stop offset="100%" stopColor="#10b981" stopOpacity="0.02" />
        </linearGradient>
      </defs>
      <polygon points={area} fill="url(#postureGrad)" />
      <polyline points={coords.join(" ")} fill="none" stroke="#10b981" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export function SeverityBarChart({ counts }: { counts: { critical: number; high: number; medium: number; low: number } }) {
  const items = [
    { label: "Critical", val: counts.critical, color: "#f43f5e" },
    { label: "High", val: counts.high, color: "#f97316" },
    { label: "Medium", val: counts.medium, color: "#eab308" },
    { label: "Low", val: counts.low, color: "#38bdf8" },
  ];
  const max = Math.max(1, ...items.map((i) => i.val));
  return (
    <div style={{ display: "grid", gap: 6 }}>
      {items.map((i) => (
        <div key={i.label} style={{ display: "grid", gridTemplateColumns: "62px 1fr 28px", alignItems: "center", gap: 8, fontSize: 12 }}>
          <span>{i.label}</span>
          <div style={{ height: 8, borderRadius: 99, background: "rgba(148,163,184,0.18)", overflow: "hidden" }}>
            <div style={{ width: `${Math.round((i.val / max) * 100)}%`, height: "100%", background: i.color, borderRadius: 99 }} />
          </div>
          <strong style={{ textAlign: "right" }}>{i.val}</strong>
        </div>
      ))}
    </div>
  );
}
