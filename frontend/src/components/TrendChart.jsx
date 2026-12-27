import { formatTime } from "../router.js";

// Score over time for one site. Plain SVG: no chart library needed for a line and some dots.
export default function TrendChart({ scans }) {
  const pts = scans.filter((s) => s.status === "completed" && s.score != null).slice().reverse(); // oldest first
  if (pts.length === 0) return <p className="muted">No scored scans for this site yet.</p>;
  const W = 640, H = 220, L = 38, Rr = 16, T = 16, B = 34;
  const x = (i) => (pts.length === 1 ? (L + W - Rr) / 2 : L + (i * (W - L - Rr)) / (pts.length - 1));
  const y = (v) => T + ((100 - v) * (H - T - B)) / 100;
  const line = pts.map((p, i) => `${i ? "L" : "M"}${x(i).toFixed(1)} ${y(p.score).toFixed(1)}`).join(" ");
  const first = pts[0], last = pts[pts.length - 1];
  const summary =
    pts.length === 1
      ? `One scan so far: ${first.score} out of 100.`
      : `Score went from ${first.score} to ${last.score} over ${pts.length} scans.`;
  const versions = new Set(pts.map((p) => p.scheme_version));
  return (
    <figure className="trend">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={summary}>
        {[0, 50, 100].map((g) => (
          <g key={g}>
            <line className="grid" x1={L} x2={W - Rr} y1={y(g)} y2={y(g)} />
            <text className="axis" x={L - 8} y={y(g) + 4} textAnchor="end">{g}</text>
          </g>
        ))}
        {pts.length > 1 && <path className="trend-line" d={line} />}
        {pts.map((p, i) => (
          <circle key={p.id} className={`trend-dot tone-${p.score >= 80 ? "good" : p.score >= 60 ? "mid" : "bad"}`} cx={x(i)} cy={y(p.score)} r="5">
            <title>{`${p.score}/100 (${p.grade}) on ${formatTime(p.finished_at)}`}</title>
          </circle>
        ))}
        <text className="axis" x={L} y={H - 8}>{formatTime(first.finished_at)}</text>
        {pts.length > 1 && <text className="axis" x={W - Rr} y={H - 8} textAnchor="end">{formatTime(last.finished_at)}</text>}
      </svg>
      <figcaption>
        {summary}
        {versions.size > 1 && " These scans used different scoring versions, so compare them with care."}
      </figcaption>
    </figure>
  );
}
