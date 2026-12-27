import { useEffect, useState } from "react";

const R = 100, CX = 120, CY = 124;
const ARC = `M ${CX - R} ${CY} A ${R} ${R} 0 0 1 ${CX + R} ${CY}`;

export function gradeTone(grade) {
  if (["A+", "A", "B+"].includes(grade)) return "good";
  if (["B", "C"].includes(grade)) return "mid";
  if (["D", "F"].includes(grade)) return "bad";
  return "none";
}

// The one bold element of the product: a dial that sweeps to the score.
// pathLength="100" lets us fill the arc with a plain "score out of 100" dash length.
export default function Gauge({ score, grade }) {
  const [shown, setShown] = useState(0);
  useEffect(() => {
    const id = requestAnimationFrame(() => setShown(score ?? 0));
    return () => cancelAnimationFrame(id);
  }, [score]);
  const tone = gradeTone(grade);
  const ticks = Array.from({ length: 11 }, (_, i) => {
    const a = Math.PI - (i * Math.PI) / 10;
    const r1 = R + 14, r2 = R + (i % 5 === 0 ? 24 : 19);
    return { x1: CX + r1 * Math.cos(a), y1: CY - r1 * Math.sin(a), x2: CX + r2 * Math.cos(a), y2: CY - r2 * Math.sin(a), i };
  });
  const label = score == null ? "No score: too few checks could be assessed" : `Score ${score} out of 100, grade ${grade}`;
  return (
    <svg className={`gauge tone-${tone}`} viewBox="0 0 240 166" role="img" aria-label={label}>
      {ticks.map((t) => (
        <line key={t.i} className="tick" x1={t.x1} y1={t.y1} x2={t.x2} y2={t.y2} />
      ))}
      <path className="dial-track" d={ARC} pathLength="100" />
      <path className="dial-fill" d={ARC} pathLength="100" style={{ strokeDasharray: `${shown} 100`, opacity: shown > 0 ? 1 : 0 }} />
      <text className="dial-score" x={CX} y={CY - 14} textAnchor="middle">{score == null ? "–" : score}</text>
      <text className="dial-sub" x={CX} y={CY + 6} textAnchor="middle">{score == null ? "no score" : "out of 100"}</text>
      <text className="dial-grade" x={CX} y={CY + 38} textAnchor="middle">{score == null ? "No grade" : `Grade ${grade}`}</text>
    </svg>
  );
}
