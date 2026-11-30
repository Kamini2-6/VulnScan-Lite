export default function History({ scans }) {
  if (!scans || scans.length === 0) return null;

  const W = 600, H = 170, P = 30;
  const pts = scans.map((s, i) => ({
    ...s,
    x: scans.length === 1 ? W / 2 : P + (i * (W - 2 * P)) / (scans.length - 1),
    y: H - P - (s.score / 100) * (H - 2 * P),
  }));

  const first = scans[0], last = scans[scans.length - 1];
  const diff = last.score - first.score;
  const date = (s) => new Date(s.created_at).toLocaleDateString();

  let summary = "First scan of this site. Scan again after fixing issues to track progress.";
  if (scans.length > 1) {
    summary = diff > 0 ? `Improved by ${diff} points since ${date(first)}.`
            : diff < 0 ? `Dropped by ${-diff} points since ${date(first)}.`
            : `No change since ${date(first)}.`;
  }

  return (
    <section className="card">
      <h2>Score history</h2>
      <p className="muted">{summary}</p>
      <div className="scroll">
        <svg viewBox={`0 0 ${W} ${H}`} className="chart" role="img"
             aria-label="Security score over time">
          <line x1={P} y1={H - P} x2={W - P} y2={H - P} stroke="#E2E8F0" />
          <line x1={P} y1={P} x2={W - P} y2={P} stroke="#E2E8F0" strokeDasharray="4" />
          <text x="4" y={P + 4} fontSize="11" fill="#475569">100</text>
          <text x="10" y={H - P + 4} fontSize="11" fill="#475569">0</text>
          {pts.length > 1 && (
            <polyline fill="none" stroke="#0F766E" strokeWidth="3"
                      points={pts.map((p) => `${p.x},${p.y}`).join(" ")} />
          )}
          {pts.map((p) => (
            <g key={p.id}>
              <circle cx={p.x} cy={p.y} r="5" fill="#0F766E" />
              <title>{`${p.grade} (${p.score}) on ${date(p)}`}</title>
            </g>
          ))}
          <text x={P} y={H - 8} fontSize="11" fill="#475569">{date(first)}</text>
          <text x={W - P} y={H - 8} fontSize="11" fill="#475569" textAnchor="end">
            {date(last)}
          </text>
        </svg>
      </div>
    </section>
  );
}