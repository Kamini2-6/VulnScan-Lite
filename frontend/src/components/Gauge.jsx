export default function Gauge({ score, grade, passed, failed }) {
  const ARC = 251.3; // length of the half circle (pi * 80)
  const color = score >= 75 ? "#0F766E" : score >= 55 ? "#B45309" : "#B42318";
  return (
    <section className="card gauge">
      <h2>Security health</h2>
      <svg viewBox="0 0 200 120" role="img" aria-label={`Score ${score} out of 100, grade ${grade}`}>
        <path d="M20 100 A80 80 0 0 1 180 100" fill="none" stroke="#E2E8F0"
              strokeWidth="16" strokeLinecap="round" />
        <path d="M20 100 A80 80 0 0 1 180 100" fill="none" stroke={color}
              strokeWidth="16" strokeLinecap="round"
              strokeDasharray={`${(score / 100) * ARC} ${ARC + 1}`} />
        <text x="100" y="88" textAnchor="middle" fontSize="40" fontWeight="700" fill="#0F172A">{grade}</text>
        <text x="100" y="108" textAnchor="middle" fontSize="13" fill="#475569">{score} / 100</text>
      </svg>
      <p className="muted">{passed} passed · {failed} need attention</p>
    </section>
  );
}
