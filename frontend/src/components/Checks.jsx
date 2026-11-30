const label = (name) => name.replace(/_/g, " ");

export default function Checks({ passed, failed }) {
  const rows = [
    ...failed.map((c) => ({ ...c, ok: false })),
    ...passed.map((c) => ({ ...c, ok: true })),
  ];
  return (
    <div className="checks-col">
      <section className="card">
        <h2>Checks</h2>
        <div className="scroll">
          <table>
            <thead>
              <tr><th>Check</th><th>Module</th><th>Result</th><th className="right">Points</th></tr>
            </thead>
            <tbody>
              {rows.map((c) => (
                <tr key={c.module + c.name}>
                  <td>{label(c.name)}<div className="muted small">{c.detail}</div></td>
                  <td>{c.module}</td>
                  <td><span className={c.ok ? "pill ok" : "pill bad"}>{c.ok ? "Passed" : "Failed"}</span></td>
                  <td className="right">{c.points > 0 ? `+${c.points}` : c.points}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {failed.filter((c) => c.fix).map((c) => (
        <section className="card fix" key={"fix" + c.name}>
          <h2>How to fix: {label(c.name)}</h2>
          <p className="muted">{c.detail}</p>
          <pre>{c.fix}</pre>
        </section>
      ))}
    </div>
  );
}