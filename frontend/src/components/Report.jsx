import FindingCard from "./FindingCard.jsx";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const LABELS = {
  critical: "Críticos",
  high: "Altos",
  medium: "Medios",
  low: "Bajos",
  info: "Info",
};

export default function Report({ report }) {
  const { summary } = report;
  const scoreClass =
    summary.score >= 75 ? "good" : summary.score >= 50 ? "warn" : "bad";

  return (
    <section className="report">
      <header className="report-head">
        <div>
          <h2>{report.target}</h2>
          <p className="muted">
            Perfil: {report.profile} · {report.findings.length} hallazgos ·{" "}
            {report.duration_seconds}s
          </p>
        </div>
        <div className={`score ${scoreClass}`}>
          <span className="score-num">{summary.score}</span>
          <span className="score-grade">Grado {summary.grade}</span>
        </div>
      </header>

      <div className="summary-chips">
        {SEVERITIES.map((s) => (
          <span key={s} className={`chip sev-${s}`}>
            {LABELS[s]}: {summary[s]}
          </span>
        ))}
      </div>

      {report.notes?.length > 0 && (
        <ul className="notes">
          {report.notes.map((n, i) => (
            <li key={i}>{n}</li>
          ))}
        </ul>
      )}

      {report.findings.length === 0 ? (
        <p className="muted">No se encontraron hallazgos.</p>
      ) : (
        report.findings.map((f, i) => <FindingCard key={`${f.id}-${i}`} finding={f} />)
      )}
    </section>
  );
}
