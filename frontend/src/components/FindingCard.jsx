const SEVERITY_LABELS = {
  critical: "Crítico",
  high: "Alto",
  medium: "Medio",
  low: "Bajo",
  info: "Info",
};

export default function FindingCard({ finding }) {
  return (
    <div className={`finding sev-${finding.severity}`}>
      <h3>
        <span className={`badge sev-${finding.severity}`}>
          {SEVERITY_LABELS[finding.severity] || finding.severity}
        </span>
        {finding.title}
      </h3>
      <div className="finding-meta">
        {finding.category}
        {finding.cwe && ` · ${finding.cwe}`}
        {finding.location && ` · ${finding.location}`}
      </div>
      <p>{finding.description}</p>
      {finding.evidence && <pre>{finding.evidence}</pre>}
      <p className="rec">✔ {finding.recommendation}</p>
      {finding.references?.length > 0 && (
        <div className="finding-refs">
          {finding.references.map((r) => (
            <a key={r} href={r} target="_blank" rel="noreferrer">
              {r}
            </a>
          ))}
        </div>
      )}
    </div>
  );
}
