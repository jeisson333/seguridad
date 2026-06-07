import { useState } from "react";
import ScanForm from "./components/ScanForm.jsx";
import Report from "./components/Report.jsx";
import { runScan } from "./api.js";

export default function App() {
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  async function handleScan(params) {
    setLoading(true);
    setError(null);
    setReport(null);
    try {
      const result = await runScan(params);
      setReport(result);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="app">
      <header className="app-head">
        <h1>🛡️ Seguridad</h1>
        <p className="muted">
          Auditoría automática de seguridad para aplicaciones web. Detecta
          configuraciones inseguras y vulnerabilidades comunes, especialmente en
          proyectos acelerados con IA.
        </p>
      </header>

      <ScanForm onScan={handleScan} loading={loading} />

      {error && <div className="error">⚠ {error}</div>}
      {loading && <div className="loading">Ejecutando auditoría…</div>}
      {report && <Report report={report} />}

      <footer className="app-foot muted">
        Usar únicamente sobre sistemas propios o con autorización explícita.
      </footer>
    </div>
  );
}
