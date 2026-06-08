import { useEffect, useState } from "react";
import ScanForm from "./components/ScanForm.jsx";
import Report from "./components/Report.jsx";
import AuthForm from "./components/AuthForm.jsx";
import { runScan, fetchMe, clearToken } from "./api.js";

export default function App() {
  const [user, setUser] = useState(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  async function refreshUser() {
    try {
      const me = await fetchMe();
      setUser(me);
    } catch {
      setUser(null);
    } finally {
      setAuthChecked(true);
    }
  }

  useEffect(() => {
    refreshUser();
  }, []);

  function logout() {
    clearToken();
    setUser(null);
    setReport(null);
  }

  async function handleScan(params) {
    setLoading(true);
    setError(null);
    setReport(null);
    try {
      const result = await runScan(params);
      setReport(result);
    } catch (e) {
      setError(e.message);
      // Si el token expiró, forzar nuevo login.
      if (/401|credenciales/i.test(e.message)) logout();
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="app">
      <header className="app-head">
        <div className="app-head-row">
          <h1>🛡️ Seguridad</h1>
          {user && (
            <div className="user-box">
              <span className="muted">{user.username}</span>
              <button className="link" onClick={logout}>
                Salir
              </button>
            </div>
          )}
        </div>
        <p className="muted">
          Auditoría automática de seguridad para aplicaciones web. Detecta
          configuraciones inseguras y vulnerabilidades comunes, especialmente en
          proyectos acelerados con IA.
        </p>
      </header>

      {!authChecked ? (
        <div className="loading">Cargando…</div>
      ) : !user ? (
        <AuthForm onAuthenticated={refreshUser} />
      ) : (
        <>
          <ScanForm onScan={handleScan} loading={loading} />
          {error && <div className="error">⚠ {error}</div>}
          {loading && <div className="loading">Ejecutando auditoría…</div>}
          {report && <Report report={report} />}
        </>
      )}

      <footer className="app-foot muted">
        Usar únicamente sobre sistemas propios o con autorización explícita.
      </footer>
    </div>
  );
}
