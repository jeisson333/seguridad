import { useState } from "react";

export default function ScanForm({ onScan, loading }) {
  const [url, setUrl] = useState("");
  const [profile, setProfile] = useState("passive");
  const [authorized, setAuthorized] = useState(false);

  const isActive = profile === "active";
  const canSubmit = url.trim() && (!isActive || authorized) && !loading;

  function handleSubmit(e) {
    e.preventDefault();
    if (!canSubmit) return;
    onScan({ url: url.trim(), profile, authorized });
  }

  return (
    <form className="scan-form" onSubmit={handleSubmit}>
      <label className="field">
        <span>URL del sitio a auditar</span>
        <input
          type="url"
          placeholder="https://ejemplo.com/pagina?id=1"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          required
        />
      </label>

      <label className="field">
        <span>Perfil de escaneo</span>
        <select value={profile} onChange={(e) => setProfile(e.target.value)}>
          <option value="passive">Pasivo (no intrusivo, seguro)</option>
          <option value="active">Activo (incluye pruebas intrusivas)</option>
        </select>
      </label>

      {isActive && (
        <label className="consent">
          <input
            type="checkbox"
            checked={authorized}
            onChange={(e) => setAuthorized(e.target.checked)}
          />
          <span>
            Confirmo que soy propietario del sitio objetivo o tengo
            autorización explícita para auditarlo. Las pruebas intrusivas sin
            permiso pueden ser ilegales.
          </span>
        </label>
      )}

      <button type="submit" disabled={!canSubmit}>
        {loading ? "Analizando…" : "Iniciar auditoría"}
      </button>
    </form>
  );
}
