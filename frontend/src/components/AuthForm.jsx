import { useState } from "react";
import { login, register } from "../api.js";

export default function AuthForm({ onAuthenticated }) {
  const [mode, setMode] = useState("login"); // "login" | "register"
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [email, setEmail] = useState("");
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  const isRegister = mode === "register";

  async function handleSubmit(e) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      if (isRegister) {
        await register({ username, password, email });
      }
      await login({ username, password });
      onAuthenticated();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="scan-form auth-form" onSubmit={handleSubmit}>
      <h2>{isRegister ? "Crear cuenta" : "Iniciar sesión"}</h2>

      <label className="field">
        <span>Usuario</span>
        <input
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          autoComplete="username"
          minLength={3}
          required
        />
      </label>

      {isRegister && (
        <label className="field">
          <span>Email (opcional)</span>
          <input
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            autoComplete="email"
          />
        </label>
      )}

      <label className="field">
        <span>Contraseña</span>
        <input
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          autoComplete={isRegister ? "new-password" : "current-password"}
          minLength={8}
          required
        />
      </label>

      {error && <div className="error">⚠ {error}</div>}

      <button type="submit" disabled={busy}>
        {busy ? "…" : isRegister ? "Registrarse" : "Entrar"}
      </button>

      <p className="auth-switch">
        {isRegister ? "¿Ya tienes cuenta?" : "¿No tienes cuenta?"}{" "}
        <button
          type="button"
          className="link"
          onClick={() => {
            setError(null);
            setMode(isRegister ? "login" : "register");
          }}
        >
          {isRegister ? "Inicia sesión" : "Regístrate"}
        </button>
      </p>
    </form>
  );
}
