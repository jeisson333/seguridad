// Cliente del API de auditoría y autenticación.

const TOKEN_KEY = "seguridad_token";

export function getToken() {
  return localStorage.getItem(TOKEN_KEY);
}

export function setToken(token) {
  if (token) localStorage.setItem(TOKEN_KEY, token);
  else localStorage.removeItem(TOKEN_KEY);
}

export function clearToken() {
  localStorage.removeItem(TOKEN_KEY);
}

async function parseError(resp) {
  let detail = `Error ${resp.status}`;
  try {
    const data = await resp.json();
    if (data.detail) {
      detail = typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail);
    }
  } catch {
    /* sin cuerpo JSON */
  }
  return new Error(detail);
}

// --- Autenticación ---------------------------------------------------------

export async function register({ username, password, email }) {
  const resp = await fetch("/api/auth/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password, email: email || null }),
  });
  if (!resp.ok) throw await parseError(resp);
  return resp.json();
}

export async function login({ username, password }) {
  // OAuth2 password flow: cuerpo en formato form-urlencoded.
  const body = new URLSearchParams({ username, password });
  const resp = await fetch("/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body,
  });
  if (!resp.ok) throw await parseError(resp);
  const data = await resp.json();
  setToken(data.access_token);
  return data;
}

export async function fetchMe() {
  const token = getToken();
  if (!token) return null;
  const resp = await fetch("/api/auth/me", {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (resp.status === 401) {
    clearToken();
    return null;
  }
  if (!resp.ok) throw await parseError(resp);
  return resp.json();
}

// --- Escaneo ---------------------------------------------------------------

export async function runScan({ url, profile, authorized }) {
  const token = getToken();
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;

  const resp = await fetch("/api/scan", {
    method: "POST",
    headers,
    body: JSON.stringify({ url, profile, authorized }),
  });
  if (!resp.ok) throw await parseError(resp);
  return resp.json();
}
