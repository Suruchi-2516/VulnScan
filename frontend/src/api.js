// One small wrapper around fetch() so every call behaves the same way.
// - sends the CSRF header the server requires on state-changing requests
// - turns failures into ApiError with a plain-language message
export class ApiError extends Error {
  constructor(status, code, message, retryAfter = null) {
    super(message);
    this.status = status;
    this.code = code;
    this.retryAfter = retryAfter;
  }
}

async function request(method, path, body) {
  let res;
  try {
    res = await fetch(path, {
      method,
      credentials: "same-origin",
      headers: {
        "X-Requested-With": "vulnscan",
        ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError(0, "network", "Can't reach the server. Check your connection and try again.");
  }
  if (res.status === 204) return null;
  let data = null;
  try {
    data = await res.json();
  } catch {
    /* non-JSON error page */
  }
  if (!res.ok) {
    throw new ApiError(
      res.status,
      data?.error?.code ?? "unknown",
      data?.error?.message ?? "Something went wrong. Please try again.",
      Number(res.headers.get("Retry-After")) || null,
    );
  }
  return data;
}

export const api = {
  me: () => request("GET", "/api/auth/me"),
  register: (email, password) => request("POST", "/api/auth/register", { email, password }),
  login: (email, password) => request("POST", "/api/auth/login", { email, password }),
  logout: () => request("POST", "/api/auth/logout", {}),
  deleteAccount: (password) => request("DELETE", "/api/auth/account", { password }),
  startScan: (url) => request("POST", "/api/scan", { url, authorized: true }),
  scanStatus: (id) => request("GET", `/api/scan/${id}/status`),
  scan: (id) => request("GET", `/api/scan/${id}`),
  deleteScan: (id) => request("DELETE", `/api/scan/${id}`),
  history: (host) => request("GET", `/api/history${host ? `?host=${encodeURIComponent(host)}` : ""}`),
  scoring: () => request("GET", "/api/scoring"),
};
