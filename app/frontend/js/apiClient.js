const DEFAULT_TIMEOUT_MS = 30000;

let _sessionToken = "";
let _sessionClaims = null;
let _sessionUser = null;

export function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function parseJwtClaims(token) {
  if (typeof token !== "string") return null;
  const parts = token.trim().split(".");
  if (parts.length !== 3 || !parts[1]) return null;
  try {
    const b64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    const jsonText =
      typeof atob === "function"
        ? decodeURIComponent(
            Array.from(atob(padded))
              .map((c) => "%" + c.charCodeAt(0).toString(16).padStart(2, "0"))
              .join("")
          )
        : Buffer.from(padded, "base64").toString("utf-8");
    const payload = JSON.parse(jsonText);
    if (!payload || typeof payload !== "object") return null;
    const sub = payload.sub || payload.email || payload.username || null;
    const role =
      typeof payload.role === "string"
        ? payload.role
        : Array.isArray(payload.roles) && payload.roles.length
          ? payload.roles[0]
          : null;
    return {
      sub: typeof sub === "string" ? sub : null,
      role: typeof role === "string" ? role : null,
    };
  } catch {
    return null;
  }
}

export function setSessionToken(token, userInfo = null) {
  const clean = typeof token === "string" ? token.trim() : "";
  if (!clean) {
    _sessionToken = "";
    _sessionClaims = null;
    _sessionUser = null;
    return null;
  }
  const claims = parseJwtClaims(clean);
  if (!claims) {
    throw new Error("Invalid JWT format. Expected header.payload.signature.");
  }
  _sessionToken = clean;
  _sessionClaims = claims;
  _sessionUser =
    userInfo && typeof userInfo === "object"
      ? {
          id: userInfo.id ?? null,
          username: typeof userInfo.username === "string" ? userInfo.username : claims.sub,
          email: typeof userInfo.email === "string" ? userInfo.email : null,
          role: typeof userInfo.role === "string" ? userInfo.role : claims.role,
        }
      : null;
  return claims;
}

export function clearSessionToken() {
  _sessionToken = "";
  _sessionClaims = null;
  _sessionUser = null;
}

export function hasSessionToken() {
  return Boolean(_sessionToken);
}

export function getSessionIdentity() {
  if (!_sessionClaims) return null;
  return {
    ..._sessionClaims,
    ...(_sessionUser || {}),
    sub: _sessionUser?.username || _sessionClaims.sub,
    role: _sessionUser?.role || _sessionClaims.role,
    authenticated: Boolean(_sessionToken),
  };
}

export async function loginWithCredentials(usernameOrEmail, password, options = {}) {
  const ident = typeof usernameOrEmail === "string" ? usernameOrEmail.trim() : "";
  const rawPassword = typeof password === "string" ? password : "";
  if (!ident || !rawPassword) {
    return {
      ok: false,
      status: 400,
      kind: "validation",
      data: null,
      message: "Enter both username or email and password.",
    };
  }

  const res = await apiRequest(
    "POST",
    "/auth/login",
    { username_or_email: ident, password: rawPassword },
    { ...options, requiresAuth: false }
  );
  if (!res.ok || !res.data || typeof res.data.access_token !== "string") {
    return {
      ok: false,
      status: res.status || 401,
      kind: res.kind || "auth",
      data: res.data || null,
      message: res.message || "Invalid username/email or password.",
    };
  }

  try {
    setSessionToken(res.data.access_token, res.data.user || null);
  } catch (err) {
    clearSessionToken();
    return {
      ok: false,
      status: 500,
      kind: "server",
      data: null,
      message: err?.message || "Server returned an invalid session token.",
    };
  }

  return {
    ok: true,
    status: res.status,
    kind: "ok",
    user: getSessionIdentity(),
    expires_in: res.data.expires_in ?? null,
    message: null,
  };
}

export async function logoutSession(options = {}) {
  const priorToken = _sessionToken;
  clearSessionToken();

  const doFetch =
    typeof options.fetchImpl === "function"
      ? options.fetchImpl
      : typeof fetch === "function" && options.skipRemote !== true
        ? fetch
        : null;

  if (!priorToken || !doFetch) {
    return {
      ok: !priorToken,
      status: priorToken ? 0 : 200,
      kind: priorToken ? "local_only" : "ok",
      logged_out: true,
      token_revoked_server_side: false,
      message: priorToken
        ? "Local session cleared; remote server-side revocation could not be verified."
        : "No active token was present.",
    };
  }

  try {
    const response = await doFetch("/auth/logout", {
      method: "POST",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${priorToken}`,
      },
    });
    let payload = null;
    const contentType = response?.headers?.get?.("content-type") || "";
    if (contentType.includes("application/json") && typeof response?.json === "function") {
      try {
        payload = await response.json();
      } catch {
        payload = null;
      }
    }

    const revokedConfirmed = Boolean(response?.ok && payload && payload.token_revoked_server_side === true);
    if (revokedConfirmed) {
      return {
        ok: true,
        status: response.status,
        kind: "ok",
        logged_out: true,
        token_revoked_server_side: true,
        message: payload.detail || "Client session cleared and JWT revoked server-side.",
      };
    }

    const detail =
      payload && typeof payload.detail === "string"
        ? payload.detail
        : response?.status === 503
          ? "Local session cleared, but server-side revocation failed (503). Token may remain active until expiry."
          : `Local session cleared, but server-side revocation was not confirmed (${response?.status || 0}).`;
    return {
      ok: false,
      status: response?.status || 0,
      kind: response?.status === 503 ? "unavailable" : "error",
      logged_out: true,
      token_revoked_server_side: false,
      message: detail,
    };
  } catch {
    return {
      ok: false,
      status: 0,
      kind: "network",
      logged_out: true,
      token_revoked_server_side: false,
      message: "Local session cleared, but server-side revocation request failed due to a network error.",
    };
  }
}

function _buildUrl(path, params) {
  if (!params || typeof params !== "object") return path;
  const search = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && String(v).trim() !== "") {
      search.set(k, String(v).trim());
    }
  }
  const qs = search.toString();
  return qs ? `${path}?${qs}` : path;
}

function _classifyError(status, detail) {
  if (status === 401) {
    return { kind: "auth", message: detail || "Authentication required (401 Unauthorized)." };
  }
  if (status === 403) {
    return { kind: "forbidden", message: detail || "Insufficient role permission (403 Forbidden)." };
  }
  if (status === 404) {
    return { kind: "not_found", message: detail || "Requested resource not found (404)." };
  }
  if (status === 429) {
    return { kind: "rate_limit", message: detail || "Too many requests (429). Please wait and retry." };
  }
  if (status === 503) {
    return { kind: "unavailable", message: detail || "Service unavailable (503)." };
  }
  if (status >= 500) {
    return { kind: "server", message: detail || `Backend server error (${status}).` };
  }
  return { kind: "http", message: detail || `Request failed (${status}).` };
}

export async function apiRequest(method, path, body = null, options = {}) {
  const {
    timeoutMs = DEFAULT_TIMEOUT_MS,
    requiresAuth = true,
    fetchImpl = typeof fetch === "function" ? fetch : null,
  } = options;

  if (requiresAuth && !_sessionToken) {
    return {
      ok: false,
      status: 401,
      kind: "auth",
      data: null,
      message: "Sign in to perform this action.",
    };
  }

  if (!fetchImpl) {
    return {
      ok: false,
      status: 0,
      kind: "network",
      data: null,
      message: "Fetch API unavailable in current environment.",
    };
  }

  const controller = typeof AbortController === "function" ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  const headers = { Accept: "application/json", "Content-Type": "application/json" };
  if (_sessionToken) {
    headers.Authorization = `Bearer ${_sessionToken}`;
  }

  try {
    const response = await fetchImpl(path, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined,
      signal: controller ? controller.signal : undefined,
    });

    let payload = null;
    const contentType = response.headers?.get?.("content-type") || "";
    if (contentType.includes("application/json")) {
      try {
        payload = await response.json();
      } catch {
        payload = null;
      }
    }

    if (!response.ok) {
      const detail = payload && typeof payload.detail === "string" ? payload.detail : null;
      const errInfo = _classifyError(response.status, detail);
      return { ok: false, status: response.status, kind: errInfo.kind, data: payload, message: errInfo.message };
    }

    return { ok: true, status: response.status, kind: "ok", data: payload, message: null };
  } catch (err) {
    if (err && err.name === "AbortError") {
      return { ok: false, status: 0, kind: "timeout", data: null, message: `Request timed out after ${timeoutMs}ms.` };
    }
    return { ok: false, status: 0, kind: "network", data: null, message: "Network error: unable to reach DataPilot AI backend." };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function apiGet(path, params = null, options = {}) {
  const {
    timeoutMs = DEFAULT_TIMEOUT_MS,
    requiresAuth = false,
    fetchImpl = typeof fetch === "function" ? fetch : null,
  } = options;

  if (requiresAuth && !_sessionToken) {
    return {
      ok: false,
      status: 401,
      kind: "auth",
      data: null,
      message: "Sign in to view protected governance endpoints.",
    };
  }

  if (!fetchImpl) {
    return {
      ok: false,
      status: 0,
      kind: "network",
      data: null,
      message: "Fetch API unavailable in current environment.",
    };
  }

  const controller = typeof AbortController === "function" ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;

  const headers = { Accept: "application/json" };
  if (_sessionToken) {
    headers.Authorization = `Bearer ${_sessionToken}`;
  }

  try {
    const response = await fetchImpl(_buildUrl(path, params), {
      method: "GET",
      headers,
      signal: controller ? controller.signal : undefined,
    });

    let payload = null;
    const contentType = response.headers?.get?.("content-type") || "";
    if (contentType.includes("application/json")) {
      try {
        payload = await response.json();
      } catch {
        payload = null;
      }
    }

    if (!response.ok) {
      const detail = payload && typeof payload.detail === "string" ? payload.detail : null;
      const errInfo = _classifyError(response.status, detail);
      return {
        ok: false,
        status: response.status,
        kind: errInfo.kind,
        data: payload,
        message: errInfo.message,
      };
    }

    return {
      ok: true,
      status: response.status,
      kind: "ok",
      data: payload,
      message: null,
    };
  } catch (err) {
    if (err && err.name === "AbortError") {
      return {
        ok: false,
        status: 0,
        kind: "timeout",
        data: null,
        message: `Request timed out after ${timeoutMs}ms.`,
      };
    }
    return {
      ok: false,
      status: 0,
      kind: "network",
      data: null,
      message: "Network error: unable to reach DataPilot AI backend.",
    };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export function apiPost(path, body = null, options = {}) {
  return apiRequest("POST", path, body, options);
}

export function apiPatch(path, body = null, options = {}) {
  return apiRequest("PATCH", path, body, options);
}

export function apiDelete(path, options = {}) {
  return apiRequest("DELETE", path, null, options);
}

export async function apiUpload(path, formData, options = {}) {
  const {
    timeoutMs = 60000,
    requiresAuth = true,
    fetchImpl = typeof fetch === "function" ? fetch : null,
  } = options;
  if (requiresAuth && !_sessionToken) {
    return {
      ok: false,
      status: 401,
      kind: "auth",
      data: null,
      message: "Sign in to upload and ingest datasets.",
    };
  }
  if (!fetchImpl) {
    return {
      ok: false,
      status: 0,
      kind: "network",
      data: null,
      message: "Fetch API unavailable in current environment.",
    };
  }
  const controller = typeof AbortController === "function" ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  const headers = { Accept: "application/json" };
  if (_sessionToken) {
    headers.Authorization = `Bearer ${_sessionToken}`;
  }
  try {
    const response = await fetchImpl(path, {
      method: "POST",
      headers,
      body: formData,
      signal: controller ? controller.signal : undefined,
    });
    let payload = null;
    const contentType = response.headers?.get?.("content-type") || "";
    if (contentType.includes("application/json")) {
      try {
        payload = await response.json();
      } catch {
        payload = null;
      }
    }
    if (!response.ok) {
      const detail = payload && typeof payload.detail === "string" ? payload.detail : null;
      const errInfo = _classifyError(response.status, detail);
      return {
        ok: false,
        status: response.status,
        kind: errInfo.kind,
        data: payload,
        message: errInfo.message,
      };
    }
    return {
      ok: true,
      status: response.status,
      kind: "ok",
      data: payload,
      message: null,
    };
  } catch (err) {
    if (err && err.name === "AbortError") {
      return {
        ok: false,
        status: 0,
        kind: "timeout",
        data: null,
        message: `Upload timed out after ${timeoutMs}ms.`,
      };
    }
    return {
      ok: false,
      status: 0,
      kind: "network",
      data: null,
      message: "Network error: unable to reach DataPilot AI backend.",
    };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function apiUploadWithProgress(path, formData, options = {}) {
  const {
    timeoutMs = 120000,
    requiresAuth = true,
    onProgress = null,
    fetchImpl = null,
  } = options;
  if (requiresAuth && !_sessionToken) {
    return {
      ok: false,
      status: 401,
      kind: "auth",
      data: null,
      message: "Sign in to upload and stage datasets.",
    };
  }
  if (fetchImpl || typeof XMLHttpRequest === "undefined") {
    const res = await apiUpload(path, formData, { timeoutMs, requiresAuth, fetchImpl: fetchImpl || undefined });
    if (typeof onProgress === "function" && res.ok) onProgress(100);
    return res;
  }

  return new Promise((resolve) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", path, true);
    xhr.timeout = timeoutMs;
    xhr.setRequestHeader("Accept", "application/json");
    if (_sessionToken) {
      xhr.setRequestHeader("Authorization", `Bearer ${_sessionToken}`);
    }
    if (xhr.upload && typeof onProgress === "function") {
      xhr.upload.addEventListener("progress", (ev) => {
        if (ev.lengthComputable && ev.total > 0) {
          onProgress(Math.min(99, Math.round((ev.loaded / ev.total) * 100)));
        }
      });
    }
    xhr.onload = () => {
      let payload = null;
      try {
        payload = xhr.responseText ? JSON.parse(xhr.responseText) : null;
      } catch {
        payload = null;
      }
      if (xhr.status >= 200 && xhr.status < 300) {
        if (typeof onProgress === "function") onProgress(100);
        resolve({ ok: true, status: xhr.status, kind: "ok", data: payload, message: null });
        return;
      }
      const detail = payload && typeof payload.detail === "string" ? payload.detail : null;
      const errInfo = _classifyError(xhr.status, detail);
      resolve({ ok: false, status: xhr.status, kind: errInfo.kind, data: payload, message: errInfo.message });
    };
    xhr.onerror = () => {
      resolve({
        ok: false,
        status: 0,
        kind: "network",
        data: null,
        message: "Network error: unable to reach DataPilot AI backend.",
      });
    };
    xhr.ontimeout = () => {
      resolve({
        ok: false,
        status: 0,
        kind: "timeout",
        data: null,
        message: `Upload timed out after ${timeoutMs}ms.`,
      });
    };
    xhr.send(formData);
  });
}

export async function apiDownload(path, params = null, options = {}) {
  const {
    timeoutMs = DEFAULT_TIMEOUT_MS,
    fetchImpl = typeof fetch === "function" ? fetch : null,
  } = options;
  if (!fetchImpl) {
    return { ok: false, status: 0, kind: "network", message: "Fetch API unavailable.", blob: null };
  }
  let fullPath = path;
  if (params && typeof params === "object") {
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v !== null && v !== undefined && v !== "") qs.set(k, String(v));
    }
    const qStr = qs.toString();
    if (qStr) fullPath += (path.includes("?") ? "&" : "?") + qStr;
  }
  const headers = {};
  if (_sessionToken) {
    headers.Authorization = `Bearer ${_sessionToken}`;
  }
  const controller = typeof AbortController === "function" ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  try {
    const response = await fetchImpl(fullPath, {
      method: "GET",
      headers,
      signal: controller ? controller.signal : undefined,
    });
    if (!response.ok) {
      let detail = null;
      try {
        const j = await response.json();
        detail = j && typeof j.detail === "string" ? j.detail : null;
      } catch {
        detail = null;
      }
      const errInfo = _classifyError(response.status, detail);
      return { ok: false, status: response.status, kind: errInfo.kind, message: errInfo.message, blob: null };
    }
    const blob = await response.blob();
    const disp = response.headers?.get?.("content-disposition") || "";
    const match = disp.match(/filename="([^"]+)"/i);
    return {
      ok: true,
      status: response.status,
      kind: "ok",
      blob,
      filename: match ? match[1] : "daily_insights_report.dat",
    };
  } catch {
    return {
      ok: false,
      status: 0,
      kind: "network",
      message: "Network error downloading report.",
      blob: null,
    };
  } finally {
    if (timer) clearTimeout(timer);
  }
}
