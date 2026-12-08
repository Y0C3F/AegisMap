/**
 * NetMapper API Client (JWT Bearer + Typed Helpers)
 */
const NetMapperAPI = (() => {
  const TOKEN_KEY = "netmapper_jwt_token";
  const USER_KEY = "netmapper_user";

  function getToken() {
    return localStorage.getItem(TOKEN_KEY);
  }

  function setSession(token, user) {
    localStorage.setItem(TOKEN_KEY, token);
    localStorage.setItem(USER_KEY, JSON.stringify(user));
  }

  function clearSession() {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
  }

  function getStoredUser() {
    try {
      const raw = localStorage.getItem(USER_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  }

  async function request(path, options = {}) {
    const headers = {
      "Content-Type": "application/json",
      ...(options.headers || {}),
    };
    const token = getToken();
    if (token) {
      headers["Authorization"] = `Bearer ${token}`;
    }

    const response = await fetch(path, { ...options, headers });
    if (response.status === 401) {
      clearSession();
      window.dispatchEvent(new CustomEvent("netmapper:auth-required"));
    }

    const contentType = response.headers.get("content-type") || "";
    const data = contentType.includes("application/json")
      ? await response.json()
      : await response.text();

    if (!response.ok) {
      const message =
        typeof data === "object" && data?.detail ? data.detail : `HTTP ${response.status}`;
      throw new Error(message);
    }
    return data;
  }

  return {
    getToken,
    setSession,
    clearSession,
    getStoredUser,
    health: () => request("/api/health"),
    login: (username, password) =>
      request("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password }),
      }),
    me: () => request("/api/auth/me"),
    overview: (demo = false) => request(`/api/overview?demo=${demo}`),
    trafficTelemetry: (demo = false) => request(`/api/telemetry/traffic?demo=${demo}`),
    discoveryProfiles: () => request("/api/discovery/profiles"),
    startScan: (payload) =>
      request("/api/discovery/start", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    pingSweep: (payload) =>
      request("/api/discovery/ping-sweep", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    cancelScan: (scanId) => request(`/api/discovery/${scanId}/cancel`, { method: "POST" }),
    scanStatus: (scanId) => request(`/api/discovery/${scanId}/status`),
    listAuthorizedNetworks: () => request("/api/authorized-networks"),
    addAuthorizedNetwork: (payload) =>
      request("/api/authorized-networks", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    deleteAuthorizedNetwork: (id) =>
      request(`/api/authorized-networks/${id}`, { method: "DELETE" }),
    listDevices: (demo = false, unknownOnly = false, search = "") =>
      request(
        `/api/devices?demo=${demo}&unknown_only=${unknownOnly}&search=${encodeURIComponent(search)}`
      ),
    getDevice: (id) => request(`/api/devices/${id}`),
    updateDevice: (id, payload) =>
      request(`/api/devices/${id}`, {
        method: "PATCH",
        body: JSON.stringify(payload),
      }),
    portsServicesSummary: (demo = false) => request(`/api/devices/ports-services/summary?demo=${demo}`),
    listScans: (demo = false) => request(`/api/scans?demo=${demo}`),
    compareScans: (baseId, compareId) =>
      request("/api/scans/compare", {
        method: "POST",
        body: JSON.stringify({ base_scan_id: baseId, compare_scan_id: compareId }),
      }),
    listChanges: (demo = false) => request(`/api/scans/changes?demo=${demo}`),
    getTopology: (demo = false, mode = "logical") =>
      request(`/api/topology?demo=${demo}&mode=${mode}`),
    rebuildTopology: (demo = false) => request(`/api/topology/rebuild?demo=${demo}`, { method: "POST" }),
    listSecurityFindings: (demo = false) => request(`/api/security/findings?demo=${demo}`),
    runSecurityAnalyze: (demo = false) => request(`/api/security/analyze?demo=${demo}`, { method: "POST" }),
    listReportTemplates: () => request("/api/reports/templates"),
    listReports: () => request("/api/reports"),
    generateReport: (payload) =>
      request("/api/reports/generate", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    seedDemo: () => request("/api/demo/seed", { method: "POST" }),
    clearDemo: () => request("/api/demo/clear", { method: "DELETE" }),
    listAuditLogs: () => request("/api/audit-logs"),
    intelLookup: (target) =>
      request("/api/intel/lookup", {
        method: "POST",
        body: JSON.stringify({ target }),
      }),
    resetApp: () =>
      request("/api/system/reset", {
        method: "POST",
        body: JSON.stringify({ confirm_reset: true }),
      }),
  };
})();
