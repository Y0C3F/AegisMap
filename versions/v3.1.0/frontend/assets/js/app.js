/**
 * NetMapper SPA Controller (Dark Cyber Command Center)
 */
document.addEventListener("DOMContentLoaded", () => {
  const navButtons = document.querySelectorAll(".nav-item[data-view]");
  const views = document.querySelectorAll(".view-section");
  const pageTitle = document.getElementById("page-title");
  const loginModal = document.getElementById("login-modal");
  const loginForm = document.getElementById("login-form");
  const loginError = document.getElementById("login-error");
  const logoutBtn = document.getElementById("logout-btn");
  const userBadge = document.getElementById("user-badge");

  const isDemoMode = false;
  let lastPingMatrixData = null;
  let pingFilterMode = "all";
  let deviceDistChart = null;
  let trafficChart = null;
  let topo3DMain = null;
  let topo3DPreview = null;
  let activeTopoEngine = "3d";
  let activeScanId = null;
  let scanPollTimer = null;
  const trafficLabels = [];
  const trafficRxSeries = [];
  const trafficTxSeries = [];

  const VIEW_TITLES = {
    overview: "Overview",
    discovery: "Network Discovery",
    pingmatrix: "Subnet Availability & Ping Matrix",
    osint: "Threat Intel & OSINT",
    devices: "Live Devices",
    topology: "Network Topology (3D Live & 2D)",
    unknown: "Unknown Devices",
    services: "Port & Service Analysis",
    changes: "Change Intelligence",
    security: "Security Exposure",
    scans: "Scan History",
    reports: "Reports",
    settings: "Settings & Audit Trail",
  };

  function switchView(viewId) {
    navButtons.forEach((btn) => btn.classList.toggle("active", btn.dataset.view === viewId));
    views.forEach((sec) => sec.classList.toggle("active", sec.id === `view-${viewId}`));
    if (pageTitle) pageTitle.textContent = VIEW_TITLES[viewId] || "AegisMap";

    if (viewId === "overview") loadOverview();
    if (viewId === "discovery") loadDiscoveryProfiles();
    if (viewId === "devices") loadDevices();
    if (viewId === "topology") loadTopology();
    if (viewId === "unknown") loadUnknownDevices();
    if (viewId === "services") loadServicesSummary();
    if (viewId === "changes") loadChangesView();
    if (viewId === "security") loadSecurityFindings();
    if (viewId === "scans") loadScans();
    if (viewId === "reports") loadReports();
    if (viewId === "settings") loadAuditLogsView();
  }

  navButtons.forEach((btn) => btn.addEventListener("click", () => switchView(btn.dataset.view)));

  document.getElementById("open-full-topo-btn")?.addEventListener("click", () => switchView("topology"));
  document.getElementById("scan-open-topo-btn")?.addEventListener("click", () => switchView("topology"));

  function showLoginModal() {
    loginModal.classList.remove("hidden");
    loginModal.classList.add("flex");
  }
  function hideLoginModal() {
    loginModal.classList.add("hidden");
    loginModal.classList.remove("flex");
    loginError.textContent = "";
  }
  window.addEventListener("netmapper:auth-required", showLoginModal);

  async function refreshHealth() {
    try {
      const h = await NetMapperAPI.health();
      const el = document.getElementById("system-health-pill");
      if (el) {
        const nmapText = h.nmap_available ? "Nmap Ready" : "Nmap Missing";
        el.textContent = `${h.status.toUpperCase()} • ${nmapText} • v${h.version}`;
        el.className = h.db_ok
          ? "px-3 py-1 rounded-full text-xs font-medium bg-emerald-500/15 text-emerald-400 border border-emerald-500/30"
          : "px-3 py-1 rounded-full text-xs font-medium bg-rose-500/15 text-rose-400 border border-rose-500/30";
      }
    } catch (err) {
      console.error("Health check failed:", err);
    }
  }

  async function loadOverview() {
    if (!NetMapperAPI.getToken()) return;
    try {
      const data = await NetMapperAPI.overview(isDemoMode);
      document.getElementById("kpi-total-devices").textContent = data.total_devices;
      document.getElementById("kpi-active-devices").textContent = data.active_devices;
      document.getElementById("kpi-unknown-devices").textContent = data.unknown_devices;
      document.getElementById("kpi-subnets").textContent = data.subnets_discovered;
      document.getElementById("kpi-open-ports").textContent = data.open_ports;
      document.getElementById("kpi-services").textContent = data.detected_services;
      document.getElementById("kpi-changes").textContent = data.recent_changes;
      document.getElementById("kpi-findings").textContent = data.open_findings;

      const lastScanEl = document.getElementById("kpi-last-scan");
      if (lastScanEl) {
        lastScanEl.textContent = data.last_scan
          ? `Last Scan: ${data.last_scan.target_cidr} (${data.last_scan.status})`
          : "No scans recorded yet";
      }
      renderDeviceDistributionChart(data.device_distribution || {});

      const topo = await NetMapperAPI.getTopology(isDemoMode, "logical");
      if (!topo3DPreview) {
        topo3DPreview = NetMapperTopo3D.createInstance("overview-3d-preview", { preview: true, autoOrbit: true });
      }
      if (topo3DPreview) {
        topo3DPreview.setData(topo, "logical");
        topo3DPreview.resize();
      }
    } catch (err) {
      console.error("Overview load error:", err);
    }
  }

  function renderDeviceDistributionChart(dist) {
    const canvas = document.getElementById("device-dist-chart");
    if (!canvas || typeof Chart === "undefined") return;
    const labels = Object.keys(dist);
    const values = Object.values(dist);
    if (deviceDistChart) deviceDistChart.destroy();
    deviceDistChart = new Chart(canvas, {
      type: "doughnut",
      data: {
        labels: labels.length ? labels : ["No Assets Discovered"],
        datasets: [
          {
            data: values.length ? values : [1],
            backgroundColor: values.length
              ? ["#38bdf8", "#0ea5e9", "#22d3ee", "#6366f1", "#f59e0b", "#10b981", "#f43f5e", "#64748b"]
              : ["#1e293b"],
            borderWidth: 0,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { position: "bottom", labels: { color: "#94a3b8", boxWidth: 12, padding: 12 } } },
        cutout: "68%",
      },
    });
  }

  async function pollTrafficTelemetry() {
    if (!NetMapperAPI.getToken()) return;
    try {
      const t = await NetMapperAPI.trafficTelemetry(isDemoMode);
      const rxEl = document.getElementById("traffic-rx-val");
      const txEl = document.getElementById("traffic-tx-val");
      const lkEl = document.getElementById("traffic-links-val");
      if (rxEl) rxEl.textContent = Number(t.rx_kbps || 0).toFixed(1);
      if (txEl) txEl.textContent = Number(t.tx_kbps || 0).toFixed(1);
      if (lkEl) lkEl.textContent = t.active_links || 0;

      const mult = 1.0 + Math.min(2.2, (Number(t.rx_kbps || 0) + Number(t.tx_kbps || 0)) / 1200);
      if (topo3DMain) topo3DMain.setTrafficIntensity(mult);
      if (topo3DPreview) topo3DPreview.setTrafficIntensity(mult);

      const stamp = new Date().toLocaleTimeString([], { hour12: false, minute: "2-digit", second: "2-digit" });
      trafficLabels.push(stamp);
      trafficRxSeries.push(Number(t.rx_kbps || 0));
      trafficTxSeries.push(Number(t.tx_kbps || 0));
      if (trafficLabels.length > 24) {
        trafficLabels.shift();
        trafficRxSeries.shift();
        trafficTxSeries.shift();
      }

      const canvas = document.getElementById("live-traffic-chart");
      if (!canvas || typeof Chart === "undefined") return;
      if (!trafficChart) {
        trafficChart = new Chart(canvas, {
          type: "line",
          data: {
            labels: trafficLabels,
            datasets: [
              {
                label: "Inbound RX (KB/s)",
                data: trafficRxSeries,
                borderColor: "#38bdf8",
                backgroundColor: "rgba(56, 189, 248, 0.14)",
                fill: true,
                tension: 0.35,
                pointRadius: 1.5,
              },
              {
                label: "Outbound TX (KB/s)",
                data: trafficTxSeries,
                borderColor: "#10b981",
                backgroundColor: "rgba(16, 185, 129, 0.10)",
                fill: true,
                tension: 0.35,
                pointRadius: 1.5,
              },
            ],
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            animation: false,
            scales: {
              x: { ticks: { color: "#64748b", maxTicksLimit: 8 }, grid: { color: "rgba(30,41,59,0.5)" } },
              y: { beginAtZero: true, ticks: { color: "#94a3b8" }, grid: { color: "rgba(30,41,59,0.5)" } },
            },
            plugins: { legend: { labels: { color: "#94a3b8", boxWidth: 12 } } },
          },
        });
      } else {
        trafficChart.update();
      }
    } catch {
      // ignore transient telemetry poll errors
    }
  }
  setInterval(pollTrafficTelemetry, 2500);

  // --- Discovery & Live Scan ---
  async function loadDiscoveryProfiles() {
    if (!NetMapperAPI.getToken()) return;
    const container = document.getElementById("discovery-profiles-grid");
    if (!container) return;
    try {
      const profiles = await NetMapperAPI.discoveryProfiles();
      container.innerHTML = profiles
        .map(
          (p) => `
          <div class="cyber-card p-4">
            <div class="flex items-center justify-between mb-2">
              <h4 class="font-semibold text-sky-300">${p.name}</h4>
              <span class="text-xs px-2 py-0.5 rounded bg-slate-800 text-slate-300">${p.performance_impact}</span>
            </div>
            <p class="text-xs text-slate-400 mb-3">${p.description}</p>
            <div class="text-xs text-slate-300 space-y-1">
              <div><span class="text-slate-500">Scope:</span> ${p.ports_scope}</div>
              <div><span class="text-slate-500">Privileges:</span> ${p.required_privileges}</div>
            </div>
          </div>`
        )
        .join("");
    } catch (err) {
      container.innerHTML = `<p class="text-rose-400 text-sm">${err.message}</p>`;
    }
  }

  function riskBadgeHtml(riskStatus, count) {
    const s = riskStatus || "Clean";
    const styles = {
      Critical: "bg-rose-600/25 text-rose-300 border-rose-500/40",
      High: "bg-rose-500/20 text-rose-300 border-rose-500/30",
      Medium: "bg-amber-500/20 text-amber-300 border-amber-500/30",
      Low: "bg-sky-500/15 text-sky-300 border-sky-500/30",
      Informational: "bg-slate-800 text-slate-300 border-slate-700",
      Clean: "bg-emerald-500/15 text-emerald-400 border-emerald-500/30",
    };
    const cls = styles[s] || styles.Clean;
    const suffix = count > 0 ? ` (${count})` : "";
    return `<span class="px-2 py-0.5 rounded border text-[11px] ${cls}">${s}${suffix}</span>`;
  }

  async function refreshLiveScanHosts() {
    const tbody = document.getElementById("scan-live-hosts-body");
    if (!tbody || !NetMapperAPI.getToken()) return;
    try {
      const res = await NetMapperAPI.listDevices(false, false, "");
      tbody.innerHTML = res.items.length
        ? res.items
            .map(
              (d) => `
          <tr class="border-t border-slate-800/70">
            <td class="py-1.5 px-3 font-mono text-sky-400">${d.ip_address}</td>
            <td class="py-1.5 px-3 font-mono text-slate-300">${d.mac_address || "-"}</td>
            <td class="py-1.5 px-3 text-slate-300">${d.vendor || "Unknown"}</td>
            <td class="py-1.5 px-3 text-slate-200">${d.hostname || "-"}</td>
            <td class="py-1.5 px-3 text-slate-300">${d.classification}</td>
            <td class="py-1.5 px-3 font-mono text-cyan-300">${d.open_ports.map((p) => p.port_number).join(", ") || "-"}</td>
            <td class="py-1.5 px-3">${riskBadgeHtml(d.risk_status, d.findings_count)}</td>
          </tr>`
            )
            .join("")
        : `<tr><td colspan="7" class="py-3 text-center text-slate-500">Scanning for active hosts...</td></tr>`;
    } catch {
      // ignore transient poll errors
    }
  }

  async function launchRealScan(payload) {
    const panel = document.getElementById("scan-progress-panel");
    const statusText = document.getElementById("scan-status-text");
    const logsBox = document.getElementById("scan-logs-box");
    const cancelBtn = document.getElementById("scan-cancel-btn");
    panel.classList.remove("hidden");
    logsBox.textContent = "";
    refreshLiveScanHosts();

    try {
      const res = await NetMapperAPI.startScan(payload);
      activeScanId = res.scan_id;
      cancelBtn.classList.remove("hidden");
      statusText.textContent = `Scan #${activeScanId} started...`;
      if (scanPollTimer) clearInterval(scanPollTimer);
      scanPollTimer = setInterval(async () => {
        if (!activeScanId) return;
        const st = await NetMapperAPI.scanStatus(activeScanId);
        document.getElementById("scan-progress-pct").textContent = `${st.progress}%`;
        document.getElementById("scan-progress-bar").style.width = `${st.progress}%`;
        statusText.textContent = `Scan #${st.id}: ${st.status.toUpperCase()} (${st.host_count} hosts, ${st.open_port_count} ports)`;
        logsBox.textContent = (st.logs || []).join("\n");
        refreshLiveScanHosts();
        if (["completed", "failed", "cancelled", "interrupted"].includes(st.status)) {
          clearInterval(scanPollTimer);
          cancelBtn.classList.add("hidden");
          if (st.status === "completed") {
            loadOverview();
          }
        }
      }, 1200);
    } catch (err) {
      statusText.textContent = `Error: ${err.message}`;
    }
  }

  document.getElementById("scan-launch-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    await launchRealScan({
      name: document.getElementById("scan-name").value,
      target_cidr: document.getElementById("scan-cidr").value,
      profile: document.getElementById("scan-profile").value,
      authorization_confirmed: true,
      options: { ports: document.getElementById("scan-ports").value || null },
    });
  });

  document.getElementById("scan-cancel-btn")?.addEventListener("click", async () => {
    if (activeScanId) await NetMapperAPI.cancelScan(activeScanId);
  });

  // --- Devices & Drawer ---
  async function loadDevices() {
    if (!NetMapperAPI.getToken()) return;
    const search = document.getElementById("devices-search")?.value || "";
    const res = await NetMapperAPI.listDevices(isDemoMode, false, search);
    const tbody = document.getElementById("devices-table-body");
    tbody.innerHTML = res.items.length
      ? res.items
          .map(
            (d) => `
        <tr class="border-b border-slate-800/70 hover:bg-slate-800/40 cursor-pointer" data-device-id="${d.id}">
          <td class="py-2.5 px-3 font-mono text-sky-400">${d.ip_address}</td>
          <td class="py-2.5 px-3 text-slate-200">${d.hostname || "-"}</td>
          <td class="py-2.5 px-3">${d.classification} <span class="text-slate-500">(${Math.round(d.classification_confidence * 100)}%)</span></td>
          <td class="py-2.5 px-3 text-slate-400">${d.vendor || "-"}</td>
          <td class="py-2.5 px-3 text-slate-400">${d.os_estimate || "-"}</td>
          <td class="py-2.5 px-3 font-mono text-cyan-300">${d.open_ports.length}</td>
          <td class="py-2.5 px-3">${riskBadgeHtml(d.risk_status, d.findings_count)}</td>
          <td class="py-2.5 px-3">${d.is_unknown ? '<span class="text-amber-400">Unknown</span>' : '<span class="text-emerald-400">Verified</span>'}</td>
        </tr>`
          )
          .join("")
      : `<tr><td colspan="8" class="py-6 text-center text-slate-500">No devices discovered yet.</td></tr>`;

    tbody.querySelectorAll("[data-device-id]").forEach((tr) => {
      tr.addEventListener("click", () => openDeviceDrawer(tr.dataset.deviceId));
    });
  }
  document.getElementById("devices-search")?.addEventListener("input", loadDevices);

  async function openDeviceDrawer(deviceId) {
    const drawer = document.getElementById("device-drawer");
    const d = await NetMapperAPI.getDevice(deviceId);
    document.getElementById("drawer-title").textContent = d.hostname || d.ip_address;
    document.getElementById("drawer-subtitle").textContent = `${d.ip_address} • ${d.mac_address || "No MAC"}`;
    const body = document.getElementById("drawer-body");
    const enr = d.enrichment || {};
    const secHtml = (d.security_findings || []).length
      ? d.security_findings
          .map(
            (f) => `<div class="p-2 rounded bg-rose-500/10 border border-rose-500/30">
              <div class="font-semibold text-rose-300">[${f.severity}] ${f.title}</div>
              <div class="text-slate-300 mt-0.5">${f.evidence}</div>
              <div class="text-slate-400 mt-0.5">${f.remediation}</div>
            </div>`
          )
          .join("")
      : '<div class="text-slate-500">No security exposure findings</div>';

    body.innerHTML = `
      <div class="space-y-1.5 bg-slate-900/70 p-3 rounded border border-slate-800">
        <div><span class="text-slate-400">Device Name:</span> <strong class="text-slate-100">${d.hostname || d.ip_address}</strong></div>
        <div><span class="text-slate-400">Vendor / OUI:</span> ${d.vendor || "Unknown"}</div>
        <div><span class="text-slate-400">Type / Classification:</span> ${d.classification} (${Math.round(d.classification_confidence * 100)}%)</div>
        <div><span class="text-slate-400">OS Estimate:</span> ${d.os_estimate || "Unknown"}</div>
        <div><span class="text-slate-400">Subnet:</span> ${d.subnet || "-"}</div>
        <div><span class="text-slate-400">Evidence:</span> ${(d.classification_evidence || []).join("; ")}</div>
        ${enr.rtt_ms !== undefined ? `<div><span class="text-slate-400">TCP Latency:</span> ${enr.rtt_ms} ms</div>` : ""}
      </div>
      <div>
        <h4 class="font-semibold text-slate-200 mb-1">Open Ports &amp; Service Banners</h4>
        <div class="space-y-1">${
          d.services.length
            ? d.services.map((s) => `<div class="bg-slate-900 px-2.5 py-1.5 rounded font-mono">${s.port_number}/${s.protocol} — ${s.name} ${s.product || ""} ${s.version || ""}</div>`).join("")
            : '<div class="text-slate-500">No open services recorded</div>'
        }</div>
      </div>
      <div>
        <h4 class="font-semibold text-slate-200 mb-1">Security Advisories &amp; Exposure</h4>
        <div class="space-y-1.5">${secHtml}</div>
      </div>
      <form id="drawer-edit-form" class="space-y-2 border-t border-slate-800 pt-3">
        <h4 class="font-semibold text-slate-200">Manual Classification &amp; Governance</h4>
        <select id="edit-cls" class="w-full bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5">
          ${["Router","Switch","Firewall","Server","Workstation","Printer","Access Point","Virtual Machine","Network Appliance","Unknown Device"].map((c) => `<option value="${c}" ${d.classification===c?"selected":""}>${c}</option>`).join("")}
        </select>
        <select id="edit-inv" class="w-full bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5">
          ${["New","Under Investigation","Identified","Authorized","Unauthorized","False Positive"].map((s) => `<option value="${s}" ${d.investigation_status===s?"selected":""}>${s}</option>`).join("")}
        </select>
        <input id="edit-owner" type="text" value="${d.owner || ""}" placeholder="Asset Owner" class="w-full bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5" />
        <textarea id="edit-comments" placeholder="Administrator comments" class="w-full bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5">${d.comments || ""}</textarea>
        <button type="submit" class="w-full bg-sky-600 hover:bg-sky-500 text-white font-semibold rounded py-1.5">Save Changes</button>
      </form>
      <div class="flex gap-2 pt-2">
        <a href="/api/devices/${d.id}/export?format=json" target="_blank" class="flex-1 text-center py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-sky-300">Export JSON</a>
        <a href="/api/devices/${d.id}/export?format=csv" target="_blank" class="flex-1 text-center py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300">Export CSV</a>
      </div>`;

    document.getElementById("drawer-edit-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      await NetMapperAPI.updateDevice(d.id, {
        classification: document.getElementById("edit-cls").value,
        investigation_status: document.getElementById("edit-inv").value,
        owner: document.getElementById("edit-owner").value,
        comments: document.getElementById("edit-comments").value,
      });
      loadDevices();
      loadUnknownDevices();
      openDeviceDrawer(d.id);
    });
    drawer.classList.remove("translate-x-full");
  }
  document.getElementById("drawer-close")?.addEventListener("click", () => {
    document.getElementById("device-drawer").classList.add("translate-x-full");
  });

  // --- 2D & 3D Topology ---
  async function loadTopology() {
    if (!NetMapperAPI.getToken()) return;
    const mode = document.getElementById("topo-view-select")?.value || "logical";
    const layout = document.getElementById("topo-layout-select")?.value || "cose";
    const search = document.getElementById("topo-search")?.value || "";
    const data = await NetMapperAPI.getTopology(isDemoMode, mode);

    const el3d = document.getElementById("topology-3d-canvas");
    const el2d = document.getElementById("topology-2d-canvas");

    if (activeTopoEngine === "3d" && typeof THREE === "undefined") {
      activeTopoEngine = "2d";
    }

    if (activeTopoEngine === "3d") {
      el3d.classList.remove("hidden");
      el2d.classList.add("hidden");
      requestAnimationFrame(() => {
        if (!topo3DMain) {
          topo3DMain = NetMapperTopo3D.createInstance("topology-3d-canvas", {
            autoOrbit: document.getElementById("topo-auto-orbit")?.checked,
            onSelectDevice: openDeviceDrawer,
          });
        }
        if (topo3DMain) {
          topo3DMain.setData(data, mode);
          topo3DMain.resize();
        }
      });
    } else {
      el3d.classList.add("hidden");
      el2d.classList.remove("hidden");
      NetMapperTopo2D.render("topology-2d-canvas", data, {
        mode,
        layout,
        search,
        onSelectDevice: openDeviceDrawer,
      });
    }
  }

  document.getElementById("topo-mode-3d")?.addEventListener("click", () => {
    activeTopoEngine = "3d";
    document.getElementById("topo-mode-3d").className = "px-3 py-1.5 rounded text-xs font-semibold bg-sky-600 text-white";
    document.getElementById("topo-mode-2d").className = "px-3 py-1.5 rounded text-xs font-semibold bg-slate-800 text-slate-300";
    loadTopology();
  });
  document.getElementById("topo-mode-2d")?.addEventListener("click", () => {
    activeTopoEngine = "2d";
    document.getElementById("topo-mode-2d").className = "px-3 py-1.5 rounded text-xs font-semibold bg-sky-600 text-white";
    document.getElementById("topo-mode-3d").className = "px-3 py-1.5 rounded text-xs font-semibold bg-slate-800 text-slate-300";
    loadTopology();
  });
  document.getElementById("topo-view-select")?.addEventListener("change", loadTopology);
  document.getElementById("topo-layout-select")?.addEventListener("change", loadTopology);
  document.getElementById("topo-search")?.addEventListener("input", loadTopology);
  document.getElementById("topo-auto-orbit")?.addEventListener("change", (e) => {
    if (topo3DMain) topo3DMain.setAutoOrbit(e.target.checked);
  });
  document.getElementById("topo-reset-btn")?.addEventListener("click", () => {
    if (activeTopoEngine === "3d" && topo3DMain) topo3DMain.resetCamera();
    else NetMapperTopo2D.fit();
  });
  document.getElementById("topo-export-png")?.addEventListener("click", () => {
    if (activeTopoEngine !== "2d") {
      activeTopoEngine = "2d";
      loadTopology().then(() => {
        const url = NetMapperTopo2D.exportPNG();
        if (url) {
          const a = document.createElement("a");
          a.href = url;
          a.download = "netmapper_topology.png";
          a.click();
        }
      });
    } else {
      const url = NetMapperTopo2D.exportPNG();
      if (url) {
        const a = document.createElement("a");
        a.href = url;
        a.download = "netmapper_topology.png";
        a.click();
      }
    }
  });
  document.getElementById("topo-export-svg")?.addEventListener("click", () => {
    window.open(`/api/topology/export/svg?demo=${isDemoMode}`, "_blank");
  });

  // --- Unknown Devices, Services, Changes, Security, Scans, Reports ---
  async function loadUnknownDevices() {
    if (!NetMapperAPI.getToken()) return;
    const res = await NetMapperAPI.listDevices(isDemoMode, true);
    const tbody = document.getElementById("unknown-devices-body");
    tbody.innerHTML = res.items.length
      ? res.items
          .map(
            (d) => `
        <tr class="border-b border-slate-800/70">
          <td class="py-2.5 px-3 font-mono text-amber-300">${d.ip_address}</td>
          <td class="py-2.5 px-3 font-mono">${d.mac_address || "-"}</td>
          <td class="py-2.5 px-3">${d.vendor || "Unknown"}</td>
          <td class="py-2.5 px-3 text-slate-400">${(d.first_seen || "").slice(0, 19)}</td>
          <td class="py-2.5 px-3"><span class="px-2 py-0.5 rounded bg-amber-500/15 text-amber-300">${d.investigation_status}</span></td>
          <td class="py-2.5 px-3 text-right"><button data-inspect="${d.id}" class="text-sky-400 hover:text-sky-300">Investigate</button></td>
        </tr>`
          )
          .join("")
      : `<tr><td colspan="6" class="py-6 text-center text-slate-500">No unknown devices flagged.</td></tr>`;
    tbody.querySelectorAll("[data-inspect]").forEach((b) => b.addEventListener("click", () => openDeviceDrawer(b.dataset.inspect)));
  }

  async function loadServicesSummary() {
    if (!NetMapperAPI.getToken()) return;
    const res = await NetMapperAPI.portsServicesSummary(isDemoMode);
    const tbody = document.getElementById("services-table-body");
    tbody.innerHTML = res.items.length
      ? res.items
          .map(
            (r) => `
        <tr class="border-b border-slate-800/70">
          <td class="py-2 px-3 font-mono text-sky-400">${r.ip_address}</td>
          <td class="py-2 px-3">${r.hostname || "-"}</td>
          <td class="py-2 px-3 font-mono text-cyan-300">${r.port_number}/${r.protocol}</td>
          <td class="py-2 px-3">${r.service_name}</td>
          <td class="py-2 px-3 text-slate-400">${r.product || ""} ${r.version || ""}</td>
        </tr>`
          )
          .join("")
      : `<tr><td colspan="5" class="py-6 text-center text-slate-500">No open services recorded.</td></tr>`;
  }

  async function loadChangesView() {
    if (!NetMapperAPI.getToken()) return;
    const [scans, changes] = await Promise.all([
      NetMapperAPI.listScans(isDemoMode),
      NetMapperAPI.listChanges(isDemoMode),
    ]);
    const baseSel = document.getElementById("diff-base-scan");
    const compSel = document.getElementById("diff-comp-scan");
    const opts = scans.map((s) => `<option value="${s.id}">#${s.id} ${s.name} (${s.target_cidr})</option>`).join("");
    baseSel.innerHTML = opts;
    compSel.innerHTML = opts;
    if (scans.length >= 2) {
      baseSel.value = scans[1].id;
      compSel.value = scans[0].id;
    }
    renderChanges(changes);
  }

  function renderChanges(changes) {
    const list = document.getElementById("changes-list");
    list.innerHTML = changes.length
      ? changes
          .map(
            (c) => `
        <div class="p-3 rounded bg-slate-900/70 border border-slate-800 flex items-center justify-between">
          <div>
            <span class="px-2 py-0.5 rounded text-[11px] bg-slate-800 text-sky-300 mr-2">${c.change_type}</span>
            <span class="text-slate-200">${c.summary}</span>
          </div>
          <span class="text-[11px] text-slate-400">${c.severity}</span>
        </div>`
          )
          .join("")
      : `<div class="text-slate-500 text-center py-4">No changes detected yet.</div>`;
  }

  document.getElementById("run-diff-btn")?.addEventListener("click", async () => {
    const b = Number(document.getElementById("diff-base-scan").value);
    const c = Number(document.getElementById("diff-comp-scan").value);
    if (!b || !c) return;
    const res = await NetMapperAPI.compareScans(b, c);
    renderChanges(res.changes || []);
  });

  async function loadSecurityFindings() {
    if (!NetMapperAPI.getToken()) return;
    const findings = await NetMapperAPI.listSecurityFindings(isDemoMode);
    const container = document.getElementById("security-findings-list");
    container.innerHTML = findings.length
      ? findings
          .map(
            (f) => `
        <div class="cyber-card p-4 space-y-1.5">
          <div class="flex items-center justify-between">
            <span class="font-semibold text-sm text-slate-100">${f.title}</span>
            <span class="px-2 py-0.5 rounded text-xs ${f.severity === "High" ? "bg-rose-500/20 text-rose-300" : "bg-amber-500/20 text-amber-300"}">${f.severity}</span>
          </div>
          <div class="text-xs text-sky-400 font-mono">Affected: ${f.ip_address || "-"} (${f.hostname || "no hostname"})</div>
          <div class="text-xs text-slate-300">${f.evidence}</div>
          <div class="text-xs text-slate-400">Remediation: ${f.remediation}</div>
        </div>`
          )
          .join("")
      : `<div class="cyber-card p-6 text-center text-xs text-slate-500">No security exposure findings recorded.</div>`;
  }

  document.getElementById("run-security-btn")?.addEventListener("click", async () => {
    await NetMapperAPI.runSecurityAnalyze(isDemoMode);
    loadSecurityFindings();
  });

  async function loadScans() {
    if (!NetMapperAPI.getToken()) return;
    const scans = await NetMapperAPI.listScans(isDemoMode);
    const tbody = document.getElementById("scans-table-body");
    tbody.innerHTML = scans.length
      ? scans
          .map(
            (s) => `
        <tr class="border-b border-slate-800/70">
          <td class="py-2 px-3 font-mono">#${s.id}</td>
          <td class="py-2 px-3">${s.name}</td>
          <td class="py-2 px-3 font-mono text-sky-400">${s.target_cidr}</td>
          <td class="py-2 px-3">${s.profile}</td>
          <td class="py-2 px-3">${s.status}</td>
          <td class="py-2 px-3">${s.host_count}</td>
          <td class="py-2 px-3">${s.open_port_count}</td>
          <td class="py-2 px-3 text-slate-400">${(s.completed_at || "-").slice(0, 19)}</td>
        </tr>`
          )
          .join("")
      : `<tr><td colspan="8" class="py-6 text-center text-slate-500">No scans recorded yet.</td></tr>`;
  }

  async function loadReports() {
    if (!NetMapperAPI.getToken()) return;
    const rows = await NetMapperAPI.listReports();
    const list = document.getElementById("reports-list");
    list.innerHTML = rows.length
      ? rows
          .map(
            (r) => `
        <div class="p-3 rounded bg-slate-900/70 border border-slate-800 flex items-center justify-between">
          <div>
            <span class="font-semibold text-slate-200">${r.title}</span>
            <span class="ml-2 px-2 py-0.5 rounded bg-slate-800 text-sky-300 uppercase">${r.format}</span>
            <span class="ml-2 text-slate-400">${r.scope || ""}</span>
          </div>
          <a href="/api/reports/${r.id}/download" target="_blank" class="text-sky-400 hover:text-sky-300 font-medium">Download</a>
        </div>`
          )
          .join("")
      : `<div class="text-slate-500 text-center py-4">No reports generated yet.</div>`;
  }

  document.getElementById("report-generate-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    await NetMapperAPI.generateReport({
      report_type: document.getElementById("report-type").value,
      format: document.getElementById("report-format").value,
      scope: document.getElementById("report-scope").value,
      demo: isDemoMode,
    });
    loadReports();
  });

  // --- Audit Trail (Settings) ---
  async function loadAuditLogsView() {
    if (!NetMapperAPI.getToken()) return;
    const tbody = document.getElementById("audit-logs-body");
    if (!tbody) return;
    try {
      const logs = await NetMapperAPI.listAuditLogs();
      tbody.innerHTML = logs.length
        ? logs
            .map(
              (l) => `
          <tr class="border-b border-slate-800/70">
            <td class="py-2 px-3 font-mono text-slate-400">${(l.timestamp || "").slice(0, 19)}</td>
            <td class="py-2 px-3 text-slate-200">${l.username}</td>
            <td class="py-2 px-3 font-mono text-sky-400">${l.action}</td>
            <td class="py-2 px-3 text-slate-400 truncate max-w-md">${l.details_json || "-"}</td>
          </tr>`
            )
            .join("")
        : `<tr><td colspan="4" class="py-4 text-center text-slate-500">No audit entries yet.</td></tr>`;
    } catch {
      tbody.innerHTML = "";
    }
  }

  // --- Subnet Availability & Angry IP Multi-Method Matrix ---
  function renderPingMatrixResults() {
    if (!lastPingMatrixData) return;
    const hosts = lastPingMatrixData.hosts || [];
    const filtered = hosts.filter((h) => pingFilterMode === "all" || h.status === pingFilterMode);

    const grid = document.getElementById("ping-heatmap-grid");
    grid.innerHTML = filtered
      .map((h) => {
        const lastOctet = h.ip_address.split(".").pop();
        const isAlive = h.status === "alive";
        const cls = isAlive
          ? "bg-emerald-500/20 border-emerald-500/50 text-emerald-300"
          : "bg-slate-900/80 border-slate-800 text-slate-600";
        const sub = isAlive ? `${h.rtt_ms !== null ? h.rtt_ms + "ms" : h.detection_method || "UP"}` : "DEAD";
        return `<div title="${h.ip_address}${h.hostname ? " • " + h.hostname : ""} (${sub})" class="border rounded px-1 py-1.5 text-center ${cls}">
          <div class="font-bold">.${lastOctet}</div>
          <div class="text-[9px]">${sub}</div>
        </div>`;
      })
      .join("");

    const tbody = document.getElementById("ping-table-body");
    tbody.innerHTML = filtered
      .map(
        (h) => `
      <tr class="border-b border-slate-800/70">
        <td class="py-1.5 px-3 font-mono ${h.status === "alive" ? "text-emerald-300" : "text-slate-500"}">${h.ip_address}</td>
        <td class="py-1.5 px-3 text-slate-200">${h.hostname || "-"}</td>
        <td class="py-1.5 px-3">${h.status === "alive" ? '<span class="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-400">ALIVE</span>' : '<span class="px-2 py-0.5 rounded bg-rose-500/10 text-rose-400">DEAD</span>'}</td>
        <td class="py-1.5 px-3 font-mono text-sky-300">${h.detection_method || "-"}</td>
        <td class="py-1.5 px-3 font-mono">${h.rtt_ms !== null ? h.rtt_ms + " ms" : "-"}</td>
        <td class="py-1.5 px-3 text-slate-300">${h.ttl ? `TTL=${h.ttl} • ${h.os_hint || ""}` : "-"}</td>
        <td class="py-1.5 px-3 font-mono text-cyan-300">${(h.open_ports || []).join(", ") || "-"}</td>
        <td class="py-1.5 px-3 text-slate-300 truncate max-w-[180px]">${h.web_detect || "-"}</td>
        <td class="py-1.5 px-3 text-slate-400">${h.vendor || h.mac_address || "-"}</td>
      </tr>`
      )
      .join("");
  }

  document.querySelectorAll("[data-ping-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      pingFilterMode = btn.dataset.pingFilter;
      document.querySelectorAll("[data-ping-filter]").forEach((b) => {
        b.className =
          b.dataset.pingFilter === pingFilterMode
            ? "px-2.5 py-1 rounded bg-sky-600 text-white"
            : "px-2.5 py-1 rounded bg-slate-800 text-slate-300";
      });
      renderPingMatrixResults();
    });
  });

  document.getElementById("ping-matrix-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const statusEl = document.getElementById("ping-status-msg");
    const unreachableEl = document.getElementById("ping-unreachable-banner");
    const runBtn = document.getElementById("ping-run-btn");
    const startIp = document.getElementById("ping-start-ip").value.trim();
    const endIp = document.getElementById("ping-end-ip").value.trim();
    unreachableEl.classList.add("hidden");
    statusEl.className = "text-xs text-sky-400";
    statusEl.textContent = `Running Angry IP-style ICMP + TCP + DNS sweep from ${startIp} to ${endIp}...`;
    runBtn.disabled = true;

    try {
      const res = await NetMapperAPI.pingSweep({
        start_ip: startIp,
        end_ip: endIp,
        authorization_confirmed: true,
      });
      lastPingMatrixData = res;
      document.getElementById("ping-results-container").classList.remove("hidden");
      document.getElementById("ping-kpi-total").textContent = res.total_hosts;
      document.getElementById("ping-kpi-alive").textContent = res.alive_count;
      document.getElementById("ping-kpi-dead").textContent = res.dead_count;
      document.getElementById("ping-kpi-avg").textContent =
        res.avg_rtt_ms !== null ? `${res.avg_rtt_ms} ms` : "-";
      if (res.reachability_notice) {
        unreachableEl.textContent = res.reachability_notice;
        unreachableEl.classList.remove("hidden");
      }
      statusEl.className = "text-xs text-emerald-400";
      statusEl.textContent = `Completed in ${res.duration_sec}s: ${res.alive_count} alive, ${res.dead_count} dead.`;
      renderPingMatrixResults();
    } catch (err) {
      statusEl.className = "text-xs text-rose-400";
      statusEl.textContent = `Error: ${err.message}`;
    } finally {
      runBtn.disabled = false;
    }
  });

  document.getElementById("reset-app-btn")?.addEventListener("click", async () => {
    if (!window.confirm("Delete ALL scan history, devices, topology nodes, findings, and reports?")) {
      return;
    }
    const statusEl = document.getElementById("reset-app-status");
    try {
      await NetMapperAPI.resetApp();
      lastPingMatrixData = null;
      statusEl.className = "mt-2 text-xs text-emerald-400";
      statusEl.textContent = "All scan history and discovered assets have been deleted.";
      loadOverview();
    } catch (err) {
      statusEl.className = "mt-2 text-xs text-rose-400";
      statusEl.textContent = err.message;
    }
  });

  // --- Threat Intel & OSINT ---
  document.getElementById("osint-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const target = document.getElementById("osint-target").value.trim();
    const statusEl = document.getElementById("osint-status-msg");
    const btn = document.getElementById("osint-submit-btn");
    statusEl.className = "text-xs text-sky-400";
    statusEl.textContent = `Running OSINT, IPinfo, TLS, DNSBL & URLhaus malware checks on '${target}'...`;
    btn.disabled = true;

    try {
      const res = await NetMapperAPI.intelLookup(target);
      document.getElementById("osint-results-container").classList.remove("hidden");

      const banner = document.getElementById("osint-verdict-banner");
      const vTitle = document.getElementById("osint-verdict-title");
      const scoreEl = document.getElementById("osint-threat-score");
      vTitle.textContent = res.verdict;
      scoreEl.textContent = `${res.threat_score} / 100`;
      document.getElementById("osint-verdict-target").textContent = `${res.host} (${res.kind.toUpperCase()})`;

      if (res.verdict === "MALICIOUS") {
        banner.className = "cyber-card p-5 flex flex-wrap items-center justify-between gap-4 border border-rose-500/50 bg-rose-500/10";
        vTitle.className = "text-2xl font-bold mt-1 text-rose-400";
      } else if (res.verdict === "SUSPICIOUS") {
        banner.className = "cyber-card p-5 flex flex-wrap items-center justify-between gap-4 border border-amber-500/50 bg-amber-500/10";
        vTitle.className = "text-2xl font-bold mt-1 text-amber-400";
      } else {
        banner.className = "cyber-card p-5 flex flex-wrap items-center justify-between gap-4 border border-emerald-500/40 bg-emerald-500/5";
        vTitle.className = "text-2xl font-bold mt-1 text-emerald-400";
      }

      const ipi = res.ipinfo;
      document.getElementById("osint-ipinfo-box").innerHTML = ipi
        ? `
          <div><span class="text-slate-400">IP:</span> <span class="font-mono">${ipi.ip}</span></div>
          <div><span class="text-slate-400">Org / ASN:</span> ${ipi.org || "-"}</div>
          <div><span class="text-slate-400">Location:</span> ${ipi.city || "-"}, ${ipi.region || "-"}, ${ipi.country || "-"}</div>
          <div><span class="text-slate-400">Hostname:</span> ${ipi.hostname || "-"}</div>
          <div><span class="text-slate-400">Timezone:</span> ${ipi.timezone || "-"}</div>`
        : `<div class="text-slate-500">IPinfo unavailable (private IP or offline).</div>`;

      const dns = res.dns || {};
      const conn = res.connectivity || {};
      document.getElementById("osint-dns-box").innerHTML = `
        <div><span class="text-slate-400">Resolved IPs:</span> <span class="font-mono">${(dns.resolved_ips || []).join(", ") || "None"}</span></div>
        <div><span class="text-slate-400">PTR Hostname:</span> ${dns.ptr_hostname || "-"}</div>
        <div><span class="text-slate-400">Reachable:</span> ${conn.reachable ? `<span class="text-emerald-400">YES (${conn.method}, ${conn.rtt_ms} ms)</span>` : '<span class="text-rose-400">NO</span>'}</div>
        <div><span class="text-slate-400">Open Ports:</span> <span class="font-mono text-cyan-300">${(conn.open_ports || []).join(", ") || "-"}</span></div>`;

      const web = res.web || {};
      const hdrs = web.security_headers || {};
      const tls = web.tls_cert || {};
      document.getElementById("osint-web-box").innerHTML = web.reachable
        ? `
          <div><span class="text-slate-400">Status / TLS:</span> HTTP ${web.status_code} (${web.tls ? "HTTPS" : "HTTP Cleartext"})</div>
          <div><span class="text-slate-400">Title:</span> ${web.title || "-"}</div>
          <div><span class="text-slate-400">Server:</span> ${web.server || "-"}</div>
          <div><span class="text-slate-400">TLS CN / Issuer:</span> ${tls.cn || "-"} / ${tls.issuer || "-"}</div>
          <div><span class="text-slate-400">HSTS / CSP:</span> ${hdrs["strict-transport-security"] ? "HSTS ✓" : "No HSTS"} • ${hdrs["content-security-policy"] ? "CSP ✓" : "No CSP"}</div>`
        : `<div class="text-slate-500">No HTTP/HTTPS web service detected.</div>`;

      document.getElementById("osint-reasons-box").innerHTML = (res.reasons || [])
        .map((r) => `<div class="text-slate-300">• ${r}</div>`)
        .join("");

      const feeds = [];
      if (res.reputation?.urlhaus) feeds.push(res.reputation.urlhaus);
      (res.reputation?.dnsbl || []).forEach((d) => feeds.push(d));
      document.getElementById("osint-feeds-body").innerHTML = feeds
        .map(
          (f) => `
        <tr class="border-b border-slate-800/70">
          <td class="py-2 px-3 font-medium text-slate-200">${f.provider}</td>
          <td class="py-2 px-3">${f.listed ? '<span class="px-2 py-0.5 rounded bg-rose-500/20 text-rose-300">LISTED</span>' : '<span class="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-400">CLEAN</span>'}</td>
          <td class="py-2 px-3 text-slate-400">${f.detail || "-"}</td>
        </tr>`
        )
        .join("");

      statusEl.className = "text-xs text-emerald-400";
      statusEl.textContent = `Analysis complete: Verdict ${res.verdict} (Score ${res.threat_score}/100).`;
    } catch (err) {
      statusEl.className = "text-xs text-rose-400";
      statusEl.textContent = `Error: ${err.message}`;
    } finally {
      btn.disabled = false;
    }
  });

  // --- Auth ---
  loginForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    loginError.textContent = "";
    try {
      const res = await NetMapperAPI.login(
        document.getElementById("login-username").value,
        document.getElementById("login-password").value
      );
      NetMapperAPI.setSession(res.access_token, res.user);
      userBadge.textContent = `${res.user.username} (${res.user.role})`;
      hideLoginModal();
      loadOverview();
    } catch (err) {
      loginError.textContent = err.message;
    }
  });

  logoutBtn?.addEventListener("click", () => {
    NetMapperAPI.clearSession();
    userBadge.textContent = "Signed out";
    showLoginModal();
  });

  refreshHealth();
  const storedUser = NetMapperAPI.getStoredUser();
  if (NetMapperAPI.getToken() && storedUser) {
    userBadge.textContent = `${storedUser.username} (${storedUser.role})`;
    loadOverview();
  } else {
    showLoginModal();
  }

  if (typeof lucide !== "undefined") lucide.createIcons();
});
