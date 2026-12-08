/**
 * NetMapper 2D Interactive Topology Engine (Cytoscape.js)
 * Supports 5 visualization modes, layouts, neighbor highlighting, and PNG/SVG export.
 */
const NetMapperTopo2D = (() => {
  let cy = null;
  let lastData = { nodes: [], edges: [] };
  let onSelectDevice = null;

  const CATEGORY_COLORS = {
    Firewall: "#f43f5e",
    Router: "#38bdf8",
    Switch: "#0ea5e9",
    "Access Point": "#22d3ee",
    Server: "#6366f1",
    "Virtual Machine": "#8b5cf6",
    Workstation: "#10b981",
    Printer: "#94a3b8",
    "Network Appliance": "#14b8a6",
    "Unknown Device": "#f59e0b",
  };

  function subnetColor(subnet) {
    const palette = ["#38bdf8", "#6366f1", "#10b981", "#22d3ee", "#f59e0b", "#ec4899"];
    let hash = 0;
    const s = subnet || "unknown";
    for (let i = 0; i < s.length; i++) hash = (hash * 31 + s.charCodeAt(i)) >>> 0;
    return palette[hash % palette.length];
  }

  function render(containerId, data, options = {}) {
    const container = document.getElementById(containerId);
    if (!container || typeof cytoscape === "undefined") return;
    lastData = data || { nodes: [], edges: [] };
    onSelectDevice = options.onSelectDevice || onSelectDevice;
    const mode = options.mode || "logical";
    const layoutName = options.layout || "cose";
    const search = (options.search || "").trim().toLowerCase();

    const elements = [];
    const visibleIds = new Set();

    // Optional subnet compound parents in subnet mode
    const subnets = new Set();
    if (mode === "subnet") {
      lastData.nodes.forEach((n) => {
        if (n.subnet) subnets.add(n.subnet);
      });
      subnets.forEach((s) => {
        elements.push({
          data: { id: `subnet-${s}`, label: s, isGroup: true },
        });
      });
    }

    lastData.nodes.forEach((n) => {
      if (search) {
        const hay = `${n.label || ""} ${n.ip_address || ""} ${n.node_type || ""} ${n.subnet || ""}`.toLowerCase();
        if (!hay.includes(search)) return;
      }
      visibleIds.add(n.id);

      let color = CATEGORY_COLORS[n.node_type] || "#38bdf8";
      if (mode === "subnet") color = subnetColor(n.subnet);
      if (mode === "security") {
        color = n.findings_count > 0 ? "#f43f5e" : n.is_unknown ? "#f59e0b" : "#10b981";
      }

      const nodeData = {
        id: `n-${n.id}`,
        deviceId: n.device_id,
        label: `${n.label}\n${n.ip_address || ""}`,
        color,
        borderColor: n.is_unknown ? "#fbbf24" : "#e2e8f0",
        nodeType: n.node_type,
        isUnknown: n.is_unknown,
        raw: n,
      };
      if (mode === "subnet" && n.subnet) {
        nodeData.parent = `subnet-${n.subnet}`;
      }
      elements.push({ data: nodeData });
    });

    lastData.edges.forEach((e) => {
      if (!visibleIds.has(e.source) || !visibleIds.has(e.target)) return;
      if (mode === "physical" && e.relation_category === "unknown") return;

      const cat = e.relation_category || "inferred";
      const lineColor = cat === "observed" ? "#38bdf8" : cat === "inferred" ? "#64748b" : "#f59e0b";
      const lineStyle = cat === "observed" ? "solid" : "dashed";
      elements.push({
        data: {
          id: `e-${e.id}`,
          source: `n-${e.source}`,
          target: `n-${e.target}`,
          lineColor,
          lineStyle,
          label: `${cat} (${Math.round((e.confidence || 0.5) * 100)}%)`,
          raw: e,
        },
      });
    });

    if (cy) {
      cy.destroy();
    }

    cy = cytoscape({
      container,
      elements,
      style: [
        {
          selector: "node",
          style: {
            "background-color": "data(color)",
            "border-color": "data(borderColor)",
            "border-width": 2,
            label: "data(label)",
            color: "#e2e8f0",
            "font-size": 10,
            "text-wrap": "wrap",
            "text-valign": "bottom",
            "text-margin-y": 6,
            width: 34,
            height: 34,
          },
        },
        {
          selector: "node[?isGroup]",
          style: {
            "background-color": "rgba(14, 165, 233, 0.06)",
            "border-color": "rgba(56, 189, 248, 0.3)",
            "border-style": "dashed",
            "text-valign": "top",
            "font-size": 11,
            color: "#38bdf8",
            padding: 18,
          },
        },
        {
          selector: "edge",
          style: {
            width: 2,
            "line-color": "data(lineColor)",
            "line-style": "data(lineStyle)",
            "curve-style": "bezier",
            "target-arrow-shape": "none",
            opacity: 0.78,
          },
        },
        {
          selector: ".dimmed",
          style: { opacity: 0.18 },
        },
        {
          selector: ".highlighted",
          style: { opacity: 1, "border-width": 3, "border-color": "#22d3ee" },
        },
      ],
      layout: {
        name: layoutName,
        animate: true,
        animationDuration: 450,
        padding: 36,
      },
    });

    cy.on("tap", "node", (evt) => {
      const node = evt.target;
      if (node.data("isGroup")) return;
      cy.elements().removeClass("highlighted dimmed");
      const hood = node.closedNeighborhood();
      cy.elements().not(hood).addClass("dimmed");
      hood.addClass("highlighted");
      if (onSelectDevice && node.data("deviceId")) {
        onSelectDevice(node.data("deviceId"));
      }
    });

    cy.on("tap", (evt) => {
      if (evt.target === cy) {
        cy.elements().removeClass("highlighted dimmed");
      }
    });
  }

  function exportPNG() {
    if (!cy) return null;
    return cy.png({ bg: "#070b14", full: true, scale: 2 });
  }

  function fit() {
    if (cy) cy.fit(undefined, 36);
  }

  return { render, exportPNG, fit };
})();
