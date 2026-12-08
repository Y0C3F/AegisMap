/**
 * AegisMap 3D Live Animated Traffic Topology Engine (Three.js WebGL)
 * - Category-specific 3D node meshes (Firewall, Router, Switch, Server, Workstation, Unknown)
 * - Animated radar sweep ring on the cyber grid floor
 * - Multi-stream bidirectional glowing traffic packets modulated by live traffic intensity
 * - Rich floating labels: Device Name, IP, Vendor/Type, Ports & Risk badge
 * - Pulsing risk aura spheres for devices with security findings or Unknown status
 */
const NetMapperTopo3D = (() => {
  const CATEGORY_HEX = {
    Firewall: 0xf43f5e,
    Router: 0x38bdf8,
    Switch: 0x0ea5e9,
    "Access Point": 0x22d3ee,
    Server: 0x6366f1,
    "Virtual Machine": 0x8b5cf6,
    Workstation: 0x10b981,
    Printer: 0x94a3b8,
    "Network Appliance": 0x14b8a6,
    "Unknown Device": 0xf59e0b,
  };

  function createInstance(containerId, options = {}) {
    const container = document.getElementById(containerId);
    if (!container || typeof THREE === "undefined") return null;

    const isPreview = Boolean(options.preview);
    let autoOrbit = options.autoOrbit !== undefined ? options.autoOrbit : true;
    let onSelectDevice = options.onSelectDevice || null;
    let trafficMultiplier = 1.0;

    const width = container.clientWidth || 800;
    const height = container.clientHeight || (isPreview ? 260 : 560);

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x060a12);
    scene.fog = new THREE.FogExp2(0x060a12, 0.0012);

    const camera = new THREE.PerspectiveCamera(50, width / height, 1, 3000);
    let camRadius = isPreview ? 420 : 490;
    let camTheta = 0.65;
    let camPhi = 1.05;
    const targetVec = new THREE.Vector3(0, 0, 0);
    let desiredTarget = new THREE.Vector3(0, 0, 0);

    const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: false });
    renderer.setSize(width, height);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    container.innerHTML = "";
    container.appendChild(renderer.domElement);

    // Cyber grid floor + animated radar sweep ring
    const grid = new THREE.GridHelper(960, 28, 0x0ea5e9, 0x1e293b);
    grid.position.y = -150;
    grid.material.opacity = 0.25;
    grid.material.transparent = true;
    scene.add(grid);

    const sweepGeo = new THREE.RingGeometry(40, 44, 64);
    const sweepMat = new THREE.MeshBasicMaterial({
      color: 0x22d3ee,
      side: THREE.DoubleSide,
      transparent: true,
      opacity: 0.35,
    });
    const radarSweep = new THREE.Mesh(sweepGeo, sweepMat);
    radarSweep.position.y = -149;
    radarSweep.rotation.x = -Math.PI / 2;
    scene.add(radarSweep);

    // Lighting
    scene.add(new THREE.AmbientLight(0x94a3b8, 0.8));
    const dirLight = new THREE.DirectionalLight(0x38bdf8, 1.2);
    dirLight.position.set(220, 340, 240);
    scene.add(dirLight);
    const rimLight = new THREE.PointLight(0x6366f1, 1.0, 1100);
    rimLight.position.set(-240, 130, -220);
    scene.add(rimLight);

    const graphGroup = new THREE.Group();
    scene.add(graphGroup);

    const nodeMeshes = [];
    const pulseRings = [];
    const riskAuras = [];
    const flowParticles = [];

    function makeRichLabelSprite(node) {
      const canvas = document.createElement("canvas");
      canvas.width = 320;
      canvas.height = 84;
      const ctx = canvas.getContext("2d");

      const title = String(node.label || node.ip_address || "Host").slice(0, 24);
      const ipLine = String(node.ip_address || "");
      const metaLine = `${node.node_type || "Device"}${node.vendor ? " • " + String(node.vendor).slice(0, 14) : ""}`;
      const portsBadge = node.open_ports_count ? ` [${node.open_ports_count}p]` : "";

      ctx.font = "bold 19px Inter, sans-serif";
      ctx.textAlign = "center";
      ctx.fillStyle = "#f1f5f9";
      ctx.fillText(title, 160, 24);

      ctx.font = "15px monospace";
      ctx.fillStyle = "#38bdf8";
      ctx.fillText(`${ipLine}${portsBadge}`, 160, 46);

      ctx.font = "13px Inter, sans-serif";
      ctx.fillStyle = node.findings_count > 0 ? "#fb7185" : "#94a3b8";
      ctx.fillText(metaLine, 160, 66);

      const tex = new THREE.CanvasTexture(canvas);
      const mat = new THREE.SpriteMaterial({ map: tex, transparent: true, depthWrite: false });
      const sprite = new THREE.Sprite(mat);
      sprite.scale.set(82, 22, 1);
      return sprite;
    }

    function buildGeometry(nodeType) {
      switch (nodeType) {
        case "Firewall":
          return new THREE.OctahedronGeometry(15, 0);
        case "Router":
          return new THREE.CylinderGeometry(13, 13, 10, 18);
        case "Switch":
          return new THREE.BoxGeometry(24, 8, 16);
        case "Server":
        case "Virtual Machine":
          return new THREE.BoxGeometry(16, 24, 16);
        case "Access Point":
          return new THREE.ConeGeometry(12, 19, 14);
        default:
          return new THREE.SphereGeometry(11, 18, 18);
      }
    }

    function setData(data, mode = "logical") {
      while (graphGroup.children.length) {
        graphGroup.remove(graphGroup.children[0]);
      }
      nodeMeshes.length = 0;
      pulseRings.length = 0;
      riskAuras.length = 0;
      flowParticles.length = 0;

      const nodes = data?.nodes || [];
      const edges = data?.edges || [];
      const posMap = new Map();

      nodes.forEach((n, idx) => {
        const angle = (idx / Math.max(1, nodes.length)) * Math.PI * 2;
        const x = n.x !== null && n.x !== undefined ? n.x : Math.cos(angle) * 140;
        const y = n.y !== null && n.y !== undefined ? n.y : 0;
        const z = n.z !== null && n.z !== undefined ? n.z : Math.sin(angle) * 140;
        const pos = new THREE.Vector3(x, y, z);
        posMap.set(n.id, pos);

        let colorHex = CATEGORY_HEX[n.node_type] || 0x38bdf8;
        if (mode === "security") {
          colorHex = n.findings_count > 0 ? 0xf43f5e : n.is_unknown ? 0xf59e0b : 0x10b981;
        }

        const mat = new THREE.MeshStandardMaterial({
          color: colorHex,
          emissive: colorHex,
          emissiveIntensity: 0.34,
          roughness: 0.3,
          metalness: 0.45,
        });
        const mesh = new THREE.Mesh(buildGeometry(n.node_type), mat);
        mesh.position.copy(pos);
        mesh.userData = { deviceId: n.device_id, node: n };
        graphGroup.add(mesh);
        nodeMeshes.push(mesh);

        // Pulsing live halo ring
        const ringGeo = new THREE.RingGeometry(16, 19, 32);
        const ringColor = n.findings_count > 0 ? 0xf43f5e : n.is_unknown ? 0xf59e0b : colorHex;
        const ringMat = new THREE.MeshBasicMaterial({
          color: ringColor,
          side: THREE.DoubleSide,
          transparent: true,
          opacity: 0.6,
        });
        const ring = new THREE.Mesh(ringGeo, ringMat);
        ring.position.copy(pos);
        ring.rotation.x = -Math.PI / 2;
        ring.userData = { phase: idx * 0.7, baseOpacity: n.is_unknown || n.findings_count > 0 ? 0.9 : 0.5 };
        graphGroup.add(ring);
        pulseRings.push(ring);

        // Translucent risk aura sphere for findings or unknown assets
        if (n.findings_count > 0 || n.is_unknown) {
          const auraGeo = new THREE.SphereGeometry(20, 16, 16);
          const auraMat = new THREE.MeshBasicMaterial({
            color: n.findings_count > 0 ? 0xf43f5e : 0xf59e0b,
            transparent: true,
            opacity: 0.14,
            wireframe: true,
          });
          const aura = new THREE.Mesh(auraGeo, auraMat);
          aura.position.copy(pos);
          aura.userData = { phase: idx * 0.5 };
          graphGroup.add(aura);
          riskAuras.push(aura);
        }

        if (!isPreview) {
          const sprite = makeRichLabelSprite(n);
          sprite.position.set(pos.x, pos.y + 28, pos.z);
          graphGroup.add(sprite);
        }
      });

      // Links + Multi-stream bidirectional traffic particles
      edges.forEach((e, idx) => {
        const p1 = posMap.get(e.source);
        const p2 = posMap.get(e.target);
        if (!p1 || !p2) return;

        const isObserved = e.relation_category === "observed";
        const lineColor = isObserved ? 0x38bdf8 : e.relation_category === "unknown" ? 0xf59e0b : 0x64748b;
        const lineGeo = new THREE.BufferGeometry().setFromPoints([p1, p2]);
        const lineMat = new THREE.LineBasicMaterial({
          color: lineColor,
          transparent: true,
          opacity: isObserved ? 0.85 : 0.48,
        });
        graphGroup.add(new THREE.Line(lineGeo, lineMat));

        // 2 staggered forward + 1 return glowing traffic packet per link
        const streams = [
          { start: p1, end: p2, offset: (idx * 0.17) % 1, speed: isObserved ? 0.0085 : 0.005, color: 0x22d3ee, size: 2.6 },
          { start: p1, end: p2, offset: ((idx * 0.17) + 0.5) % 1, speed: isObserved ? 0.0085 : 0.005, color: 0x38bdf8, size: 2.1 },
          { start: p2, end: p1, offset: ((idx * 0.23) + 0.25) % 1, speed: isObserved ? 0.0068 : 0.0038, color: 0x10b981, size: 2.0 },
        ];
        streams.forEach((st) => {
          const pGeo = new THREE.SphereGeometry(st.size, 8, 8);
          const pMat = new THREE.MeshBasicMaterial({ color: st.color });
          const pkt = new THREE.Mesh(pGeo, pMat);
          pkt.userData = { start: st.start, end: st.end, t: st.offset, speed: st.speed };
          graphGroup.add(pkt);
          flowParticles.push(pkt);
        });
      });
    }

    let isDragging = false;
    let moved = false;
    let prevX = 0;
    let prevY = 0;
    const raycaster = new THREE.Raycaster();
    const pointer = new THREE.Vector2();

    const dom = renderer.domElement;
    dom.addEventListener("pointerdown", (e) => {
      isDragging = true;
      moved = false;
      prevX = e.clientX;
      prevY = e.clientY;
    });
    window.addEventListener("pointermove", (e) => {
      if (!isDragging) return;
      const dx = e.clientX - prevX;
      const dy = e.clientY - prevY;
      if (Math.abs(dx) > 2 || Math.abs(dy) > 2) moved = true;
      camTheta -= dx * 0.006;
      camPhi = Math.max(0.2, Math.min(Math.PI - 0.2, camPhi - dy * 0.006));
      prevX = e.clientX;
      prevY = e.clientY;
    });
    window.addEventListener("pointerup", (e) => {
      if (isDragging && !moved && !isPreview) {
        const rect = dom.getBoundingClientRect();
        pointer.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
        pointer.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;
        raycaster.setFromCamera(pointer, camera);
        const hits = raycaster.intersectObjects(nodeMeshes, false);
        if (hits.length > 0) {
          const hit = hits[0].object;
          desiredTarget.copy(hit.position);
          if (onSelectDevice && hit.userData.deviceId) {
            onSelectDevice(hit.userData.deviceId);
          }
        }
      }
      isDragging = false;
    });
    dom.addEventListener(
      "wheel",
      (e) => {
        if (isPreview) return;
        e.preventDefault();
        camRadius = Math.max(120, Math.min(1100, camRadius + e.deltaY * 0.35));
      },
      { passive: false }
    );

    let animId = null;
    let tick = 0;
    function animate() {
      animId = requestAnimationFrame(animate);
      tick += 0.03;

      if (autoOrbit && !isDragging) {
        camTheta += isPreview ? 0.004 : 0.0022;
      }

      // Radar floor pulse
      const sweepScale = 1 + ((tick * 0.8) % 8.5);
      radarSweep.scale.set(sweepScale, sweepScale, 1);
      radarSweep.material.opacity = Math.max(0.02, 0.36 * (1 - (sweepScale - 1) / 8.5));

      targetVec.lerp(desiredTarget, 0.08);
      camera.position.x = targetVec.x + camRadius * Math.sin(camPhi) * Math.cos(camTheta);
      camera.position.y = targetVec.y + camRadius * Math.cos(camPhi);
      camera.position.z = targetVec.z + camRadius * Math.sin(camPhi) * Math.sin(camTheta);
      camera.lookAt(targetVec);

      pulseRings.forEach((ring) => {
        const s = 1 + 0.24 * Math.sin(tick + ring.userData.phase);
        ring.scale.set(s, s, 1);
        ring.material.opacity =
          ring.userData.baseOpacity * (0.65 + 0.35 * Math.cos(tick + ring.userData.phase));
      });

      riskAuras.forEach((aura) => {
        aura.rotation.y += 0.012;
        const s = 1 + 0.1 * Math.sin(tick * 1.4 + aura.userData.phase);
        aura.scale.set(s, s, s);
      });

      flowParticles.forEach((pkt) => {
        pkt.userData.t = (pkt.userData.t + pkt.userData.speed * trafficMultiplier) % 1;
        pkt.position.lerpVectors(pkt.userData.start, pkt.userData.end, pkt.userData.t);
      });

      renderer.render(scene, camera);
    }
    animate();

    function resize() {
      if (!container.clientWidth) return;
      const w = container.clientWidth;
      const h = container.clientHeight || (isPreview ? 260 : 560);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    }
    window.addEventListener("resize", resize);

    return {
      setData,
      setTrafficIntensity: (mult) => {
        trafficMultiplier = Math.max(0.4, Math.min(3.5, Number(mult) || 1.0));
      },
      setAutoOrbit: (val) => {
        autoOrbit = Boolean(val);
      },
      resetCamera: () => {
        desiredTarget.set(0, 0, 0);
        camRadius = isPreview ? 420 : 490;
      },
      resize,
      destroy: () => {
        if (animId) cancelAnimationFrame(animId);
        renderer.dispose();
      },
    };
  }

  return { createInstance };
})();
