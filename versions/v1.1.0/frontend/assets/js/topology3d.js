/**
 * NetMapper 3D Live Animated Topology Engine (Three.js WebGL)
 * - Category-specific 3D node meshes (Firewall, Router, Switch, Server, Workstation, Unknown)
 * - Pulsing status/risk halo rings
 * - Animated glowing data-flow particles along observed & inferred edges
 * - Smooth drag-orbit, wheel-zoom, fly-to focus, and Overview 3D preview mode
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

    const width = container.clientWidth || 800;
    const height = container.clientHeight || (isPreview ? 260 : 540);

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x070b14);
    scene.fog = new THREE.FogExp2(0x070b14, 0.0014);

    const camera = new THREE.PerspectiveCamera(50, width / height, 1, 3000);
    let camRadius = isPreview ? 420 : 480;
    let camTheta = 0.65;
    let camPhi = 1.08;
    const targetVec = new THREE.Vector3(0, 0, 0);
    let desiredTarget = new THREE.Vector3(0, 0, 0);

    const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: false });
    renderer.setSize(width, height);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    container.innerHTML = "";
    container.appendChild(renderer.domElement);

    // Subtle cyber grid floor
    const grid = new THREE.GridHelper(900, 24, 0x0ea5e9, 0x1e293b);
    grid.position.y = -150;
    grid.material.opacity = 0.28;
    grid.material.transparent = true;
    scene.add(grid);

    // Lighting
    scene.add(new THREE.AmbientLight(0x94a3b8, 0.75));
    const dirLight = new THREE.DirectionalLight(0x38bdf8, 1.1);
    dirLight.position.set(220, 340, 240);
    scene.add(dirLight);
    const rimLight = new THREE.PointLight(0x6366f1, 0.9, 1000);
    rimLight.position.set(-220, 120, -200);
    scene.add(rimLight);

    const graphGroup = new THREE.Group();
    scene.add(graphGroup);

    const nodeMeshes = [];
    const pulseRings = [];
    const flowParticles = [];
    const labelSprites = [];

    function makeTextSprite(text, subtext) {
      const canvas = document.createElement("canvas");
      canvas.width = 256;
      canvas.height = 64;
      const ctx = canvas.getContext("2d");
      ctx.font = "bold 20px Inter, sans-serif";
      ctx.textAlign = "center";
      ctx.fillStyle = "#e2e8f0";
      ctx.fillText(text.slice(0, 22), 128, 26);
      if (subtext) {
        ctx.font = "15px monospace";
        ctx.fillStyle = "#38bdf8";
        ctx.fillText(subtext, 128, 48);
      }
      const tex = new THREE.CanvasTexture(canvas);
      const mat = new THREE.SpriteMaterial({ map: tex, transparent: true, depthWrite: false });
      const sprite = new THREE.Sprite(mat);
      sprite.scale.set(68, 17, 1);
      return sprite;
    }

    function buildGeometry(nodeType) {
      switch (nodeType) {
        case "Firewall":
          return new THREE.OctahedronGeometry(14, 0);
        case "Router":
          return new THREE.CylinderGeometry(12, 12, 10, 16);
        case "Switch":
          return new THREE.BoxGeometry(22, 8, 16);
        case "Server":
        case "Virtual Machine":
          return new THREE.BoxGeometry(15, 22, 15);
        case "Access Point":
          return new THREE.ConeGeometry(11, 18, 12);
        default:
          return new THREE.SphereGeometry(10, 16, 16);
      }
    }

    function setData(data, mode = "logical") {
      while (graphGroup.children.length) {
        graphGroup.remove(graphGroup.children[0]);
      }
      nodeMeshes.length = 0;
      pulseRings.length = 0;
      flowParticles.length = 0;
      labelSprites.length = 0;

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
          emissiveIntensity: 0.28,
          roughness: 0.35,
          metalness: 0.4,
        });
        const mesh = new THREE.Mesh(buildGeometry(n.node_type), mat);
        mesh.position.copy(pos);
        mesh.userData = { deviceId: n.device_id, node: n };
        graphGroup.add(mesh);
        nodeMeshes.push(mesh);

        // Pulsing live halo ring
        const ringGeo = new THREE.RingGeometry(15, 17.5, 32);
        const ringColor = n.is_unknown ? 0xf59e0b : colorHex;
        const ringMat = new THREE.MeshBasicMaterial({
          color: ringColor,
          side: THREE.DoubleSide,
          transparent: true,
          opacity: 0.55,
        });
        const ring = new THREE.Mesh(ringGeo, ringMat);
        ring.position.copy(pos);
        ring.rotation.x = -Math.PI / 2;
        ring.userData = { phase: idx * 0.7, baseOpacity: n.is_unknown ? 0.85 : 0.45 };
        graphGroup.add(ring);
        pulseRings.push(ring);

        if (!isPreview) {
          const sprite = makeTextSprite(n.label || n.ip_address || "Host", n.ip_address || "");
          sprite.position.set(pos.x, pos.y + 24, pos.z);
          graphGroup.add(sprite);
          labelSprites.push(sprite);
        }
      });

      // Links + animated telemetry particles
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
          opacity: isObserved ? 0.82 : 0.42,
        });
        graphGroup.add(new THREE.Line(lineGeo, lineMat));

        // Animated data packet sphere along the link
        const pGeo = new THREE.SphereGeometry(isObserved ? 2.6 : 1.9, 8, 8);
        const pMat = new THREE.MeshBasicMaterial({
          color: isObserved ? 0x22d3ee : 0x94a3b8,
        });
        const packet = new THREE.Mesh(pGeo, pMat);
        packet.userData = {
          start: p1,
          end: p2,
          t: (idx * 0.19) % 1,
          speed: isObserved ? 0.0075 : 0.004,
        };
        graphGroup.add(packet);
        flowParticles.push(packet);
      });
    }

    // Orbit / Zoom / Click Raycaster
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

      targetVec.lerp(desiredTarget, 0.08);
      camera.position.x = targetVec.x + camRadius * Math.sin(camPhi) * Math.cos(camTheta);
      camera.position.y = targetVec.y + camRadius * Math.cos(camPhi);
      camera.position.z = targetVec.z + camRadius * Math.sin(camPhi) * Math.sin(camTheta);
      camera.lookAt(targetVec);

      // Pulse halos
      pulseRings.forEach((ring) => {
        const s = 1 + 0.22 * Math.sin(tick + ring.userData.phase);
        ring.scale.set(s, s, 1);
        ring.material.opacity =
          ring.userData.baseOpacity * (0.65 + 0.35 * Math.cos(tick + ring.userData.phase));
      });

      // Move telemetry flow packets
      flowParticles.forEach((pkt) => {
        pkt.userData.t = (pkt.userData.t + pkt.userData.speed) % 1;
        pkt.position.lerpVectors(pkt.userData.start, pkt.userData.end, pkt.userData.t);
      });

      renderer.render(scene, camera);
    }
    animate();

    function resize() {
      if (!container.clientWidth) return;
      const w = container.clientWidth;
      const h = container.clientHeight || (isPreview ? 260 : 540);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    }
    window.addEventListener("resize", resize);

    return {
      setData,
      setAutoOrbit: (val) => {
        autoOrbit = Boolean(val);
      },
      resetCamera: () => {
        desiredTarget.set(0, 0, 0);
        camRadius = isPreview ? 420 : 480;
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
