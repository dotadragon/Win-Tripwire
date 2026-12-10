import * as THREE from "three";

const THEMES = {
  normal: {
    primary: 0xfafafa,
    secondary: 0xa1a1aa,
    alert: 0xf43f5e,
    bg: 0x0c0c0e,
    grid: 0xa1a1aa,
    chassis: 0x151518,
    chroma: 0.0,
    isNormal: true,
  },
  emerald_matrix: {
    primary: 0xfafafa,
    secondary: 0xa1a1aa,
    alert: 0xf43f5e,
    bg: 0x0c0c0e,
    grid: 0xa1a1aa,
    chassis: 0x151518,
    chroma: 0.0,
    isNormal: true,
  },
  edgerunners: {
    primary: 0xfcee0a,
    secondary: 0x00f0ff,
    alert: 0xff003c,
    bg: 0x07070c,
    chroma: 1.0,
  },
  chromatic_prism: {
    primary: 0x38bdf8,
    secondary: 0x818cf8,
    alert: 0xf43f5e,
    bg: 0x060812,
    chroma: 0.55,
  },
  crimson_ice: {
    primary: 0xf43f5e,
    secondary: 0x00f0ff,
    alert: 0xfcee0a,
    bg: 0x0c060a,
    chroma: 0.85,
  },
};

const BRIGHTNESS = {
  low: 0.62,
  balanced: 1.0,
  vivid: 1.45,
};

const BG_VERTEX = `
varying vec2 vUv;
void main() {
  vUv = uv;
  gl_Position = vec4(position.xy, 0.0, 1.0);
}
`;

const BG_FRAGMENT = `
precision mediump float;
varying vec2 vUv;
uniform float uTime;
uniform vec3 uPrimary;
uniform vec3 uSecondary;
uniform vec3 uAlert;
uniform vec3 uBg;
uniform float uGlow;
uniform float uComplexity;
uniform float uChroma;

float fieldMask(vec2 uv) {
  vec2 d = (uv - vec2(0.45, 0.48)) * vec2(1.42, 1.0);
  float r = length(d);
  float pulse = 0.5 + 0.5 * sin(r * 13.0 - uTime * 0.7);
  if (uComplexity > 2.5) {
    pulse = 0.7 * pulse + 0.3 * (0.5 + 0.5 * cos(atan(d.y, d.x) * 3.0 + uTime * 0.28));
  }
  return exp(-r * 2.3) * 0.18 * uGlow * pulse;
}

void main() {
  if (uChroma < 0.05) {
    gl_FragColor = vec4(uBg, 1.0);
    return;
  }
  vec2 delta = (vUv - vec2(0.45, 0.48)) * (0.004 * uChroma);
  float mR = fieldMask(vUv + delta);
  float mG = fieldMask(vUv);
  float mB = fieldMask(vUv - delta);

  vec3 col = uBg;
  col += vec3(uPrimary.r * mR, uPrimary.g * mG, uPrimary.b * mB) * 0.55;
  col += uSecondary * mG * 0.45;
  col += vec3(uAlert.r * max(0.0, mR - mB) * 1.9, 0.0, uSecondary.b * max(0.0, mB - mR) * 1.6);
  gl_FragColor = vec4(col, 1.0);
}
`;

const GRID_VERTEX = `
varying vec2 vXZ;
void main() {
  vXZ = position.xz;
  gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
}
`;

const GRID_FRAGMENT = `
precision mediump float;
varying vec2 vXZ;
uniform vec3 uColor;
uniform float uOpacity;
void main() {
  float dist = length(vXZ);
  float fade = smoothstep(6.2, 1.1, dist);
  gl_FragColor = vec4(uColor, uOpacity * fade);
}
`;

const SCREEN_VERTEX = `
varying vec2 vUv;
void main() {
  vUv = uv;
  gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
}
`;

const SCREEN_FRAGMENT = `
precision mediump float;
varying vec2 vUv;
uniform float uTime;
uniform vec3 uPrimary;
uniform vec3 uSecondary;
uniform vec3 uAlert;
uniform float uGlow;
uniform float uChroma;

float screenSample(vec2 uv) {
  float border = step(0.04, uv.x) * step(uv.x, 0.96) * step(0.06, uv.y) * step(uv.y, 0.94);
  float bars = step(0.42, fract(uv.x * 12.0)) * step(0.55, sin(uv.x * 22.0 + uTime * 2.2) * 0.5 + 0.5);
  float waveY = 0.52 + 0.14 * sin(uv.x * 14.0 - uTime * 2.8) * cos(uv.x * 5.0 + uTime);
  float wave = smoothstep(0.048, 0.0, abs(uv.y - waveY));
  float scan = 0.78 + 0.22 * sin(uv.y * 84.0 - uTime * 5.0);
  float topBar = step(0.81, uv.y) * step(uv.y, 0.88) * step(0.09, uv.x) * step(uv.x, 0.55);
  float hudBars = step(0.14, uv.y) * step(uv.y, 0.26) * bars;
  return border * scan * (0.14 + wave * 0.92 + hudBars * 0.45 + topBar * 0.65);
}

void main() {
  vec2 off = vec2(0.007 * uChroma, 0.002 * uChroma);
  float sR = screenSample(vUv + off);
  float sG = screenSample(vUv);
  float sB = screenSample(vUv - off);
  vec3 tint = vec3(0.03, 0.05, 0.06);
  tint += uSecondary * sG * 0.76;
  tint += vec3(uPrimary.r * sR, uPrimary.g * sG, uPrimary.b * sB) * 0.42;
  tint += vec3(uAlert.r * max(0.0, sR - sB) * 1.5, 0.0, uSecondary.b * max(0.0, sB - sR) * 1.3);
  gl_FragColor = vec4(tint * (0.76 + 0.34 * uGlow), 0.96);
}
`;

function pushNormalizedPart(parts, geo, pos, rot) {
  const g = geo.index ? geo.toNonIndexed() : geo.clone();
  if (rot) {
    if (rot[0]) g.rotateX(rot[0]);
    if (rot[1]) g.rotateY(rot[1]);
    if (rot[2]) g.rotateZ(rot[2]);
  }
  g.translate(pos[0], pos[1], pos[2]);
  if (g.attributes.uv) g.deleteAttribute("uv");
  parts.push(g);
  geo.dispose();
}

function mergeNormalizedParts(parts) {
  let totalFloats = 0;
  for (const p of parts) {
    totalFloats += p.attributes.position.array.length;
  }
  const mergedPos = new Float32Array(totalFloats);
  const mergedNorm = new Float32Array(totalFloats);
  let offset = 0;
  for (const p of parts) {
    const pa = p.attributes.position.array;
    const na = p.attributes.normal.array;
    mergedPos.set(pa, offset);
    mergedNorm.set(na, offset);
    offset += pa.length;
  }
  const out = new THREE.BufferGeometry();
  out.setAttribute("position", new THREE.BufferAttribute(mergedPos, 3));
  out.setAttribute("normal", new THREE.BufferAttribute(mergedNorm, 3));
  return out;
}

export function initTripwireScene(canvas, pillsLayer, onSelectPill) {
  const renderer = new THREE.WebGLRenderer({
    canvas,
    antialias: true,
    alpha: false,
    powerPreference: "high-performance",
  });
  const baseDpr = Math.min(window.devicePixelRatio || 1, 1.25);
  let activeDpr = baseDpr;
  renderer.setPixelRatio(activeDpr);
  renderer.setSize(window.innerWidth, window.innerHeight, false);
  renderer.setClearColor(THEMES.normal.bg, 1);

  window.__TRIPWIRE_RENDERER__ = renderer;

  const scene = new THREE.Scene();
  scene.fog = new THREE.FogExp2(THEMES.normal.bg, 0.052);

  const camera = new THREE.PerspectiveCamera(
    40,
    window.innerWidth / Math.max(1, window.innerHeight),
    0.1,
    100
  );
  // Elevated ~40-degree isometric top-down perspective looking onto workstation, shield rings, and floor grid
  const camBasePos = new THREE.Vector3(0.55, 4.95, 5.90);
  const camTarget = new THREE.Vector3(-0.35, -0.06, 0);
  camera.position.copy(camBasePos);
  camera.lookAt(camTarget);

  const bgGeo = new THREE.PlaneGeometry(2, 2);
  const bgUniforms = {
    uTime: { value: 0 },
    uPrimary: { value: new THREE.Color(THEMES.normal.primary) },
    uSecondary: { value: new THREE.Color(THEMES.normal.secondary) },
    uAlert: { value: new THREE.Color(THEMES.normal.alert) },
    uBg: { value: new THREE.Color(THEMES.normal.bg) },
    uGlow: { value: BRIGHTNESS.balanced },
    uComplexity: { value: 4.0 },
    uChroma: { value: 0.0 },
  };
  const bgMat = new THREE.ShaderMaterial({
    vertexShader: BG_VERTEX,
    fragmentShader: BG_FRAGMENT,
    uniforms: bgUniforms,
    depthWrite: false,
    depthTest: false,
  });
  const bgMesh = new THREE.Mesh(bgGeo, bgMat);
  bgMesh.frustumCulled = false;
  bgMesh.renderOrder = -10;
  scene.add(bgMesh);

  const gridPositions = [];
  const floorExtent = 6.0;
  const floorStep = 1.0;
  for (let x = -floorExtent; x <= floorExtent; x += floorStep) {
    gridPositions.push(x, 0, -floorExtent, x, 0, floorExtent);
  }
  for (let z = -floorExtent; z <= floorExtent; z += floorStep) {
    gridPositions.push(-floorExtent, 0, z, floorExtent, 0, z);
  }
  const ringRadii = [1.55, 2.55, 3.45];
  for (const r of ringRadii) {
    const segs = 32;
    for (let i = 0; i < segs; i += 1) {
      const a0 = (i / segs) * Math.PI * 2;
      const a1 = ((i + 1) / segs) * Math.PI * 2;
      gridPositions.push(Math.cos(a0) * r, 0.02, Math.sin(a0) * r);
      gridPositions.push(Math.cos(a1) * r, 0.02, Math.sin(a1) * r);
    }
  }
  const gridGeo = new THREE.BufferGeometry();
  gridGeo.setAttribute("position", new THREE.Float32BufferAttribute(gridPositions, 3));
  const gridUniforms = {
    uColor: { value: new THREE.Color(THEMES.normal.grid) },
    uOpacity: { value: 0.10 },
  };
  let gridBaseOpacity = 0.10;
  const gridMat = new THREE.ShaderMaterial({
    vertexShader: GRID_VERTEX,
    fragmentShader: GRID_FRAGMENT,
    uniforms: gridUniforms,
    transparent: true,
    depthWrite: false,
  });
  const gridLines = new THREE.LineSegments(gridGeo, gridMat);
  gridLines.position.set(-0.35, -0.78, 0);
  scene.add(gridLines);

  const workstationGroup = new THREE.Group();
  workstationGroup.position.set(-0.35, -0.18, 0);
  workstationGroup.scale.setScalar(0.38);
  scene.add(workstationGroup);

  const chassisParts = [];
  pushNormalizedPart(chassisParts, new THREE.BoxGeometry(1.78, 0.96, 0.08), [0, 0.42, -0.16], [-0.05, 0, 0]);
  pushNormalizedPart(chassisParts, new THREE.BoxGeometry(0.18, 0.88, 0.11), [-0.94, 0.42, -0.1], [-0.05, 0.28, 0]);
  pushNormalizedPart(chassisParts, new THREE.BoxGeometry(0.18, 0.88, 0.11), [0.94, 0.42, -0.1], [-0.05, -0.28, 0]);
  pushNormalizedPart(chassisParts, new THREE.BoxGeometry(0.22, 0.48, 0.12), [0, 0.04, -0.22], [0.1, 0, 0]);
  pushNormalizedPart(chassisParts, new THREE.BoxGeometry(1.05, 0.06, 0.56), [0, -0.34, -0.05], [0, 0, 0]);
  pushNormalizedPart(chassisParts, new THREE.BoxGeometry(2.15, 0.08, 1.05), [0, -0.44, 0.16], [0, 0, 0]);
  pushNormalizedPart(chassisParts, new THREE.BoxGeometry(1.22, 0.05, 0.38), [-0.14, -0.37, 0.38], [0.09, 0, 0]);
  pushNormalizedPart(chassisParts, new THREE.BoxGeometry(0.42, 0.82, 0.66), [1.34, -0.02, -0.06], [0, -0.18, 0]);

  const chassisGeo = mergeNormalizedParts(chassisParts);
  for (const part of chassisParts) part.dispose();
  const chassisMat = new THREE.MeshBasicMaterial({
    color: THEMES.normal.chassis,
    polygonOffset: true,
    polygonOffsetFactor: 1,
    polygonOffsetUnits: 1,
  });
  workstationGroup.add(new THREE.Mesh(chassisGeo, chassisMat));

  const edgesGeo = new THREE.EdgesGeometry(chassisGeo, 24);
  const edgesMat = new THREE.LineBasicMaterial({
    color: 0xd4d4d8,
    transparent: true,
    opacity: 0.78,
  });
  workstationGroup.add(new THREE.LineSegments(edgesGeo, edgesMat));

  const screenGeo = new THREE.PlaneGeometry(1.66, 0.84);
  const screenMat = new THREE.ShaderMaterial({
    vertexShader: SCREEN_VERTEX,
    fragmentShader: SCREEN_FRAGMENT,
    uniforms: {
      uTime: bgUniforms.uTime,
      uPrimary: bgUniforms.uPrimary,
      uSecondary: bgUniforms.uSecondary,
      uAlert: bgUniforms.uAlert,
      uGlow: bgUniforms.uGlow,
      uChroma: bgUniforms.uChroma,
    },
    transparent: true,
  });
  const screenMesh = new THREE.Mesh(screenGeo, screenMat);
  screenMesh.position.set(0, 0.42, -0.114);
  screenMesh.rotation.x = -0.05;
  workstationGroup.add(screenMesh);

  const shieldGroup = new THREE.Group();
  shieldGroup.position.set(-0.35, -0.14, 0);
  scene.add(shieldGroup);

  const shieldOuterGeo = new THREE.TorusGeometry(1.12, 0.014, 12, 72);
  const shieldOuterMat = new THREE.MeshBasicMaterial({
    color: THEMES.normal.primary,
    transparent: true,
    opacity: 0.52,
  });
  const shieldOuterRing = new THREE.Mesh(shieldOuterGeo, shieldOuterMat);
  shieldOuterRing.rotation.x = Math.PI * 0.48;
  shieldGroup.add(shieldOuterRing);

  const shieldInnerGeo = new THREE.TorusGeometry(0.84, 0.012, 12, 72);
  const shieldInnerMat = new THREE.MeshBasicMaterial({
    color: THEMES.normal.secondary,
    transparent: true,
    opacity: 0.56,
  });
  const shieldInnerRing = new THREE.Mesh(shieldInnerGeo, shieldInnerMat);
  shieldInnerRing.rotation.x = Math.PI * 0.48;
  shieldInnerRing.rotation.y = 0.08;
  shieldGroup.add(shieldInnerRing);

  // Pre-allocated geometries & materials for real-synced Safe Test Attack -> Intercept -> Neutralize sequence
  const ATTACK_ARC_SEGS = 24;
  const attackArcArr = new Float32Array(ATTACK_ARC_SEGS * 6);
  const attackArcGeo = new THREE.BufferGeometry();
  const attackArcAttr = new THREE.BufferAttribute(attackArcArr, 3);
  attackArcGeo.setAttribute("position", attackArcAttr);
  attackArcGeo.setDrawRange(0, ATTACK_ARC_SEGS * 2);
  let isNormalMode = true;
  const attackArcMat = new THREE.LineBasicMaterial({
    color: 0xf43f5e,
    transparent: true,
    opacity: 0.0,
  });
  const attackArcLines = new THREE.LineSegments(attackArcGeo, attackArcMat);
  attackArcLines.visible = false;
  scene.add(attackArcLines);

  const attackSpikeGeo = new THREE.OctahedronGeometry(0.115, 0);
  const attackSpikeMat = new THREE.MeshBasicMaterial({
    color: 0xf43f5e,
    transparent: true,
    opacity: 0.0,
  });
  const attackSpikeMesh = new THREE.Mesh(attackSpikeGeo, attackSpikeMat);
  attackSpikeMesh.visible = false;
  scene.add(attackSpikeMesh);

  const counterBeamArr = new Float32Array(6);
  const counterBeamGeo = new THREE.BufferGeometry();
  const counterBeamAttr = new THREE.BufferAttribute(counterBeamArr, 3);
  counterBeamGeo.setAttribute("position", counterBeamAttr);
  const counterBeamMat = new THREE.LineBasicMaterial({
    color: THEMES.normal.primary,
    transparent: true,
    opacity: 0.0,
  });
  const counterBeamLine = new THREE.Line(counterBeamGeo, counterBeamMat);
  counterBeamLine.visible = false;
  scene.add(counterBeamLine);

  const containmentCageGeo = new THREE.IcosahedronGeometry(0.24, 0);
  const containmentCageMat = new THREE.MeshBasicMaterial({
    color: THEMES.normal.primary,
    wireframe: true,
    transparent: true,
    opacity: 0.0,
  });
  const containmentCageMesh = new THREE.Mesh(containmentCageGeo, containmentCageMat);
  containmentCageMesh.visible = false;
  scene.add(containmentCageMesh);

  const alertWaveGeo = new THREE.RingGeometry(0.94, 1.04, 64);
  const alertWaveMat = new THREE.MeshBasicMaterial({
    color: THEMES.normal.alert,
    transparent: true,
    opacity: 0.0,
    side: THREE.DoubleSide,
  });
  const alertWaveMesh = new THREE.Mesh(alertWaveGeo, alertWaveMat);
  alertWaveMesh.rotation.x = -Math.PI * 0.5;
  alertWaveMesh.position.set(-0.35, -0.22, 0);
  scene.add(alertWaveMesh);

  const MAX_NODES = 8;
  const ARC_SEGS = 16;
  const beamArr = new Float32Array(MAX_NODES * ARC_SEGS * 6);
  const beamGeo = new THREE.BufferGeometry();
  const beamAttr = new THREE.BufferAttribute(beamArr, 3);
  beamGeo.setAttribute("position", beamAttr);
  beamGeo.setDrawRange(0, 0);
  const beamMat = new THREE.LineBasicMaterial({
    color: THEMES.normal.secondary,
    transparent: true,
    opacity: 0.42,
  });
  const beamLines = new THREE.LineSegments(beamGeo, beamMat);
  scene.add(beamLines);

  const nodeGeo = new THREE.SphereGeometry(0.052, 16, 12);
  const nodeMat = new THREE.MeshBasicMaterial({ color: 0xffffff });
  const nodeInstanced = new THREE.InstancedMesh(nodeGeo, nodeMat, MAX_NODES);
  nodeInstanced.count = 0;
  scene.add(nodeInstanced);

  const PACKETS_PER_NODE = 2;
  const PACKET_COUNT = MAX_NODES * PACKETS_PER_NODE;
  const packetGeo = new THREE.SphereGeometry(0.026, 10, 8);
  const packetMat = new THREE.MeshBasicMaterial({
    color: THEMES.normal.secondary,
    transparent: true,
    opacity: 0.88,
  });
  const packetInstanced = new THREE.InstancedMesh(packetGeo, packetMat, PACKET_COUNT);
  packetInstanced.count = 0;
  scene.add(packetInstanced);

  const PARTICLE_COUNT = 28;
  const partGeo = new THREE.BoxGeometry(0.024, 0.024, 0.024);
  const partMat = new THREE.MeshBasicMaterial({
    color: THEMES.normal.primary,
    transparent: true,
    opacity: 0.42,
  });
  const partInstanced = new THREE.InstancedMesh(partGeo, partMat, PARTICLE_COUNT);
  scene.add(partInstanced);

  const scratchObj = new THREE.Object3D();
  const scratchColor = new THREE.Color();
  const scratchProj = new THREE.Vector3();
  const pcWorldCenter = new THREE.Vector3(-0.35, -0.18, 0.0);
  const hudWorldAnchor = new THREE.Vector3(-0.35, 0.46, 0.0);
  const armedColor = new THREE.Color(THEMES.normal.secondary);
  const missingColor = new THREE.Color(THEMES.normal.alert);

  for (let i = 0; i < PARTICLE_COUNT; i += 1) {
    const a = (i / PARTICLE_COUNT) * Math.PI * 2;
    const rad = 1.6 + ((i * 29) % 19) * 0.1;
    scratchObj.position.set(
      -0.35 + Math.cos(a) * rad,
      ((i % 7) - 3) * 0.22 + 0.05,
      Math.sin(a) * rad * 0.72
    );
    scratchObj.rotation.set(a, a * 0.5, 0);
    scratchObj.updateMatrix();
    partInstanced.setMatrixAt(i, scratchObj.matrix);
  }
  partInstanced.instanceMatrix.needsUpdate = true;

  let hubX = -0.35;
  let hubY = -0.14;
  let orbitRx = 2.25;
  let orbitRz = 1.15;
  let currentNodes = [];
  let selectedPath = "";
  let hostUser = "OPERATOR";
  let hostName = "WORKSTATION";
  let workstationHudEl = null;
  let activeChroma = 0.0;
  let hoveredNodeIdx = -1;
  let orbitAngle = 0;
  let orbitVelocity = 0.07;
  let alertWaveProgress = 1.0;
  let themeGlideKick = 0.0;
  let baseShieldOuterOpacity = 0.52;
  let baseShieldInnerOpacity = 0.56;
  let currentPrimaryHex = THEMES.normal.primary;
  let currentSecondaryHex = THEMES.normal.secondary;
  let currentAlertHex = THEMES.normal.alert;
  let activeThreatGroup = "";
  let activeThreatPath = "";
  const safeTestSeq = {
    active: false,
    elapsed: 0,
    duration: 2.2,
    targetIdx: 0,
    spawnX: -2.4,
    spawnY: 1.45,
    spawnZ: 1.85,
  };
  const actionSeq = {
    active: false,
    kind: "kill",
    elapsed: 0,
    duration: 1.4,
    targetIdx: 0,
  };
  const pillButtons = [];
  let cachedBounds = null;

  function syncHubPosition(nextHubX, nextHubY) {
    hubX = nextHubX;
    hubY = nextHubY;
    gridLines.position.set(hubX, -0.78, 0);
    workstationGroup.position.set(hubX, hubY - 0.04, 0);
    shieldGroup.position.set(hubX, hubY, 0);
    alertWaveMesh.position.set(hubX, hubY - 0.08, 0);
    pcWorldCenter.set(hubX, hubY - 0.04, 0);
    hudWorldAnchor.set(hubX, hubY + 0.92, 0);
    camTarget.set(hubX * 0.45, -0.06, 0);
  }

  function ensureWorkstationHud() {
    if (workstationHudEl) return workstationHudEl;
    const el = document.createElement("div");
    el.id = "workstationHud";
    el.className = "workstation-hud mono";
    const text = document.createElement("span");
    text.id = "workstationHudText";
    text.textContent = `USER // ${hostUser} @ ${hostName}`;
    el.appendChild(text);
    if (pillsLayer) {
      pillsLayer.appendChild(el);
    }
    workstationHudEl = el;
    return el;
  }

  function setHostIdentity(user, host) {
    hostUser = (user && String(user).trim()) || "OPERATOR";
    hostName = (host && String(host).trim()) || "WORKSTATION";
    const hud = ensureWorkstationHud();
    const textEl = hud.querySelector("#workstationHudText");
    if (textEl) {
      textEl.textContent = `USER // ${hostUser} @ ${hostName}`;
    }
    measureOpenBounds();
    updateProjectedPills(1.0);
  }

  function categoryGroupMeta(rawCat, fallbackLabel) {
    const c = String(rawCat || "").toLowerCase();
    if (c.startsWith("browser-")) return { groupKey: "browsers", label: "Browsers" };
    if (c.includes("discord") || c.includes("social")) return { groupKey: "social", label: "Social & Discord" };
    if (c.includes("steam") || c.includes("epic") || c.includes("roblox")) return { groupKey: "gaming", label: "Game Vaults" };
    if (c.includes("telegram")) return { groupKey: "messaging", label: "Telegram tdata" };
    if (c.includes("ssh")) return { groupKey: "ssh", label: "SSH Keys" };
    if (c.includes("cloud")) return { groupKey: "cloud", label: "Cloud Creds" };
    if (c.includes("env")) return { groupKey: "env", label: "Env Secrets" };
    if (c.includes("wallet")) return { groupKey: "wallets", label: "Crypto Wallets" };
    return { groupKey: c || fallbackLabel.toLowerCase(), label: fallbackLabel };
  }

  function updateOrbitTransforms(timeSec) {
    const count = currentNodes.length;
    if (count === 0) {
      nodeInstanced.count = 0;
      packetInstanced.count = 0;
      beamGeo.setDrawRange(0, 0);
      return;
    }
    const rx = orbitRx;
    const rz = orbitRz;
    let pIdx = 0;
    let bOffset = 0;
    for (let idx = 0; idx < count; idx += 1) {
      const node = currentNodes[idx];
      const a = node.baseAngle + orbitAngle;
      const ox = Math.cos(a) * rx;
      const oz = Math.sin(a) * rz;
      const tiltY = oz * 0.14 + Math.sin(timeSec * 0.8 + idx * 0.9) * 0.035;
      const x = hubX + ox;
      const y = hubY + tiltY;
      const z = oz * 0.92;
      node.pos.set(x, y, z);

      const threatPulse = node.threat ? (0.5 + 0.5 * Math.sin(timeSec * 6.5)) : 0;
      const hoverBoost = (idx === hoveredNodeIdx ? 1.32 : 1.0) * (1.0 + threatPulse * 0.22);
      scratchObj.position.set(x, y, z);
      scratchObj.rotation.set(timeSec * 0.45 + idx, a * 1.2, 0);
      scratchObj.scale.setScalar(hoverBoost);
      scratchObj.updateMatrix();
      nodeInstanced.setMatrixAt(idx, scratchObj.matrix);

      if (safeTestSeq.active && idx === safeTestSeq.targetIdx) {
        if (safeTestSeq.elapsed < 0.72) {
          scratchColor.setHex(0xff1e42);
        } else if (safeTestSeq.elapsed < 1.55) {
          scratchColor.setHex(isNormalMode ? 0xfafafa : 0x00f0ff);
        } else {
          const blend = (safeTestSeq.elapsed - 1.55) / 0.65;
          scratchColor.setHex(isNormalMode ? 0xfafafa : 0x00f0ff).lerp(node.missing ? missingColor : armedColor, Math.min(1, blend));
        }
      } else if (actionSeq.active && idx === actionSeq.targetIdx) {
        const p = Math.min(1, actionSeq.elapsed / actionSeq.duration);
        const startHex = actionSeq.kind === "netcut" || actionSeq.kind === "freeze" ? (isNormalMode ? 0xfafafa : 0x00f0ff) : 0xf43f5e;
        scratchColor.setHex(startHex).lerp(armedColor, Math.min(1, p * 1.15));
      } else if (node.threat) {
        scratchColor.setHex(0xf43f5e).lerp(missingColor, threatPulse * 0.4);
      } else {
        scratchColor.copy(node.missing ? missingColor : armedColor);
      }
      nodeInstanced.setColorAt(idx, scratchColor);

      // Quadratic Bezier curved telemetry arc from bait node to workstation hub (zero per-frame alloc)
      const cx = (x + hubX) * 0.5;
      const cy = Math.max(y, hubY) + 0.46;
      const cz = z * 0.5;
      for (let s = 0; s < ARC_SEGS; s += 1) {
        const t0 = s / ARC_SEGS;
        const t1 = (s + 1) / ARC_SEGS;
        const u0 = 1.0 - t0;
        const u1 = 1.0 - t1;
        beamArr[bOffset] = u0 * u0 * x + 2 * u0 * t0 * cx + t0 * t0 * hubX;
        beamArr[bOffset + 1] = u0 * u0 * y + 2 * u0 * t0 * cy + t0 * t0 * hubY;
        beamArr[bOffset + 2] = u0 * u0 * z + 2 * u0 * t0 * cz;
        beamArr[bOffset + 3] = u1 * u1 * x + 2 * u1 * t1 * cx + t1 * t1 * hubX;
        beamArr[bOffset + 4] = u1 * u1 * y + 2 * u1 * t1 * cy + t1 * t1 * hubY;
        beamArr[bOffset + 5] = u1 * u1 * z + 2 * u1 * t1 * cz;
        bOffset += 6;
      }

      for (let k = 0; k < PACKETS_PER_NODE; k += 1) {
        const prog = (timeSec * 0.24 + idx * 0.17 + k * 0.5) % 1.0;
        const u = 1.0 - prog;
        const px = u * u * x + 2 * u * prog * cx + prog * prog * hubX;
        const py = u * u * y + 2 * u * prog * cy + prog * prog * hubY;
        const pz = u * u * z + 2 * u * prog * cz;
        scratchObj.position.set(px, py, pz);
        scratchObj.rotation.set(0, 0, 0);
        scratchObj.scale.setScalar(0.8 + Math.sin(prog * Math.PI) * 0.55);
        scratchObj.updateMatrix();
        packetInstanced.setMatrixAt(pIdx, scratchObj.matrix);
        pIdx += 1;
      }
    }
    nodeInstanced.count = count;
    nodeInstanced.instanceMatrix.needsUpdate = true;
    if (nodeInstanced.instanceColor) {
      nodeInstanced.instanceColor.needsUpdate = true;
    }
    packetInstanced.count = pIdx;
    packetInstanced.instanceMatrix.needsUpdate = true;
    beamAttr.needsUpdate = true;
    beamGeo.setDrawRange(0, count * ARC_SEGS * 2);
  }

  function syncNodes(decoys, missingSet, activePath) {
    selectedPath = (activePath || "").toLowerCase();
    const fallback = [
      { path: "Chrome profile", category: "browser-chrome", display_label: "Browsers" },
      { path: "Discord token", category: "discord-token", display_label: "Social & Discord" },
      { path: "Steam session", category: "steam-session", display_label: "Game Vaults" },
      { path: "SSH backup key", category: "ssh-key", display_label: "SSH Keys" },
      { path: "AWS credentials", category: "cloud-creds", display_label: "Cloud Creds" },
      { path: "Production .env", category: "env-secrets", display_label: "Env Secrets" },
      { path: "Exodus wallet", category: "wallet-exodus", display_label: "Crypto Wallets" },
    ];
    const source = decoys && decoys.length > 0 ? decoys : fallback;
    const grouped = new Map();
    for (const item of source) {
      const lbl = item.display_label || item.path.split("\\").pop() || item.path;
      const meta = categoryGroupMeta(item.category, lbl);
      const isMissing = missingSet ? missingSet.has(item.path.toLowerCase()) : false;
      const existing = grouped.get(meta.groupKey);
      if (!existing) {
        grouped.set(meta.groupKey, {
          path: item.path,
          groupKey: meta.groupKey,
          label: meta.label,
          missing: isMissing,
          threat: isThreatPath(item.path, meta.groupKey),
          count: 1,
        });
      } else {
        existing.count += 1;
        if (isMissing) existing.missing = true;
        if (isThreatPath(item.path, meta.groupKey)) existing.threat = true;
        if (item.path.toLowerCase() === selectedPath) existing.path = item.path;
      }
    }
    const list = [...grouped.values()].slice(0, MAX_NODES);
    const count = list.length;

    currentNodes = list.map((d, idx) => ({
      path: d.path,
      groupKey: d.groupKey,
      label: d.count > 1 ? `${d.label} (${d.count})` : d.label,
      missing: d.missing,
      threat: d.threat,
      baseAngle: (idx / Math.max(1, count)) * Math.PI * 2 + 0.35,
      pos: new THREE.Vector3(),
    }));

    updateOrbitTransforms(bgUniforms.uTime.value);
    rebuildPillElements();
  }

  function rebuildPillElements() {
    if (!pillsLayer) return;
    pillsLayer.replaceChildren();
    workstationHudEl = null;
    ensureWorkstationHud();
    pillButtons.length = 0;

    const shown = currentNodes.slice(0, MAX_NODES);
    shown.forEach((node, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `bait-pill${node.path.toLowerCase() === selectedPath ? " selected" : ""}${node.threat ? " threat" : ""}`;
      const dot = document.createElement("span");
      dot.className = `bait-dot${node.missing ? " missing" : ""}${node.threat ? " threat" : ""}`;
      const txt = document.createElement("span");
      txt.textContent = node.label;
      btn.append(dot, txt);
      btn.addEventListener("mouseenter", () => {
        hoveredNodeIdx = idx;
      });
      btn.addEventListener("mouseleave", () => {
        if (hoveredNodeIdx === idx) hoveredNodeIdx = -1;
      });
      btn.addEventListener("click", () => {
        if (onSelectPill) onSelectPill(node.path);
      });
      pillsLayer.appendChild(btn);
      pillButtons.push({
        btn,
        node,
        curX: null,
        curY: null,
        curScale: 1.0,
        curOpacity: 1.0,
      });
    });
    measureOpenBounds();
    updateProjectedPills(1.0);
  }

  function measureOpenBounds() {
    const w = window.innerWidth;
    const h = window.innerHeight;
    if (w < 960) {
      cachedBounds = null;
      return null;
    }
    const railRect = document.querySelector(".rail-sidebar")?.getBoundingClientRect();
    const heroRect = document.querySelector(".hero-copy")?.getBoundingClientRect();
    const rightRect = document.querySelector(".home-right-col")?.getBoundingClientRect();
    const sparkRect = document.querySelector(".sparkline-card")?.getBoundingClientRect();

    const minX = railRect && railRect.width > 0 && railRect.right < w * 0.4 ? Math.ceil(railRect.right + 14) : 104;
    const hasRightCol = rightRect && rightRect.width > 0 && rightRect.left > minX + 240;
    if (!hasRightCol) {
      cachedBounds = null;
      return null;
    }
    const maxX = Math.floor(rightRect.left - 14);
    const minY = 48;
    const maxY = sparkRect && sparkRect.height > 0 && sparkRect.top > 280
      ? Math.floor(sparkRect.top - 12)
      : Math.max(300, h - 210);
    const pillMinY = heroRect && heroRect.height > 0 && heroRect.bottom + 12 < maxY - 120
      ? Math.ceil(heroRect.bottom + 12)
      : Math.max(minY, Math.round(maxY * 0.34));

    const openW = Math.max(280, maxX - minX);
    const openH = Math.max(160, maxY - pillMinY);
    const openCx = (minX + maxX) * 0.5;
    const openCy = (pillMinY + maxY) * 0.5;

    // Map open rectangle center into world coordinates at z=0 using camera radial distance
    const ndcX = (openCx / Math.max(1, w)) * 2.0 - 1.0;
    const ndcY = -(openCy / Math.max(1, h)) * 2.0 + 1.0;
    const halfFovTan = Math.tan(THREE.MathUtils.degToRad(camera.fov * 0.5));
    const camDist = Math.hypot(camBasePos.y, camBasePos.z);
    const worldSpanY = 2.0 * camDist * halfFovTan;
    const worldSpanX = worldSpanY * (w / Math.max(1, h));

    const nextHubX = Math.max(-1.6, Math.min(0.4, ndcX * worldSpanX * 0.5));
    const nextHubY = Math.max(-0.95, Math.min(0.45, ndcY * worldSpanY * 0.5 - 0.14));

    // Size 3D ellipse radii for elevated top-down framing with wide vertical separation
    const maxPillHalfW = 74;
    const maxPillHalfH = 17;
    const screenRx = Math.max(145, openW * 0.5 - maxPillHalfW - 8);
    const screenRy = Math.max(92, openH * 0.5 - maxPillHalfH - 4);
    orbitRx = Math.max(1.3, Math.min(2.65, (screenRx / Math.max(1, w)) * worldSpanX));
    orbitRz = Math.max(1.05, Math.min(1.85, orbitRx * 0.68));

    syncHubPosition(nextHubX, nextHubY);
    cachedBounds = { w, h, minX, maxX, pillMinY, maxY, openCx, openCy, screenRx, screenRy };
    return cachedBounds;
  }

  function updateProjectedPills(dtSec = 0.033) {
    if (!pillsLayer || pillsLayer.classList.contains("hidden")) return;
    if (window.innerWidth < 960) {
      pillsLayer.classList.add("compact-hidden");
      syncHubPosition(-0.2, -0.14);
      orbitRx = 2.0;
      orbitRz = 1.2;
      return;
    }

    const bounds = cachedBounds || measureOpenBounds();
    if (!bounds) {
      pillsLayer.classList.add("compact-hidden");
      return;
    }
    pillsLayer.classList.remove("compact-hidden");

    const { w, h, minX, maxX, pillMinY, maxY, openCx, openCy, screenRx, screenRy } = bounds;
    const hud = ensureWorkstationHud();
    const hudW = Math.max(180, hud.offsetWidth || 220);
    const hudH = Math.max(24, hud.offsetHeight || 28);
    // Project 3D workstation upper clearance anchor and place USER badge cleanly ABOVE the mesh & rings
    scratchProj.copy(hudWorldAnchor).project(camera);
    const anchorScreenY = (-scratchProj.y * 0.5 + 0.5) * h;
    const hudX = Math.max(minX, Math.min(maxX - hudW, openCx - hudW * 0.5));
    const hudY = Math.max(
      pillMinY + 2,
      Math.min(openCy - hudH - 46, Math.round(anchorScreenY - hudH - 8))
    );
    const hudCx = hudX + hudW * 0.5;
    const hudCy = hudY + hudH * 0.5;
    hud.style.transform = `translate3d(${Math.round(hudX)}px, ${Math.round(hudY)}px, 0)`;

    const alpha = dtSec >= 0.99 ? 1.0 : 1.0 - Math.exp(-8.0 * dtSec);
    const minZ = -orbitRz;
    const maxZ = orbitRz;
    const zRange = Math.max(0.01, maxZ - minZ);

    for (let i = 0; i < pillButtons.length; i += 1) {
      const item = pillButtons[i];
      const { btn, node } = item;
      const pw = Math.max(100, btn.offsetWidth || 120);
      const ph = Math.max(24, btn.offsetHeight || 28);

      // Project 3D node position and anchor evenly on the elevated ellipse inside open bounds
      scratchProj.copy(node.pos).project(camera);
      const projX = (scratchProj.x * 0.5 + 0.5) * w;
      const projY = (-scratchProj.y * 0.5 + 0.5) * h;

      // Blend smoothly with fixed angular ellipse inside bounds so pills never clip obstacles
      const a = node.baseAngle + orbitAngle;
      const safeRx = Math.min(screenRx, Math.max(130, (maxX - minX) * 0.5 - pw * 0.5 - 6));
      const safeRy = Math.min(screenRy, Math.max(88, (maxY - pillMinY) * 0.5 - ph * 0.5 - 4));
      const ellipX = openCx + Math.cos(a) * safeRx;
      const ellipY = openCy + Math.sin(a) * safeRy;
      let rawCx = ellipX * 0.84 + projX * 0.16;
      let rawCy = ellipY * 0.84 + projY * 0.16;

      // Continuous analytical C1 clearance around workstation center AND raised USER badge
      const meshClearX = 95 + pw * 0.5 + 12;
      const meshClearY = 36 + ph * 0.5 + 10;
      const dxM = rawCx - openCx;
      const dyM = rawCy - openCy;
      const qM = (dxM * dxM) / (meshClearX * meshClearX) + (dyM * dyM) / (meshClearY * meshClearY);
      if (qM < 1.0 && qM > 0.0001) {
        const s = 1.0 / Math.sqrt(qM);
        rawCx = openCx + dxM * s;
        rawCy = openCy + dyM * s;
      }

      const hudClearX = hudW * 0.5 + pw * 0.5 + 14;
      const hudClearY = hudH * 0.5 + ph * 0.5 + 12;
      const dxH = rawCx - hudCx;
      const dyH = rawCy - hudCy;
      const qH = (dxH * dxH) / (hudClearX * hudClearX) + (dyH * dyH) / (hudClearY * hudClearY);
      if (qH < 1.0 && qH > 0.0001) {
        const s = 1.0 / Math.sqrt(qH);
        rawCx = hudCx + dxH * s;
        rawCy = hudCy + dyH * s;
      }

      const targetX = Math.max(minX, Math.min(maxX - pw, rawCx - pw * 0.5));
      const targetY = Math.max(pillMinY, Math.min(maxY - ph, rawCy - ph * 0.5));

      const depthNorm = Math.max(0, Math.min(1, (node.pos.z - minZ) / zRange));
      const targetScale = 0.88 + depthNorm * 0.16; // 0.88 back -> 1.04 front
      const targetOpacity = 0.68 + depthNorm * 0.32; // 0.68 back -> 1.00 front

      if (item.curX === null || item.curY === null) {
        item.curX = targetX;
        item.curY = targetY;
        item.curScale = targetScale;
        item.curOpacity = targetOpacity;
      } else {
        item.curX += (targetX - item.curX) * alpha;
        item.curY += (targetY - item.curY) * alpha;
        item.curScale += (targetScale - item.curScale) * alpha;
        item.curOpacity += (targetOpacity - item.curOpacity) * alpha;
      }

      btn.style.transform = `translate3d(${item.curX.toFixed(2)}px, ${item.curY.toFixed(2)}px, 0) scale(${item.curScale.toFixed(3)})`;
      btn.style.opacity = item.curOpacity.toFixed(3);
      btn.style.zIndex = String(Math.round(10 + depthNorm * 20));
    }
  }

  syncNodes([], null, "");

  let pointerX = 0;
  let pointerY = 0;
  let dragYaw = 0;
  let dragPitch = 0;
  let dragging = false;
  let lastDragX = 0;
  let lastDragY = 0;

  function onPointerDown(e) {
    if (e.target && e.target.closest && e.target.closest("button, a, input, dialog, .glass-card, .rail-sidebar")) {
      return;
    }
    dragging = true;
    lastDragX = e.clientX;
    lastDragY = e.clientY;
  }

  function onPointerMove(e) {
    boostUntil = performance.now() + 900;
    pointerX = (e.clientX / Math.max(1, window.innerWidth) - 0.5) * 0.65;
    pointerY = (e.clientY / Math.max(1, window.innerHeight) - 0.5) * 0.35;
    if (dragging) {
      const dx = e.clientX - lastDragX;
      const dy = e.clientY - lastDragY;
      lastDragX = e.clientX;
      lastDragY = e.clientY;
      dragYaw = Math.max(-0.85, Math.min(0.85, dragYaw + dx * 0.005));
      dragPitch = Math.max(-0.4, Math.min(0.55, dragPitch + dy * 0.004));
    }
  }

  function onPointerUp() {
    dragging = false;
  }

  function setTheme(themeName) {
    const palette = THEMES[themeName] || THEMES.normal;
    bgUniforms.uPrimary.value.setHex(palette.primary);
    bgUniforms.uSecondary.value.setHex(palette.secondary);
    bgUniforms.uAlert.value.setHex(palette.alert);
    bgUniforms.uBg.value.setHex(palette.bg);
    activeChroma = palette.chroma;
    bgUniforms.uChroma.value = palette.chroma;
    renderer.setClearColor(palette.bg, 1);
    if (scene.fog) scene.fog.color.setHex(palette.bg);
    isNormalMode = Boolean(palette.isNormal);
    gridBaseOpacity = isNormalMode ? 0.10 : 0.24;
    gridUniforms.uColor.value.setHex(palette.grid ?? palette.primary);
    gridUniforms.uOpacity.value = Math.min(0.5, gridBaseOpacity * (bgUniforms.uGlow.value || 1.0));
    chassisMat.color.setHex(palette.chassis ?? 0x0b1224);
    edgesMat.color.setHex(isNormalMode ? 0xd4d4d8 : palette.secondary);
    shieldOuterMat.color.setHex(palette.primary);
    shieldInnerMat.color.setHex(palette.secondary);
    alertWaveMat.color.setHex(palette.alert);
    beamMat.color.setHex(palette.secondary);
    packetMat.color.setHex(palette.secondary);
    partMat.color.setHex(palette.primary);
    attackArcMat.color.setHex(palette.alert);
    attackSpikeMat.color.setHex(palette.alert);
    const interceptHex = isNormalMode ? palette.primary : 0x00f0ff;
    counterBeamMat.color.setHex(interceptHex);
    containmentCageMat.color.setHex(interceptHex);
    currentPrimaryHex = palette.primary;
    currentSecondaryHex = palette.secondary;
    currentAlertHex = palette.alert;
    armedColor.setHex(palette.secondary);
    missingColor.setHex(palette.alert);
    themeGlideKick = 0.6;
  }

  function inferGroupKeyFromPath(decoyPath) {
    const low = String(decoyPath || "").toLowerCase();
    if (!low) return "";
    if (low.includes("chrome") || low.includes("edge") || low.includes("brave") || low.includes("login data") || low.includes("cookies")) return "browsers";
    if (low.includes("discord") || low.includes("telegram") || low.includes(".ldb")) return "social";
    if (low.includes("steam") || low.includes("roblox") || low.includes("epic")) return "games";
    if (low.includes(".ssh") || low.includes("id_ed25519") || low.includes("id_rsa")) return "ssh";
    if (low.includes(".aws") || low.includes("credentials")) return "cloud";
    if (low.includes("exodus") || low.includes("electrum") || low.includes("atomic") || low.includes("wallet") || low.includes("seed")) return "wallet";
    if (low.includes(".env") || low.includes("password")) return "env";
    return "";
  }

  function isThreatPath(pathStr, groupKey) {
    if (!activeThreatPath && !activeThreatGroup) return false;
    const pLow = String(pathStr || "").toLowerCase();
    return (activeThreatPath && pLow === activeThreatPath) || (activeThreatGroup && groupKey === activeThreatGroup);
  }

  function applyThreatHighlightToDom() {
    for (const item of pillButtons) {
      item.node.threat = isThreatPath(item.node.path, item.node.groupKey);
      item.btn.classList.toggle("threat", item.node.threat);
      const dot = item.btn.querySelector(".bait-dot");
      if (dot) dot.classList.toggle("threat", item.node.threat);
    }
  }

  function setActiveThreat(decoyPath) {
    activeThreatPath = String(decoyPath || "").toLowerCase();
    activeThreatGroup = inferGroupKeyFromPath(decoyPath);
    applyThreatHighlightToDom();
  }

  function resolveNodeIdxForPath(decoyPath) {
    if (currentNodes.length === 0) return 0;
    const pLow = String(decoyPath || "").toLowerCase();
    const gKey = inferGroupKeyFromPath(decoyPath);
    const idx = currentNodes.findIndex((n) => (pLow && n.path.toLowerCase() === pLow) || (gKey && n.groupKey === gKey));
    return idx >= 0 ? idx : 0;
  }

  function triggerSafeTestSequence() {
    if (reducedMotion || currentNodes.length === 0) return;
    actionSeq.active = false;
    const targetIdx = currentNodes.length > 2 ? 1 : 0;
    const tgt = currentNodes[targetIdx];
    safeTestSeq.active = true;
    safeTestSeq.elapsed = 0;
    safeTestSeq.targetIdx = targetIdx;
    safeTestSeq.spawnX = tgt.pos.x + (tgt.pos.x >= hubX ? 1.85 : -1.85);
    safeTestSeq.spawnY = hubY + 1.45;
    safeTestSeq.spawnZ = tgt.pos.z + 1.15;
    alertWaveProgress = 0.0;
    boostUntil = performance.now() + 2400;
  }

  function triggerActionSequence(kind, decoyPath) {
    const clearThreat = kind === "kill" || kind === "allow" || kind === "trust";
    if (clearThreat) {
      setActiveThreat(null);
    } else if (decoyPath) {
      setActiveThreat(decoyPath);
    }
    if (reducedMotion || currentNodes.length === 0) return;
    safeTestSeq.active = false;
    actionSeq.active = true;
    actionSeq.kind = kind || "kill";
    actionSeq.elapsed = 0;
    actionSeq.targetIdx = resolveNodeIdxForPath(decoyPath);
    alertWaveProgress = 0.0;
    boostUntil = performance.now() + 1600;
  }

  function updateActionSequence(dtSec) {
    if (!actionSeq.active) return;
    actionSeq.elapsed += dtSec;
    const el = actionSeq.elapsed;
    const tgt = currentNodes[actionSeq.targetIdx];
    if (!tgt || el >= actionSeq.duration) {
      actionSeq.active = false;
      attackSpikeMesh.visible = false;
      attackArcLines.visible = false;
      counterBeamLine.visible = false;
      containmentCageMesh.visible = false;
      shieldOuterMat.color.setHex(currentPrimaryHex);
      shieldInnerMat.color.setHex(currentSecondaryHex);
      alertWaveMat.color.setHex(currentAlertHex);
      return;
    }

    const p = Math.min(1.0, el / actionSeq.duration);
    const fade = 1.0 - p;
    const tx = tgt.pos.x;
    const ty = tgt.pos.y;
    const tz = tgt.pos.z;
    const accentHex = isNormalMode ? 0xfafafa : 0x00f0ff;

    attackArcLines.visible = false;
    if (actionSeq.kind === "kill") {
      // Dissolve crimson spike + brief burst cage + shield ring snap
      attackSpikeMesh.position.set(tx, ty + 0.1 + p * 0.35, tz);
      attackSpikeMesh.rotation.set(el * 9.0, el * 7.0, 0);
      attackSpikeMesh.scale.setScalar(Math.max(0.01, (1.15 - p * 1.15)));
      attackSpikeMat.opacity = fade * 0.92;
      attackSpikeMesh.visible = fade > 0.06;
      counterBeamLine.visible = false;
      containmentCageMesh.position.set(tx, ty + 0.1, tz);
      containmentCageMesh.scale.setScalar(0.85 + p * 0.75);
      containmentCageMat.color.setHex(0xf43f5e);
      containmentCageMat.opacity = fade * 0.85;
      containmentCageMesh.visible = fade > 0.08;
      shieldOuterMat.color.setHex(p < 0.4 ? 0xf43f5e : accentHex);
      shieldInnerMat.color.setHex(accentHex);
      shieldOuterRing.rotation.z += dtSec * (2.2 * fade);
    } else if (actionSeq.kind === "netcut" || actionSeq.kind === "freeze") {
      // Containment counter-beam + perimeter lock ring
      attackSpikeMesh.visible = false;
      counterBeamArr[0] = hubX;
      counterBeamArr[1] = hubY + 0.14;
      counterBeamArr[2] = 0;
      counterBeamArr[3] = tx;
      counterBeamArr[4] = ty;
      counterBeamArr[5] = tz;
      counterBeamAttr.needsUpdate = true;
      counterBeamLine.visible = true;
      counterBeamMat.color.setHex(accentHex);
      counterBeamMat.opacity = Math.sin(p * Math.PI) * 0.92;
      containmentCageMesh.position.set(tx, ty + 0.1, tz);
      containmentCageMesh.rotation.set(el * 2.4, -el * 3.0, 0);
      containmentCageMesh.scale.setScalar(0.9 + Math.sin(p * Math.PI) * 0.25);
      containmentCageMat.color.setHex(accentHex);
      containmentCageMat.opacity = Math.sin(p * Math.PI) * 0.92;
      containmentCageMesh.visible = true;
      shieldOuterMat.color.setHex(accentHex);
      shieldInnerMat.color.setHex(accentHex);
      shieldOuterRing.rotation.z += dtSec * 1.6;
      shieldInnerRing.rotation.z -= dtSec * 2.0;
    } else {
      // Allow / Trust calm release wave
      attackSpikeMesh.visible = false;
      counterBeamLine.visible = false;
      containmentCageMesh.visible = false;
      shieldOuterMat.color.setHex(accentHex);
      shieldInnerMat.color.setHex(accentHex);
    }
    alertWaveMat.color.setHex(actionSeq.kind === "kill" ? 0xf43f5e : accentHex);
  }

  function updateSafeTestSequence(dtSec) {
    if (!safeTestSeq.active) return;
    safeTestSeq.elapsed += dtSec;
    const el = safeTestSeq.elapsed;
    const tgt = currentNodes[safeTestSeq.targetIdx];
    if (!tgt || el >= safeTestSeq.duration) {
      safeTestSeq.active = false;
      attackArcLines.visible = false;
      attackSpikeMesh.visible = false;
      counterBeamLine.visible = false;
      containmentCageMesh.visible = false;
      shieldOuterMat.color.setHex(currentPrimaryHex);
      shieldInnerMat.color.setHex(currentSecondaryHex);
      return;
    }

    const sx = safeTestSeq.spawnX;
    const sy = safeTestSeq.spawnY;
    const sz = safeTestSeq.spawnZ;
    const tx = tgt.pos.x;
    const ty = tgt.pos.y;
    const tz = tgt.pos.z;
    const midX = (sx + tx) * 0.5;
    const midY = Math.max(sy, ty) + 0.72;
    const midZ = (sz + tz) * 0.5;

    // Update crimson attack arc geometry cleanly (0 alloc)
    for (let s = 0; s < ATTACK_ARC_SEGS; s += 1) {
      const t0 = s / ATTACK_ARC_SEGS;
      const t1 = (s + 1) / ATTACK_ARC_SEGS;
      const u0 = 1.0 - t0;
      const u1 = 1.0 - t1;
      const o = s * 6;
      attackArcArr[o] = u0 * u0 * sx + 2 * u0 * t0 * midX + t0 * t0 * tx;
      attackArcArr[o + 1] = u0 * u0 * sy + 2 * u0 * t0 * midY + t0 * t0 * ty;
      attackArcArr[o + 2] = u0 * u0 * sz + 2 * u0 * t0 * midZ + t0 * t0 * tz;
      attackArcArr[o + 3] = u1 * u1 * sx + 2 * u1 * t1 * midX + t1 * t1 * tx;
      attackArcArr[o + 4] = u1 * u1 * sy + 2 * u1 * t1 * midY + t1 * t1 * ty;
      attackArcArr[o + 5] = u1 * u1 * sz + 2 * u1 * t1 * midZ + t1 * t1 * tz;
    }
    attackArcAttr.needsUpdate = true;
    attackArcLines.visible = true;
    attackSpikeMesh.visible = true;

    if (el < 0.7) {
      // Phase 1: Attack (0.0 - 0.7s)
      const p = Math.min(1.0, el / 0.7);
      const ease = 1.0 - Math.pow(1.0 - p, 3);
      const u = 1.0 - ease;
      attackSpikeMesh.position.set(
        u * u * sx + 2 * u * ease * midX + ease * ease * tx,
        u * u * sy + 2 * u * ease * midY + ease * ease * ty,
        u * u * sz + 2 * u * ease * midZ + ease * ease * tz
      );
      attackSpikeMesh.rotation.set(el * 6.0, el * 4.5, 0);
      attackSpikeMesh.scale.setScalar(1.0 + Math.sin(p * Math.PI) * 0.28);
      attackSpikeMat.opacity = 0.96;
      attackArcMat.opacity = 0.2 + p * 0.72;
      counterBeamLine.visible = false;
      containmentCageMesh.visible = false;
      alertWaveMat.color.setHex(currentAlertHex);
    } else if (el < 1.5) {
      // Phase 2: Intercept & Freeze (0.7 - 1.5s)
      const p = (el - 0.7) / 0.8;
      const interceptHex = isNormalMode ? 0xfafafa : 0x00f0ff;
      attackSpikeMesh.position.set(tx, ty + 0.1, tz);
      attackSpikeMesh.rotation.set(el * 1.4, el * 1.1, 0);
      attackSpikeMesh.scale.setScalar(0.95);
      attackSpikeMat.opacity = 0.92;
      attackArcMat.opacity = 0.75 * (1.0 - p * 0.55);

      counterBeamArr[0] = hubX;
      counterBeamArr[1] = hubY + 0.14;
      counterBeamArr[2] = 0;
      counterBeamArr[3] = tx;
      counterBeamArr[4] = ty;
      counterBeamArr[5] = tz;
      counterBeamAttr.needsUpdate = true;
      counterBeamLine.visible = true;
      counterBeamMat.color.setHex(interceptHex);
      counterBeamMat.opacity = 0.94 - p * 0.15;

      containmentCageMesh.position.set(tx, ty + 0.1, tz);
      containmentCageMesh.rotation.set(el * 2.2, -el * 2.8, el * 0.9);
      const cageScale = 0.55 + Math.min(1.0, p * 2.5) * 0.55;
      containmentCageMesh.scale.setScalar(cageScale);
      containmentCageMesh.visible = true;
      containmentCageMat.color.setHex(interceptHex);
      containmentCageMat.opacity = 0.92;

      shieldOuterMat.color.setHex(interceptHex);
      shieldInnerMat.color.setHex(isNormalMode ? 0xe4e4e7 : 0x38bdf8);
      shieldOuterMat.opacity = 0.92;
      shieldInnerMat.opacity = 0.95;
      shieldOuterRing.rotation.z += dtSec * 1.45;
      shieldInnerRing.rotation.z -= dtSec * 1.85;
      alertWaveMat.color.setHex(interceptHex);
    } else {
      // Phase 3: Neutralized (1.5 - 2.2s)
      const p = (el - 1.5) / 0.7;
      const fade = Math.max(0.0, 1.0 - p);
      const interceptHex = isNormalMode ? 0xfafafa : 0x00f0ff;
      attackSpikeMesh.position.set(tx, ty + 0.1 + p * 0.25, tz);
      attackSpikeMesh.scale.setScalar(Math.max(0.01, 0.95 * fade));
      attackSpikeMat.opacity = fade * 0.85;
      attackArcMat.opacity = fade * 0.35;
      counterBeamLine.visible = fade > 0.05;
      counterBeamMat.opacity = fade * 0.75;
      containmentCageMesh.position.set(tx, ty + 0.1 + p * 0.25, tz);
      containmentCageMesh.scale.setScalar(1.1 + p * 0.35);
      containmentCageMesh.visible = fade > 0.05;
      containmentCageMat.opacity = fade * 0.85;

      scratchColor.setHex(interceptHex).lerp(armedColor, p);
      shieldOuterMat.color.setHex(currentPrimaryHex);
      shieldInnerMat.color.copy(scratchColor);
      alertWaveMat.color.setHex(currentAlertHex);
    }
  }

  function setBrightness(level) {
    const val = BRIGHTNESS[level] ?? BRIGHTNESS.balanced;
    bgUniforms.uGlow.value = val;
    gridUniforms.uOpacity.value = Math.min(0.5, gridBaseOpacity * val);
    edgesMat.opacity = Math.min(0.95, 0.78 * val);
    baseShieldOuterOpacity = Math.min(0.82, 0.52 * val);
    baseShieldInnerOpacity = Math.min(0.86, 0.56 * val);
    shieldOuterMat.opacity = baseShieldOuterOpacity;
    shieldInnerMat.opacity = baseShieldInnerOpacity;
    beamMat.opacity = Math.min(0.75, 0.42 * val);
  }

  function triggerChromaPulse(boost = 2.2) {
    bgUniforms.uChroma.value = Math.max(activeChroma, boost);
    alertWaveProgress = 0.0;
  }

  let contextLost = false;
  let viewActive = true;
  let paused = document.hidden;
  let rafId = 0;
  let lastTime = performance.now();
  let lastRenderAt = 0;
  let boostUntil = 0;
  let fpsEma = 30;
  let fps = 30;
  let downgraded = false;
  let slowFrameCount = 0;
  const reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function setPillsVisible(visible) {
    viewActive = Boolean(visible);
    if (pillsLayer) {
      pillsLayer.classList.toggle("hidden", !viewActive);
      if (viewActive) {
        measureOpenBounds();
        updateProjectedPills(1.0);
      }
    }
    paused = document.hidden || !viewActive;
    if (paused) {
      stopLoop();
    } else {
      renderFrame(performance.now());
      startLoop();
    }
  }

  function renderFrame(now) {
    const dtMs = Math.min(100, Math.max(1, now - lastTime));
    lastTime = now;
    const dtSec = dtMs * 0.001;

    if (!reducedMotion) {
      bgUniforms.uTime.value += dtSec;
      const t = bgUniforms.uTime.value;
      bgUniforms.uChroma.value += (activeChroma - bgUniforms.uChroma.value) * Math.min(1, dtSec * 4.2);

      // Ultra-slow cinematic drift (~0.07 rad/s, ~90s/rev) with smooth hover slow-down
      const targetVel = hoveredNodeIdx >= 0 ? 0.015 : 0.07;
      orbitVelocity += (targetVel - orbitVelocity) * (1 - Math.exp(-6.0 * dtSec));
      orbitAngle += dtSec * orbitVelocity;
      themeGlideKick = Math.max(0, themeGlideKick - dtSec * 1.4);

      // Dual counter-rotating holographic shield rings with subtle emissive breath
      shieldOuterRing.rotation.z += dtSec * (0.24 + themeGlideKick * 1.6);
      shieldInnerRing.rotation.z -= dtSec * (0.34 + themeGlideKick * 1.9);
      const breath = 0.88 + 0.12 * Math.sin(t * 1.6);
      shieldOuterMat.opacity = baseShieldOuterOpacity * breath;
      shieldInnerMat.opacity = baseShieldInnerOpacity * (0.9 + 0.1 * Math.cos(t * 1.6));
      shieldInnerRing.position.y = Math.sin(t * 1.2) * 0.03;
      workstationGroup.rotation.y = Math.sin(t * 0.35) * 0.12 + dragYaw * 0.35;
      gridLines.rotation.y += dtSec * 0.025;
      partInstanced.rotation.y -= dtSec * 0.028;

      updateOrbitTransforms(t);
      updateSafeTestSequence(dtSec);
      updateActionSequence(dtSec);

      if (alertWaveProgress < 1.0) {
        alertWaveProgress = Math.min(1.0, alertWaveProgress + dtSec * 1.15);
        const s = 0.65 + alertWaveProgress * 3.85;
        alertWaveMesh.scale.setScalar(s);
        alertWaveMat.opacity = (1.0 - alertWaveProgress) * 0.72;
      } else if (alertWaveMat.opacity !== 0) {
        alertWaveMat.opacity = 0;
      }

      let hoverX = 0;
      let hoverY = 0;
      if (hoveredNodeIdx >= 0 && hoveredNodeIdx < currentNodes.length) {
        const hn = currentNodes[hoveredNodeIdx];
        hoverX = hn.pos.x * 0.1;
        hoverY = hn.pos.y * 0.12;
      }

      const camDamp = 1 - Math.exp(-5.0 * dtSec);
      const desiredX = camBasePos.x + pointerX + dragYaw * 1.3 + hoverX;
      const desiredY = camBasePos.y - pointerY + dragPitch * 0.85 + hoverY + themeGlideKick * 0.24;
      camera.position.x += (desiredX - camera.position.x) * camDamp;
      camera.position.y += (desiredY - camera.position.y) * camDamp;
      camera.lookAt(camTarget);
      if (viewActive && !paused) {
        updateProjectedPills(dtSec);
      }
    }

    // Honest real measured FPS (EMA-smoothed, never hardcoded)
    const instFps = Math.min(144, Math.max(1, 1000 / dtMs));
    fpsEma = fpsEma * 0.85 + instFps * 0.15;
    fps = Math.round(fpsEma);
    if (!downgraded) {
      if (dtMs > 42) slowFrameCount += 1;
      else slowFrameCount = 0;
      if (slowFrameCount >= 12) {
        downgraded = true;
        activeDpr = 1.0;
        renderer.setPixelRatio(1.0);
        renderer.setSize(window.innerWidth, window.innerHeight, false);
        bgUniforms.uComplexity.value = 2.0;
      }
    }

    renderer.render(scene, camera);
  }

  function animate(now) {
    if (paused || contextLost) return;
    rafId = window.requestAnimationFrame(animate);
    const activeInteraction = dragging || now < boostUntil;
    const minInterval = activeInteraction ? 16.0 : 32.5;
    if (now - lastRenderAt < minInterval) {
      return;
    }
    lastRenderAt = now;
    renderFrame(now);
  }

  function startLoop() {
    if (rafId || paused || contextLost) return;
    lastTime = performance.now();
    lastRenderAt = 0;
    rafId = window.requestAnimationFrame(animate);
  }

  function stopLoop() {
    if (rafId) {
      window.cancelAnimationFrame(rafId);
      rafId = 0;
    }
  }

  function onResize() {
    camera.aspect = window.innerWidth / Math.max(1, window.innerHeight);
    camera.updateProjectionMatrix();
    renderer.setPixelRatio(activeDpr);
    renderer.setSize(window.innerWidth, window.innerHeight, false);
    measureOpenBounds();
    updateProjectedPills(1.0);
  }

  function onVisibility() {
    paused = document.hidden || !viewActive;
    if (paused) stopLoop();
    else startLoop();
  }

  function onContextLost(e) {
    e.preventDefault();
    contextLost = true;
    stopLoop();
  }

  function onContextRestored() {
    contextLost = false;
    startLoop();
  }

  window.addEventListener("resize", onResize);
  window.addEventListener("pointerdown", onPointerDown, { passive: true });
  window.addEventListener("pointermove", onPointerMove, { passive: true });
  window.addEventListener("pointerup", onPointerUp, { passive: true });
  document.addEventListener("visibilitychange", onVisibility);
  canvas.addEventListener("webglcontextlost", onContextLost);
  canvas.addEventListener("webglcontextrestored", onContextRestored);

  renderFrame(performance.now());
  if (!paused) startLoop();

  const sampleBuf = new Uint8Array(16 * 16 * 4);
  window.__tripwireSceneCheck = () => {
    if (contextLost) {
      return { contextLost: true, drawCalls: 0, litPixels: 0 };
    }
    renderer.render(scene, camera);
    const gl = renderer.getContext();
    const cx = Math.max(0, Math.floor(gl.drawingBufferWidth / 2) - 8);
    const cy = Math.max(0, Math.floor(gl.drawingBufferHeight / 2) - 8);
    gl.readPixels(cx, cy, 16, 16, gl.RGBA, gl.UNSIGNED_BYTE, sampleBuf);
    let litPixels = 0;
    for (let i = 0; i < sampleBuf.length; i += 4) {
      if (sampleBuf[i] > 10 || sampleBuf[i + 1] > 12 || sampleBuf[i + 2] > 12) {
        litPixels += 1;
      }
    }
    return {
      contextLost: false,
      drawCalls: renderer.info.render.calls,
      litPixels,
    };
  };

  return {
    setTheme,
    setBrightness,
    setDecoys: syncNodes,
    setHostIdentity,
    setPillsVisible,
    refreshLayout: () => {
      measureOpenBounds();
      updateProjectedPills(1.0);
    },
    triggerChromaPulse,
    triggerSafeTestSequence,
    triggerActionSequence,
    setActiveThreat,
    getFps: () => fps,
    dispose() {
      stopLoop();
      window.removeEventListener("resize", onResize);
      window.removeEventListener("pointerdown", onPointerDown);
      window.removeEventListener("pointermove", onPointerMove);
      window.removeEventListener("pointerup", onPointerUp);
      document.removeEventListener("visibilitychange", onVisibility);
      canvas.removeEventListener("webglcontextlost", onContextLost);
      canvas.removeEventListener("webglcontextrestored", onContextRestored);
      bgGeo.dispose();
      bgMat.dispose();
      gridGeo.dispose();
      gridMat.dispose();
      chassisGeo.dispose();
      chassisMat.dispose();
      edgesGeo.dispose();
      edgesMat.dispose();
      screenGeo.dispose();
      screenMat.dispose();
      beamGeo.dispose();
      beamMat.dispose();
      nodeGeo.dispose();
      nodeMat.dispose();
      packetGeo.dispose();
      packetMat.dispose();
      shieldOuterGeo.dispose();
      shieldOuterMat.dispose();
      shieldInnerGeo.dispose();
      shieldInnerMat.dispose();
      alertWaveGeo.dispose();
      alertWaveMat.dispose();
      attackArcGeo.dispose();
      attackArcMat.dispose();
      attackSpikeGeo.dispose();
      attackSpikeMat.dispose();
      counterBeamGeo.dispose();
      counterBeamMat.dispose();
      containmentCageGeo.dispose();
      containmentCageMat.dispose();
      partGeo.dispose();
      partMat.dispose();
      renderer.dispose();
      delete window.__TRIPWIRE_RENDERER__;
      delete window.__tripwireSceneCheck;
    },
  };
}
