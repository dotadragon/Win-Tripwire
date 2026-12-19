import * as THREE from "three";

const THEMES = {
  normal: {
    primary: 0xd4af6a,
    secondary: 0x94a3b8,
    alert: 0xff5d73,
    ice: 0x7dd3fc,
    iceRim: 0xe0f2fe,
    bg: 0x09090b,
    grid: 0xd4af6a,
    chassis: 0x111114,
    edges: 0xd4af6a,
    chroma: 0.0,
    isNormal: true,
  },
  emerald_matrix: {
    primary: 0xd4af6a,
    secondary: 0x94a3b8,
    alert: 0xff5d73,
    ice: 0x7dd3fc,
    iceRim: 0xe0f2fe,
    bg: 0x09090b,
    grid: 0xd4af6a,
    chassis: 0x111114,
    edges: 0xd4af6a,
    chroma: 0.0,
    isNormal: true,
  },
  cyberpunk: {
    primary: 0xfcee0a,
    secondary: 0x00f0ff,
    alert: 0xff003c,
    ice: 0x00f0ff,
    iceRim: 0xfcee0a,
    bg: 0x05060a,
    grid: 0x00f0ff,
    chassis: 0x0b0d14,
    edges: 0x00f0ff,
    chroma: 1.0,
  },
  chromatic_prism: {
    primary: 0x38bdf8,
    secondary: 0x818cf8,
    alert: 0xf43f5e,
    ice: 0x7dd3fc,
    iceRim: 0xe0f2fe,
    bg: 0x060812,
    grid: 0x38bdf8,
    chassis: 0x0e1324,
    edges: 0x818cf8,
    chroma: 0.55,
  },
  crimson_ice: {
    primary: 0xf43f5e,
    secondary: 0x00f0ff,
    alert: 0xfcee0a,
    ice: 0x00f0ff,
    iceRim: 0xf43f5e,
    bg: 0x0c060a,
    grid: 0x00f0ff,
    chassis: 0x160c14,
    edges: 0x00f0ff,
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
  col += uSecondary * (mG * 0.48 + mB * 0.22);
  col += uAlert * (mR * 0.24 + max(0.0, mR - mB) * 1.4);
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
uniform vec3 uPulseColor;
uniform float uOpacity;
uniform float uPulseRadius;
uniform float uPulseStrength;
uniform float uWebDim;
void main() {
  float dist = length(vXZ);
  float innerGlow = 0.65 + 0.35 * smoothstep(2.6, 0.5, dist);
  float fade = smoothstep(5.5, 0.85, dist);
  float wave = exp(-pow((dist - uPulseRadius) * 2.1, 2.0)) * uPulseStrength;
  vec3 col = uPulseStrength > 0.001 ? mix(uColor, uPulseColor, clamp(wave * 1.4, 0.0, 1.0)) : uColor;
  float alpha = (uOpacity * innerGlow * fade + wave * 0.68) * uWebDim;
  gl_FragColor = vec4(col, clamp(alpha, 0.0, 0.95));
}
`;

const ICE_VERTEX = `
varying vec3 vNormalDir;
varying vec3 vViewDir;
varying vec3 vLocalPos;
void main() {
  vLocalPos = position;
  vec4 mvPos = modelViewMatrix * vec4(position, 1.0);
  vNormalDir = normalize(normalMatrix * normal);
  vViewDir = normalize(-mvPos.xyz);
  gl_Position = projectionMatrix * mvPos;
}
`;

const ICE_FRAGMENT = `
precision mediump float;
varying vec3 vNormalDir;
varying vec3 vViewDir;
varying vec3 vLocalPos;
uniform vec3 uIceColor;
uniform vec3 uIceRim;
uniform float uOpacity;
uniform float uTime;
void main() {
  float fresnel = pow(1.0 - max(0.0, abs(dot(normalize(vNormalDir), normalize(vViewDir)))), 2.0);
  float facet = 0.5 + 0.5 * sin((vLocalPos.x + vLocalPos.y * 1.3 - vLocalPos.z) * 18.0 + uTime * 2.0);
  float sheen = smoothstep(0.65, 0.98, facet) * 0.32;
  vec3 col = mix(uIceColor, uIceRim, fresnel * 0.78 + sheen);
  float alpha = clamp((0.26 + fresnel * 0.62 + sheen * 0.3) * uOpacity, 0.0, 0.92);
  gl_FragColor = vec4(col, alpha);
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
  if (uChroma < 0.05) {
    float s = screenSample(vUv);
    vec3 tint = vec3(0.047, 0.047, 0.055) + uPrimary * s * 0.96;
    gl_FragColor = vec4(tint * (0.76 + 0.34 * uGlow), 0.96);
    return;
  }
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
  const getTargetDpr = () => Math.min(window.devicePixelRatio || 1, 3);
  let activeDpr = getTargetDpr();
  renderer.setPixelRatio(activeDpr);
  renderer.setSize(window.innerWidth, window.innerHeight, false);
  renderer.setClearColor(THEMES.normal.bg, 1);

  window.__TRIPWIRE_RENDERER__ = renderer;

  const scene = new THREE.Scene();
  scene.fog = null;

  const camera = new THREE.PerspectiveCamera(
    40,
    window.innerWidth / Math.max(1, window.innerHeight),
    0.1,
    100
  );
  // Elevated ~40-degree isometric top-down perspective looking onto workstation, shield rings, and radial web
  const camBasePos = new THREE.Vector3(0.55, 4.95, 5.90);
  const camGoalPos = new THREE.Vector3(0.55, 4.95, 5.90);
  const camTarget = new THREE.Vector3(-0.35, -0.06, 0);
  const camTargetGoal = new THREE.Vector3(-0.35, -0.06, 0);
  camera.position.set(0.95, 6.2, 7.6);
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

  // Concentric radial cobweb grid (8 rings + 24 radial spokes)
  const gridPositions = [];
  const webRings = [0.72, 1.15, 1.62, 2.15, 2.75, 3.40, 4.15, 5.00];
  for (const r of webRings) {
    const segs = 64;
    for (let i = 0; i < segs; i += 1) {
      const a0 = (i / segs) * Math.PI * 2;
      const a1 = ((i + 1) / segs) * Math.PI * 2;
      gridPositions.push(Math.cos(a0) * r, 0.01, Math.sin(a0) * r);
      gridPositions.push(Math.cos(a1) * r, 0.01, Math.sin(a1) * r);
    }
  }
  const spokeCount = 24;
  for (let i = 0; i < spokeCount; i += 1) {
    const a = (i / spokeCount) * Math.PI * 2;
    const ca = Math.cos(a);
    const sa = Math.sin(a);
    gridPositions.push(ca * 0.48, 0.01, sa * 0.48);
    gridPositions.push(ca * 5.15, 0.01, sa * 5.15);
  }
  const gridGeo = new THREE.BufferGeometry();
  gridGeo.setAttribute("position", new THREE.Float32BufferAttribute(gridPositions, 3));
  const gridUniforms = {
    uColor: { value: new THREE.Color(THEMES.normal.grid) },
    uPulseColor: { value: new THREE.Color(THEMES.normal.grid) },
    uOpacity: { value: 0.22 },
    uPulseRadius: { value: -1.0 },
    uPulseStrength: { value: 0.0 },
    uWebDim: { value: 1.0 },
  };
  let gridBaseOpacity = 0.22;
  const gridMat = new THREE.ShaderMaterial({
    vertexShader: GRID_VERTEX,
    fragmentShader: GRID_FRAGMENT,
    uniforms: gridUniforms,
    transparent: true,
    depthWrite: false,
  });
  const gridLines = new THREE.LineSegments(gridGeo, gridMat);
  gridLines.position.set(-0.35, -0.72, 0);
  scene.add(gridLines);

  const workstationGroup = new THREE.Group();
  workstationGroup.position.set(-0.35, -0.18, 0);
  workstationGroup.scale.setScalar(0.34);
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
    color: THEMES.normal.edges,
    transparent: true,
    opacity: 0.65,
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

  const shieldOuterGeo = new THREE.TorusGeometry(1.12, 0.007, 12, 96);
  const shieldOuterMat = new THREE.MeshBasicMaterial({
    color: THEMES.normal.primary,
    transparent: true,
    opacity: 0.36,
  });
  const shieldOuterRing = new THREE.Mesh(shieldOuterGeo, shieldOuterMat);
  shieldOuterRing.rotation.x = Math.PI * 0.48;
  shieldGroup.add(shieldOuterRing);

  const shieldInnerGeo = new THREE.TorusGeometry(0.84, 0.006, 12, 96);
  const shieldInnerMat = new THREE.MeshBasicMaterial({
    color: THEMES.normal.secondary,
    transparent: true,
    opacity: 0.42,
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
    color: THEMES.normal.alert,
    transparent: true,
    opacity: 0.0,
  });
  const attackArcLines = new THREE.LineSegments(attackArcGeo, attackArcMat);
  attackArcLines.visible = false;
  scene.add(attackArcLines);

  const attackSpikeGeo = new THREE.OctahedronGeometry(0.115, 0);
  const attackSpikeMat = new THREE.MeshBasicMaterial({
    color: THEMES.normal.alert,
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

  // Frosted Ice Cube + Crystalline Edges + Impact Shockwave Ring for Safe Test Freeze
  const iceCubeGeo = new THREE.BoxGeometry(0.36, 0.36, 0.36);
  const iceCubeUniforms = {
    uIceColor: { value: new THREE.Color(THEMES.normal.ice) },
    uIceRim: { value: new THREE.Color(THEMES.normal.iceRim) },
    uOpacity: { value: 0.0 },
    uTime: bgUniforms.uTime,
  };
  const iceCubeMat = new THREE.ShaderMaterial({
    vertexShader: ICE_VERTEX,
    fragmentShader: ICE_FRAGMENT,
    uniforms: iceCubeUniforms,
    transparent: true,
    depthWrite: false,
    side: THREE.DoubleSide,
  });
  const iceCubeMesh = new THREE.Mesh(iceCubeGeo, iceCubeMat);
  iceCubeMesh.visible = false;
  scene.add(iceCubeMesh);

  const iceEdgesGeo = new THREE.EdgesGeometry(iceCubeGeo);
  const iceEdgesMat = new THREE.LineBasicMaterial({
    color: THEMES.normal.iceRim,
    transparent: true,
    opacity: 0.0,
  });
  const iceEdgesLines = new THREE.LineSegments(iceEdgesGeo, iceEdgesMat);
  iceEdgesLines.visible = false;
  scene.add(iceEdgesLines);

  const shockwaveGeo = new THREE.RingGeometry(0.24, 0.275, 64);
  const shockwaveMat = new THREE.MeshBasicMaterial({
    color: THEMES.normal.ice,
    transparent: true,
    opacity: 0.0,
    side: THREE.DoubleSide,
    depthWrite: false,
  });
  const shockwaveMesh = new THREE.Mesh(shockwaveGeo, shockwaveMat);
  shockwaveMesh.rotation.x = -Math.PI * 0.5;
  shockwaveMesh.visible = false;
  scene.add(shockwaveMesh);

  const MAX_NODES = 16;
  const ARC_SEGS = 16;
  const beamArr = new Float32Array(MAX_NODES * ARC_SEGS * 6);
  const beamGeo = new THREE.BufferGeometry();
  const beamAttr = new THREE.BufferAttribute(beamArr, 3);
  beamGeo.setAttribute("position", beamAttr);
  beamGeo.setDrawRange(0, 0);
  const beamMat = new THREE.LineBasicMaterial({
    color: THEMES.normal.secondary,
    transparent: true,
    opacity: 0.28,
  });
  const beamLines = new THREE.LineSegments(beamGeo, beamMat);
  scene.add(beamLines);

  // Faceted diamond/octahedron bait nodes + upward light spires
  const nodeGeo = new THREE.OctahedronGeometry(0.068, 0);
  const nodeMat = new THREE.MeshBasicMaterial({ color: 0xffffff });
  const nodeInstanced = new THREE.InstancedMesh(nodeGeo, nodeMat, MAX_NODES);
  nodeInstanced.count = 0;
  scene.add(nodeInstanced);

  const spireTexData = new Uint8Array(32 * 4);
  for (let i = 0; i < 32; i += 1) {
    const t = i / 31;
    // DataTexture row 0 is bottom (base of cylinder) -> fade smoothly upward
    const alpha = Math.round(Math.pow(1.0 - t, 2.2) * 168);
    spireTexData[i * 4] = 255;
    spireTexData[i * 4 + 1] = 255;
    spireTexData[i * 4 + 2] = 255;
    spireTexData[i * 4 + 3] = alpha;
  }
  const spireTex = new THREE.DataTexture(spireTexData, 1, 32, THREE.RGBAFormat);
  spireTex.needsUpdate = true;
  const spireGeo = new THREE.CylinderGeometry(0.006, 0.036, 0.68, 8, 1, true);
  spireGeo.translate(0, 0.34, 0);
  const spireMat = new THREE.MeshBasicMaterial({
    color: 0xffffff,
    map: spireTex,
    transparent: true,
    opacity: 0.26,
    depthWrite: false,
    side: THREE.DoubleSide,
  });
  const spireInstanced = new THREE.InstancedMesh(spireGeo, spireMat, MAX_NODES);
  spireInstanced.count = 0;
  scene.add(spireInstanced);

  const PACKETS_PER_NODE = 3;
  const PACKET_COUNT = MAX_NODES * PACKETS_PER_NODE;
  const packetGeo = new THREE.SphereGeometry(0.032, 10, 8);
  const packetMat = new THREE.MeshBasicMaterial({
    color: THEMES.normal.secondary,
    transparent: true,
    opacity: 0.92,
  });
  const packetInstanced = new THREE.InstancedMesh(packetGeo, packetMat, PACKET_COUNT);
  packetInstanced.count = 0;
  scene.add(packetInstanced);

  const PARTICLE_COUNT = 28;
  const partGeo = new THREE.BoxGeometry(0.02, 0.02, 0.02);
  const partMat = new THREE.MeshBasicMaterial({
    color: THEMES.normal.primary,
    transparent: true,
    opacity: 0.28,
  });
  const partInstanced = new THREE.InstancedMesh(partGeo, partMat, PARTICLE_COUNT);
  scene.add(partInstanced);

  const BUBBLE_COUNT = 26;
  const bubbleGeo = new THREE.OctahedronGeometry(0.018, 0);
  const bubbleMat = new THREE.MeshBasicMaterial({
    color: 0xffffff,
    transparent: true,
    opacity: 0.22,
    depthWrite: false,
  });
  const bubbleInstanced = new THREE.InstancedMesh(bubbleGeo, bubbleMat, BUBBLE_COUNT);
  bubbleInstanced.count = BUBBLE_COUNT;
  scene.add(bubbleInstanced);

  const bubbleSeeds = Array.from({ length: BUBBLE_COUNT }, (_, i) => ({
    angle: (i / BUBBLE_COUNT) * Math.PI * 2,
    radius: 0.95 + ((i * 37) % 23) * 0.09,
    heightBase: ((i % 7) - 2.5) * 0.16 + 0.18,
    bobSpeed: 0.25 + (i % 5) * 0.06,
    orbitSpeed: (i % 2 === 0 ? 1 : -1) * (0.03 + (i % 4) * 0.01),
    phase: i * 0.93,
    baseScale: 0.55 + (i % 4) * 0.24,
  }));

  function applyAmbientColors(palette) {
    const primary = new THREE.Color(palette.primary);
    const secondary = new THREE.Color(palette.secondary);
    for (let i = 0; i < BUBBLE_COUNT; i += 1) {
      bubbleInstanced.setColorAt(i, i % 3 === 0 ? primary : secondary);
    }
    if (bubbleInstanced.instanceColor) {
      bubbleInstanced.instanceColor.needsUpdate = true;
    }
    partMat.color.copy(primary);
  }

  const scratchObj = new THREE.Object3D();
  const scratchColor = new THREE.Color();
  const scratchProj = new THREE.Vector3();
  const attackerWorldPos = new THREE.Vector3();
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
  applyAmbientColors(THEMES.normal);

  let hubX = -0.35;
  let hubY = -0.14;
  let hubXGoal = -0.35;
  let hubYGoal = -0.14;
  let orbitRx = 2.25;
  let orbitRz = 1.15;
  let orbitRxGoal = 2.25;
  let orbitRzGoal = 1.15;
  let currentViewMode = "home";
  let baitsMapMode = true;
  let lastDecoysInput = [];
  let lastMissingSet = null;
  let currentNodes = [];
  let selectedPath = "";
  let hostUser = "OPERATOR";
  let hostName = "WORKSTATION";
  let workstationHudEl = null;
  let attackerTagEl = null;
  let attackerTagTextEl = null;
  let attackerTagDotEl = null;
  let activeChroma = 0.0;
  let hoveredNodeIdx = -1;
  let orbitAngle = 0;
  let orbitVelocity = 0.035;
  let alertWaveProgress = 1.0;
  let webPulseProgress = 1.0;
  let webDimGoal = 1.0;
  let entryProgress = 0.0;
  let contextLost = false;
  let viewActive = true;
  let windowActive = true;
  let paused = document.hidden;
  let rafId = 0;
  let lastTime = performance.now();
  let lastRenderAt = 0;
  let boostUntil = 0;
  let downgraded = false;
  let slowFrameCount = 0;
  const reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  let themeGlideKick = 0.0;
  let baseShieldOuterOpacity = 0.52;
  let baseShieldInnerOpacity = 0.56;
  let currentPrimaryHex = THEMES.normal.primary;
  let currentSecondaryHex = THEMES.normal.secondary;
  let currentAlertHex = THEMES.normal.alert;
  let currentIceHex = THEMES.normal.ice;
  let currentIceRimHex = THEMES.normal.iceRim;
  let activeThreatGroup = "";
  let activeThreatPath = "";
  const safeTestSeq = {
    active: false,
    elapsed: 0,
    duration: 3.4,
    targetIdx: 0,
    phase: "",
    processLabel: "tripwire-agent.exe",
    baitLabel: "decoy bait",
    onPhase: null,
    onComplete: null,
    spawnX: -2.6,
    spawnY: 0.4,
    spawnZ: 1.9,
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
    gridLines.position.set(hubX, -0.72, 0);
    workstationGroup.position.set(hubX, hubY - 0.04, 0);
    shieldGroup.position.set(hubX, hubY, 0);
    alertWaveMesh.position.set(hubX, hubY - 0.08, 0);
    pcWorldCenter.set(hubX, hubY - 0.04, 0);
    hudWorldAnchor.set(hubX, hubY - 0.28, 0.20);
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

  function ensureAttackerTag() {
    if (attackerTagEl) return attackerTagEl;
    const el = document.createElement("div");
    el.id = "attackerTag";
    el.className = "attacker-hud-tag mono hidden";
    const dot = document.createElement("span");
    dot.className = "attacker-hud-dot";
    const txt = document.createElement("span");
    txt.textContent = "A harmless fake stealer";
    el.append(dot, txt);
    if (pillsLayer) {
      pillsLayer.appendChild(el);
    }
    attackerTagEl = el;
    attackerTagDotEl = dot;
    attackerTagTextEl = txt;
    return el;
  }

  let cachedHudW = 220;
  let cachedHudH = 26;
  let lastHudX = NaN;
  let lastHudY = NaN;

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

  // 12 deterministic outer-ring elliptical slots strictly outside workstation & HUD radius
  const BAITS_12_SLOTS = [
    // Left outer arc (6 perspective-compensated vertical bands top -> bottom)
    { angle: -1.99, side: "left", rScale: 1.04 },
    { angle: -2.54, side: "left", rScale: 1.02 },
    { angle: -2.92, side: "left", rScale: 1.00 },
    { angle:  2.98, side: "left", rScale: 1.00 },
    { angle:  2.58, side: "left", rScale: 1.02 },
    { angle:  2.16, side: "left", rScale: 1.04 },
    // Right outer arc (6 perspective-compensated vertical bands top -> bottom)
    { angle: -1.15, side: "right", rScale: 1.04 },
    { angle: -0.60, side: "right", rScale: 1.02 },
    { angle: -0.22, side: "right", rScale: 1.00 },
    { angle:  0.16, side: "right", rScale: 1.00 },
    { angle:  0.56, side: "right", rScale: 1.02 },
    { angle:  0.98, side: "right", rScale: 1.04 },
    // Extra overflow slots (13..16)
    { angle: -1.57, side: "above", rScale: 1.12 },
    { angle:  1.57, side: "below", rScale: 1.12 },
    { angle: -2.35, side: "left", rScale: 1.18 },
    { angle: -0.79, side: "right", rScale: 1.18 },
  ];

  function shortBaitPillLabel(item) {
    const rawPath = String(item?.file_path || item?.path || "");
    const fileName = rawPath.split(/[\\/]/).pop() || "";
    const baseLabel = String(item?.display_label || "").trim();
    const cat = String(item?.category || "").toLowerCase();
    if (cat.startsWith("browser-") || baseLabel.toLowerCase().endsWith(" profile")) {
      const brand = baseLabel
        ? baseLabel.replace(/\s+profile$/i, "")
        : cat.replace(/^browser-/, "").replace(/^./, (c) => c.toUpperCase());
      return fileName ? `${brand} · ${fileName}` : baseLabel || "Browser";
    }
    return baseLabel || fileName || rawPath;
  }

  function selectHomeIndividualBaits(source, targetMax = 9) {
    if (!Array.isArray(source) || source.length === 0) {
      return [];
    }
    const chosen = [];
    const seenPaths = new Set();
    const seenLabels = new Set();
    const pick = (item) => {
      if (!item || chosen.length >= targetMax) return false;
      const pKey = String(item.path || "").toLowerCase();
      if (!pKey || seenPaths.has(pKey)) return false;
      const lbl = shortBaitPillLabel(item);
      if (seenLabels.has(lbl.toLowerCase()) && source.length > targetMax) return false;
      seenPaths.add(pKey);
      seenLabels.add(lbl.toLowerCase());
      chosen.push(item);
      return true;
    };

    if (selectedPath) {
      const selItem = source.find((d) => String(d.path || "").toLowerCase() === selectedPath);
      if (selItem) pick(selItem);
    }

    const pickedGroups = new Set();
    for (const item of source) {
      const gKey = categoryGroupMeta(item.category, "").groupKey;
      if (!pickedGroups.has(gKey) && pick(item)) {
        pickedGroups.add(gKey);
      }
      if (chosen.length >= targetMax) break;
    }

    for (const item of source) {
      if (chosen.length >= targetMax) break;
      pick(item);
    }
    for (const item of source) {
      if (chosen.length >= targetMax) break;
      const pKey = String(item?.path || "").toLowerCase();
      if (pKey && !seenPaths.has(pKey)) {
        seenPaths.add(pKey);
        chosen.push(item);
      }
    }
    return chosen;
  }

  function updateOrbitTransforms(timeSec) {
    for (let i = 0; i < BUBBLE_COUNT; i += 1) {
      const b = bubbleSeeds[i];
      const ba = b.angle + timeSec * b.orbitSpeed;
      const bx = hubX + Math.cos(ba) * b.radius;
      const bz = Math.sin(ba) * b.radius * 0.72;
      const by = hubY + b.heightBase + Math.sin(timeSec * b.bobSpeed + b.phase) * 0.14;
      const pulse = b.baseScale * (0.78 + 0.32 * Math.sin(timeSec * 0.65 + b.phase));
      scratchObj.position.set(bx, by, bz);
      scratchObj.rotation.set(0, 0, 0);
      scratchObj.scale.setScalar(Math.max(0.2, pulse));
      scratchObj.updateMatrix();
      bubbleInstanced.setMatrixAt(i, scratchObj.matrix);
    }
    bubbleInstanced.instanceMatrix.needsUpdate = true;

    for (let i = 0; i < PARTICLE_COUNT; i += 1) {
      const pa = (i / PARTICLE_COUNT) * Math.PI * 2 - timeSec * 0.022;
      const rad = 1.45 + ((i * 29) % 19) * 0.095;
      const py = hubY + ((i % 7) - 3) * 0.18 + 0.08 + Math.sin(timeSec * 0.35 + i * 0.7) * 0.06;
      scratchObj.position.set(
        hubX + Math.cos(pa) * rad,
        py,
        Math.sin(pa) * rad * 0.74
      );
      scratchObj.rotation.set(pa, timeSec * 0.1 + i, 0);
      scratchObj.scale.setScalar(1.0);
      scratchObj.updateMatrix();
      partInstanced.setMatrixAt(i, scratchObj.matrix);
    }
    partInstanced.instanceMatrix.needsUpdate = true;

    const count = currentNodes.length;
    if (count === 0) {
      nodeInstanced.count = 0;
      spireInstanced.count = 0;
      packetInstanced.count = 0;
      beamGeo.setDrawRange(0, 0);
      return;
    }
    const rx = orbitRx;
    const rz = orbitRz;
    const isHomeOrbit = currentViewMode !== "baits";
    let pIdx = 0;
    let bOffset = 0;
    for (let idx = 0; idx < count; idx += 1) {
      const node = currentNodes[idx];
      const a = node.baseAngle + (isHomeOrbit ? orbitAngle : 0);
      const rs = node.rScale || 1.0;
      const ox = Math.cos(a) * rx * rs;
      const oz = Math.sin(a) * rz * rs;
      const bob = (currentViewMode === "baits" || idx === hoveredNodeIdx)
        ? 0
        : Math.sin(timeSec * 0.45 + idx * 1.3) * 0.038;
      const tiltY = oz * 0.10 + bob;
      const x = hubX + ox;
      const y = hubY + tiltY;
      const z = oz * 0.9;
      node.pos.set(x, y, z);

      // Sequential entry light-up scale (0 -> 1 over first 1.2s)
      const entryNodeProgress = reducedMotion
        ? 1.0
        : Math.max(0.0, Math.min(1.0, (entryProgress * 1.35) - idx * 0.055));
      const entryEase = entryNodeProgress * (2.0 - entryNodeProgress);

      const isSelected = Boolean(selectedPath && node.path.toLowerCase() === selectedPath);
      const threatPulse = node.threat ? (0.5 + 0.5 * Math.sin(timeSec * 6.5)) : 0;
      const hoverBoost = (idx === hoveredNodeIdx || isSelected ? 1.36 : 1.0) * (1.0 + threatPulse * 0.22);
      scratchObj.position.set(x, y, z);
      scratchObj.rotation.set(timeSec * 0.16 + idx, a * 1.2 + timeSec * 0.10, 0);
      scratchObj.scale.setScalar(Math.max(0.001, hoverBoost * entryEase));
      scratchObj.updateMatrix();
      nodeInstanced.setMatrixAt(idx, scratchObj.matrix);

      // Vertical upward light spire anchored cleanly to each node
      scratchObj.position.set(x, y, z);
      scratchObj.rotation.set(0, 0, 0);
      const spireH = (idx === hoveredNodeIdx || isSelected ? 1.45 : 1.0) * (0.85 + 0.15 * Math.sin(timeSec * 0.65 + idx)) * entryEase;
      scratchObj.scale.set(isSelected ? 1.35 : 1.0, Math.max(0.001, spireH), isSelected ? 1.35 : 1.0);
      scratchObj.updateMatrix();
      spireInstanced.setMatrixAt(idx, scratchObj.matrix);

      if (safeTestSeq.active && idx === safeTestSeq.targetIdx) {
        if (safeTestSeq.elapsed < 1.05) {
          scratchColor.setHex(currentAlertHex);
        } else if (safeTestSeq.elapsed < 2.75) {
          scratchColor.setHex(currentIceHex);
        } else {
          const blend = (safeTestSeq.elapsed - 2.75) / 0.65;
          scratchColor.setHex(currentIceHex).lerp(node.missing ? missingColor : armedColor, Math.min(1, blend));
        }
      } else if (actionSeq.active && idx === actionSeq.targetIdx) {
        const p = Math.min(1, actionSeq.elapsed / actionSeq.duration);
        const startHex = actionSeq.kind === "netcut" || actionSeq.kind === "freeze" ? currentPrimaryHex : currentAlertHex;
        scratchColor.setHex(startHex).lerp(armedColor, Math.min(1, p * 1.15));
      } else if (node.threat) {
        scratchColor.setHex(currentAlertHex).lerp(missingColor, threatPulse * 0.4);
      } else if (isSelected && currentViewMode === "baits") {
        scratchColor.setHex(currentPrimaryHex);
      } else {
        scratchColor.copy(node.missing ? missingColor : armedColor);
      }
      nodeInstanced.setColorAt(idx, scratchColor);
      spireInstanced.setColorAt(idx, scratchColor);

      // Quadratic Bezier curved telemetry arc from bait node to workstation hub (zero per-frame alloc)
      const cx = (x + hubX) * 0.5;
      const cy = Math.max(y, hubY) + 0.44;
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
        const prog = (timeSec * 0.075 + idx * 0.17 + k / PACKETS_PER_NODE) % 1.0;
        const u = 1.0 - prog;
        const px = u * u * x + 2 * u * prog * cx + prog * prog * hubX;
        const py = u * u * y + 2 * u * prog * cy + prog * prog * hubY;
        const pz = u * u * z + 2 * u * prog * cz;
        scratchObj.position.set(px, py, pz);
        scratchObj.rotation.set(0, 0, 0);
        scratchObj.scale.setScalar((0.8 + Math.sin(prog * Math.PI) * 0.55) * entryEase);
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
    spireInstanced.count = count;
    spireInstanced.instanceMatrix.needsUpdate = true;
    if (spireInstanced.instanceColor) {
      spireInstanced.instanceColor.needsUpdate = true;
    }
    packetInstanced.count = pIdx;
    packetInstanced.instanceMatrix.needsUpdate = true;
    beamAttr.needsUpdate = true;
    beamGeo.setDrawRange(0, count * ARC_SEGS * 2);
  }

  function syncNodes(decoys, missingSet, activePath) {
    lastDecoysInput = Array.isArray(decoys) ? decoys : lastDecoysInput;
    lastMissingSet = missingSet !== undefined ? missingSet : lastMissingSet;
    selectedPath = (activePath || "").toLowerCase();
    const source = Array.isArray(lastDecoysInput) ? lastDecoysInput : [];

    if (currentViewMode === "baits") {
      // Display ALL individual planted baits (up to MAX_NODES=16) on the 3D radial web
      const list = source.slice(0, MAX_NODES);
      currentNodes = list.map((item, idx) => {
        const slot = BAITS_12_SLOTS[idx % BAITS_12_SLOTS.length];
        const isMissing = lastMissingSet ? lastMissingSet.has(String(item.path || "").toLowerCase()) : false;
        const gKey = categoryGroupMeta(item.category, "").groupKey;
        return {
          path: item.path,
          groupKey: gKey,
          label: shortBaitPillLabel(item),
          missing: isMissing,
          threat: isThreatPath(item.path, gKey),
          baseAngle: slot.angle,
          pillSide: slot.side,
          rScale: slot.rScale,
          pos: new THREE.Vector3(),
        };
      });
    } else {
      const list = selectHomeIndividualBaits(source, 9);
      const count = list.length;
      currentNodes = list.map((item, idx) => {
        const isMissing = lastMissingSet ? lastMissingSet.has(String(item.path || "").toLowerCase()) : false;
        const gKey = categoryGroupMeta(item.category, "").groupKey;
        const angle = count > 0 ? (-Math.PI + (idx / count) * Math.PI * 2) : 0;
        return {
          path: item.path,
          groupKey: gKey,
          label: shortBaitPillLabel(item),
          missing: isMissing,
          threat: isThreatPath(item.path, gKey),
          baseAngle: angle,
          pillSide: "radial",
          rScale: 1.0,
          pos: new THREE.Vector3(),
        };
      });
    }

    updateOrbitTransforms(bgUniforms.uTime.value);
    rebuildPillElements();
  }

  function rebuildPillElements() {
    if (!pillsLayer) return;
    pillsLayer.replaceChildren();
    workstationHudEl = null;
    attackerTagEl = null;
    ensureWorkstationHud();
    ensureAttackerTag();
    pillButtons.length = 0;

    const shown = currentNodes.slice(0, MAX_NODES);
    shown.forEach((node, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `bait-pill${node.path.toLowerCase() === selectedPath ? " selected" : ""}${node.threat ? " threat" : ""}`;
      btn.title = node.path;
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
        selectedPath = String(node.path || "").toLowerCase();
        for (const it of pillButtons) {
          it.btn.classList.toggle("selected", it.node.path.toLowerCase() === selectedPath);
        }
        if (onSelectPill) onSelectPill(node.path);
      });
      pillsLayer.appendChild(btn);
      pillButtons.push({
        btn,
        node,
        w: 120,
        h: 26,
        curX: null,
        curY: null,
        curScale: 1.0,
        curOpacity: 1.0,
        lastX: NaN,
        lastY: NaN,
        lastScale: NaN,
        lastOpacity: NaN,
        lastZ: "",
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

    if (workstationHudEl) {
      cachedHudW = Math.max(160, workstationHudEl.offsetWidth || 220);
      cachedHudH = Math.max(24, workstationHudEl.offsetHeight || 26);
    }
    for (let i = 0; i < pillButtons.length; i += 1) {
      const it = pillButtons[i];
      it.w = Math.max(88, it.btn.offsetWidth || 112);
      it.h = Math.max(24, it.btn.offsetHeight || 26);
    }

    if (currentViewMode === "history" || currentViewMode === "incident") {
      // Pan and dim the 3D radial web cleanly toward the right side behind frosted cards
      hubXGoal = 1.95;
      hubYGoal = -0.18;
      orbitRxGoal = 2.05;
      orbitRzGoal = 1.42;
      camGoalPos.set(0.35, 5.15, 6.35);
      camTargetGoal.set(0.65, -0.10, 0);
      webDimGoal = 0.56;
      cachedBounds = null;
      return null;
    }

    if (currentViewMode === "baits") {
      const mapEl = document.getElementById("baitsMapStage");
      const mapRect = mapEl?.getBoundingClientRect();
      if (!mapRect || mapRect.width < 260 || mapRect.height < 200) {
        cachedBounds = null;
        return null;
      }
      const minX = Math.ceil(mapRect.left + 12);
      const maxX = Math.floor(mapRect.right - 12);
      const pillMinY = Math.ceil(mapRect.top + 12);
      const maxY = Math.floor(mapRect.bottom - 12);
      const openW = Math.max(260, maxX - minX);
      const openH = Math.max(180, maxY - pillMinY);
      const openCx = (minX + maxX) * 0.5;
      const openCy = (pillMinY + maxY) * 0.5;

      camGoalPos.set(0.0, 5.25, 6.45);
      const ndcX = (openCx / Math.max(1, w)) * 2.0 - 1.0;
      const ndcY = -(openCy / Math.max(1, h)) * 2.0 + 1.0;
      const halfFovTan = Math.tan(THREE.MathUtils.degToRad(camera.fov * 0.5));
      const camDist = Math.hypot(camGoalPos.y, camGoalPos.z);
      const worldSpanY = 2.0 * camDist * halfFovTan;
      const worldSpanX = worldSpanY * (w / Math.max(1, h));

      hubXGoal = Math.max(-1.6, Math.min(0.6, ndcX * worldSpanX * 0.5));
      hubYGoal = Math.max(-0.95, Math.min(0.45, ndcY * worldSpanY * 0.5 - 0.14));
      camTargetGoal.set(hubXGoal * 0.55, -0.06, 0);

      let maxPillW = 148;
      for (let i = 0; i < pillButtons.length; i += 1) {
        if (pillButtons[i].w > maxPillW) maxPillW = pillButtons[i].w;
      }
      const screenRx = Math.max(160, openW * 0.46 - maxPillW - 14);
      const screenRy = Math.max(120, openH * 0.45 - 8);
      orbitRxGoal = Math.max(1.55, Math.min(2.45, (screenRx / Math.max(1, w)) * worldSpanX));
      orbitRzGoal = Math.max(1.22, Math.min(1.82, (screenRy / Math.max(1, h)) * worldSpanY));
      orbitRx = orbitRxGoal;
      orbitRz = orbitRzGoal;
      webDimGoal = 1.0;
      syncHubPosition(hubXGoal, hubYGoal);
      cachedBounds = { w, h, minX, maxX, pillMinY, maxY, openCx, openCy };
      return cachedBounds;
    }

    const railRect = document.querySelector(".rail-sidebar")?.getBoundingClientRect();
    const heroRect = document.querySelector(".hero-copy")?.getBoundingClientRect();
    const rightRect = document.querySelector(".home-right-col")?.getBoundingClientRect();
    const sparkRect = document.querySelector(".sparkline-card")?.getBoundingClientRect();

    const minX = railRect && railRect.width > 0 && railRect.right < w * 0.4 ? Math.ceil(railRect.right + 14) : 82;
    const hasRightCol = rightRect && rightRect.width > 0 && rightRect.left > minX + 240;
    if (!hasRightCol) {
      cachedBounds = null;
      return null;
    }
    const maxX = Math.floor(rightRect.left - 14);
    const minY = 44;
    const maxY = sparkRect && sparkRect.height > 0 && sparkRect.top > 280
      ? Math.floor(sparkRect.top - 12)
      : Math.max(300, h - 180);
    const pillMinY = heroRect && heroRect.height > 0 && heroRect.bottom + 12 < maxY - 110
      ? Math.ceil(heroRect.bottom + 12)
      : Math.max(minY, Math.round(maxY * 0.34));

    const openW = Math.max(280, maxX - minX);
    const openH = Math.max(160, maxY - pillMinY);
    const openCx = (minX + maxX) * 0.5;
    const openCy = (pillMinY + maxY) * 0.5;

    camGoalPos.set(0.55, 4.95, 5.90);
    // Map open rectangle center into world coordinates at z=0 using camera radial distance
    const ndcX = (openCx / Math.max(1, w)) * 2.0 - 1.0;
    const ndcY = -(openCy / Math.max(1, h)) * 2.0 + 1.0;
    const halfFovTan = Math.tan(THREE.MathUtils.degToRad(camera.fov * 0.5));
    const camDist = Math.hypot(camBasePos.y, camBasePos.z);
    const worldSpanY = 2.0 * camDist * halfFovTan;
    const worldSpanX = worldSpanY * (w / Math.max(1, h));

    const nextHubX = Math.max(-1.6, Math.min(0.4, ndcX * worldSpanX * 0.5));
    const nextHubY = Math.max(-0.95, Math.min(0.45, ndcY * worldSpanY * 0.5 - 0.14));

    // Size fixed 3D radial ellipse comfortably inside open bounds leaving room for adjacent pills
    const maxPillHalfW = 104;
    const maxPillHalfH = 18;
    const screenRx = Math.max(120, openW * 0.42 - maxPillHalfW);
    const screenRy = Math.max(76, openH * 0.42 - maxPillHalfH);
    orbitRx = Math.max(1.18, Math.min(2.05, (screenRx / Math.max(1, w)) * worldSpanX));
    orbitRz = Math.max(1.12, Math.min(1.58, orbitRx * 0.82));
    orbitRxGoal = orbitRx;
    orbitRzGoal = orbitRz;
    hubXGoal = nextHubX;
    hubYGoal = nextHubY;
    camTargetGoal.set(nextHubX * 0.45, -0.06, 0);
    webDimGoal = 1.0;

    syncHubPosition(nextHubX, nextHubY);
    cachedBounds = { w, h, minX, maxX, pillMinY, maxY, openCx, openCy, screenRx, screenRy };
    return cachedBounds;
  }

  function updateProjectedPills(dtSec = 0.016) {
    if (!pillsLayer || pillsLayer.classList.contains("hidden")) return;
    const bounds = cachedBounds;
    if (!bounds) {
      pillsLayer.classList.add("compact-hidden");
      return;
    }
    pillsLayer.classList.remove("compact-hidden");

    const { w, h, minX, maxX, pillMinY, maxY } = bounds;
    const hud = ensureWorkstationHud();
    const hudW = cachedHudW;
    const hudH = cachedHudH;
    // Pin USER nameplate cleanly centered directly beneath the 3D workstation base
    scratchProj.copy(hudWorldAnchor).project(camera);
    const anchorScreenX = (scratchProj.x * 0.5 + 0.5) * w;
    const anchorScreenY = (-scratchProj.y * 0.5 + 0.5) * h;
    const hudX = Math.round(Math.max(minX, Math.min(maxX - hudW, anchorScreenX - hudW * 0.5)));
    const hudY = Math.round(Math.max(pillMinY, Math.min(maxY - hudH - 36, anchorScreenY)));
    if (hudX !== lastHudX || hudY !== lastHudY) {
      lastHudX = hudX;
      lastHudY = hudY;
      hud.style.transform = `translate3d(${hudX}px, ${hudY}px, 0)`;
    }

    const minZ = -orbitRz;
    const maxZ = orbitRz;
    const zRange = Math.max(0.01, maxZ - minZ);
    const gap = 7;

    scratchProj.set(hubX, hubY, 0).project(camera);
    const hubScreenX = (scratchProj.x * 0.5 + 0.5) * w;
    const hubScreenY = (-scratchProj.y * 0.5 + 0.5) * h;

    const placed = [];
    for (let i = 0; i < pillButtons.length; i += 1) {
      const item = pillButtons[i];
      const { node } = item;
      const pw = item.w;
      const ph = item.h;

      scratchProj.copy(node.pos).project(camera);
      const projX = (scratchProj.x * 0.5 + 0.5) * w;
      const projY = (-scratchProj.y * 0.5 + 0.5) * h;
      node.screenX = projX;
      node.screenY = projY;

      let rawX = projX + gap;
      let rawY = projY - ph * 0.5;
      if (node.pillSide === "radial") {
        const dx = projX - hubScreenX;
        const dy = projY - hubScreenY;
        const len = Math.max(1, Math.hypot(dx, dy));
        const ux = dx / len;
        const uy = dy / len;
        const cx = projX + ux * (pw * 0.36 + 8);
        const cy = projY + uy * (ph * 0.45 + 6);
        rawX = cx - pw * 0.5;
        rawY = cy - ph * 0.5;
      } else if (node.pillSide === "left") {
        rawX = projX - pw - gap;
      } else if (node.pillSide === "below") {
        rawX = projX - pw * 0.5;
        rawY = projY + gap;
      } else if (node.pillSide === "above") {
        rawX = projX - pw * 0.5;
        rawY = projY - ph - gap;
      }

      const tx = Math.max(minX, Math.min(maxX - pw, rawX));
      const ty = Math.max(pillMinY, Math.min(maxY - ph, rawY));
      placed.push({ item, pw, ph, x: tx, y: ty });
    }

    if (currentViewMode !== "baits" && placed.length > 1) {
      const hudPad = 8;
      const hx1 = hudX - hudPad;
      const hy1 = hudY - hudPad;
      const hx2 = hudX + hudW + hudPad;
      const hy2 = hudY + hudH + hudPad;
      for (let pass = 0; pass < 4; pass += 1) {
        for (let i = 0; i < placed.length; i += 1) {
          const p = placed[i];
          const ox = Math.min(p.x + p.pw, hx2) - Math.max(p.x, hx1);
          const oy = Math.min(p.y + p.ph, hy2) - Math.max(p.y, hy1);
          if (ox > 0 && oy > 0) {
            // Always push smoothly downward below HUD so bottom-arc pills never flip across HUD mid-Y
            p.y = hy2 + 2;
          }
          p.x = Math.max(minX, Math.min(maxX - p.pw, p.x));
          p.y = Math.max(pillMinY, Math.min(maxY - p.ph, p.y));
        }
        for (let i = 0; i < placed.length; i += 1) {
          for (let j = i + 1; j < placed.length; j += 1) {
            const a = placed[i];
            const b = placed[j];
            const sep = 4;
            const ox = Math.min(a.x + a.pw + sep, b.x + b.pw + sep) - Math.max(a.x, b.x);
            const oy = Math.min(a.y + a.ph + sep, b.y + b.ph + sep) - Math.max(a.y, b.y);
            if (ox > 0 && oy > 0) {
              const dirY = (a.y + a.ph * 0.5) <= (b.y + b.ph * 0.5) ? -1 : 1;
              const shift = (oy + 1) * 0.5;
              a.y += dirY * shift;
              b.y -= dirY * shift;
              a.x = Math.max(minX, Math.min(maxX - a.pw, a.x));
              a.y = Math.max(pillMinY, Math.min(maxY - a.ph, a.y));
              b.x = Math.max(minX, Math.min(maxX - b.pw, b.x));
              b.y = Math.max(pillMinY, Math.min(maxY - b.ph, b.y));
            }
          }
        }
      }
    }

    for (let i = 0; i < placed.length; i += 1) {
      const { item, pw, ph, x: solvedX, y: solvedY } = placed[i];
      let targetX = solvedX;
      let targetY = solvedY;
      if (currentViewMode !== "baits" && dtSec < 0.25 && item.curX !== null && item.curY !== null) {
        const dx = solvedX - item.curX;
        const dy = solvedY - item.curY;
        const dist = Math.hypot(dx, dy);
        const maxStep = 1.9;
        if (dist > maxStep) {
          const scale = maxStep / dist;
          targetX = Math.max(minX, Math.min(maxX - pw, item.curX + dx * scale));
          targetY = Math.max(pillMinY, Math.min(maxY - ph, item.curY + dy * scale));
        }
      }
      const { node, btn } = item;
      const depthNorm = Math.max(0, Math.min(1, (node.pos.z - minZ) / zRange));
      const targetScale = 0.94 + depthNorm * 0.08;
      const targetOpacity = 0.86 + depthNorm * 0.14;

      item.curX = targetX;
      item.curY = targetY;
      item.curScale = targetScale;
      item.curOpacity = targetOpacity;

      const snapX = Math.round(targetX);
      const snapY = Math.round(targetY);
      if (Number.isNaN(item.lastX) || snapX !== item.lastX || snapY !== item.lastY) {
        item.lastX = snapX;
        item.lastY = snapY;
        item.lastScale = 1.0;
        btn.style.transform = `translate3d(${snapX}px, ${snapY}px, 0)`;
      }
      if (item.lastOpacity !== targetOpacity) {
        item.lastOpacity = targetOpacity;
        btn.style.opacity = targetOpacity.toFixed(2);
      }
      const nextZ = String(Math.round(10 + depthNorm * 20));
      if (item.lastZ !== nextZ) {
        item.lastZ = nextZ;
        btn.style.zIndex = nextZ;
      }
    }

    if (attackerTagEl) {
      if (safeTestSeq.active && attackSpikeMesh.visible) {
        attackerTagEl.classList.remove("hidden");
        scratchProj.copy(attackerWorldPos).project(camera);
        const ax = Math.round(Math.max(minX + 4, Math.min(maxX - 180, (scratchProj.x * 0.5 + 0.5) * w - 82)));
        const ay = Math.round(Math.max(pillMinY + 2, Math.min(maxY - 34, (-scratchProj.y * 0.5 + 0.5) * h - 38)));
        attackerTagEl.style.transform = `translate3d(${ax}px, ${ay}px, 0)`;
      } else {
        attackerTagEl.classList.add("hidden");
      }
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
    scene.fog = isNormalMode ? null : new THREE.FogExp2(palette.bg, 0.032);
    gridBaseOpacity = isNormalMode ? 0.30 : 0.34;
    baseShieldOuterOpacity = isNormalMode ? 0.44 : 0.68;
    baseShieldInnerOpacity = isNormalMode ? 0.34 : 0.72;
    spireMat.opacity = isNormalMode ? 0.22 : 0.56;
    spireMat.blending = isNormalMode ? THREE.NormalBlending : THREE.AdditiveBlending;
    spireMat.needsUpdate = true;
    bubbleMat.opacity = isNormalMode ? 0.22 : 0.48;
    bubbleMat.blending = isNormalMode ? THREE.NormalBlending : THREE.AdditiveBlending;
    bubbleMat.needsUpdate = true;
    beamMat.opacity = isNormalMode ? 0.30 : 0.44;
    gridUniforms.uColor.value.setHex(palette.grid ?? palette.primary);
    gridUniforms.uPulseColor.value.setHex(palette.grid ?? palette.primary);
    gridUniforms.uOpacity.value = Math.min(0.6, gridBaseOpacity * (bgUniforms.uGlow.value || 1.0));
    iceCubeUniforms.uIceColor.value.setHex(palette.ice ?? palette.secondary);
    iceCubeUniforms.uIceRim.value.setHex(palette.iceRim ?? palette.primary);
    iceEdgesMat.color.setHex(palette.iceRim ?? palette.secondary);
    shockwaveMat.color.setHex(palette.ice ?? palette.secondary);
    chassisMat.color.setHex(palette.chassis);
    edgesMat.color.setHex(palette.edges);
    shieldOuterMat.color.setHex(palette.primary);
    shieldInnerMat.color.setHex(palette.secondary);
    alertWaveMat.color.setHex(palette.alert);
    beamMat.color.setHex(palette.secondary);
    packetMat.color.setHex(palette.secondary);
    applyAmbientColors(palette);
    attackArcMat.color.setHex(palette.alert);
    attackSpikeMat.color.setHex(palette.alert);
    const interceptHex = isNormalMode ? palette.primary : palette.secondary;
    counterBeamMat.color.setHex(interceptHex);
    containmentCageMat.color.setHex(interceptHex);
    currentPrimaryHex = palette.primary;
    currentSecondaryHex = palette.secondary;
    currentAlertHex = palette.alert;
    currentIceHex = palette.ice ?? palette.secondary;
    currentIceRimHex = palette.iceRim ?? palette.primary;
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

  function triggerSafeTestSequence(optsOrMs) {
    const opts = typeof optsOrMs === "object" && optsOrMs !== null ? optsOrMs : {};
    if (reducedMotion || currentNodes.length === 0) {
      if (typeof opts.onPhase === "function") opts.onPhase("frozen", 0);
      if (typeof opts.onComplete === "function") opts.onComplete();
      return;
    }
    actionSeq.active = false;
    const targetIdx = currentNodes.length > 2 ? 1 : 0;
    const tgt = currentNodes[targetIdx];
    safeTestSeq.active = true;
    safeTestSeq.elapsed = 0;
    safeTestSeq.duration = opts.duration || 3.4;
    safeTestSeq.targetIdx = targetIdx;
    safeTestSeq.phase = "approach";
    safeTestSeq.processLabel = opts.processLabel || "tripwire-agent.exe";
    safeTestSeq.baitLabel = tgt?.label || "decoy bait";
    safeTestSeq.onPhase = typeof opts.onPhase === "function" ? opts.onPhase : null;
    safeTestSeq.onComplete = typeof opts.onComplete === "function" ? opts.onComplete : null;
    // Spawn crimson attacker outside the outer radial web ring on the target's side
    const outAngle = tgt.baseAngle + (tgt.pos.x >= hubX ? -0.32 : 0.32);
    safeTestSeq.spawnX = hubX + Math.cos(outAngle) * 3.85;
    safeTestSeq.spawnY = hubY + 0.52;
    safeTestSeq.spawnZ = Math.sin(outAngle) * 2.55;
    if (attackerTagTextEl) attackerTagTextEl.textContent = "A harmless fake stealer";
    if (attackerTagEl) attackerTagEl.classList.remove("frozen");
    alertWaveProgress = 0.0;
    boostUntil = performance.now() + 3600;
    if (safeTestSeq.onPhase) safeTestSeq.onPhase("approach", 0, safeTestSeq.baitLabel);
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
    const accentHex = isNormalMode ? currentPrimaryHex : currentSecondaryHex;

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
      containmentCageMat.color.setHex(currentAlertHex);
      containmentCageMat.opacity = fade * 0.85;
      containmentCageMesh.visible = fade > 0.08;
      shieldOuterMat.color.setHex(p < 0.4 ? currentAlertHex : accentHex);
      shieldInnerMat.color.setHex(accentHex);
      shieldOuterRing.rotation.z += dtSec * (2.2 * fade);
    } else if (actionSeq.kind === "netcut" || actionSeq.kind === "freeze") {
      // Containment counter-beam + perimeter lock ring
      attackSpikeMesh.visible = false;
      updateCounterBeam(tx, ty, tz, accentHex, Math.sin(p * Math.PI) * 0.92);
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
    alertWaveMat.color.setHex(actionSeq.kind === "kill" ? currentAlertHex : accentHex);
  }

  function updateCounterBeam(tx, ty, tz, colorHex, opacity) {
    counterBeamArr[0] = hubX;
    counterBeamArr[1] = hubY + 0.14;
    counterBeamArr[2] = 0;
    counterBeamArr[3] = tx;
    counterBeamArr[4] = ty;
    counterBeamArr[5] = tz;
    counterBeamAttr.needsUpdate = true;
    counterBeamLine.visible = true;
    counterBeamMat.color.setHex(colorHex);
    counterBeamMat.opacity = opacity;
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
      iceCubeMesh.visible = false;
      iceEdgesLines.visible = false;
      shockwaveMesh.visible = false;
      if (attackerTagEl) attackerTagEl.classList.add("hidden");
      shieldOuterMat.color.setHex(currentPrimaryHex);
      shieldInnerMat.color.setHex(currentSecondaryHex);
      const doneCb = safeTestSeq.onComplete;
      safeTestSeq.onComplete = null;
      safeTestSeq.onPhase = null;
      if (doneCb) doneCb();
      return;
    }

    const sx = safeTestSeq.spawnX;
    const sy = safeTestSeq.spawnY;
    const sz = safeTestSeq.spawnZ;
    const tx = tgt.pos.x;
    const ty = tgt.pos.y;
    const tz = tgt.pos.z;
    const midX = (sx + tx) * 0.5;
    const midY = Math.max(sy, ty) + 0.35;
    const midZ = (sz + tz) * 0.5;

    // Update crimson attack arc along the web (0 alloc)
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

    if (el < 1.05) {
      // Phase 1: Crimson attacker travels inward along the web (0.0 - 1.05s)
      const p = Math.min(1.0, el / 1.05);
      const ease = 1.0 - Math.pow(1.0 - p, 2.5);
      const u = 1.0 - ease;
      const ax = u * u * sx + 2 * u * ease * midX + ease * ease * tx;
      const ay = u * u * sy + 2 * u * ease * midY + ease * ease * ty;
      const az = u * u * sz + 2 * u * ease * midZ + ease * ease * tz;
      attackSpikeMesh.position.set(ax, ay, az);
      attackerWorldPos.set(ax, ay + 0.16, az);
      attackSpikeMesh.rotation.set(el * 6.5, el * 5.0, 0);
      attackSpikeMesh.scale.setScalar(1.05 + Math.sin(p * Math.PI) * 0.25);
      attackSpikeMat.opacity = 0.96;
      attackArcMat.opacity = 0.25 + p * 0.72;
      counterBeamLine.visible = false;
      containmentCageMesh.visible = false;
      iceCubeMesh.visible = false;
      iceEdgesLines.visible = false;
      shockwaveMesh.visible = false;
      alertWaveMat.color.setHex(currentAlertHex);
    } else if (el < 2.75) {
      // Phase 2: Impact Shockwave + Frosted 3D Ice-Cube Freeze (1.05 - 2.75s)
      if (safeTestSeq.phase !== "frozen") {
        safeTestSeq.phase = "frozen";
        webPulseProgress = 0.0;
        if (attackerTagTextEl) attackerTagTextEl.textContent = `${safeTestSeq.processLabel} · Frozen`;
        if (attackerTagEl) attackerTagEl.classList.add("frozen");
        if (safeTestSeq.onPhase) safeTestSeq.onPhase("frozen", el, safeTestSeq.baitLabel);
      }
      const p = (el - 1.05) / 1.70;
      const snapP = Math.min(1.0, (el - 1.05) / 0.20);
      const cubeScale = 1.42 - 0.42 * (1.0 - Math.pow(1.0 - snapP, 3));
      const frozenY = ty + 0.14;

      // Freeze crimson attacker stationary inside the ice cube
      attackSpikeMesh.position.set(tx, frozenY, tz);
      attackerWorldPos.set(tx, frozenY + 0.22, tz);
      attackSpikeMesh.rotation.set(0.45, 0.85, 0.2);
      attackSpikeMesh.scale.setScalar(0.92);
      attackSpikeMat.opacity = 0.95;
      attackArcMat.opacity = Math.max(0.08, 0.65 * (1.0 - p * 0.85));

      // Counter-beam from workstation hub to impacted node
      updateCounterBeam(tx, ty, tz, currentIceHex, Math.max(0.2, 0.92 - p * 0.45));

      // Expanding ice-blue/cyan shockwave ring across the radial web
      const shockP = Math.min(1.0, (el - 1.05) / 0.95);
      if (shockP < 1.0) {
        shockwaveMesh.visible = true;
        shockwaveMesh.position.set(tx, ty - 0.04, tz);
        shockwaveMesh.scale.setScalar(0.6 + shockP * 8.2);
        shockwaveMat.opacity = (1.0 - shockP) * 0.88;
      } else {
        shockwaveMesh.visible = false;
      }

      // Snap translucent glowing 3D Frosted Ice Cube around crimson attacker
      iceCubeMesh.visible = true;
      iceEdgesLines.visible = true;
      iceCubeMesh.position.set(tx, frozenY, tz);
      iceEdgesLines.position.set(tx, frozenY, tz);
      const rotY = 0.35 + (el - 1.05) * 0.22;
      iceCubeMesh.rotation.set(0.18, rotY, 0.08);
      iceEdgesLines.rotation.set(0.18, rotY, 0.08);
      iceCubeMesh.scale.setScalar(cubeScale);
      iceEdgesLines.scale.setScalar(cubeScale);
      iceCubeUniforms.uOpacity.value = Math.min(1.0, snapP * 1.25);
      iceEdgesMat.opacity = Math.min(0.98, snapP * 1.15);

      containmentCageMesh.visible = false;
      shieldOuterMat.color.setHex(currentIceHex);
      shieldInnerMat.color.setHex(currentIceRimHex);
      shieldOuterMat.opacity = 0.9;
      shieldInnerMat.opacity = 0.94;
      shieldOuterRing.rotation.z += dtSec * 1.2;
      shieldInnerRing.rotation.z -= dtSec * 1.6;
      alertWaveMat.color.setHex(currentIceHex);
    } else {
      // Phase 3: Clean settle & dissolve (2.75 - 3.40s)
      if (safeTestSeq.phase !== "done") {
        safeTestSeq.phase = "done";
        if (safeTestSeq.onPhase) safeTestSeq.onPhase("done", el, safeTestSeq.baitLabel);
      }
      const p = (el - 2.75) / (safeTestSeq.duration - 2.75);
      const fade = Math.max(0.0, 1.0 - p);
      const frozenY = ty + 0.14 + p * 0.18;
      attackSpikeMesh.position.set(tx, frozenY, tz);
      attackerWorldPos.set(tx, frozenY + 0.22, tz);
      attackSpikeMesh.scale.setScalar(Math.max(0.01, 0.92 * fade));
      attackSpikeMat.opacity = fade * 0.85;
      attackArcMat.opacity = fade * 0.25;
      counterBeamLine.visible = fade > 0.05;
      counterBeamMat.opacity = fade * 0.65;
      shockwaveMesh.visible = false;

      iceCubeMesh.position.set(tx, frozenY, tz);
      iceEdgesLines.position.set(tx, frozenY, tz);
      iceCubeMesh.scale.setScalar(1.0 + p * 0.24);
      iceEdgesLines.scale.setScalar(1.0 + p * 0.24);
      iceCubeMesh.visible = fade > 0.04;
      iceEdgesLines.visible = fade > 0.04;
      iceCubeUniforms.uOpacity.value = fade;
      iceEdgesMat.opacity = fade * 0.92;

      scratchColor.setHex(currentIceHex).lerp(armedColor, p);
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

  function setViewMode(viewName) {
    const prevMode = currentViewMode;
    currentViewMode = viewName || "home";
    const showCanvas =
      currentViewMode === "home"
      || currentViewMode === "history"
      || currentViewMode === "incident"
      || (currentViewMode === "baits" && baitsMapMode);
    const showPills =
      currentViewMode === "home"
      || (currentViewMode === "baits" && baitsMapMode);

    viewActive = showCanvas;
    if (canvas) {
      canvas.classList.toggle("scene-hidden", !showCanvas);
      canvas.classList.toggle("scene-dimmed", currentViewMode === "history" || currentViewMode === "incident");
    }
    if (pillsLayer) {
      pillsLayer.classList.toggle("hidden", !showPills);
    }
    if ((prevMode === "baits") !== (currentViewMode === "baits")) {
      syncNodes(lastDecoysInput, lastMissingSet, selectedPath);
    } else if (showPills) {
      measureOpenBounds();
      updateProjectedPills(1.0);
    } else {
      measureOpenBounds();
    }
    paused = document.hidden || !showCanvas || !windowActive;
    if (paused) {
      stopLoop();
    } else {
      renderFrame(performance.now());
      startLoop();
    }
  }

  function setBaitsMapMode(enabled) {
    baitsMapMode = Boolean(enabled);
    if (currentViewMode === "baits") {
      setViewMode("baits");
    }
  }

  function setPillsVisible(visible) {
    setViewMode(visible ? "home" : "settings");
  }

  function renderFrame(now) {
    const dtMs = Math.min(100, Math.max(1, now - lastTime));
    lastTime = now;
    const dtSec = dtMs * 0.001;

    if (!reducedMotion) {
      bgUniforms.uTime.value += dtSec;
      const t = bgUniforms.uTime.value;
      bgUniforms.uChroma.value += (activeChroma - bgUniforms.uChroma.value) * Math.min(1, dtSec * 4.2);

      // Smooth entry camera glide & sequential node light-up
      if (entryProgress < 1.0) {
        entryProgress = Math.min(1.0, entryProgress + dtSec * 0.85);
      }

      // Smooth choreography interpolation across Home / Baits / History / Incident
      const choreoDamp = 1 - Math.exp(-5.2 * dtSec);
      if (currentViewMode === "history" || currentViewMode === "incident") {
        syncHubPosition(
          hubX + (hubXGoal - hubX) * choreoDamp,
          hubY + (hubYGoal - hubY) * choreoDamp
        );
        orbitRx += (orbitRxGoal - orbitRx) * choreoDamp;
        orbitRz += (orbitRzGoal - orbitRz) * choreoDamp;
      }
      gridUniforms.uWebDim.value += (webDimGoal - gridUniforms.uWebDim.value) * choreoDamp;

      if (webPulseProgress < 1.0) {
        webPulseProgress = Math.min(1.0, webPulseProgress + dtSec * 0.92);
        gridUniforms.uPulseRadius.value = webPulseProgress * 5.4;
        gridUniforms.uPulseStrength.value = (1.0 - webPulseProgress) * 1.15;
      } else {
        // Calm 4s ease-out ambient sonar ring pulse
        const sonarPhase = (t % 4.0) / 4.0;
        const easeOut = 1.0 - Math.pow(1.0 - sonarPhase, 2.2);
        gridUniforms.uPulseRadius.value = 0.6 + easeOut * 4.55;
        gridUniforms.uPulseStrength.value = (1.0 - sonarPhase) * 0.26;
      }

      // Calm relaxed ambient orbital drift (~0.035 rad/s) with gentle hover slow-down
      const targetVel = hoveredNodeIdx >= 0 ? 0.008 : 0.035;
      orbitVelocity += (targetVel - orbitVelocity) * (1 - Math.exp(-6.0 * dtSec));
      orbitAngle += dtSec * orbitVelocity;
      themeGlideKick = Math.max(0, themeGlideKick - dtSec * 1.4);

      // Dual counter-rotating holographic shield rings with subtle emissive breath
      shieldOuterRing.rotation.z += dtSec * (0.06 + themeGlideKick * 1.2);
      shieldInnerRing.rotation.z -= dtSec * (0.085 + themeGlideKick * 1.4);
      const breath = 0.88 + 0.12 * Math.sin(t * 0.65);
      shieldOuterMat.opacity = baseShieldOuterOpacity * breath;
      shieldInnerMat.opacity = baseShieldInnerOpacity * (0.9 + 0.1 * Math.cos(t * 0.65));
      shieldInnerRing.position.y = Math.sin(t * 0.4) * 0.025;
      workstationGroup.rotation.y = Math.sin(t * 0.14) * 0.10 + dragYaw * 0.35;
      gridLines.rotation.y += dtSec * 0.008;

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
      camBasePos.lerp(camGoalPos, camDamp);
      camTarget.lerp(camTargetGoal, camDamp);
      const desiredX = camBasePos.x + pointerX + dragYaw * 1.3 + hoverX;
      const desiredY = camBasePos.y - pointerY + dragPitch * 0.85 + hoverY + themeGlideKick * 0.24;
      const desiredZ = camBasePos.z;
      camera.position.x += (desiredX - camera.position.x) * camDamp;
      camera.position.y += (desiredY - camera.position.y) * camDamp;
      camera.position.z += (desiredZ - camera.position.z) * camDamp;
      camera.lookAt(camTarget);
      if (pillsLayer && !pillsLayer.classList.contains("hidden") && !paused) {
        updateProjectedPills(dtSec);
      }
    } else {
      entryProgress = 1.0;
      camera.position.copy(camGoalPos);
      camTarget.copy(camTargetGoal);
      camera.lookAt(camTarget);
      updateOrbitTransforms(bgUniforms.uTime.value);
      if (pillsLayer && !pillsLayer.classList.contains("hidden")) {
        updateProjectedPills(1.0);
      }
    }

    if (!downgraded) {
      if (dtMs > 42) slowFrameCount += 1;
      else slowFrameCount = 0;
      if (slowFrameCount >= 18) {
        downgraded = true;
        activeDpr = Math.min(getTargetDpr(), 1.5);
        renderer.setPixelRatio(activeDpr);
        renderer.setSize(window.innerWidth, window.innerHeight, false);
        bgUniforms.uComplexity.value = 2.0;
      }
    }

    renderer.render(scene, camera);
  }

  const TARGET_FRAME_MS = 1000 / 60;
  function animate(now) {
    if (paused || contextLost) return;
    rafId = window.requestAnimationFrame(animate);
    if (lastRenderAt && now - lastRenderAt < 15.6) {
      return;
    }
    lastRenderAt = lastRenderAt ? now - ((now - lastRenderAt) % TARGET_FRAME_MS) : now;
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
    activeDpr = downgraded ? Math.min(getTargetDpr(), 1.5) : getTargetDpr();
    renderer.setPixelRatio(activeDpr);
    renderer.setSize(window.innerWidth, window.innerHeight, false);
    measureOpenBounds();
    updateProjectedPills(1.0);
  }

  function syncPauseState() {
    paused = document.hidden || !viewActive || !windowActive || window.innerWidth === 0 || window.innerHeight === 0;
    if (paused) stopLoop();
    else startLoop();
  }

  function onVisibility() {
    syncPauseState();
  }

  function onWindowBlur() {
    windowActive = false;
    syncPauseState();
  }

  function onWindowFocus() {
    windowActive = true;
    syncPauseState();
  }

  function onPageHide() {
    windowActive = false;
    syncPauseState();
  }

  function onPageShow() {
    windowActive = true;
    syncPauseState();
  }

  function setWindowFocused(focused) {
    windowActive = Boolean(focused);
    syncPauseState();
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

  let obstacleObserver = null;
  if (typeof ResizeObserver === "function") {
    obstacleObserver = new ResizeObserver(() => {
      measureOpenBounds();
      updateProjectedPills(1.0);
    });
    for (const sel of [".rail-sidebar", ".hero-copy", ".home-right-col", ".sparkline-card", "#baitsMapStage"]) {
      const el = document.querySelector(sel);
      if (el) obstacleObserver.observe(el);
    }
  }

  window.addEventListener("resize", onResize);
  window.addEventListener("pointerdown", onPointerDown, { passive: true });
  window.addEventListener("pointermove", onPointerMove, { passive: true });
  window.addEventListener("pointerup", onPointerUp, { passive: true });
  window.addEventListener("blur", onWindowBlur);
  window.addEventListener("focus", onWindowFocus);
  window.addEventListener("pagehide", onPageHide);
  window.addEventListener("pageshow", onPageShow);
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
      bubbleCount: bubbleInstanced.count,
      particleCount: partInstanced.count,
      packetCount: packetInstanced.count,
    };
  };

  return {
    setTheme,
    setBrightness,
    setDecoys: syncNodes,
    setHostIdentity,
    setPillsVisible,
    setViewMode,
    setBaitsMapMode,
    setWindowFocused,
    refreshLayout: () => {
      measureOpenBounds();
      updateProjectedPills(1.0);
    },
    triggerChromaPulse,
    triggerSafeTestSequence,
    triggerActionSequence,
    setActiveThreat,
    getPillAlignAudit: () => {
      const layerRect = pillsLayer?.getBoundingClientRect();
      return pillButtons.map((item) => {
        const r = item.btn.getBoundingClientRect();
        const cx = r.left + r.width * 0.5;
        const cy = r.top + r.height * 0.5;
        const dx = cx - (item.node.screenX ?? cx);
        const dy = cy - (item.node.screenY ?? cy);
        const edgeDist = Math.max(
          0,
          (item.node.screenX ?? cx) < r.left ? r.left - item.node.screenX
            : (item.node.screenX ?? cx) > r.right ? item.node.screenX - r.right : 0,
          (item.node.screenY ?? cy) < r.top ? r.top - item.node.screenY
            : (item.node.screenY ?? cy) > r.bottom ? item.node.screenY - r.bottom : 0
        );
        return {
          label: item.node.label,
          dotX: Math.round(item.node.screenX ?? 0),
          dotY: Math.round(item.node.screenY ?? 0),
          pillCx: Math.round(cx),
          pillCy: Math.round(cy),
          centerDistPx: Math.round(Math.hypot(dx, dy)),
          edgeGapPx: Math.round(edgeDist),
          inLayer: Boolean(layerRect && r.width > 0),
        };
      });
    },
    dispose() {
      stopLoop();
      if (obstacleObserver) obstacleObserver.disconnect();
      window.removeEventListener("resize", onResize);
      window.removeEventListener("pointerdown", onPointerDown);
      window.removeEventListener("pointermove", onPointerMove);
      window.removeEventListener("pointerup", onPointerUp);
      window.removeEventListener("blur", onWindowBlur);
      window.removeEventListener("focus", onWindowFocus);
      window.removeEventListener("pagehide", onPageHide);
      window.removeEventListener("pageshow", onPageShow);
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
      spireTex.dispose();
      spireGeo.dispose();
      spireMat.dispose();
      iceCubeGeo.dispose();
      iceCubeMat.dispose();
      iceEdgesGeo.dispose();
      iceEdgesMat.dispose();
      shockwaveGeo.dispose();
      shockwaveMat.dispose();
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
