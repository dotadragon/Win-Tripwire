import * as THREE from "three";

const THEMES = {
  normal: {
    primary: 0xd4af6a,
    secondary: 0x14b8a6,
    secondaryBright: 0x2dd4bf,
    alert: 0xff5d73,
    ice: 0x7dd3fc,
    iceRim: 0xe0f2fe,
    bg: 0x0c0e11,
    grid: 0xd4af6a,
    chassis: 0x14171b,
    edges: 0xd4af6a,
    chroma: 0.0,
    isNormal: true,
  },
  emerald_matrix: {
    primary: 0xd4af6a,
    secondary: 0x14b8a6,
    secondaryBright: 0x2dd4bf,
    alert: 0xff5d73,
    ice: 0x7dd3fc,
    iceRim: 0xe0f2fe,
    bg: 0x0c0e11,
    grid: 0xd4af6a,
    chassis: 0x14171b,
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
    vec2 centerDelta = (vUv - vec2(0.46, 0.50)) * vec2(1.35, 1.0);
    float dist = length(centerDelta);
    vec3 outerCol = vec3(0.031, 0.035, 0.043);
    vec3 midCol = vec3(0.047, 0.055, 0.067);
    vec3 centerCol = vec3(0.067, 0.078, 0.098);
    float innerBlend = exp(-dist * dist * 2.8);
    float outerBlend = 1.0 - smoothstep(0.28, 0.92, dist);
    vec3 col = mix(outerCol, midCol, outerBlend);
    col = mix(col, centerCol, innerBlend);
    gl_FragColor = vec4(col, 1.0);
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
  float innerGlow = 0.65 + 0.35 * (1.0 - smoothstep(0.5, 2.6, dist));
  float fade = 1.0 - smoothstep(0.85, 5.5, dist);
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
  float wave = 1.0 - smoothstep(0.0, 0.048, abs(uv.y - waveY));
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
  const MAX_PIXEL_BUDGET = 8_500_000;
  const getTargetDpr = () => {
    const dpr = window.devicePixelRatio || 1;
    const area = Math.max(1, window.innerWidth * window.innerHeight);
    return Math.max(1, Math.min(dpr, 2.5, Math.sqrt(MAX_PIXEL_BUDGET / area)));
  };
  let activeDpr = getTargetDpr();
  renderer.setPixelRatio(activeDpr);
  renderer.setSize(window.innerWidth, window.innerHeight, false);
  renderer.setClearColor(THEMES.normal.bg, 1);

  window.__TRIPWIRE_RENDERER__ = renderer;

  const scene = new THREE.Scene();
  scene.fog = null;

  // Lightweight directional tonal lighting for dimensional workstation chassis & faceted diamonds (no postprocessing)
  const hemiLight = new THREE.HemisphereLight(0xf2f4f8, 0x161a22, 0.85);
  scene.add(hemiLight);
  const keyLight = new THREE.DirectionalLight(0xfff1d6, 1.4);
  keyLight.position.set(3.4, 5.8, 4.2);
  scene.add(keyLight);
  const rimLight = new THREE.DirectionalLight(0x7ee7da, 0.58);
  rimLight.position.set(-4.0, 2.4, -2.6);
  scene.add(rimLight);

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

  // Reusable single offscreen radial-gradient glow texture for lightweight volumetric Sprite halos
  const glowCanvas = document.createElement("canvas");
  glowCanvas.width = 128;
  glowCanvas.height = 128;
  const glowCtx = glowCanvas.getContext("2d");
  if (glowCtx) {
    const grad = glowCtx.createRadialGradient(64, 64, 0, 64, 64, 64);
    grad.addColorStop(0.0, "rgba(255,255,255,0.68)");
    grad.addColorStop(0.28, "rgba(255,255,255,0.28)");
    grad.addColorStop(0.62, "rgba(255,255,255,0.06)");
    grad.addColorStop(1.0, "rgba(255,255,255,0.0)");
    glowCtx.fillStyle = grad;
    glowCtx.fillRect(0, 0, 128, 128);
  }
  const glowTexture = new THREE.CanvasTexture(glowCanvas);
  glowTexture.needsUpdate = true;

  const coreGlowMat = new THREE.SpriteMaterial({
    map: glowTexture,
    color: THEMES.normal.secondary,
    transparent: true,
    opacity: 0.28,
    blending: THREE.AdditiveBlending,
    depthWrite: false,
  });
  const coreGlowSprite = new THREE.Sprite(coreGlowMat);
  coreGlowSprite.position.set(0, 0.35, 0);
  coreGlowSprite.scale.set(5.4, 3.6, 1);
  workstationGroup.add(coreGlowSprite);

  const ambientGlowMat = new THREE.SpriteMaterial({
    map: glowTexture,
    color: THEMES.normal.primary,
    transparent: true,
    opacity: 0.14,
    blending: THREE.AdditiveBlending,
    depthWrite: false,
  });
  const ambientGlowSprite = new THREE.Sprite(ambientGlowMat);
  ambientGlowSprite.position.set(0, -0.55, -0.4);
  ambientGlowSprite.scale.set(14.0, 8.2, 1);
  workstationGroup.add(ambientGlowSprite);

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
  const chassisMat = new THREE.MeshLambertMaterial({
    color: THEMES.normal.chassis,
    emissive: 0x090b0e,
    polygonOffset: true,
    polygonOffsetFactor: 1,
    polygonOffsetUnits: 1,
  });
  workstationGroup.add(new THREE.Mesh(chassisGeo, chassisMat));

  // WTW 01F-C2: Champagne Gold workstation detail pass. New meshes are NOT part
  // of c1ProjectStation bounds (only screenMesh/chassisGeo/edgesGeo count), so
  // the C1.1 pill/HUD collision layout is unchanged.
  const c2GoldMat = new THREE.MeshStandardMaterial({
    color: 0xd8b98a,
    metalness: 0.85,
    roughness: 0.32,
    emissive: 0x1a1206,
  });
  const c2TrimParts = [];
  pushNormalizedPart(c2TrimParts, new THREE.BoxGeometry(1.5, 0.026, 0.02), [0, -0.025, -0.105], [-0.05, 0, 0]);
  pushNormalizedPart(c2TrimParts, new THREE.BoxGeometry(1.5, 0.02, 0.02), [0, 0.868, -0.105], [-0.05, 0, 0]);
  const c2TrimGeo = mergeNormalizedParts(c2TrimParts);
  for (const part of c2TrimParts) part.dispose();
  workstationGroup.add(new THREE.Mesh(c2TrimGeo, c2GoldMat));

  const c2KeyParts = [];
  for (let c2Row = 0; c2Row < 4; c2Row += 1) {
    for (let c2Col = 0; c2Col < 12; c2Col += 1) {
      const c2Kx = -0.68 + c2Col * 0.104 + (c2Row % 2) * 0.012;
      const c2Kz = 0.25 + c2Row * 0.08;
      pushNormalizedPart(c2KeyParts, new THREE.BoxGeometry(0.088, 0.022, 0.062), [c2Kx, -0.342, c2Kz], [0.09, 0, 0]);
    }
  }
  pushNormalizedPart(c2KeyParts, new THREE.BoxGeometry(0.56, 0.02, 0.06), [-0.14, -0.34, 0.55], [0.09, 0, 0]);
  const c2KeyGeo = mergeNormalizedParts(c2KeyParts);
  for (const part of c2KeyParts) part.dispose();
  const c2KeyMat = new THREE.MeshLambertMaterial({ color: 0x2b2f36, emissive: 0x05070a });
  workstationGroup.add(new THREE.Mesh(c2KeyGeo, c2KeyMat));

  const c2LedGeo = new THREE.CircleGeometry(0.014, 12);
  const c2LedMat = new THREE.MeshBasicMaterial({ color: THEMES.normal.secondary });
  const c2LedMesh = new THREE.Mesh(c2LedGeo, c2LedMat);
  c2LedMesh.position.set(0.72, -0.025, -0.1);
  c2LedMesh.rotation.x = -0.05;
  workstationGroup.add(c2LedMesh);

  const c2ShadowCanvas = document.createElement("canvas");
  c2ShadowCanvas.width = 128;
  c2ShadowCanvas.height = 128;
  const c2ShadowCtx = c2ShadowCanvas.getContext("2d");
  if (c2ShadowCtx) {
    const c2Grad = c2ShadowCtx.createRadialGradient(64, 64, 4, 64, 64, 64);
    c2Grad.addColorStop(0.0, "rgba(0,0,0,0.42)");
    c2Grad.addColorStop(0.55, "rgba(0,0,0,0.18)");
    c2Grad.addColorStop(1.0, "rgba(0,0,0,0.0)");
    c2ShadowCtx.fillStyle = c2Grad;
    c2ShadowCtx.fillRect(0, 0, 128, 128);
  }
  const c2ShadowTex = new THREE.CanvasTexture(c2ShadowCanvas);
  c2ShadowTex.needsUpdate = true;
  const c2ShadowMat = new THREE.MeshBasicMaterial({ map: c2ShadowTex, transparent: true, depthWrite: false });
  const c2ShadowGeo = new THREE.PlaneGeometry(4.2, 2.8);
  const c2ShadowMesh = new THREE.Mesh(c2ShadowGeo, c2ShadowMat);
  c2ShadowMesh.rotation.x = -Math.PI / 2;
  c2ShadowMesh.position.set(0.1, -1.58, 0.15);
  workstationGroup.add(c2ShadowMesh);


  const edgesGeo = new THREE.EdgesGeometry(chassisGeo, 24);
  const edgesMat = new THREE.LineBasicMaterial({
    color: THEMES.normal.edges,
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

  // Faceted diamond/octahedron bait nodes + subtle upward light spires
  const nodeGeo = new THREE.OctahedronGeometry(0.068, 0);
  const nodeMat = new THREE.MeshLambertMaterial({
    color: 0xffffff,
    flatShading: true,
  });
  const nodeInstanced = new THREE.InstancedMesh(nodeGeo, nodeMat, MAX_NODES);
  nodeInstanced.count = 0;
  scene.add(nodeInstanced);

  const spireTexData = new Uint8Array(32 * 4);
  for (let i = 0; i < 32; i += 1) {
    const t = i / 31;
    // DataTexture row 0 is bottom (base of cylinder) -> fade smoothly upward
    const alpha = Math.round(Math.pow(1.0 - t, 2.4) * 150);
    spireTexData[i * 4] = 255;
    spireTexData[i * 4 + 1] = 255;
    spireTexData[i * 4 + 2] = 255;
    spireTexData[i * 4 + 3] = alpha;
  }
  const spireTex = new THREE.DataTexture(spireTexData, 1, 32, THREE.RGBAFormat);
  spireTex.needsUpdate = true;
  const spireGeo = new THREE.CylinderGeometry(0.003, 0.018, 0.32, 8, 1, true);
  spireGeo.translate(0, 0.16, 0);
  const spireMat = new THREE.MeshBasicMaterial({
    color: 0xffffff,
    map: spireTex,
    transparent: true,
    opacity: 0.16,
    depthWrite: false,
    side: THREE.DoubleSide,
  });
  const spireInstanced = new THREE.InstancedMesh(spireGeo, spireMat, MAX_NODES);
  spireInstanced.count = 0;
  scene.add(spireInstanced);

  const PACKETS_PER_NODE = 1;
  const PACKET_COUNT = MAX_NODES * PACKETS_PER_NODE;
  const packetGeo = new THREE.SphereGeometry(0.011, 8, 8);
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
  const armedColor = new THREE.Color(THEMES.normal.secondaryBright);
  const spireArmedColor = new THREE.Color(THEMES.normal.secondary);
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
      const a = node.baseAngle + orbitAngle;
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

      // Sequential entry light-up scale (every node reaches 1.0 cleanly when entryProgress === 1.0)
      const staggerDelay = Math.min(0.45, idx * 0.03);
      const entryNodeProgress = reducedMotion
        ? 1.0
        : Math.max(0.0, Math.min(1.0, (entryProgress - staggerDelay) / (1.0 - staggerDelay)));
      const entryEase = entryNodeProgress * (2.0 - entryNodeProgress);

      const isSelected = Boolean(selectedPath && node.path.toLowerCase() === selectedPath);
      const threatPulse = node.threat ? (0.5 + 0.5 * Math.sin(timeSec * 6.5)) : 0;
      const hoverBoost = (idx === hoveredNodeIdx || isSelected ? 1.36 : 1.0) * (1.0 + threatPulse * 0.22);
      scratchObj.position.set(x, y, z);
      scratchObj.rotation.set(0, a + timeSec * 0.08 + idx * 0.35, 0);
      scratchObj.scale.setScalar(Math.max(0.001, hoverBoost * entryEase));
      scratchObj.updateMatrix();
      nodeInstanced.setMatrixAt(idx, scratchObj.matrix);

      // Subtle vertical light spire anchored cleanly to each node
      scratchObj.position.set(x, y, z);
      scratchObj.rotation.set(0, 0, 0);
      const spireH = (idx === hoveredNodeIdx || isSelected ? 1.28 : 1.0) * (0.88 + 0.12 * Math.sin(timeSec * 0.65 + idx)) * entryEase;
      scratchObj.scale.set(isSelected ? 1.2 : 1.0, Math.max(0.001, spireH), isSelected ? 1.2 : 1.0);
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
      spireInstanced.setColorAt(
        idx,
        (!node.threat && !node.missing && !(isSelected && currentViewMode === "baits") && !safeTestSeq.active && !actionSeq.active)
          ? spireArmedColor
          : scratchColor
      );

      // Quadratic Bezier curved telemetry arc from bait node to slight perimeter offset at workstation base (zero per-frame alloc)
      const dirX = x - hubX;
      const dirZ = z;
      const dirLen = Math.max(0.001, Math.hypot(dirX, dirZ));
      const baseOffR = 0.36;
      const endX = hubX + (dirX / dirLen) * baseOffR;
      const endY = hubY - 0.10;
      const endZ = (dirZ / dirLen) * (baseOffR * 0.85);
      const cx = (x + endX) * 0.5;
      const cy = Math.max(y, endY) + 0.38;
      const cz = (z + endZ) * 0.5;
      for (let s = 0; s < ARC_SEGS; s += 1) {
        const t0 = s / ARC_SEGS;
        const t1 = (s + 1) / ARC_SEGS;
        const u0 = 1.0 - t0;
        const u1 = 1.0 - t1;
        beamArr[bOffset] = u0 * u0 * x + 2 * u0 * t0 * cx + t0 * t0 * endX;
        beamArr[bOffset + 1] = u0 * u0 * y + 2 * u0 * t0 * cy + t0 * t0 * endY;
        beamArr[bOffset + 2] = u0 * u0 * z + 2 * u0 * t0 * cz + t0 * t0 * endZ;
        beamArr[bOffset + 3] = u1 * u1 * x + 2 * u1 * t1 * cx + t1 * t1 * endX;
        beamArr[bOffset + 4] = u1 * u1 * y + 2 * u1 * t1 * cy + t1 * t1 * endY;
        beamArr[bOffset + 5] = u1 * u1 * z + 2 * u1 * t1 * cz + t1 * t1 * endZ;
        bOffset += 6;
      }

      // Slow inward-only telemetry packets: outer diamond -> exact same curved arc -> workstation base perimeter
      // Independent traversal times (~13.33s, 14.81s, 16.67s) with smooth endpoint fade and restrained 4K-capped diameter
      const beadSpeed = 0.060 + (idx % 3) * 0.0075;
      const pxCapScale = Math.min(1.0, 1120 / Math.max(720, window.innerHeight));
      for (let k = 0; k < PACKETS_PER_NODE; k += 1) {
        const prog = (timeSec * beadSpeed + idx * 0.17 + k / PACKETS_PER_NODE) % 1.0;
        const u = 1.0 - prog;
        const px = u * u * x + 2 * u * prog * cx + prog * prog * endX;
        const py = u * u * y + 2 * u * prog * cy + prog * prog * endY;
        const pz = u * u * z + 2 * u * prog * cz + prog * prog * endZ;
        const fadeIn = THREE.MathUtils.smoothstep(prog, 0.0, 0.055);
        const fadeOut = 1.0 - THREE.MathUtils.smoothstep(prog, 0.88, 1.0);
        const visibility = fadeIn * fadeOut;
        scratchObj.position.set(px, py, pz);
        scratchObj.rotation.set(0, 0, 0);
        scratchObj.scale.setScalar((visibility > 0.001 ? 0.86 + visibility * 0.14 : 0.0) * visibility * entryEase * pxCapScale);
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
      // Balanced 360-degree angular distribution across all 4 quadrants with gentle organic radial variation
      const list = source.slice(0, MAX_NODES);
      const totalBaits = Math.max(1, list.length);
      currentNodes = list.map((item, idx) => {
        const angle = -Math.PI * 0.5 + ((idx + 0.35) / totalBaits) * Math.PI * 2;
        const rScale = 0.90 + 0.12 * Math.sin(idx * 2.15 + 0.7);
        const side = Math.cos(angle) >= 0 ? "right" : "left";
        const slot = { angle, side, rScale };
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

  
// WTW 01F-C1: screen-space geometry and interaction state.
const c1Matrix = new THREE.Matrix4();
const c1WorldMatrix = new THREE.Matrix4();
const c1Point = new THREE.Vector3();
const c1Ray = new THREE.Raycaster();
const c1Ndc = new THREE.Vector2();
const c1WorkBox = new THREE.Box3();

const c1Vertices = [];
const c1VertexKeys = new Set();

{
  const position = nodeGeo.getAttribute("position");

  for (let i = 0; i < position.count; i++) {
    const x = position.getX(i);
    const y = position.getY(i);
    const z = position.getZ(i);
    const key = `${x},${y},${z}`;

    if (!c1VertexKeys.has(key)) {
      c1VertexKeys.add(key);
      c1Vertices.push(new THREE.Vector3(x, y, z));
    }
  }
}

let c1Diamonds = [];
let c1Audit = [];
let c1StationRect = null;
let c1HudRect = null;
let c1AttackRect = null;
let c1DrawerObserver = null;
let c1LastFrameKey = "";
let c1Pointer = null;
let c1SavedFocusPath = "";
let c1Disposed = false;
let c1LayoutQueued = false;
let c1LastCameraOffset = "";

function c1Clamp(v, min, max) {
  return Math.max(min, Math.min(max, v));
}

function c1Rect(x, y, w, h) {
  return {
    x, y, w, h,
    left: x,
    right: x + w,
    top: y,
    bottom: y + h
  };
}

function c1DomRect(el) {
  if (!el || el.hidden) return null;

  const r = el.getBoundingClientRect();

  if (r.width < 1 || r.height < 1) return null;

  return c1Rect(r.left, r.top, r.width, r.height);
}

function c1Gap(a, b) {
  if (!a || !b) return Number.POSITIVE_INFINITY;

  const dx = Math.max(
    a.left - b.right,
    b.left - a.right,
    0
  );

  const dy = Math.max(
    a.top - b.bottom,
    b.top - a.bottom,
    0
  );

  if (dx > 0 || dy > 0) {
    return Math.hypot(dx, dy);
  }

  const overlapX = Math.min(a.right, b.right) -
    Math.max(a.left, b.left);

  const overlapY = Math.min(a.bottom, b.bottom) -
    Math.max(a.top, b.top);

  return -Math.min(overlapX, overlapY);
}

function c1PointGap(rect, x, y) {
  return Math.hypot(
    Math.max(rect.left - x, x - rect.right, 0),
    Math.max(rect.top - y, y - rect.bottom, 0)
  );
}

function c1Project(v, width, height) {
  c1Point.copy(v).project(camera);

  return {
    x: (c1Point.x * 0.5 + 0.5) * width,
    y: (-c1Point.y * 0.5 + 0.5) * height,
    z: c1Point.z
  };
}

function c1ProjectDiamonds(width, height) {
  nodeInstanced.updateWorldMatrix(true, false);

  const result = [];

  for (let i = 0; i < currentNodes.length; i++) {
    nodeInstanced.getMatrixAt(i, c1Matrix);

    c1WorldMatrix.multiplyMatrices(
      nodeInstanced.matrixWorld,
      c1Matrix
    );

    c1Point.set(0, 0, 0)
      .applyMatrix4(c1WorldMatrix)
      .project(camera);

    const x = (c1Point.x * 0.5 + 0.5) * width;
    const y = (-c1Point.y * 0.5 + 0.5) * height;
    const depth = c1Point.z;

    let left = Infinity;
    let top = Infinity;
    let right = -Infinity;
    let bottom = -Infinity;

    for (const v of c1Vertices) {
      c1Point.copy(v)
        .applyMatrix4(c1WorldMatrix)
        .project(camera);

      const px = (c1Point.x * 0.5 + 0.5) * width;
      const py = (-c1Point.y * 0.5 + 0.5) * height;

      left = Math.min(left, px);
      right = Math.max(right, px);
      top = Math.min(top, py);
      bottom = Math.max(bottom, py);
    }

    result.push({
      ...c1Rect(
        left,
        top,
        right - left,
        bottom - top
      ),
      cx: x,
      cy: y,
      depth,
      index: i
    });
  }

  return result;
}

function c1ProjectStation(width, height) {
  // WTW 01F-C1.1: project ONLY the physical workstation body (chassis mesh,
  // edge lines, screen). Old whole-group Box3 included decorative effects,
  // inflating bounds -> false label collisions and HUD far below the computer.
  workstationGroup.updateWorldMatrix(true, true);
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  let found = false;
  workstationGroup.traverse((obj) => {
    if (!obj.visible) return;
    const geo = obj.geometry;
    if (!geo) return;
    if (obj !== screenMesh && geo !== chassisGeo && geo !== edgesGeo) return;
    if (!geo.boundingBox) geo.computeBoundingBox();
    const bb = geo.boundingBox;
    if (!bb || bb.isEmpty()) return;
    obj.updateWorldMatrix(true, false);
    for (let i = 0; i < 8; i++) {
      c1Point.set(
        (i & 1) ? bb.max.x : bb.min.x,
        (i & 2) ? bb.max.y : bb.min.y,
        (i & 4) ? bb.max.z : bb.min.z
      );
      c1Point.applyMatrix4(obj.matrixWorld);
      const p = c1Project(c1Point, width, height);
      if (!p || !Number.isFinite(p.x) || !Number.isFinite(p.y)) continue;
      if (p.x < minX) minX = p.x;
      if (p.y < minY) minY = p.y;
      if (p.x > maxX) maxX = p.x;
      if (p.y > maxY) maxY = p.y;
      found = true;
    }
  });
  if (!found) return null;
  return c1Rect(minX, minY, Math.max(1, maxX - minX), Math.max(1, maxY - minY));
}

function c1ClearCameraOffset() {
  if (!c1LastCameraOffset) return;

  camera.clearViewOffset();
  c1LastCameraOffset = "";
}

function c1ApplyCameraOffset(bounds) {
  if (!bounds) {
    c1ClearCameraOffset();
    return;
  }

  const { w, h, openCx, openCy } = bounds;

  const ox = Math.round(w * 0.5 - openCx);
  const oy = Math.round(h * 0.5 - openCy);

  const key = `${w}:${h}:${ox}:${oy}`;

  if (c1LastCameraOffset === key) return;

  camera.setViewOffset(w, h, ox, oy, w, h);

  c1LastCameraOffset = key;
}

function c1RequestLayout() {
  if (c1LayoutQueued || c1Disposed) return;

  c1LayoutQueued = true;

  requestAnimationFrame(() => {
    c1LayoutQueued = false;

    if (c1Disposed) return;

    measureOpenBounds();
    updateProjectedPills(1);
  });
}

function c1SetSelection(path) {
  if (
    !path ||
    typeof path !== "string" ||
    !currentNodes.some(n => n.path === path)
  ) return;

  selectedPath = path.toLowerCase();

  for (const item of pillButtons) {
    const selected =
      String(item.node.path || "").toLowerCase() === selectedPath;

    item.btn.classList.toggle("selected", selected);
    item.btn.setAttribute("aria-pressed", String(selected));
  }

  if (onSelectPill) onSelectPill(path);
}


  function rebuildPillElements() {
    c1SavedFocusPath = "";

    for (const previous of pillButtons) {
      if (previous.btn === document.activeElement) {
        c1SavedFocusPath = previous.node.path || "";
        break;
      }
    }

    hoveredNodeIdx = -1;
    lastHudX = NaN;
    lastHudY = NaN;
    c1LastFrameKey = "";
    c1Audit = [];
    c1Diamonds = [];
    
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

  function c1MeasureOriginalBounds() {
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
      hubYGoal = -0.32;
      orbitRxGoal = 2.05;
      orbitRzGoal = 1.42;
      camGoalPos.set(0.35, 5.15, 6.35);
      camTargetGoal.set(0.65, -0.18, 0);
      webDimGoal = 0.28;
      cachedBounds = null;
      return null;
    }

    if (currentViewMode === "trusted" || currentViewMode === "settings" || (currentViewMode === "baits" && !baitsMapMode)) {
      // Subtle lowered/angled ambient horizon view peeking softly behind frosted cards
      hubXGoal = 0.0;
      hubYGoal = -0.92;
      orbitRxGoal = 2.85;
      orbitRzGoal = 1.95;
      camGoalPos.set(0.0, 3.55, 8.4);
      camTargetGoal.set(0.0, -1.55, 0);
      webDimGoal = 0.48;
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

      // Target 55-68% of usable stage width and 45-65% of usable stage height on FHD/QHD/4K
      // Compensate for camera pitch foreshortening so all 4 quadrants are vertically balanced
      const sinPitch = Math.abs(camGoalPos.y) / Math.max(0.001, camDist);
      const effectiveSin = Math.max(0.55, sinPitch + 0.08);
      const screenRx = Math.max(160, openW * 0.31);
      const screenRy = Math.max(135, openH * 0.275);
      orbitRxGoal = Math.max(1.55, Math.min(2.45, (screenRx / Math.max(1, w)) * worldSpanX));
      orbitRzGoal = Math.max(1.45, Math.min(2.35, ((screenRy / Math.max(1, h)) * worldSpanY) / effectiveSin));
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

  
function measureOpenBounds() {
  if (pillsLayer) {
    pillsLayer.classList.remove("compact-hidden");
  }

  c1MeasureOriginalBounds();

  if (!cachedBounds) {
    c1ClearCameraOffset();
    return;
  }

  const isHome = currentViewMode === "home";
  const isMap = currentViewMode === "baits" && baitsMapMode;

  if (!isHome && !isMap) {
    c1ClearCameraOffset();
    return;
  }

  const w = window.innerWidth;
  const h = window.innerHeight;

  let minX = cachedBounds.minX;
  let maxX = cachedBounds.maxX;
  let minY = cachedBounds.pillMinY;
  let maxY = cachedBounds.maxY;

  if (isMap) {
    const stage = document.getElementById("baitsMapStage");
    const drawer = document.getElementById("baitsInspectorDrawer");

    const stageRect = c1DomRect(stage);

    if (stageRect) {
      minX = Math.max(12, stageRect.left + 16);
      maxX = Math.min(w - 12, stageRect.right - 16);
      minY = Math.max(12, stageRect.top + 16);
      maxY = Math.min(h - 12, stageRect.bottom - 16);

      if (drawer?.classList.contains("open")) {
        const drawerWidth = drawer.offsetWidth;

        if (drawerWidth > 0) {
          const host = drawer.offsetParent;
          const parentRect = host?.getBoundingClientRect();

          const rightEdge = parentRect
            ? Math.min(w, parentRect.right)
            : Math.min(w, stageRect.right);

          const drawerLeft = rightEdge - drawerWidth;

          maxX = Math.min(maxX, drawerLeft - 18);
        }
      }
    }
  }

  if (
    ![minX, maxX, minY, maxY].every(Number.isFinite) ||
    maxX - minX < 220 ||
    maxY - minY < 140
  ) {
    cachedBounds = null;
    c1ClearCameraOffset();
    return;
  }

  const openW = maxX - minX;
  const openH = maxY - minY;

  const openCx = (minX + maxX) * 0.5;
  const openCy = (minY + maxY) * 0.5;

  for (const item of pillButtons) {
    const btn = item.btn;

    const selected =
      String(item.node.path || "").toLowerCase() === selectedPath;

    btn.type = "button";

    btn.setAttribute("aria-pressed", String(selected));

    btn.setAttribute(
      "aria-label",
      `Inspect ${item.node.label || "bait"}`
    );

    item.w = Math.max(1, btn.offsetWidth || item.w || 112);
    item.h = Math.max(1, btn.offsetHeight || item.h || 26);

    if (c1SavedFocusPath && item.node.path === c1SavedFocusPath) {
      btn.focus({ preventScroll: true });
      c1SavedFocusPath = "";
    }
  }

  const maxLabelW = Math.max(
    90,
    ...pillButtons.map(item => item.w)
  );

  const maxLabelH = Math.max(
    26,
    ...pillButtons.map(item => item.h)
  );

  const cameraDistance = isMap ? 8.65 : 8.35;
  const pitch = isMap ? 0.775 : 0.765;

  const camY = cameraDistance * Math.sin(pitch);
  const camZ = cameraDistance * Math.cos(pitch);

  const pixelsPerUnit = h / (
    2 * Math.tan(THREE.MathUtils.degToRad(camera.fov * 0.5))
    * cameraDistance
  );

  const diamondReserve = c1Clamp(
    pixelsPerUnit * 0.094,
    12,
    52
  );

  const reserveX = Math.min(
    openW * 0.24,
    maxLabelW + diamondReserve + 20
  );

  const reserveY = Math.min(
    openH * 0.23,
    maxLabelH + diamondReserve + 20
  );

  const usableRx = Math.max(
    55,
    openW * 0.5 - reserveX
  );

  const usableRy = Math.max(
    44,
    openH * 0.5 - reserveY
  );

  const perspectiveReserve = isMap ? 0.79 : 0.84;

  const nextRx = c1Clamp(
    usableRx / pixelsPerUnit * perspectiveReserve,
    0.66,
    isMap ? 2.65 : 2.48
  );

  const nextRz = c1Clamp(
    usableRy /
      (pixelsPerUnit * Math.sin(pitch) * 0.90)
      * perspectiveReserve,
    0.62,
    isMap ? 2.65 : 2.30
  );

  hubXGoal = 0;
  hubYGoal = -0.14;

  orbitRxGoal = nextRx;
  orbitRzGoal = nextRz;

  orbitRx = nextRx;
  orbitRz = nextRz;

  syncHubPosition(hubXGoal, hubYGoal);

  camGoalPos.set(
    0.20,
    hubYGoal + camY,
    camZ
  );

  camTargetGoal.set(
    hubXGoal,
    hubYGoal,
    0
  );

  const frameKey = [
    currentViewMode,
    w, h,
    Math.round(minX),
    Math.round(maxX),
    Math.round(minY),
    Math.round(maxY)
  ].join(":");

  if (frameKey !== c1LastFrameKey) {
    c1LastFrameKey = frameKey;

    for (const item of pillButtons) {
      item.c1X = null;
      item.c1Y = null;
      item.c1Direction = null;
    }
  }

  cachedBounds = {
    ...cachedBounds,
    w,
    h,
    minX,
    maxX,
    pillMinY: minY,
    maxY,
    openCx,
    openCy,
    screenRx: usableRx,
    screenRy: usableRy
  };

  c1ApplyCameraOffset(cachedBounds);
}


  
function updateProjectedPills(dtSec = 0.016) {
  if (!pillsLayer || pillsLayer.hidden) return;

  const bounds = cachedBounds;

  if (!bounds) {
    pillsLayer.classList.add("compact-hidden");
    c1Audit = [];
    c1Diamonds = [];
    return;
  }

  pillsLayer.classList.remove("compact-hidden");

  c1ApplyCameraOffset(bounds);

  camera.updateMatrixWorld();

  const {
    w, h,
    minX, maxX,
    pillMinY: minY,
    maxY,
    openCx, openCy
  } = bounds;

  const stage = {
    left: minX,
    right: maxX,
    top: minY,
    bottom: maxY
  };

  const clearance = w >= 3000 ? 12 : 10;
  const maxOwnGap = w >= 3000 ? 24 : (w >= 2400 ? 20 : (w >= 1700 ? 18 : 16));
  const labelClearance = 8;

  c1Diamonds = c1ProjectDiamonds(w, h);
  c1StationRect = c1ProjectStation(w, h);
  c1HudRect = null;
  c1AttackRect = null;

  if (workstationHudEl) {
    const projected = c1Project(hudWorldAnchor, w, h);

    const hw = workstationHudEl.offsetWidth || cachedHudW;
    const hh = workstationHudEl.offsetHeight || cachedHudH;

    const x = c1Clamp(
      projected.x - hw * 0.5,
      minX,
      Math.max(minX, maxX - hw)
    );

    const stationBottom = c1StationRect
      ? c1StationRect.bottom
      : projected.y;

    const y = c1Clamp(
      Math.max(projected.y + 8, stationBottom + 10),
      minY,
      Math.max(minY, maxY - hh)
    );

    if (
      !Number.isFinite(lastHudX) ||
      Math.abs(lastHudX - x) > 0.1 ||
      Math.abs(lastHudY - y) > 0.1
    ) {
      workstationHudEl.style.transform =
        `translate3d(${x.toFixed(2)}px,${y.toFixed(2)}px,0)`;

      lastHudX = x;
      lastHudY = y;
    }

    c1HudRect = c1Rect(x, y, hw, hh);
  }

  if (
    attackerTagEl &&
    safeTestSeq.active &&
    attackSpikeMesh.visible
  ) {
    const projected = c1Project(attackerWorldPos, w, h);

    attackerTagEl.classList.remove("hidden");

    const aw = attackerTagEl.offsetWidth || 164;
    const ah = attackerTagEl.offsetHeight || 28;

    const ax = c1Clamp(
      projected.x - aw * 0.5,
      minX,
      Math.max(minX, maxX - aw)
    );

    const ay = c1Clamp(
      projected.y - ah - 12,
      minY,
      Math.max(minY, maxY - ah)
    );

    attackerTagEl.style.transform =
      `translate3d(${ax.toFixed(2)}px,${ay.toFixed(2)}px,0)`;

    c1AttackRect = c1Rect(ax, ay, aw, ah);

  } else if (attackerTagEl) {
    attackerTagEl.classList.add("hidden");
  }

  const placed = [];
  const solved = new Array(pillButtons.length);

  const order = pillButtons.map((item, index) => ({
    item,
    index,
    priority:
      item.btn === document.activeElement ? 4 :
      item.btn.matches(":hover") ? 3 :
      String(item.node.path || "").toLowerCase() === selectedPath ? 2 :
      item.node.threat ? 1 : 0
  }));

  order.sort((a, b) =>
    b.priority - a.priority || a.index - b.index
  );

  function evaluate(rect) {
    let penalty = 0;
    let valid = true;

    function enforce(gap, required, weight) {
      if (gap >= required) return;

      const deficit = required - gap;

      penalty += deficit * deficit * weight;
      valid = false;
    }

    for (const diamond of c1Diamonds) {
      enforce(c1Gap(rect, diamond), clearance, 16);
    }

    for (const other of placed) {
      enforce(c1Gap(rect, other), labelClearance, 22);
    }

    if (c1HudRect) {
      enforce(c1Gap(rect, c1HudRect), 8, 20);
    }

    if (c1StationRect) {
      enforce(c1Gap(rect, c1StationRect), 6, 10);
    }

    if (c1AttackRect) {
      enforce(c1Gap(rect, c1AttackRect), 8, 20);
    }

    const overflow =
      Math.max(0, stage.left - rect.left) +
      Math.max(0, rect.right - stage.right) +
      Math.max(0, stage.top - rect.top) +
      Math.max(0, rect.bottom - stage.bottom);

    if (overflow > 0.01) {
      valid = false;
      penalty += overflow * overflow * 40;
    }

    return { valid, penalty };
  }

  for (const { item, index } of order) {
    const diamond = c1Diamonds[index];

    if (!diamond) continue;

    const pw = item.w || item.btn.offsetWidth || 112;
    const ph = item.h || item.btn.offsetHeight || 26;

    const dx = diamond.cx - openCx;
    const dy = diamond.cy - openCy;

    const radial = Math.atan2(dy, dx);

    const oldX = item.c1X;
    const oldY = item.c1Y;

    const hasPrevious =
      Number.isFinite(oldX) &&
      Number.isFinite(oldY);

    let best = null;

    function consider(x, y, direction, preference) {
      x = c1Clamp(
        x,
        minX,
        Math.max(minX, maxX - pw)
      );

      y = c1Clamp(
        y,
        minY,
        Math.max(minY, maxY - ph)
      );

      const rect = c1Rect(x, y, pw, ph);
      const result = evaluate(rect);

      const travel = hasPrevious
        ? Math.hypot(x - oldX, y - oldY)
        : 0;

      const gap = c1Gap(rect, diamond);

      const attachment = Math.max(0, gap - clearance - 6);
      const overAttach = Math.max(0, gap - maxOwnGap);
      if (overAttach > 0.01) result.valid = false;

      const score =
        result.penalty +
        preference +
        Math.min(travel, 120) * 0.30 +
        attachment * 0.80 +
        (
          item.c1Direction != null &&
          direction !== item.c1Direction
            ? 4
            : 0
        ) + overAttach * 25.0;

      if (
        !best ||
        (result.valid && !best.valid) ||
        (result.valid === best.valid && score < best.score)
      ) {
        best = {
          rect,
          valid: result.valid,
          score,
          direction
        };
      }
    }

    const directions = [
      0,
      0.42, -0.42,
      0.82, -0.82,
      1.22, -1.22,
      Math.PI * 0.5,
      -Math.PI * 0.5,
      2.08, -2.08,
      Math.PI
    ];

    for (let j = 0; j < directions.length; j++) {
      const angle = radial + directions[j];

      const ux = Math.cos(angle);
      const uy = Math.sin(angle);

      const rx = diamond.w * 0.5 + pw * 0.5 + clearance + 1;
      const ry = diamond.h * 0.5 + ph * 0.5 + clearance + 1;

      const tx = Math.abs(ux) > 0.0001
        ? rx / Math.abs(ux)
        : Infinity;

      const ty = Math.abs(uy) > 0.0001
        ? ry / Math.abs(uy)
        : Infinity;

      const distance = Math.min(tx, ty);

      const x = diamond.cx + ux * distance - pw * 0.5;
      const y = diamond.cy + uy * distance - ph * 0.5;

      consider(
        x,
        y,
        j,
        Math.abs(directions[j]) * 10
      );

      if (best?.valid && j === 0 && best.score < 2) {
        break;
      }
    }

    if (!best?.valid) {
      const stride = Math.max(10, ph * 0.55);

      for (let ring = 1; ring <= 5; ring++) {
        for (let j = 0; j < 16; j++) {
          const angle = radial + j * Math.PI / 8;

          const ux = Math.cos(angle);
          const uy = Math.sin(angle);

          const x = diamond.cx +
            ux * (diamond.w * 0.5 + pw * 0.5 +
              clearance + ring * stride) -
            pw * 0.5;

          const y = diamond.cy +
            uy * (diamond.h * 0.5 + ph * 0.5 +
              clearance + ring * stride) -
            ph * 0.5;

          consider(
            x,
            y,
            100 + ring * 16 + j,
            25 + ring * 8 + Math.min(j, 16 - j)
          );
        }

        if (best?.valid) break;
      }
    }

    if (!best) continue;

    let finalRect = best.rect;

    if (
      hasPrevious &&
      dtSec > 0 &&
      dtSec < 0.25
    ) {
      const alpha = 1 - Math.exp(-15 * dtSec);

      const smooth = c1Rect(
        oldX + (best.rect.x - oldX) * alpha,
        oldY + (best.rect.y - oldY) * alpha,
        pw,
        ph
      );

      if (evaluate(smooth).valid) {
        finalRect = smooth;
      }
    }

    item.c1X = finalRect.x;
    item.c1Y = finalRect.y;
    item.c1Direction = best.direction;

    item.curX = finalRect.x;
    item.curY = finalRect.y;

    const transform =
      `translate3d(${finalRect.x.toFixed(2)}px,` +
      `${finalRect.y.toFixed(2)}px,0)`;

    if (item.c1Transform !== transform) {
      item.btn.style.transform = transform;
      item.c1Transform = transform;
    }

    const z = String(
      20 + Math.round((1 - diamond.depth) * 8) +
      (item.btn === document.activeElement ? 12 : 0)
    );

    if (item.lastZ !== z) {
      item.btn.style.zIndex = z;
      item.lastZ = z;
    }

    item.btn.style.opacity = "1";

    placed.push(finalRect);

    solved[index] = {
      rect: finalRect,
      item,
      diamond,
      valid: evaluateWithoutSelf(finalRect)
    };

    function evaluateWithoutSelf(rect) {
      placed.pop();
      const valid = evaluate(rect).valid;
      placed.push(rect);
      return valid;
    }
  }

  c1Audit = solved.map((entry, index) => {
    if (!entry) return null;

    const { rect, item, diamond } = entry;

    const centers = c1Diamonds.map(d =>
      c1PointGap(rect, d.cx, d.cy)
    );

    const edges = c1Diamonds.map(d =>
      c1Gap(rect, d)
    );

    const nearestCenter = Math.min(...centers);
    const nearestEdge = Math.min(...edges);

    const otherLabels = solved.filter(
      (other, j) => !!other && j !== index
    );

    const nearestLabel = otherLabels.length
      ? Math.min(...otherLabels.map(
          other => c1Gap(rect, other.rect)
        ))
      : null;

    const cx = rect.x + rect.w * 0.5;
    const cy = rect.y + rect.h * 0.5;

    return {
      label: item.node.label,
      dotX: diamond.cx,
      dotY: diamond.cy,
      pillCx: cx,
      pillCy: cy,

      centerDistPx: Math.hypot(
        cx - diamond.cx,
        cy - diamond.cy
      ),

      edgeGapPx: c1PointGap(
        rect,
        diamond.cx,
        diamond.cy
      ),

      nearestDiamondGapPx: nearestCenter,

      ownDiamondBoundaryGapPx: c1Gap(rect, diamond),
      maxOwnGapPx: maxOwnGap,
      ownAttachmentPass: c1Gap(rect, diamond) <= maxOwnGap + 0.1,
      stationBounds: c1StationRect ? { x: c1StationRect.x, y: c1StationRect.y, width: c1StationRect.w, height: c1StationRect.h } : null,
      hudBounds: c1HudRect ? { x: c1HudRect.x, y: c1HudRect.y, width: c1HudRect.w, height: c1HudRect.h } : null,
      nearestDiamondBoundaryGapPx: nearestEdge,

      nearestLabelGapPx: nearestLabel,

      diamondBounds: {
        x: diamond.x,
        y: diamond.y,
        width: diamond.w,
        height: diamond.h
      },

      labelBounds: {
        x: rect.x,
        y: rect.y,
        width: rect.w,
        height: rect.h
      },

      overlapsAnyPill: nearestLabel !== null &&
        nearestLabel < -0.01,

      overlapsHud: !!c1HudRect &&
        c1Gap(rect, c1HudRect) < -0.01,

      overlapsStation: !!c1StationRect &&
        c1Gap(rect, c1StationRect) < -0.01,

      overlapsAttacker: !!c1AttackRect &&
        c1Gap(rect, c1AttackRect) < -0.01,

      clampedInBounds:
        rect.left >= minX - 0.1 &&
        rect.right <= maxX + 0.1 &&
        rect.top >= minY - 0.1 &&
        rect.bottom <= maxY + 0.1,

      diamondInBounds:
        diamond.left >= minX - 0.1 &&
        diamond.right <= maxX + 0.1 &&
        diamond.top >= minY - 0.1 &&
        diamond.bottom <= maxY + 0.1,

      inLayer: pillsLayer.contains(item.btn),

      solverValid: entry.valid,

      requiredBoundaryGapPx: clearance,

      clearancePass: nearestEdge >= clearance - 0.1
    };
  }).filter(Boolean);
}

  syncNodes([], null, "");

  let pointerX = 0;
  let pointerY = 0;
  let dragYaw = 0;
  let dragPitch = 0;
  let dragging = false;
  let lastDragX = 0;
  let lastDragY = 0;

  function c1OriginalPointerDown(e) {
    if (e.target && e.target.closest && e.target.closest("button, a, input, dialog, .glass-card, .rail-sidebar")) {
      return;
    }
    dragging = true;
    lastDragX = e.clientX;
    lastDragY = e.clientY;
  }

  function c1OriginalPointerMove(e) {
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

  function c1OriginalPointerUp() {
    dragging = false;
  }

  
function c1CanUseStage(e) {
  if (
    !cachedBounds ||
    !pillsLayer ||
    pillsLayer.hidden ||
    pillsLayer.classList.contains("compact-hidden")
  ) return false;

  if (
    currentViewMode !== "home" &&
    !(currentViewMode === "baits" && baitsMapMode)
  ) return false;

  if (document.querySelector("dialog[open]")) return false;

  const target = document.elementFromPoint(e.clientX, e.clientY);

  if (!target) return false;

  if (target.closest(
    "button, a, input, select, textarea, dialog, " +
    "[role='dialog'], [role='button'], [inert], " +
    ".glass-card, .rail-sidebar, .home-right-col, " +
    ".hero-copy, .sparkline-card, .bait-pill, " +
    "#baitsInspectorDrawer, #historyInspector, " +
    ".workstation-hud, .attacker-hud-tag"
  )) return false;

  const bounds = cachedBounds;

  return (
    e.clientX >= bounds.minX &&
    e.clientX <= bounds.maxX &&
    e.clientY >= bounds.pillMinY &&
    e.clientY <= bounds.maxY
  );
}

function c1HitDiamond(e) {
  if (!c1CanUseStage(e)) return null;

  const rect = canvas.getBoundingClientRect();

  if (rect.width < 1 || rect.height < 1) return null;

  c1Ndc.set(
    ((e.clientX - rect.left) / rect.width) * 2 - 1,
    -((e.clientY - rect.top) / rect.height) * 2 + 1
  );

  camera.updateMatrixWorld();

  nodeInstanced.updateWorldMatrix(true, false);

  // Instance transforms move continuously.
  // Recompute the broad-phase volume only for actual hit tests.
  nodeInstanced.computeBoundingSphere();

  c1Ray.setFromCamera(c1Ndc, camera);

  const hits = c1Ray.intersectObject(nodeInstanced, false);

  for (const hit of hits) {
    const index = hit.instanceId;

    if (
      Number.isInteger(index) &&
      index >= 0 &&
      index < currentNodes.length &&
      currentNodes[index]?.path
    ) {
      return {
        path: currentNodes[index].path,
        index
      };
    }
  }

  return null;
}

function onPointerDown(e) {
  if (
    e.button !== 0 ||
    e.isPrimary === false ||
    c1Pointer
  ) return;

  const stage = c1CanUseStage(e);

  if (!stage) return;

  const hit = c1HitDiamond(e);

  c1Pointer = {
    id: e.pointerId,
    x: e.clientX,
    y: e.clientY,
    path: hit?.path || "",
    view: currentViewMode,
    moved: false
  };

  c1OriginalPointerDown(e);
}

function onPointerMove(e) {
  if (c1Pointer) {
    if (e.pointerId !== c1Pointer.id) return;

    const movement = Math.hypot(
      e.clientX - c1Pointer.x,
      e.clientY - c1Pointer.y
    );

    if (movement >= 5) {
      c1Pointer.moved = true;
    }

    if (!c1Pointer.moved) return;
  }

  c1OriginalPointerMove(e);
}

function onPointerUp(e) {
  if (!c1Pointer) {
    c1OriginalPointerUp();
    return;
  }

  if (e.pointerId !== c1Pointer.id) return;

  const down = c1Pointer;

  c1Pointer = null;

  c1OriginalPointerUp();

  if (
    down.moved ||
    !down.path ||
    down.view !== currentViewMode ||
    Math.hypot(
      e.clientX - down.x,
      e.clientY - down.y
    ) >= 5
  ) return;

  const hit = c1HitDiamond(e);

  if (!hit || hit.path !== down.path) return;

  c1SetSelection(down.path);
}

function c1CancelPointer(e) {
  if (
    c1Pointer &&
    e?.pointerId != null &&
    e.pointerId !== c1Pointer.id
  ) return;

  c1Pointer = null;
  c1OriginalPointerUp();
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
    gridBaseOpacity = isNormalMode ? 0.22 : 0.34;
    baseShieldOuterOpacity = isNormalMode ? 0.34 : 0.68;
    baseShieldInnerOpacity = isNormalMode ? 0.24 : 0.72;
    spireMat.opacity = isNormalMode ? 0.16 : 0.42;
    spireMat.blending = isNormalMode ? THREE.NormalBlending : THREE.AdditiveBlending;
    spireMat.needsUpdate = true;
    bubbleMat.opacity = isNormalMode ? 0.22 : 0.42;
    bubbleMat.blending = THREE.NormalBlending;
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
    packetMat.color.setHex(palette.secondaryBright ?? palette.secondary);
    applyAmbientColors(palette);
    attackArcMat.color.setHex(palette.alert);
    attackSpikeMat.color.setHex(palette.alert);
    const interceptHex = isNormalMode ? palette.primary : palette.secondary;
    counterBeamMat.color.setHex(interceptHex);
    containmentCageMat.color.setHex(interceptHex);
    coreGlowMat.color.setHex(palette.secondary);
    ambientGlowMat.color.setHex(palette.primary);
    coreGlowMat.opacity = isNormalMode ? 0.22 : 0.36;
    ambientGlowMat.opacity = isNormalMode ? 0.16 : 0.22;
    currentPrimaryHex = palette.primary;
    currentSecondaryHex = palette.secondary;
    currentAlertHex = palette.alert;
    currentIceHex = palette.ice ?? palette.secondary;
    currentIceRimHex = palette.iceRim ?? palette.primary;
    armedColor.setHex(palette.secondaryBright ?? palette.secondary);
    spireArmedColor.setHex(palette.secondary);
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
    return Boolean(activeThreatPath && pLow === activeThreatPath);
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
  const requested = String(decoyPath || "").toLowerCase();
  if (!requested) return -1;

  return currentNodes.findIndex(
    (node) => String(node.path || "").toLowerCase() === requested
  );
}

function triggerSafeTestSequence(optsOrMs) {
    const opts = typeof optsOrMs === "object" && optsOrMs !== null ? optsOrMs : {};
    if (reducedMotion || currentNodes.length === 0) {
      if (typeof opts.onPhase === "function") opts.onPhase("frozen", 0);
      if (typeof opts.onComplete === "function") opts.onComplete();
      return;
    }
    actionSeq.active = false;
    let targetIdx = resolveNodeIdxForPath(opts.decoyPath);
    if (targetIdx < 0 && activeThreatPath) targetIdx = resolveNodeIdxForPath(activeThreatPath);
    if (targetIdx < 0 && selectedPath) targetIdx = resolveNodeIdxForPath(selectedPath);
    if (targetIdx < 0) targetIdx = currentNodes.findIndex((node) => !node.missing);
    if (targetIdx < 0) targetIdx = 0;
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
if (actionSeq.targetIdx < 0) {
  actionSeq.active = false;
  return;
}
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
        if (attackerTagTextEl) attackerTagTextEl.textContent = "Simulated containment";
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
    baseShieldOuterOpacity = Math.min(0.82, (isNormalMode ? 0.34 : 0.68) * val);
    baseShieldInnerOpacity = Math.min(0.86, (isNormalMode ? 0.24 : 0.72) * val);
    shieldOuterMat.opacity = baseShieldOuterOpacity;
    shieldInnerMat.opacity = baseShieldInnerOpacity;
    beamMat.opacity = Math.min(0.75, (isNormalMode ? 0.30 : 0.44) * val);
  }

  function triggerChromaPulse(boost = 2.2) {
    bgUniforms.uChroma.value = Math.max(activeChroma, boost);
    alertWaveProgress = 0.0;
  }

  function setViewMode(viewName) {
    const prevMode = currentViewMode;
    currentViewMode = viewName || "home";
    const showCanvas = true;
    const isAmbientView =
      currentViewMode === "history"
      || currentViewMode === "incident"
      || currentViewMode === "trusted"
      || currentViewMode === "settings"
      || (currentViewMode === "baits" && !baitsMapMode);
    const showPills =
      currentViewMode === "home"
      || (currentViewMode === "baits" && baitsMapMode);

    viewActive = showCanvas;
    if (canvas) {
      canvas.classList.toggle("scene-hidden", !showCanvas);
      canvas.classList.toggle("scene-dimmed", isAmbientView);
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

      // Smooth choreography interpolation across Home / Baits / History / Trusted / Settings / Incident
      const choreoDamp = 1 - Math.exp(-3.7 * dtSec); // ~0.06 at 60Hz, normalized across 60/120/144Hz
      if (
        currentViewMode === "history"
        || currentViewMode === "incident"
        || currentViewMode === "trusted"
        || currentViewMode === "settings"
        || (currentViewMode === "baits" && !baitsMapMode)
      ) {
        syncHubPosition(
          hubX + (hubXGoal - hubX) * choreoDamp,
          hubY + (hubYGoal - hubY) * choreoDamp
        );
        orbitRx += (orbitRxGoal - orbitRx) * choreoDamp;
        orbitRz += (orbitRzGoal - orbitRz) * choreoDamp;
      }
      gridUniforms.uWebDim.value += (webDimGoal - gridUniforms.uWebDim.value) * choreoDamp;
      const glowPulse = 0.90 + 0.10 * Math.sin(t * 0.72);
      coreGlowMat.opacity = (isNormalMode ? 0.28 : 0.36) * glowPulse * Math.max(0.45, gridUniforms.uWebDim.value);
      ambientGlowMat.opacity = (isNormalMode ? 0.14 : 0.22) * Math.max(0.4, gridUniforms.uWebDim.value);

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

      // Subtle ambient orbital drift (0.035 rad/s Home, 0.025 rad/s Baits) — continuous integrated phase
      const baseOrbitVel = currentViewMode === "baits" ? 0.025 : 0.035;
      const targetVel = hoveredNodeIdx >= 0 ? 0.008 : baseOrbitVel;
      orbitVelocity += (targetVel - orbitVelocity) * (1 - Math.exp(-6.0 * dtSec));
      orbitAngle += dtSec * orbitVelocity;
      themeGlideKick = Math.max(0, themeGlideKick - dtSec * 1.4);

      // Dual counter-rotating holographic shield rings with subtle emissive breath
      shieldOuterRing.rotation.z += dtSec * (0.055 + themeGlideKick * 1.2);
      shieldInnerRing.rotation.z -= dtSec * (0.075 + themeGlideKick * 1.4);
      const breath = 0.88 + 0.12 * Math.sin(t * 0.65);
      shieldOuterMat.opacity = baseShieldOuterOpacity * breath;
      shieldInnerMat.opacity = baseShieldInnerOpacity * (0.9 + 0.1 * Math.cos(t * 0.65));
      shieldInnerRing.position.y = Math.sin(t * 0.4) * 0.02;
      workstationGroup.rotation.y = dragYaw * 0.35;
      gridLines.rotation.y += dtSec * 0.006;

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

      const camDamp = 1 - Math.exp(-3.7 * dtSec);
      camBasePos.lerp(camGoalPos, camDamp);
      camTarget.lerp(camTargetGoal, camDamp);
      const desiredX = camBasePos.x + dragYaw * 1.3 + hoverX;
      const desiredY = camBasePos.y + dragPitch * 0.85 + hoverY + themeGlideKick * 0.24;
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

  window.addEventListener(
    "pointercancel",
    c1CancelPointer,
    { passive: true }
  );

  window.addEventListener("blur", c1CancelPointer);

  {
    const drawer = document.getElementById("baitsInspectorDrawer");

    if (drawer && typeof MutationObserver !== "undefined") {
      c1DrawerObserver = new MutationObserver(() => {
        if (currentViewMode === "baits" && baitsMapMode) {
          c1RequestLayout();
        }
      });

      c1DrawerObserver.observe(drawer, {
        attributes: true,
        attributeFilter: ["class", "hidden"]
      });

      drawer.addEventListener("transitionend", c1RequestLayout);
    }
  }

  if (document.fonts?.ready) {
    document.fonts.ready.then(() => {
      if (!c1Disposed) c1RequestLayout();
    });
  }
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
      if (!cachedBounds || !pillsLayer || pillsLayer.hidden) {
        return [];
      }

      return c1Audit.map((entry, index) => {
        const item = pillButtons[index];
        const actual = item?.btn?.getBoundingClientRect();

        if (!actual) return entry;

        const rect = c1Rect(
          actual.left,
          actual.top,
          actual.width,
          actual.height
        );

        const nearest = Math.min(
          ...c1Diamonds.map(d => c1Gap(rect, d))
        );

        const b = cachedBounds;

        return {
          ...entry,

          nearestDiamondBoundaryGapPx: nearest,
          renderedOwnDiamondBoundaryGapPx: (c1Diamonds[index] ? c1Gap(rect, c1Diamonds[index]) : null),

          clearancePass:
            nearest >= entry.requiredBoundaryGapPx - 0.1,

          renderedLabelBounds: {
            x: rect.x,
            y: rect.y,
            width: rect.w,
            height: rect.h
          },

          renderedPositionErrorPx: Math.hypot(
            rect.x - entry.labelBounds.x,
            rect.y - entry.labelBounds.y
          ),

          overlapsHud:
            !!c1HudRect && c1Gap(rect, c1HudRect) < -0.01,

          overlapsStation:
            !!c1StationRect && c1Gap(rect, c1StationRect) < -0.01,

          clampedInBounds:
            rect.left >= b.minX - 0.5 &&
            rect.right <= b.maxX + 0.5 &&
            rect.top >= b.pillMinY - 0.5 &&
            rect.bottom <= b.maxY + 0.5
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

      c1Disposed = true;
      c1Pointer = null;

      window.removeEventListener("pointercancel", c1CancelPointer);
      window.removeEventListener("blur", c1CancelPointer);

      c1DrawerObserver?.disconnect();

      document.getElementById("baitsInspectorDrawer")
        ?.removeEventListener("transitionend", c1RequestLayout);

      c1ClearCameraOffset();

      c1Diamonds = [];
      c1Audit = [];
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
      c2TrimGeo.dispose();
      c2GoldMat.dispose();
      c2KeyGeo.dispose();
      c2KeyMat.dispose();
      c2LedGeo.dispose();
      c2LedMat.dispose();
      c2ShadowGeo.dispose();
      c2ShadowMat.dispose();
      c2ShadowTex.dispose();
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
bubbleGeo.dispose();
bubbleMat.dispose();
coreGlowMat.dispose();
ambientGlowMat.dispose();
glowTexture.dispose();

for (const mesh of [
  nodeInstanced,
  spireInstanced,
  packetInstanced,
  partInstanced,
  bubbleInstanced
]) {
  mesh.dispose?.();
}
      renderer.dispose();
      delete window.__TRIPWIRE_RENDERER__;
      delete window.__tripwireSceneCheck;
    },
  };
}
