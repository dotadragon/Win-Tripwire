"use strict";

const crypto = require("node:crypto");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

function resolveRustBinary(name) {
  const cargoBinDir = path.join(os.homedir(), ".cargo", "bin");
  const candidate = path.join(cargoBinDir, process.platform === "win32" ? `${name}.exe` : name);
  if (fs.existsSync(candidate)) {
    return path.resolve(candidate);
  }
  const whereCmd = process.platform === "win32" ? "where" : "which";
  const whereRes = spawnSync(whereCmd, [process.platform === "win32" ? `${name}.exe` : name], { encoding: "utf8" });
  if (!whereRes.error && whereRes.status === 0 && whereRes.stdout) {
    const first = whereRes.stdout.split(/\r?\n/).map((s) => s.trim()).find(Boolean);
    if (first && fs.existsSync(first)) {
      return path.resolve(first);
    }
  }
  return name;
}

const CARGO_BIN = resolveRustBinary("cargo");
const RUSTC_BIN = resolveRustBinary("rustc");

const ROOT = path.resolve(__dirname, "..");
const TAURI_DIR = path.join(__dirname, "src-tauri");
const TOOLS_DIR = path.join(TAURI_DIR, "target", "tools");
const MANIFEST = path.join(TAURI_DIR, "Cargo.toml");

function findLinker() {
  const envLinker = process.env.CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER;
  if (envLinker && fs.existsSync(envLinker)) {
    return envLinker;
  }
  const sysroot = spawnSync(RUSTC_BIN, ["--print", "sysroot"], { encoding: "utf8" });
  if (sysroot.status === 0) {
    const lld = path.join(sysroot.stdout.trim(), "lib", "rustlib", "x86_64-pc-windows-gnu", "bin", "rust-lld.exe");
    if (fs.existsSync(lld)) {
      return lld;
    }
  }
  const whereRes = spawnSync("where", ["rust-lld.exe"], { encoding: "utf8" });
  if (whereRes.status === 0 && whereRes.stdout) {
    const first = whereRes.stdout.split(/\r?\n/).map((s) => s.trim()).find(Boolean);
    if (first && fs.existsSync(first)) {
      return first;
    }
  }
  return null;
}

function ensureToolShims(linker) {
  fs.mkdirSync(TOOLS_DIR, { recursive: true });
  const shims = [
    ["dlltool_shim.rs", "dlltool.exe"],
    ["windres_shim.rs", "windres.exe"],
  ];
  for (const [srcName, exeName] of shims) {
    const exePath = path.join(TOOLS_DIR, exeName);
    const srcPath = path.join(TAURI_DIR, "tools", srcName);
    if (!fs.existsSync(exePath) && fs.existsSync(srcPath)) {
      const args = [srcPath, "-O", "-o", exePath];
      if (linker) {
        args.push("-C", `linker=${linker}`);
      }
      const res = spawnSync(RUSTC_BIN, args, { stdio: "inherit" });
      if (res.status !== 0) {
        throw new Error(`Failed compiling ${srcName}`);
      }
    }
  }
}

function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  hash.update(fs.readFileSync(filePath));
  return hash.digest("hex");
}

function runChecked(cmd, args, opts = {}) {
  const resolvedCmd = (cmd === "cargo" || cmd === "cargo.exe") ? CARGO_BIN : cmd;
  const res = spawnSync(resolvedCmd, args, { stdio: "inherit", ...opts });
  if (res.error) throw res.error;
  if (res.status !== 0) process.exit(res.status || 1);
}

function loadSigningKeyEnv(env) {
  if (env.TAURI_SIGNING_PRIVATE_KEY && env.TAURI_SIGNING_PRIVATE_KEY.trim()) {
    if (env.TAURI_SIGNING_PRIVATE_KEY_PASSWORD === undefined) {
      env.TAURI_SIGNING_PRIVATE_KEY_PASSWORD = "";
    }
    return;
  }
  const keyPath = path.join(os.homedir(), ".tauri", "win-tripwire.key");
  if (fs.existsSync(keyPath)) {
    const keyContent = fs.readFileSync(keyPath, "utf8").trim();
    if (keyContent) {
      env.TAURI_SIGNING_PRIVATE_KEY = keyContent;
      if (env.TAURI_SIGNING_PRIVATE_KEY_PASSWORD === undefined) {
        env.TAURI_SIGNING_PRIVATE_KEY_PASSWORD = "";
      }
      console.log("[INFO] Loaded Tauri updater signing key from local ~/.tauri/win-tripwire.key (child process only).");
      return;
    }
  }
  console.warn(
    `[WARN] TAURI_SIGNING_PRIVATE_KEY is not set and ${keyPath} was not found. Updater artifact signing may fail unless createUpdaterArtifacts is disabled or a signing key is provided.`
  );
}

function main() {
  const checkOnly = process.argv.includes("--check-only");
  const skipClippy = process.argv.includes("--skip-clippy");
  const buildReleaseNsis = process.argv.includes("--release") || process.argv.includes("--bundle-nsis");
  const linker = findLinker();
  ensureToolShims(linker);

  const env = { ...process.env };
  const cargoBinDir = path.join(os.homedir(), ".cargo", "bin");
  const pathKey = Object.keys(env).find((k) => k.toLowerCase() === "path") || "PATH";
  const pathParts = [TOOLS_DIR];
  if (fs.existsSync(cargoBinDir)) {
    pathParts.push(cargoBinDir);
  }
  env[pathKey] = `${pathParts.join(path.delimiter)}${path.delimiter}${env[pathKey] || ""}`;
  if (linker) {
    env.CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = linker;
  }

  if (buildReleaseNsis) {
    loadSigningKeyEnv(env);
  }

  // Skip redundant dev-profile clippy check during --release builds (tauri build compiles in release mode).
  if (!skipClippy && (!buildReleaseNsis || checkOnly)) {
    runChecked(CARGO_BIN, ["clippy", "--manifest-path", MANIFEST, "--all-targets", "--", "-D", "warnings"], { env });
  }

  if (checkOnly) {
    return;
  }

  const distDir = path.join(ROOT, "dist");
  fs.mkdirSync(distDir, { recursive: true });

  if (buildReleaseNsis) {
    runChecked(process.execPath, [path.join(ROOT, "node_modules", "esbuild", "bin", "esbuild"), "ui/src/app.js", "--bundle", "--minify", "--tree-shaking=true", "--format=iife", "--outfile=ui/dist/app.js"], { cwd: ROOT, env });
    fs.mkdirSync(path.join(ROOT, "ui", "dist"), { recursive: true });
    fs.copyFileSync(path.join(ROOT, "ui", "src", "index.html"), path.join(ROOT, "ui", "dist", "index.html"));
    fs.copyFileSync(path.join(ROOT, "ui", "src", "app.css"), path.join(ROOT, "ui", "dist", "app.css"));

    const tauriJs = path.join(ROOT, "node_modules", "@tauri-apps", "cli", "tauri.js");
    if (!fs.existsSync(tauriJs)) {
      throw new Error("Missing @tauri-apps/cli. Run `npm install` first.");
    }
    runChecked(process.execPath, [tauriJs, "build", "--bundles", "nsis"], { cwd: TAURI_DIR, env });

    const tauriConf = JSON.parse(fs.readFileSync(path.join(TAURI_DIR, "tauri.conf.json"), "utf8"));
    const expectedInstallerName = `${tauriConf.productName}_${tauriConf.version}_x64-setup.exe`;
    const nsisDir = path.join(TAURI_DIR, "target", "release", "bundle", "nsis");
    const setupSrc = path.join(nsisDir, expectedInstallerName);
    if (!fs.existsSync(setupSrc)) {
      const found = fs.existsSync(nsisDir)
        ? fs.readdirSync(nsisDir).filter((f) => f.toLowerCase().endsWith("-setup.exe"))
        : [];
      throw new Error(
        `Expected deterministic NSIS installer "${expectedInstallerName}" not found in ${nsisDir}. Found: ${found.join(", ") || "none"}`
      );
    }
    const setupDst = path.join(distDir, "Win-Tripwire-Setup.exe");
    fs.copyFileSync(setupSrc, setupDst);

    const sigSrc = `${setupSrc}.sig`;
    const sigDst = path.join(distDir, "Win-Tripwire-Setup.exe.sig");
    let hasSig = false;
    if (fs.existsSync(sigSrc)) {
      fs.copyFileSync(sigSrc, sigDst);
      hasSig = true;
    } else if (tauriConf.bundle?.createUpdaterArtifacts && env.TAURI_SIGNING_PRIVATE_KEY) {
      throw new Error(`Updater signing key was provided, but expected signature file is missing: ${sigSrc}`);
    } else {
      if (fs.existsSync(sigDst)) {
        fs.unlinkSync(sigDst);
      }
      console.warn(`[WARN] Updater signature not generated (${sigSrc} missing).`);
    }

    const builtExe = path.join(TAURI_DIR, "target", "release", "Win-TripWire.exe");
    const distExe = path.join(distDir, "Win-TripWire.exe");
    fs.copyFileSync(builtExe, distExe);
    try {
      fs.copyFileSync(builtExe, path.join(ROOT, "Win-TripWire.exe"));
    } catch {
    }

    const lines = [
      `${sha256File(setupDst)}  Win-Tripwire-Setup.exe`,
      ...(hasSig ? [`${sha256File(sigDst)}  Win-Tripwire-Setup.exe.sig`] : []),
      `${sha256File(distExe)}  Win-TripWire.exe`,
    ];
    fs.writeFileSync(path.join(distDir, "SHA256SUMS.txt"), `${lines.join("\n")}\n`, "utf8");

    const sbomScript = path.join(__dirname, "generate-sbom.js");
    if (fs.existsSync(sbomScript)) {
      runChecked(process.execPath, [sbomScript], { cwd: ROOT, env });
    }

    const mb = (fs.statSync(setupDst).size / (1024 * 1024)).toFixed(2);
    console.log(`Built Win-Tripwire-Setup.exe (${mb} MB, sig=${hasSig ? "present" : "missing"}) -> ${setupDst}`);
    return;
  }

  runChecked(CARGO_BIN, ["build", "--release", "--manifest-path", MANIFEST], { env });

  const builtExe = path.join(TAURI_DIR, "target", "release", "Win-TripWire.exe");
  if (!fs.existsSync(builtExe)) {
    throw new Error(`Expected built binary missing: ${builtExe}`);
  }

  const rootExe = path.join(ROOT, "Win-TripWire.exe");
  const distExe = path.join(distDir, "Win-TripWire.exe");
  fs.copyFileSync(builtExe, rootExe);
  fs.copyFileSync(builtExe, distExe);

  const stat = fs.statSync(rootExe);
  const mb = (stat.size / (1024 * 1024)).toFixed(2);
  console.log(`Built Win-TripWire.exe (${mb} MB) -> ${rootExe} & ${distExe}`);
}

main();
