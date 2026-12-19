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
const AGENT_MANIFEST = path.join(ROOT, "agent", "Cargo.toml");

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

  if (!skipClippy) {
    runChecked(CARGO_BIN, ["clippy", "--manifest-path", MANIFEST, "--all-targets", "--", "-D", "warnings"], { env });
  }

  if (checkOnly) {
    return;
  }

  const distDir = path.join(ROOT, "dist");
  const binDir = path.join(ROOT, "bin");
  fs.mkdirSync(distDir, { recursive: true });
  fs.mkdirSync(binDir, { recursive: true });

  if (buildReleaseNsis) {
    runChecked(process.execPath, [path.join(ROOT, "node_modules", "esbuild", "bin", "esbuild"), "ui/src/app.js", "--bundle", "--minify", "--format=iife", "--outfile=ui/dist/app.js"], { cwd: ROOT, env });
    fs.mkdirSync(path.join(ROOT, "ui", "dist"), { recursive: true });
    fs.copyFileSync(path.join(ROOT, "ui", "src", "index.html"), path.join(ROOT, "ui", "dist", "index.html"));
    fs.copyFileSync(path.join(ROOT, "ui", "src", "app.css"), path.join(ROOT, "ui", "dist", "app.css"));

    runChecked(CARGO_BIN, ["build", "--release", "--manifest-path", AGENT_MANIFEST, "--bins"], { env });

    const agentBuilt = path.join(ROOT, "agent", "target", "release", "tripwire-agent.exe");
    const wtwBuilt = path.join(ROOT, "agent", "target", "release", "wtw.exe");
    const agentBin = path.join(binDir, "tripwire-agent.exe");
    const wtwBin = path.join(binDir, "wtw.exe");
    try {
      fs.copyFileSync(agentBuilt, agentBin);
    } catch (err) {
      if (!fs.existsSync(agentBin)) throw err;
      console.warn(
        `[WARN] ${agentBin} is locked by running WinTripwire service (${err.code || err.message}); dist/Win-Tripwire-Setup.exe packs the fresh release binary from ${agentBuilt}.`
      );
    }
    try {
      fs.copyFileSync(wtwBuilt, wtwBin);
    } catch (err) {
      if (!fs.existsSync(wtwBin)) throw err;
      console.warn(
        `[WARN] ${wtwBin} is locked (${err.code || err.message}); dist/Win-Tripwire-Setup.exe packs the fresh release binary from ${wtwBuilt}.`
      );
    }

    const tauriJs = path.join(ROOT, "node_modules", "@tauri-apps", "cli", "tauri.js");
    if (!fs.existsSync(tauriJs)) {
      throw new Error("Missing @tauri-apps/cli. Run `npm install` first.");
    }
    runChecked(process.execPath, [tauriJs, "build", "--bundles", "nsis"], { cwd: TAURI_DIR, env });

    const nsisDir = path.join(TAURI_DIR, "target", "release", "bundle", "nsis");
    const installers = fs.existsSync(nsisDir)
      ? fs.readdirSync(nsisDir).filter((f) => f.toLowerCase().endsWith("-setup.exe"))
      : [];
    if (installers.length === 0) {
      throw new Error(`Expected NSIS installer in ${nsisDir}`);
    }
    const setupSrc = path.join(nsisDir, installers[0]);
    const setupDst = path.join(distDir, "Win-Tripwire-Setup.exe");
    fs.copyFileSync(setupSrc, setupDst);

    const builtExe = path.join(TAURI_DIR, "target", "release", "Win-Tripwire.exe");
    const distExe = path.join(distDir, "Win-Tripwire.exe");
    fs.copyFileSync(builtExe, distExe);
    try {
      fs.copyFileSync(builtExe, path.join(ROOT, "Win-Tripwire.exe"));
    } catch {
    }

    const lines = [
      `${sha256File(setupDst)}  Win-Tripwire-Setup.exe`,
      `${sha256File(distExe)}  Win-Tripwire.exe`,
      `${sha256File(agentBuilt)}  tripwire-agent.exe`,
      `${sha256File(wtwBuilt)}  wtw.exe`,
    ];
    fs.writeFileSync(path.join(distDir, "SHA256SUMS.txt"), `${lines.join("\n")}\n`, "utf8");
    const mb = (fs.statSync(setupDst).size / (1024 * 1024)).toFixed(2);
    console.log(`Built Win-Tripwire-Setup.exe (${mb} MB) -> ${setupDst}`);
    return;
  }

  runChecked(CARGO_BIN, ["build", "--release", "--manifest-path", MANIFEST], { env });

  const builtExe = path.join(TAURI_DIR, "target", "release", "Win-Tripwire.exe");
  if (!fs.existsSync(builtExe)) {
    throw new Error(`Expected built binary missing: ${builtExe}`);
  }

  const rootExe = path.join(ROOT, "Win-Tripwire.exe");
  const distExe = path.join(distDir, "Win-Tripwire.exe");
  fs.copyFileSync(builtExe, rootExe);
  fs.copyFileSync(builtExe, distExe);

  const stat = fs.statSync(rootExe);
  const mb = (stat.size / (1024 * 1024)).toFixed(2);
  console.log(`Built Win-Tripwire.exe (${mb} MB) -> ${rootExe} & ${distExe}`);
}

main();
