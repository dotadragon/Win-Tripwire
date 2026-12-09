"use strict";

const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.resolve(__dirname, "..");
const TAURI_DIR = path.join(__dirname, "src-tauri");
const TOOLS_DIR = path.join(TAURI_DIR, "target", "tools");
const MANIFEST = path.join(TAURI_DIR, "Cargo.toml");

function findLinker() {
  const candidates = [
    process.env.CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER,
    "C:\\Program Files\\Rust stable GNU 1.100\\lib\\rustlib\\x86_64-pc-windows-gnu\\bin\\rust-lld.exe",
  ].filter(Boolean);
  for (const c of candidates) {
    if (fs.existsSync(c)) {
      return c;
    }
  }
  const sysroot = spawnSync("rustc", ["--print", "sysroot"], { encoding: "utf8" });
  if (sysroot.status === 0) {
    const lld = path.join(sysroot.stdout.trim(), "lib", "rustlib", "x86_64-pc-windows-gnu", "bin", "rust-lld.exe");
    if (fs.existsSync(lld)) {
      return lld;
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
      const res = spawnSync("rustc", args, { stdio: "inherit" });
      if (res.status !== 0) {
        throw new Error(`Failed compiling ${srcName}`);
      }
    }
  }
}

function main() {
  const checkOnly = process.argv.includes("--check-only");
  const skipClippy = process.argv.includes("--skip-clippy");
  const linker = findLinker();
  ensureToolShims(linker);

  const env = { ...process.env };
  env.PATH = `${TOOLS_DIR};${env.PATH || ""}`;
  if (linker) {
    env.CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = linker;
  }

  if (!skipClippy) {
    const clippy = spawnSync(
      "cargo",
      ["clippy", "--manifest-path", MANIFEST, "--all-targets", "--", "-D", "warnings"],
      { stdio: "inherit", env }
    );
    if (clippy.status !== 0) {
      process.exit(clippy.status || 1);
    }
  }

  if (checkOnly) {
    return;
  }

  const build = spawnSync(
    "cargo",
    ["build", "--release", "--manifest-path", MANIFEST],
    { stdio: "inherit", env }
  );
  if (build.status !== 0) {
    process.exit(build.status || 1);
  }

  const builtExe = path.join(TAURI_DIR, "target", "release", "Win-Tripwire.exe");
  if (!fs.existsSync(builtExe)) {
    throw new Error(`Expected built binary missing: ${builtExe}`);
  }

  const rootExe = path.join(ROOT, "Win-Tripwire.exe");
  const distDir = path.join(ROOT, "dist");
  const distExe = path.join(distDir, "Win-Tripwire.exe");
  fs.mkdirSync(distDir, { recursive: true });
  fs.copyFileSync(builtExe, rootExe);
  fs.copyFileSync(builtExe, distExe);

  const stat = fs.statSync(rootExe);
  const mb = (stat.size / (1024 * 1024)).toFixed(2);
  console.log(`Built Win-Tripwire.exe (${mb} MB) -> ${rootExe} & ${distExe}`);
}

main();
