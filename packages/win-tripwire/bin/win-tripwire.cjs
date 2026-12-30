#!/usr/bin/env node
"use strict";

const crypto = require("node:crypto");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const PKG_ROOT = path.resolve(__dirname, "..");
const ARTIFACTS_DIR = path.join(PKG_ROOT, "artifacts");
const INSTALLER_PATH = path.join(ARTIFACTS_DIR, "Win-Tripwire-Setup.exe");
const CHECKSUMS_PATH = path.join(ARTIFACTS_DIR, "SHA256SUMS.txt");
const DEFAULT_INSTALL_DIR = path.join(process.env.ProgramFiles || "C:\\Program Files", "Win-Tripwire");
const DEFAULT_WTW_EXE = path.join(DEFAULT_INSTALL_DIR, "Win-Tripwire.exe");

function readVersion() {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, "package.json"), "utf8"));
    return pkg.version || "0.0.0";
  } catch {
    return "0.0.0";
  }
}

function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  hash.update(fs.readFileSync(filePath));
  return hash.digest("hex");
}

function parseExpectedHash(sumsContent, targetName) {
  for (const rawLine of sumsContent.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const m = line.match(/^([a-fA-F0-9]{64})\s+\*?(.+)$/);
    if (m && path.basename(m[2].trim()).toLowerCase() === targetName.toLowerCase()) {
      return m[1].toLowerCase();
    }
  }
  return null;
}

function printHelp() {
  console.log([
    `win-tripwire v${readVersion()} — Windows installer launcher`,
    "",
    "Usage:",
    "  win-tripwire            Verify integrity and launch the bundled Windows installer",
    "  win-tripwire install    Verify integrity and launch the bundled Windows installer",
    "  win-tripwire status     Check installed Win-Tripwire CLI/service status",
    "  win-tripwire --help     Show help",
    "  win-tripwire --version  Show version",
    "",
    "Notes:",
    "  - Requires Windows (win32) x64.",
    "  - Standard UAC confirmation is preserved; no silent bypass is performed.",
    "  - SHA-256 verification detects corruption; it is not a replacement for Authenticode.",
  ].join("\n"));
}

function runStatus(opts) {
  const wtwExe = opts.wtwExe || DEFAULT_WTW_EXE;
  if (!fs.existsSync(wtwExe)) {
    console.log("Win-Tripwire does not appear to be installed at:", DEFAULT_INSTALL_DIR);
    console.log("Run `npx win-tripwire install` to launch the Windows installer.");
    return 1;
  }
  const res = spawnSync(wtwExe, ["status"], { stdio: "inherit" });
  if (res.error) {
    console.error("Failed to invoke wtw.exe status:", res.error.message);
    return 1;
  }
  return res.status ?? 0;
}

function runInstall(opts) {
  const platform = opts.platform || process.platform;
  const arch = opts.arch || process.arch;
  if (platform !== "win32") {
    console.error(`Unsupported platform: ${platform}. Win-Tripwire requires Windows (win32).`);
    return 2;
  }
  if (arch !== "x64") {
    console.error(`Unsupported architecture: ${arch}. Win-Tripwire requires x64.`);
    return 2;
  }

  const installerPath = opts.installerPath || INSTALLER_PATH;
  const checksumsPath = opts.checksumsPath || CHECKSUMS_PATH;

  if (!fs.existsSync(installerPath)) {
    console.error(`Missing bundled installer: ${installerPath}`);
    return 3;
  }
  if (!fs.existsSync(checksumsPath)) {
    console.error(`Missing checksum manifest: ${checksumsPath}`);
    return 3;
  }

  const sumsContent = fs.readFileSync(checksumsPath, "utf8");
  const expected = parseExpectedHash(sumsContent, "Win-Tripwire-Setup.exe");
  if (!expected) {
    console.error("Checksum manifest does not contain an entry for Win-Tripwire-Setup.exe.");
    return 3;
  }

  const actual = sha256File(installerPath);
  if (actual !== expected) {
    console.error(`Integrity check FAILED for Win-Tripwire-Setup.exe.\n  expected: ${expected}\n  actual:   ${actual}`);
    return 4;
  }

  console.log("[OK] Verified SHA-256 integrity of bundled Win-Tripwire-Setup.exe.");
  console.log("Note: Local SHA-256 verifies file integrity, not independent publisher authenticity.");
  console.log(`Launching installer normally (UAC preserved): ${installerPath}`);

  let res;
  if (opts.spawnFn) {
    res = opts.spawnFn(installerPath, [], { stdio: "inherit" });
  } else {
    const psCmd =
      "try { $p = Start-Process -FilePath $env:WTW_INSTALLER_PATH -Verb RunAs -Wait -PassThru -ErrorAction Stop; exit $p.ExitCode } " +
      "catch { if ($_.Exception.NativeErrorCode -eq 1223 -or $_.Exception.Message -match 'canceled|cancelled') { exit 1223 } Write-Error $_.Exception.Message; exit 6 }";
    res = spawnSync(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-Command", psCmd],
      {
        stdio: "inherit",
        env: { ...process.env, WTW_INSTALLER_PATH: installerPath },
      }
    );
  }
  if (res.error) {
    if (res.error.code === "EACCES" || res.error.code === "ECANCELED") {
      console.warn("Installation was cancelled or denied by UAC.");
      return 5;
    }
    console.error("Installer launch failed:", res.error.message);
    return 6;
  }
  if (res.status !== 0) {
    console.error(`Installer exited with code ${res.status}.`);
    if (res.status === 1223) {
      console.warn("UAC prompt was cancelled by the user.");
      return 5;
    }
    return res.status || 6;
  }

  const installedExe = path.join(DEFAULT_INSTALL_DIR, "Win-Tripwire.exe");
  if (!opts.skipPostCheck && !fs.existsSync(installedExe)) {
    console.error(`Installer returned 0, but ${installedExe} was not found. Please re-run the installer.`);
    return 7;
  }
  console.log("[OK] Win-Tripwire installation completed.");
  return 0;
}

function main(argv = process.argv.slice(2), opts = {}) {
  const cmd = argv[0];
  if (cmd === "--help" || cmd === "-h" || cmd === "help") {
    printHelp();
    return 0;
  }
  if (cmd === "--version" || cmd === "-v" || cmd === "version") {
    console.log(readVersion());
    return 0;
  }
  if (cmd === "status") {
    return runStatus(opts);
  }
  if (!cmd || cmd === "install") {
    return runInstall(opts);
  }
  console.error(`Unknown command: ${cmd}. Run with --help for usage.`);
  return 1;
}

if (require.main === module) {
  process.exit(main());
}

module.exports = { main, parseExpectedHash, sha256File };
