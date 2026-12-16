#!/usr/bin/env node
"use strict";

const { spawn, spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const PACKAGE_ROOT = path.resolve(__dirname, "..");
const PACKAGED_EXE = path.join(__dirname, "tripwire-agent.exe");
const DEV_RELEASE_EXE = path.join(PACKAGE_ROOT, "agent", "target", "release", "tripwire-agent.exe");
const DESKTOP_ROOT_EXE = path.join(PACKAGE_ROOT, "Win-Tripwire.exe");
const DESKTOP_DIST_EXE = path.join(PACKAGE_ROOT, "dist", "Win-Tripwire.exe");
const UI_SERVER = path.join(PACKAGE_ROOT, "ui", "server.js");

const ELEVATED_COMMANDS = new Set(["init", "uninstall"]);

function systemPowerShellPath() {
  const sysRoot = process.env.SystemRoot || "C:\\Windows";
  const full = path.join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  return fs.existsSync(full) ? full : "powershell.exe";
}

function resolveAgentExecutable() {
  if (fs.existsSync(PACKAGED_EXE)) {
    return PACKAGED_EXE;
  }
  if (fs.existsSync(DEV_RELEASE_EXE)) {
    return DEV_RELEASE_EXE;
  }
  return null;
}

function isElevated() {
  if (process.platform !== "win32") {
    return false;
  }
  const result = spawnSync(
    systemPowerShellPath(),
    [
      "-NoProfile",
      "-NonInteractive",
      "-Command",
      "[int]([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))",
    ],
    { encoding: "utf8", windowsHide: true }
  );
  return result.status === 0 && result.stdout.trim() === "1";
}

function quoteWinArg(arg) {
  if (arg.length === 0) {
    return '""';
  }
  if (!/[\s"&|<>^()]/.test(arg)) {
    return arg;
  }
  let escaped = '"';
  let backslashes = 0;
  for (let i = 0; i < arg.length; i += 1) {
    const ch = arg[i];
    if (ch === "\\") {
      backslashes += 1;
    } else if (ch === '"') {
      escaped += "\\".repeat(backslashes * 2 + 1) + '"';
      backslashes = 0;
    } else {
      escaped += "\\".repeat(backslashes) + ch;
      backslashes = 0;
    }
  }
  escaped += "\\".repeat(backslashes * 2) + '"';
  return escaped;
}

function runElevated(exePath, args) {
  const argLine = args.map(quoteWinArg).join(" ");
  const psScript = [
    "$ErrorActionPreference = 'Stop'",
    "$exe = $env:WIN_TRIPWIRE_EXE",
    "$argLine = $env:WIN_TRIPWIRE_ARGS",
    "$proc = if ([string]::IsNullOrEmpty($argLine)) {",
    "  Start-Process -FilePath $exe -Verb RunAs -Wait -PassThru",
    "} else {",
    "  Start-Process -FilePath $exe -ArgumentList $argLine -Verb RunAs -Wait -PassThru",
    "}",
    "exit $proc.ExitCode",
  ].join("; ");

  const result = spawnSync(
    systemPowerShellPath(),
    ["-NoProfile", "-Command", psScript],
    {
      stdio: "inherit",
      env: {
        ...process.env,
        WIN_TRIPWIRE_EXE: exePath,
        WIN_TRIPWIRE_ARGS: argLine,
      },
    }
  );

  if (result.error) {
    console.error(`Failed to elevate win-tripwire: ${result.error.message}`);
    return 1;
  }
  return typeof result.status === "number" ? result.status : 1;
}

function main() {
  if (process.platform !== "win32") {
    console.error("win-tripwire only supports Windows (win32).");
    process.exit(1);
  }

  const args = process.argv.slice(2);
  const subcommand = args.find((a) => !a.startsWith("-")) || "";
  if (subcommand === "ui" || subcommand === "") {
    if (!args.includes("--browser")) {
      const desktopExe = fs.existsSync(DESKTOP_ROOT_EXE)
        ? DESKTOP_ROOT_EXE
        : fs.existsSync(DESKTOP_DIST_EXE)
          ? DESKTOP_DIST_EXE
          : null;
      if (desktopExe) {
        const child = spawn(desktopExe, [], {
          detached: true,
          stdio: "ignore",
          windowsHide: false,
        });
        child.unref();
        return;
      }
    }
    if (subcommand === "ui") {
      const { startUiServer } = require(UI_SERVER);
      startUiServer({ openBrowser: !args.includes("--no-open") });
      return;
    }
  }

  const exePath = resolveAgentExecutable();
  if (!exePath) {
    console.error(
      "tripwire-agent.exe not found. Expected bin/tripwire-agent.exe (or built agent/target/release/tripwire-agent.exe)."
    );
    process.exit(1);
  }

  if (ELEVATED_COMMANDS.has(subcommand) && !isElevated()) {
    const forwarded = [...args];
    if (subcommand === "init") {
      if (!forwarded.includes("--user-profile") && process.env.USERPROFILE) {
        forwarded.push("--user-profile", process.env.USERPROFILE);
      }
      if (!forwarded.includes("--appdata") && process.env.APPDATA) {
        forwarded.push("--appdata", process.env.APPDATA);
      }
      if (!forwarded.includes("--local-appdata") && process.env.LOCALAPPDATA) {
        forwarded.push("--local-appdata", process.env.LOCALAPPDATA);
      }
    }
    process.exit(runElevated(exePath, forwarded));
  }

  const result = spawnSync(exePath, args, { stdio: "inherit" });
  if (result.error) {
    console.error(`Failed to launch tripwire-agent.exe: ${result.error.message}`);
    process.exit(1);
  }
  const exitCode = typeof result.status === "number" ? result.status : 1;
  if (subcommand === "init" && exitCode === 0) {
    ensureStartMenuShortcuts();
  }
  process.exit(exitCode);
}

function ensureStartMenuShortcuts() {
  const appData = process.env.APPDATA;
  if (!appData) return;
  const desktopExe = fs.existsSync(DESKTOP_ROOT_EXE)
    ? DESKTOP_ROOT_EXE
    : fs.existsSync(DESKTOP_DIST_EXE)
      ? DESKTOP_DIST_EXE
      : null;
  const cliExe = fs.existsSync(path.join(PACKAGE_ROOT, "Win-Tripwire.exe"))
    ? path.join(PACKAGE_ROOT, "Win-Tripwire.exe")
    : desktopExe;
  const ps = [
    "$ws = New-Object -ComObject WScript.Shell;",
    "$progs = Join-Path $env:APPDATA 'Microsoft\\Windows\\Start Menu\\Programs';",
    "$ui = $env:WTW_UI_EXE;",
    "if ($ui -and (Test-Path $ui)) { $s = $ws.CreateShortcut((Join-Path $progs 'Win-Tripwire.lnk')); $s.TargetPath = $ui; $s.WorkingDirectory = (Split-Path $ui); $s.IconLocation = \"$ui,0\"; $s.Save(); }",
    "$cli = $env:WTW_CLI_EXE;",
    "if ($cli -and (Test-Path $cli)) { $s2 = $ws.CreateShortcut((Join-Path $progs 'WTW.lnk')); $s2.TargetPath = $cli; $s2.WorkingDirectory = (Split-Path $cli); $s2.IconLocation = \"$cli,0\"; $s2.Save(); }",
  ].join(" ");
  spawnSync(systemPowerShellPath(), ["-NoProfile", "-Command", ps], {
    stdio: "ignore",
    env: {
      ...process.env,
      WTW_UI_EXE: desktopExe || "",
      WTW_CLI_EXE: cliExe || "",
    },
  });
}

main();
