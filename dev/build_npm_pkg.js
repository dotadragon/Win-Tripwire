"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.resolve(__dirname, "..");
const DIST_DIR = path.join(ROOT, "dist");
const PKG_DIR = path.join(ROOT, "packages", "win-tripwire");
const ARTIFACTS_DIR = path.join(PKG_DIR, "artifacts");
const TAURI_CONF = path.join(ROOT, "app", "src-tauri", "tauri.conf.json");

function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  hash.update(fs.readFileSync(filePath));
  return hash.digest("hex");
}

function main() {
  const conf = JSON.parse(fs.readFileSync(TAURI_CONF, "utf8"));
  const version = conf.version;
  const setupSrc = path.join(DIST_DIR, "Win-Tripwire-Setup.exe");
  const sigSrc = path.join(DIST_DIR, "Win-Tripwire-Setup.exe.sig");

  if (!fs.existsSync(setupSrc)) {
    throw new Error(`Missing release installer: ${setupSrc}. Run \`npm run build:release\` first.`);
  }

  fs.rmSync(ARTIFACTS_DIR, { recursive: true, force: true });
  fs.mkdirSync(ARTIFACTS_DIR, { recursive: true });

  const setupDst = path.join(ARTIFACTS_DIR, "Win-Tripwire-Setup.exe");
  fs.copyFileSync(setupSrc, setupDst);

  const lines = [`${sha256File(setupDst)}  Win-Tripwire-Setup.exe`];
  if (fs.existsSync(sigSrc)) {
    const sigDst = path.join(ARTIFACTS_DIR, "Win-Tripwire-Setup.exe.sig");
    fs.copyFileSync(sigSrc, sigDst);
    lines.push(`${sha256File(sigDst)}  Win-Tripwire-Setup.exe.sig`);
  }
  fs.writeFileSync(path.join(ARTIFACTS_DIR, "SHA256SUMS.txt"), `${lines.join("\n")}\n`, "utf8");

  const licenseSrc = path.join(ROOT, "LICENSE");
  if (fs.existsSync(licenseSrc)) {
    fs.copyFileSync(licenseSrc, path.join(PKG_DIR, "LICENSE"));
  }

  const pkgJsonPath = path.join(PKG_DIR, "package.json");
  const pkgJson = JSON.parse(fs.readFileSync(pkgJsonPath, "utf8"));
  pkgJson.version = version;
  fs.writeFileSync(pkgJsonPath, `${JSON.stringify(pkgJson, null, 2)}\n`, "utf8");

  const mb = (fs.statSync(setupDst).size / (1024 * 1024)).toFixed(2);
  console.log(`[OK] Staged packages/win-tripwire v${version} (${mb} MB installer, sig=${fs.existsSync(sigSrc) ? "yes" : "no"}).`);
}

main();
