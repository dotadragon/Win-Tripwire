"use strict";

const { execSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.resolve(__dirname, "..");

function readCargoPackages(manifestRelPath) {
  const manifestPath = path.join(ROOT, manifestRelPath);
  const out = execSync(`cargo metadata --manifest-path "${manifestPath}" --format-version 1`, {
    cwd: ROOT,
    maxBuffer: 64 * 1024 * 1024,
    encoding: "utf8",
  });
  return JSON.parse(out).packages || [];
}

function main() {
  const seen = new Map();
  for (const pkg of [
    ...readCargoPackages(path.join("agent", "Cargo.toml")),
    ...readCargoPackages(path.join("app", "src-tauri", "Cargo.toml")),
  ]) {
    const id = `SPDXRef-cargo-${pkg.name}-${pkg.version}`.replace(/[^A-Za-z0-9.-]/g, "-");
    if (!seen.has(id)) {
      seen.set(id, {
        SPDXID: id,
        name: pkg.name,
        versionInfo: pkg.version,
        downloadLocation: pkg.repository || "NOASSERTION",
        licenseConcluded: pkg.license || "NOASSERTION",
        licenseDeclared: pkg.license || "NOASSERTION",
      });
    }
  }

  const lockPath = path.join(ROOT, "package-lock.json");
  if (fs.existsSync(lockPath)) {
    const lock = JSON.parse(fs.readFileSync(lockPath, "utf8"));
    for (const [key, val] of Object.entries(lock.packages || {})) {
      if (!key) continue;
      const name = key.replace(/^node_modules\//, "");
      const version = val.version || "0.0.0";
      const id = `SPDXRef-npm-${name}-${version}`.replace(/[^A-Za-z0-9.-]/g, "-");
      if (!seen.has(id)) {
        seen.set(id, {
          SPDXID: id,
          name,
          versionInfo: version,
          downloadLocation: val.resolved || "NOASSERTION",
          licenseConcluded: val.license || "NOASSERTION",
          licenseDeclared: val.license || "NOASSERTION",
        });
      }
    }
  }

  const repo = process.env.GITHUB_REPOSITORY || "dotadragon/Win-Tripwire";
  const runId = process.env.GITHUB_RUN_ID || "local";
  const doc = {
    spdxVersion: "SPDX-2.3",
    dataLicense: "CC0-1.0",
    SPDXID: "SPDXRef-DOCUMENT",
    name: "win-tripwire-windows-x64",
    documentNamespace: `https://github.com/${repo}/spdx/${runId}`,
    creationInfo: {
      created: new Date().toISOString(),
      creators: ["Tool: Win-Tripwire-SBOM-Generator"],
    },
    packages: Array.from(seen.values()),
  };

  const outPath = path.join(ROOT, "dist", "win-tripwire.spdx.json");
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, `${JSON.stringify(doc, null, 2)}\n`, "utf8");
  console.log(`Generated SPDX 2.3 SBOM (${doc.packages.length} packages) -> ${outPath}`);
}

main();
