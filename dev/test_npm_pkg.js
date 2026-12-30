"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { main, parseExpectedHash, sha256File } = require("../packages/win-tripwire/bin/win-tripwire.cjs");

function run() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "wtw-npm-test-"));
  try {
    // 1. --help, --version, unknown command
    assert.equal(main(["--help"]), 0);
    assert.equal(main(["--version"]), 0);
    assert.equal(main(["bogus-cmd"]), 1);

    // 2. status with missing binary
    assert.equal(main(["status"], { wtwExe: path.join(tmp, "missing-wtw.exe") }), 1);

    // 3. Unsupported platform & arch
    assert.equal(main(["install"], { platform: "darwin", arch: "x64" }), 2);
    assert.equal(main(["install"], { platform: "win32", arch: "arm64" }), 2);

    // 4. Missing installer
    assert.equal(
      main(["install"], {
        platform: "win32",
        arch: "x64",
        installerPath: path.join(tmp, "nope.exe"),
        checksumsPath: path.join(tmp, "nope.txt"),
      }),
      3
    );

    // 5. Invalid checksum
    const fakeExe = path.join(tmp, "Win-Tripwire-Setup.exe");
    const badSums = path.join(tmp, "SHA256SUMS.txt");
    fs.writeFileSync(fakeExe, "mock-installer-bytes");
    fs.writeFileSync(badSums, `${"0".repeat(64)}  Win-Tripwire-Setup.exe\n`);
    assert.equal(
      main(["install"], {
        platform: "win32",
        arch: "x64",
        installerPath: fakeExe,
        checksumsPath: badSums,
      }),
      4
    );

    // 6. Valid checksum + mocked cancelled UAC (1223)
    const goodHash = sha256File(fakeExe);
    const goodSums = path.join(tmp, "GOOD-SHA256SUMS.txt");
    fs.writeFileSync(goodSums, `${goodHash}  Win-Tripwire-Setup.exe\n`);
    assert.equal(parseExpectedHash(fs.readFileSync(goodSums, "utf8"), "Win-Tripwire-Setup.exe"), goodHash);

    assert.equal(
      main(["install"], {
        platform: "win32",
        arch: "x64",
        installerPath: fakeExe,
        checksumsPath: goodSums,
        spawnFn: () => ({ status: 1223 }),
      }),
      5
    );

    // 7. Valid checksum + mocked installer failure
    assert.equal(
      main(["install"], {
        platform: "win32",
        arch: "x64",
        installerPath: fakeExe,
        checksumsPath: goodSums,
        spawnFn: () => ({ status: 2 }),
      }),
      2
    );

    // 8. Valid checksum + mocked success (skip post-install check in isolated test)
    assert.equal(
      main(["install"], {
        platform: "win32",
        arch: "x64",
        installerPath: fakeExe,
        checksumsPath: goodSums,
        skipPostCheck: true,
        spawnFn: () => ({ status: 0 }),
      }),
      0
    );

    // 9. Bare invocation (`npx win-tripwire`) defaults to install
    assert.equal(
      main([], {
        platform: "win32",
        arch: "x64",
        installerPath: fakeExe,
        checksumsPath: goodSums,
        skipPostCheck: true,
        spawnFn: () => ({ status: 0 }),
      }),
      0
    );
    assert.equal(
      main([], {
        platform: "win32",
        arch: "x64",
        installerPath: fakeExe,
        checksumsPath: goodSums,
        spawnFn: () => ({ status: 1223 }),
      }),
      5
    );

    console.log("[PASS] All 9 npm launcher unit tests passed.");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

run();
