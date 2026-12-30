"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");

const DIST_DIR = path.join(__dirname, "dist");
const IPC_PIPE = "\\\\.\\pipe\\win-tripwire-ipc";
const STATUS_PIPE = "\\\\.\\pipe\\win-tripwire-status";

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
};

const SYNTHETIC_PREVIEWS = {
  "browser-chrome": {
    filename: "Login Data",
    byte_size: 4096,
    content: "SQLite format 3 (Profile 23 isolated decoy shell — zero saved credentials)\nCREATE TABLE logins (id INTEGER PRIMARY KEY, origin_url TEXT, username_value TEXT, meta TEXT);",
  },
  "browser-edge": {
    filename: "Login Data",
    byte_size: 4096,
    content: "SQLite format 3 (Profile 23 isolated decoy shell — zero saved credentials)\nCREATE TABLE logins (id INTEGER PRIMARY KEY, origin_url TEXT, username_value TEXT, meta TEXT);",
  },
  "ssh-key": {
    filename: "id_ed25519_backup",
    byte_size: 432,
    content: [
      "-----BEGIN OPENSSH PRIVATE KEY-----",
      "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW",
      "QyNTUxOQAAACBpbmVydC10cmlwd2lyZS1jYW5hcnktcHVibGljLWtleQAAAJgpbmVydC1k",
      "ZWNveS1jaGVja3N1bQAAAAtzc2gtZWQyNTUxOQAAACBpbmVydC10cmlwd2lyZS1jYW5hcn",
      "ktcHVibGljLWtleQAAAEBpbmVydC1ub24tZnVuY3Rpb25hbC10cmlwd2lyZS1ob25leXBv",
      "dC1rZXktcGFkZGluZy1vbmx5LW5vLXJlYWwtY3J5cHRvAAAAE3RyaXB3aXJlLWluZXJ0QG",
      "xvY2FsAQI=",
      "-----END OPENSSH PRIVATE KEY-----",
    ].join("\n"),
  },
  "cloud-creds": {
    filename: "credentials_backup",
    byte_size: 274,
    content: [
      "[default]",
      "aws_access_key_id = AKIADECOY7TRAP0001AA",
      "aws_secret_access_key = InertDecoySecretKeyDoNotUseTripwireCanary01",
      "region = us-east-1",
      "output = json",
      "",
      "[prod-backup]",
      "aws_access_key_id = AKIADECOY7TRAP0002BB",
      "aws_secret_access_key = InertDecoySecretKeyDoNotUseTripwireCanary02",
      "region = us-west-2",
    ].join("\n"),
  },
  "env-secrets": {
    filename: ".env.backup",
    byte_size: 396,
    content: [
      "NODE_ENV=production",
      "APP_ENV=prod-backup",
      "DATABASE_URL=postgres://svc_ledger:DecoyPass2026_Inert!@127.0.0.1:5432/treasury",
      "REDIS_URL=redis://:decoy_redis_canary_token@127.0.0.1:6379/0",
      "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7DECOY99",
      "AWS_SECRET_ACCESS_KEY=InertTripwireCanarySecretKey00000000000",
      "STRIPE_LIVE_KEY=sk_live_decoy_000000000000000000000000",
      "PORTAL_ADMIN_URL=http://127.0.0.1:8443/ops-login",
      "PORTAL_ADMIN_USER=ops-backup",
      "PORTAL_ADMIN_PASS=Tripwire-Inert-Canary-2026!",
    ].join("\n"),
  },
  "wallet-notes": {
    filename: "wallet-recovery-backup.txt",
    byte_size: 320,
    content: [
      "Vault Archive Recovery Note (2024)",
      "Label: cold-archive-02-retiring",
      "Derivation Path: m/44'/60'/0'/0/0",
      "Mnemonic Phrase (BIP-39 12-word canary):",
      "1. abandon   2. ability   3. able      4. about",
      "5. above     6. absent    7. absorb    8. abstract",
      "9. absurd   10. abuse    11. access   12. canary-inert-decoy",
      'Metadata: {"vault":"cold-02","status":"inert_honeypot","checksum":"0000-0000-0000-0000"}',
    ].join("\n"),
  },
  "wallet-exodus": {
    filename: "seed.seco",
    byte_size: 256,
    content: "SECO v1 synthetic 256-byte header (exodus-inert-canary-vault-v1 — no real seed).",
  },
  "wallet-electrum": {
    filename: "default_wallet_backup",
    byte_size: 214,
    content: JSON.stringify(
      {
        seed_version: 18,
        use_encryption: true,
        wallet_type: "standard",
        keystore: {
          type: "bip32",
          pw_hash_version: 1,
          xpub: "zpub6InertDecoyCanaryTripwireXpub000000000000000000000000000000",
        },
      },
      null,
      2
    ),
  },
  "discord-token": {
    filename: "000005.ldb",
    byte_size: 512,
    content: "LevelDB-Decoy-Header\n{\"token\":\"MTI5ODc2NTQzMjEwOTg3NjU0Mw.GdEfGh.InertTripwireCanaryDiscordToken00000000\",\"user\":\"alex.mercer#0001\",\"note\":\"INERT_HONEYPOT\"}",
  },
  "steam-session": {
    filename: "loginusers.vdf",
    byte_size: 340,
    content: "\"users\"\n{\n  \"76561198000000999\"\n  {\n    \"AccountName\" \"steam_canary_09\"\n    \"PersonaName\" \"CanaryVault\"\n    \"RememberPassword\" \"1\"\n    \"InertToken\" \"STEAM-INERT-TRAP-00000000\"\n  }\n}",
  },
  "epic-session": {
    filename: "GameUserSettings_backup.ini",
    byte_size: 290,
    content: "[RememberMe]\nEnable=True\nData=EPIC_INERT_DECOY_SESSION_000000000000000000\nAccountEmail=epic_decoy_acct@example.local\nOfflineToken=InertTripwireCanaryOnly\n",
  },
  "social-passwords": {
    filename: "passwords_backup.txt",
    byte_size: 460,
    content: [
      "Personal Credential Vault Backup (INERT HONEYPOT)",
      "instagram.com | alex.mercer_vault | IgInertCanary!2026",
      "discord.com | alex@mercer-ops.local | DcInertTrap#882",
      "store.steampowered.com | steam_canary_09 | ValveInertBait#2026",
      "epicgames.com | epic_decoy_acct | EpicInertTrap#884",
      "accounts.google.com | alex.backup.dev@example.local | GglInertCanary!72",
      "github.com | mercer-ops-bot | ghp_InertTripwireCanary0000000000000000",
      "roblox.com | rbx_decoy_2026 | RbxInertBait!44",
    ].join("\n"),
  },
  "telegram-session": {
    filename: "key_datas_backup",
    byte_size: 256,
    content: "TDF$v1-INERT-TELEGRAM-TDATA-CANARY (no real Telegram session keys)",
  },
  "roblox-cookie": {
    filename: "robloxcookies_backup.dat",
    byte_size: 310,
    content: "{\"CookiesData\":\".ROBLOSECURITY=_|WARNING:-DO-NOT-SHARE-THIS.--Sharing-this-will-allow-someone-to-log-in-as-you|INERT_TRIPWIRE_ROBLOX_CANARY_00000000\"}",
  },
};

function buildDefaultTargetDecoys(userProfile, appdata, localAppdata) {
  const specs = [
    [path.join(localAppdata, "Google", "Chrome", "User Data", "Profile 0", "Login Data"), "browser-chrome", "Chrome profile"],
    [path.join(localAppdata, "Microsoft", "Edge", "User Data", "Profile 0", "Login Data"), "browser-edge", "Edge profile"],
    [path.join(localAppdata, "BraveSoftware", "Brave-Browser", "User Data", "Profile 0", "Login Data"), "browser-brave", "Brave profile"],
    [path.join(appdata, "discord", "Local Storage", "leveldb", "000001.ldb"), "discord-token", "Discord token"],
    [path.join(appdata, "Opera Software", "Opera Stable", "Default", "Login Data"), "browser-opera", "Opera profile"],
    [path.join(localAppdata, "EpicGamesLauncher", "Saved", "Config", "Windows", "GameUserSettings.ini"), "epic-session", "Epic Games"],
    [path.join(userProfile, "Documents", "Passwords.txt"), "social-passwords", "Social logins"],
    [path.join(appdata, "Telegram Desktop", "tdata", "key_datas"), "telegram-session", "Telegram tdata"],
    [path.join(localAppdata, "Roblox", "LocalStorage", "robloxcookies.dat"), "roblox-cookie", "Roblox session"],
    [path.join(userProfile, ".ssh", "id_ed25519"), "ssh-key", "SSH private key"],
    [path.join(userProfile, "Documents", "aws-backup-credentials.txt"), "cloud-creds", "AWS credentials"],
    [path.join(userProfile, "Documents", ".env.backup"), "env-secrets", "Production .env"],
    [path.join(userProfile, "Documents", "wallet-recovery-backup.txt"), "wallet-notes", "Wallet recovery"],
    [path.join(appdata, "Exodus", "exodus.wallet", "seed.seco"), "wallet-exodus", "Exodus wallet"],
    [path.join(appdata, "Electrum", "wallets", "default_wallet"), "wallet-electrum", "Electrum wallet"],
    [path.join(appdata, "Atomic", "Local Storage", "leveldb", "000003.ldb"), "wallet-atomic", "Atomic wallet"],
  ];
  return specs.map(([filePath, category, displayLabel]) => {
    const existsOnDisk = fs.existsSync(filePath);
    return {
      path: filePath,
      dir_path: path.dirname(filePath),
      file_path: filePath,
      category,
      display_label: displayLabel,
      armed: existsOnDisk,
      planted: existsOnDisk,
      touch_count: 0,
      file_count: 1,
    };
  });
}

function programDataDir() {
  return path.join(process.env.ProgramData || "C:\\ProgramData", "win-tripwire");
}

function readProtectedIpcToken() {
  for (const name of ["ipc.token", "user-ipc.token"]) {
    try {
      const tokPath = path.join(programDataDir(), name);
      if (fs.existsSync(tokPath)) {
        const raw = fs.readFileSync(tokPath, "utf8").trim();
        if (raw) {
          return raw;
        }
      }
    } catch {
      continue;
    }
  }
  return null;
}

const pipeQueues = new Map();

function sendPipeRequestOnce(pipePath, payloadObj, timeoutMs) {
  return new Promise((resolve, reject) => {
    const client = net.createConnection(pipePath);
    const chunks = [];
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        client.destroy();
        reject(new Error(`Timed out communicating with ${pipePath}`));
      }
    }, timeoutMs);

    client.on("connect", () => {
      if (payloadObj !== null) {
        client.write(JSON.stringify(payloadObj) + "\n");
      }
    });

    client.on("data", (buf) => {
      chunks.push(buf);
      const nl = buf.indexOf(10);
      if (payloadObj !== null && nl !== -1 && !settled) {
        settled = true;
        clearTimeout(timer);
        client.end();
        const raw = Buffer.concat(chunks).toString("utf8").trim();
        try {
          resolve(JSON.parse(raw));
        } catch (err) {
          reject(new Error(`Malformed JSON from agent pipe: ${err.message}`));
        }
      }
    });

    client.on("end", () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) {
        reject(new Error("Empty response from agent pipe"));
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch (err) {
        reject(new Error(`Malformed JSON from agent pipe: ${err.message}`));
      }
    });

    client.on("error", (err) => {
      if (settled) return;
      if (err && err.code === "EPIPE" && chunks.length > 0) {
        const raw = Buffer.concat(chunks).toString("utf8").trim();
        if (raw) {
          try {
            const parsed = JSON.parse(raw);
            settled = true;
            clearTimeout(timer);
            resolve(parsed);
            return;
          } catch {
            // Fall through to reject
          }
        }
      }
      settled = true;
      clearTimeout(timer);
      reject(err);
    });
  });
}

function sendPipeRequest(pipePath, payloadObj, timeoutMs = 2500) {
  const prev = pipeQueues.get(pipePath) || Promise.resolve();
  const task = prev.catch(() => {}).then(async () => {
    const deadline = Date.now() + timeoutMs;
    for (let attempt = 0; attempt < 6; attempt += 1) {
      const rem = Math.max(200, deadline - Date.now());
      try {
        return await sendPipeRequestOnce(pipePath, payloadObj, rem);
      } catch (err) {
        const retryable =
          err && (err.code === "EBUSY" || err.code === "ENOENT" || err.code === "EAGAIN");
        if (!retryable || attempt === 5 || Date.now() + 40 >= deadline) {
          throw err;
        }
        await new Promise((r) => setTimeout(r, 35));
      }
    }
  });
  pipeQueues.set(pipePath, task);
  return task;
}

function resolveAgentExe() {
  const pkgExe = path.resolve(__dirname, "..", "bin", "tripwire-agent.exe");
  if (fs.existsSync(pkgExe)) return pkgExe;
  const relExe = path.resolve(__dirname, "..", "agent", "target", "release", "tripwire-agent.exe");
  if (fs.existsSync(relExe)) return relExe;
  return null;
}

function queryOfflineStatus() {
  try {
    const exe = resolveAgentExe();
    if (exe) {
      const res = spawnSync(exe, ["status", "--json"], {
        encoding: "utf8",
        windowsHide: true,
        timeout: 2500,
      });
      if (res.stdout) {
        return JSON.parse(res.stdout);
      }
    }
  } catch {
    // Fall back to degraded offline state below.
  }
  return {
    overall: "DEGRADED",
    auditpol_file_system_success: false,
    sacl_verified_count: 0,
    sacl_expected_count: 0,
    sacl_missing_paths: [],
    evt_subscribe_active: false,
    monitor_pid: null,
    detail: "WinTripwire service is not running (run `wtw install` as Administrator).",
  };
}

function loadLocalConfigFallback() {
  const defaults = {
    protection_tier: "alert_only",
    webhook_url: null,
    learning_mode_until_unix: null,
    display_theme: "normal",
    display_brightness: "balanced",
    flight_recorder_enabled: true,
    wallet_bait_enabled: true,
    canary_tokens_enabled: false,
    canary_token_url: null,
    instant_freeze_enabled: false,
    clipboard_bait_enabled: true,
    miner_trap_enabled: true,
    response_matrix: {
      suspicious: { freeze: false, cut_internet: false, offline: false, off_network: false },
      likely_stealer: { freeze: false, cut_internet: false, offline: false, off_network: false },
    },
    trusted_rules: [],
  };
  try {
    const cfgPath = path.join(programDataDir(), "config.json");
    if (fs.existsSync(cfgPath)) {
      return { ...defaults, ...JSON.parse(fs.readFileSync(cfgPath, "utf8")) };
    }
  } catch {
    // Protected or absent.
  }
  return defaults;
}

function buildEmptyCalendarSeries() {
  const now = Date.now();
  const daily_30d = [];
  for (let i = 29; i >= 0; i -= 1) {
    const d = new Date(now - i * 86_400_000).toISOString().slice(0, 10);
    daily_30d.push({ date: d, harmless: 0, caught: 0 });
  }
  const heatmap_12w = [];
  for (let i = 83; i >= 0; i -= 1) {
    const d = new Date(now - i * 86_400_000).toISOString().slice(0, 10);
    heatmap_12w.push({ date: d, caught: 0, trusted: 0, notice: 0, harmless: 0 });
  }
  return { daily_30d, heatmap_12w };
}

let _wsRamCache = { pid: 0, ts: 0, bytes: 0 };
function queryPidWorkingSetBytes(pid) {
  if (!pid || pid <= 0) return 0;
  const now = Date.now();
  if (_wsRamCache.pid === pid && now - _wsRamCache.ts < 3000) {
    return _wsRamCache.bytes;
  }
  try {
    const sys32 = path.join(process.env.SystemRoot || "C:\\Windows", "System32", "tasklist.exe");
    const res = spawnSync(sys32, ["/FI", `PID eq ${pid}`, "/FO", "CSV", "/NH"], {
      encoding: "utf8",
      windowsHide: true,
      timeout: 1200,
    });
    const line = (res.stdout || "").trim().split(/\r?\n/)[0] || "";
    const parts = line.split('","');
    const lastCol = (parts[parts.length - 1] || "").replace(/[^0-9]/g, "");
    const kb = Number(lastCol);
    if (Number.isFinite(kb) && kb > 0) {
      _wsRamCache = { pid, ts: now, bytes: kb * 1024 };
      return _wsRamCache.bytes;
    }
  } catch {
  }
  return 0;
}

function normalizeSnapshot(raw, offline) {
  const cal = buildEmptyCalendarSeries();
  const status = raw.status || {};
  const cfg = raw.config || loadLocalConfigFallback();
  const envUser = os.userInfo().username || "";
  const userProfile = process.env.USERPROFILE || path.join("C:\\Users", envUser || "OPERATOR");
  const profileUser = path.basename(userProfile);
  const pickUser = (u) => {
    const s = String(u || "").trim();
    return s && s.toUpperCase() !== "SYSTEM" && !s.endsWith("$") ? s : "";
  };
  const hostUser = pickUser(raw.host_user) || pickUser(envUser) || pickUser(profileUser) || "OPERATOR";
  const hostName = (raw.host_name && String(raw.host_name).trim()) || os.hostname() || "WORKSTATION";
  const appdata = process.env.APPDATA || path.join(userProfile, "AppData", "Roaming");
  const localAppdata = process.env.LOCALAPPDATA || path.join(userProfile, "AppData", "Local");
  const decoys = Array.isArray(raw.decoys)
    ? raw.decoys.map((d) => ({
        ...d,
        dir_path: d.dir_path || path.dirname(d.path || ""),
        file_path: d.file_path || d.path || "",
      }))
    : [];
  const rawItems = Array.isArray(raw.decoy_items)
    ? raw.decoy_items.map((d) => ({
        ...d,
        dir_path: d.dir_path || path.dirname(d.path || ""),
        file_path: d.file_path || d.path || "",
        planted: true,
      }))
    : [];
  const defaultTargets = buildDefaultTargetDecoys(userProfile, appdata, localAppdata);
  const health_breakdown = raw.health_breakdown || {
    file_auditing: Boolean(status.auditpol_file_system_success),
    flight_recorder: Boolean(cfg.flight_recorder_enabled),
    kernel_guard: Boolean(status.evt_subscribe_active),
    baits:
      (status.sacl_expected_count || 0) > 0 &&
      status.sacl_verified_count === status.sacl_expected_count,
  };
  const rawMetrics = raw.agent_metrics || {
    pid: status.monitor_pid || 0,
    private_bytes: 0,
    working_set_bytes: 0,
  };
  const livePid = rawMetrics.pid || status.monitor_pid || 0;
  const wsBytes =
    rawMetrics.working_set_bytes > 0
      ? rawMetrics.working_set_bytes
      : rawMetrics.private_bytes > 0
        ? rawMetrics.private_bytes
        : queryPidWorkingSetBytes(livePid);
  return {
    status,
    health_breakdown,
    agent_metrics: {
      pid: livePid,
      private_bytes: rawMetrics.private_bytes || 0,
      working_set_bytes: wsBytes,
    },
    config: cfg,
    decoys,
    decoy_items: rawItems.length > 0 ? rawItems : defaultTargets,
    alerts: Array.isArray(raw.alerts) ? raw.alerts : [],
    trusted_recent: Array.isArray(raw.trusted_recent) ? raw.trusted_recent : [],
    alerts_count: raw.alerts_count || 0,
    trusted_count: raw.trusted_count || 0,
    flight_recorder_len: raw.flight_recorder_len || 0,
    flight_recorder_recent: Array.isArray(raw.flight_recorder_recent) ? raw.flight_recorder_recent : [],
    miner_trap_addr: raw.miner_trap_addr || null,
    daily_30d: Array.isArray(raw.daily_30d) ? raw.daily_30d : cal.daily_30d,
    heatmap_12w: Array.isArray(raw.heatmap_12w) ? raw.heatmap_12w : cal.heatmap_12w,
    seen_processes: Array.isArray(raw.seen_processes) ? raw.seen_processes : [],
    learning_days_remaining: raw.learning_days_remaining || 0,
    enforcement_mode: raw.enforcement_mode || "alert_only_telemetry",
    pending_incidents: Array.isArray(raw.pending_incidents) ? raw.pending_incidents : [],
    host_user: hostUser,
    host_name: hostName,
    service_offline: Boolean(offline),
  };
}

async function fetchSnapshot() {
  try {
    const payload = { op: "snapshot" };
    const tok = readProtectedIpcToken();
    if (tok) {
      payload.auth_token = tok;
    }
    const snap = await sendPipeRequest(IPC_PIPE, payload);
    return normalizeSnapshot(snap, false);
  } catch {
    let status;
    try {
      status = await sendPipeRequest(STATUS_PIPE, null, 1200);
    } catch {
      status = queryOfflineStatus();
    }
    return normalizeSnapshot({ status }, true);
  }
}

function readJsonBody(req, maxBytes = 65536) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (c) => {
      total += c.length;
      if (total > maxBytes) {
        reject(new Error("Request body too large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch (err) {
        reject(new Error(`Invalid JSON body: ${err.message}`));
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res, statusCode, obj) {
  const body = Buffer.from(JSON.stringify(obj), "utf8");
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": body.length,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  res.end(body);
}

function encodeWsFrame(text) {
  const payload = Buffer.from(text, "utf8");
  const len = payload.length;
  if (len < 126) {
    return Buffer.concat([Buffer.from([0x81, len]), payload]);
  }
  if (len < 65536) {
    const hdr = Buffer.alloc(4);
    hdr[0] = 0x81;
    hdr[1] = 126;
    hdr.writeUInt16BE(len, 2);
    return Buffer.concat([hdr, payload]);
  }
  const hdr = Buffer.alloc(10);
  hdr[0] = 0x81;
  hdr[1] = 127;
  hdr.writeBigUInt64BE(BigInt(len), 2);
  return Buffer.concat([hdr, payload]);
}

function decodeWsFrames(buf) {
  const messages = [];
  let offset = 0;
  while (offset + 2 <= buf.length) {
    const b0 = buf[offset];
    const b1 = buf[offset + 1];
    const opcode = b0 & 0x0f;
    const masked = (b1 & 0x80) !== 0;
    let len = b1 & 0x7f;
    let pos = offset + 2;
    if (len === 126) {
      if (pos + 2 > buf.length) break;
      len = buf.readUInt16BE(pos);
      pos += 2;
    } else if (len === 127) {
      if (pos + 8 > buf.length) break;
      len = Number(buf.readBigUInt64BE(pos));
      pos += 8;
    }
    const maskBytes = masked ? 4 : 0;
    if (pos + maskBytes + len > buf.length) break;
    const payload = Buffer.from(buf.subarray(pos + maskBytes, pos + maskBytes + len));
    if (masked) {
      const mask = buf.subarray(pos, pos + 4);
      for (let i = 0; i < payload.length; i += 1) {
        payload[i] ^= mask[i % 4];
      }
    }
    if (opcode === 0x8) {
      messages.push({ type: "close" });
    } else if (opcode === 0x9) {
      messages.push({ type: "ping", payload });
    } else if (opcode === 0x1) {
      messages.push({ type: "text", text: payload.toString("utf8") });
    }
    offset = pos + maskBytes + len;
  }
  return { messages, remaining: buf.subarray(offset) };
}

function constantTimeTokenMatch(provided, expected) {
  if (typeof provided !== "string" || provided.length !== expected.length) {
    return false;
  }
  return crypto.timingSafeEqual(Buffer.from(provided, "utf8"), Buffer.from(expected, "utf8"));
}

function startUiServer({ openBrowser = true } = {}) {
  if (!fs.existsSync(path.join(DIST_DIR, "index.html"))) {
    throw new Error("ui/dist/index.html not found. Run `npm run build:ui` first.");
  }

  const sessionToken = crypto.randomBytes(24).toString("hex");
  const wsClients = new Set();
  const MAX_WS_CLIENTS = 16;
  let listeningPort = 0;
  let lastBroadcastAlertId = null;

  async function broadcastSnapshot() {
    if (wsClients.size === 0) return;
    const snap = await fetchSnapshot();
    const alerts = Array.isArray(snap.alerts) ? snap.alerts : [];
    const latest = alerts.length > 0 ? alerts[alerts.length - 1] : null;
    if (latest && latest.alert_id) {
      if (lastBroadcastAlertId !== null && latest.alert_id !== lastBroadcastAlertId) {
        const alertFrame = encodeWsFrame(JSON.stringify({ type: "alert", data: latest }));
        for (const client of wsClients) {
          if (client.authed && !client.socket.destroyed) {
            client.socket.write(alertFrame);
          }
        }
      }
      lastBroadcastAlertId = latest.alert_id;
    }
    const frame = encodeWsFrame(JSON.stringify({ type: "snapshot", data: snap }));
    for (const client of wsClients) {
      if (client.authed && !client.socket.destroyed) {
        client.socket.write(frame);
      }
    }
  }

  const server = http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url || "/", "http://127.0.0.1");
    const pathname = reqUrl.pathname;

    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' ws://127.0.0.1:*; frame-ancestors 'none'"
    );
    res.setHeader("X-Content-Type-Options", "nosniff");

    if (pathname.startsWith("/api/")) {
      const hdrToken = req.headers["x-tripwire-token"];
      if (!constantTimeTokenMatch(hdrToken, sessionToken)) {
        sendJson(res, 401, { ok: false, error: "Unauthorized: missing or invalid X-Tripwire-Token header" });
        return;
      }

      if (pathname === "/api/snapshot" && req.method === "GET") {
        const snap = await fetchSnapshot();
        sendJson(res, 200, snap);
        return;
      }

      if (pathname === "/api/ipc" && req.method === "POST") {
        let payload = null;
        try {
          payload = await readJsonBody(req);
          if (!payload || typeof payload.op !== "string") {
            sendJson(res, 400, { ok: false, error: "Missing IPC op" });
            return;
          }
          if (!payload.auth_token) {
            const diskTok = readProtectedIpcToken();
            if (diskTok) {
              payload.auth_token = diskTok;
            }
          }
          const previewCat = req.headers["x-tripwire-preview-cat"];
          const timeoutMs = previewCat ? 800 : 2500;
          const result = await sendPipeRequest(IPC_PIPE, payload, timeoutMs);
          if (previewCat && (!result || result.ok === false)) {
            const cat = String(previewCat);
            const tmpl = SYNTHETIC_PREVIEWS[cat] || SYNTHETIC_PREVIEWS["wallet-notes"];
            sendJson(res, 200, {
              ok: true,
              preview: {
                path:
                  payload.path && String(payload.path).includes("\\")
                    ? String(payload.path)
                    : "(synthetic preview — service restart pending)",
                category: cat,
                ...tmpl,
              },
            });
            return;
          }
          sendJson(res, 200, result);
          broadcastSnapshot().catch(() => {});
        } catch (err) {
          const isPipeOffline =
            err &&
            (err.code === "ENOENT" ||
              err.code === "EPIPE" ||
              err.code === "EPERM" ||
              err.code === "EACCES" ||
              /ENOENT|EPERM|EACCES|Timed out/i.test(err.message));
          if (req.headers["x-tripwire-preview-cat"]) {
            const cat = String(req.headers["x-tripwire-preview-cat"]);
            const tmpl = SYNTHETIC_PREVIEWS[cat] || SYNTHETIC_PREVIEWS["wallet-notes"];
            sendJson(res, 200, {
              ok: true,
              preview: {
                path:
                  payload && payload.path && String(payload.path).includes("\\")
                    ? String(payload.path)
                    : "(synthetic preview — service offline)",
                category: cat,
                ...tmpl,
              },
            });
            return;
          }
          sendJson(res, isPipeOffline ? 200 : 502, {
            ok: false,
            offline: Boolean(isPipeOffline),
            error: isPipeOffline
              ? "WinTripwire service IPC offline or awaiting restart."
              : err.message,
          });
        }
        return;
      }

      if (pathname === "/api/shutdown" && req.method === "POST") {
        sendJson(res, 200, { ok: true });
        shutdown(0);
        return;
      }

      sendJson(res, 404, { ok: false, error: "Unknown API route" });
      return;
    }

    const relPath = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
    const safePath = path.resolve(DIST_DIR, relPath);
    if (!safePath.startsWith(DIST_DIR + path.sep) && safePath !== path.join(DIST_DIR, "index.html")) {
      res.writeHead(403);
      res.end("Forbidden");
      return;
    }
    if (!fs.existsSync(safePath) || fs.statSync(safePath).isDirectory()) {
      res.writeHead(404);
      res.end("Not found");
      return;
    }

    const ext = path.extname(safePath).toLowerCase();
    if (safePath === path.join(DIST_DIR, "index.html")) {
      const html = fs
        .readFileSync(safePath, "utf8")
        .replace(
          "</head>",
          `  <meta name="tripwire-token" content="${sessionToken}" />\n</head>`
        );
      const buf = Buffer.from(html, "utf8");
      res.writeHead(200, {
        "Content-Type": MIME_TYPES[ext] || "text/html; charset=utf-8",
        "Content-Length": buf.length,
        "Cache-Control": "no-store",
      });
      res.end(buf);
      return;
    }

    res.writeHead(200, {
      "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
      "Cache-Control": "no-store",
    });
    fs.createReadStream(safePath).pipe(res);
  });

  server.on("upgrade", (req, socket) => {
    const reqUrl = new URL(req.url || "/", "http://127.0.0.1");
    if (reqUrl.pathname !== "/ws") {
      socket.destroy();
      return;
    }
    const origin = String(req.headers.origin || "");
    const allowedOrigins = new Set([
      `http://127.0.0.1:${listeningPort}`,
      `http://localhost:${listeningPort}`,
    ]);
    if (!allowedOrigins.has(origin)) {
      socket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }
    if (wsClients.size >= MAX_WS_CLIENTS) {
      socket.write("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }
    const key = req.headers["sec-websocket-key"];
    if (typeof key !== "string" || !key) {
      socket.destroy();
      return;
    }
    const accept = crypto
      .createHash("sha1")
      .update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
      .digest("base64");
    socket.write(
      [
        "HTTP/1.1 101 Switching Protocols",
        "Upgrade: websocket",
        "Connection: Upgrade",
        `Sec-WebSocket-Accept: ${accept}`,
        "",
        "",
      ].join("\r\n")
    );

    const queryTok = reqUrl.searchParams.get("token");
    const preAuthed = Boolean(queryTok && constantTimeTokenMatch(queryTok, sessionToken));
    const client = { socket, authed: preAuthed, buf: Buffer.alloc(0) };
    wsClients.add(client);

    if (preAuthed) {
      fetchSnapshot()
        .then((snap) => {
          if (!socket.destroyed) {
            socket.write(encodeWsFrame(JSON.stringify({ type: "snapshot", data: snap })));
          }
        })
        .catch(() => {});
    }

    socket.on("data", async (chunk) => {
      client.buf = Buffer.concat([client.buf, chunk]);
      const { messages, remaining } = decodeWsFrames(client.buf);
      client.buf = remaining;
      for (const msg of messages) {
        if (msg.type === "close") {
          socket.end();
          return;
        }
        if (msg.type === "ping") {
          socket.write(Buffer.concat([Buffer.from([0x8a, msg.payload.length]), msg.payload]));
          continue;
        }
        if (msg.type === "text") {
          try {
            const parsed = JSON.parse(msg.text);
            if (parsed.op === "auth" && constantTimeTokenMatch(parsed.token, sessionToken)) {
              client.authed = true;
              const snap = await fetchSnapshot();
              socket.write(encodeWsFrame(JSON.stringify({ type: "snapshot", data: snap })));
            }
          } catch {
            // Ignore malformed client frames.
          }
        }
      }
    });

    socket.on("close", () => wsClients.delete(client));
    socket.on("error", () => wsClients.delete(client));
  });

  const pollTimer = setInterval(() => {
    broadcastSnapshot().catch(() => {});
  }, 1000);
  pollTimer.unref();

  let shuttingDown = false;
  function shutdown(code) {
    if (shuttingDown) return;
    shuttingDown = true;
    clearInterval(pollTimer);
    for (const c of wsClients) {
      c.socket.destroy();
    }
    wsClients.clear();
    server.close(() => process.exit(code));
    setTimeout(() => process.exit(code), 500).unref();
  }

  process.on("SIGINT", () => shutdown(0));
  process.on("SIGTERM", () => shutdown(0));

  server.listen(0, "127.0.0.1", () => {
    const addr = server.address();
    listeningPort = addr.port;
    const url = `http://127.0.0.1:${addr.port}/`;
    console.log(`Win-Tripwire UI listening at ${url}`);
    if (openBrowser) {
      const cmdExe = path.join(process.env.SystemRoot || "C:\\Windows", "System32", "cmd.exe");
      spawn(cmdExe, ["/c", "start", "", url], { detached: true, stdio: "ignore", windowsHide: true }).unref();
    }
  });
}

module.exports = { startUiServer };
