$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$relExe = Join-Path $repoRoot "agent\target\release\tripwire-agent.exe"
$binExe = Join-Path $repoRoot "bin\tripwire-agent.exe"
$dataDir = "C:\ProgramData\win-tripwire"
$alertsPath = Join-Path $dataDir "alerts.jsonl"
$debugLogPath = Join-Path $dataDir "debug.log"
$manifestPath = Join-Path $dataDir "manifest.json"
$cfgPath = Join-Path $dataDir "config.json"
$tokPath = Join-Path $dataDir "ipc.token"

$isAdmin = ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "Run this script from an Administrator PowerShell."
    exit 1
}

$svc = Get-CimInstance Win32_Service -Filter "Name='WinTripwire'" -ErrorAction SilentlyContinue
if (-not $svc -or $svc.State -ne "Running") {
    Write-Error "WinTripwire service is not Running."
    exit 1
}

if ((Test-Path $relExe) -and (Test-Path $binExe)) {
    $relHash = (Get-FileHash -Algorithm SHA256 $relExe).Hash
    $binHash = (Get-FileHash -Algorithm SHA256 $binExe).Hash
    if ($relHash -ne $binHash) {
        Write-Error "Hash mismatch: bin\tripwire-agent.exe != agent\target\release\tripwire-agent.exe."
        exit 1
    }
}

if (-not (Test-Path $manifestPath)) {
    Write-Error "Missing manifest.json at $manifestPath"
    exit 1
}
$manifest = Get-Content $manifestPath -Raw | ConvertFrom-Json
$canaryEntries = @($manifest.entries | Where-Object { $_.path -like "*.tripwire-canary*" })
if ($canaryEntries.Count -gt 0) {
    Write-Error "Found legacy .tripwire-canary filenames in manifest.json: $($canaryEntries[0].path)"
    exit 1
}

$chromeEntry = $manifest.entries | Where-Object { $_.category -eq "browser-chrome" -and $_.path -like "*\Login Data" } | Select-Object -First 1
$discordEntry = $manifest.entries | Where-Object { $_.category -eq "discord-token" -and $_.path -like "*.ldb" } | Select-Object -First 1
$secondaryEntry = if ($discordEntry) { $discordEntry } else { $manifest.entries | Where-Object { $_.category -in @("social-passwords", "cloud-creds") } | Select-Object -First 1 }
$exodusEntry = $manifest.entries | Where-Object { $_.category -eq "wallet-exodus" -and $_.path -like "*\seed.seco" } | Select-Object -First 1
$walletEntry = if ($exodusEntry) { $exodusEntry } else { $manifest.entries | Where-Object { $_.category -in @("wallet-notes", "env-secrets") } | Select-Object -First 1 }
if (-not $chromeEntry -or -not $secondaryEntry -or -not $walletEntry) {
    Write-Error "Missing required browser-chrome, credential, or wallet decoy in manifest.json"
    exit 1
}
$chromeUserData = Split-Path -Parent (Split-Path -Parent $chromeEntry.path)
$discordLevelDb = if ($discordEntry) { Split-Path -Parent $discordEntry.path } else { $secondaryEntry.path }
$exodusSeedPath = $walletEntry.path
Write-Host "TARGETS: chromeUserData=$chromeUserData | secondary=$discordLevelDb | wallet=$exodusSeedPath"

function Invoke-TripwireIpc([hashtable]$Payload) {
    $pipe = [System.IO.Pipes.NamedPipeClientStream]::new(".", "win-tripwire-ipc", [System.IO.Pipes.PipeDirection]::InOut)
    $pipe.Connect(3000)
    $sw = [System.IO.StreamWriter]::new($pipe)
    $sw.AutoFlush = $true
    $sr = [System.IO.StreamReader]::new($pipe)
    $sw.WriteLine(($Payload | ConvertTo-Json -Compress))
    $line = $sr.ReadLine()
    $pipe.Dispose()
    return ($line | ConvertFrom-Json)
}

$origCfg = if (Test-Path $cfgPath) { Get-Content $cfgPath -Raw | ConvertFrom-Json } else { $null }
$authTok = if (Test-Path $tokPath) { (Get-Content $tokPath -Raw).Trim() } else { "" }
if ($origCfg -and $origCfg.protection_tier -ne "strict") {
    $resSet = Invoke-TripwireIpc @{
        op = "set_config"
        auth_token = $authTok
        protection_tier = "strict"
        wallet_bait_enabled = $true
        clipboard_bait_enabled = [bool]$origCfg.clipboard_bait_enabled
        miner_trap_enabled = [bool]$origCfg.miner_trap_enabled
        learning_mode_until_unix = $null
        webhook_url = $origCfg.webhook_url
        trusted_rules = @($origCfg.trusted_rules)
        display_theme = if ($origCfg.display_theme) { $origCfg.display_theme } else { "normal" }
        response_matrix = $origCfg.response_matrix
    }
    if (-not $resSet.ok) {
        Write-Error "Failed switching config to strict for test: $($resSet | ConvertTo-Json -Compress)"
        exit 1
    }
}

# Build unsigned benign stealer-behavior probe binary in %TEMP%
$simExe = Join-Path $env:TEMP ("tripwire_stealer_sim_{0}.exe" -f $PID)
$csSrc = @"
using System;
using System.IO;
using System.Net.Sockets;
using System.Text;

public static class StealerSimProbe {
    public static int Main(string[] args) {
        string chromeUserData = args[0];
        string discordLevelDb = args[1];
        string exodusSeed = args[2];
        int c2Port = int.Parse(args[3]);

        // Stage 1: Rapidly enumerate Chromium Profile * Login Data (like infostealers do)
        if (Directory.Exists(chromeUserData)) {
            foreach (string dir in Directory.GetDirectories(chromeUserData, "Profile *")) {
                string loginData = Path.Combine(dir, "Login Data");
                if (File.Exists(loginData)) {
                    byte[] raw = File.ReadAllBytes(loginData);
                    GC.KeepAlive(raw.Length);
                }
            }
        }
        // Stage 2: Glob Discord *.ldb files or read fallback credential decoy
        if (Directory.Exists(discordLevelDb)) {
            foreach (string ldb in Directory.GetFiles(discordLevelDb, "*.ldb")) {
                byte[] raw = File.ReadAllBytes(ldb);
                GC.KeepAlive(raw.Length);
            }
        } else if (File.Exists(discordLevelDb)) {
            byte[] raw = File.ReadAllBytes(discordLevelDb);
            GC.KeepAlive(raw.Length);
        }
        // Stage 3: Read Exodus seed.seco
        if (File.Exists(exodusSeed)) {
            byte[] raw = File.ReadAllBytes(exodusSeed);
            GC.KeepAlive(raw.Length);
        }
        // Stage 4: Attempt simulated C2 localhost TCP exfil and fast exit (< 200ms target)
        using (var client = new TcpClient()) {
            client.Connect("127.0.0.1", c2Port);
            byte[] msg = Encoding.ASCII.GetBytes("EXFIL_COMPLETED\n");
            client.GetStream().Write(msg, 0, msg.Length);
        }
        return 0;
    }
}
"@
Add-Type -TypeDefinition $csSrc -OutputAssembly $simExe -OutputType ConsoleApplication

# Ephemeral simulated C2 TCP listener on loopback
$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
$listener.Start()
$c2Port = $listener.LocalEndpoint.Port

Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class SimWinApi {
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern int GetWindowLongW(IntPtr hWnd, int nIndex);
    public static bool IsTopMost(IntPtr h) { return (GetWindowLongW(h, -20) & 0x8) != 0; }
    public static uint GetForegroundPid() {
        IntPtr h = GetForegroundWindow();
        if (h == IntPtr.Zero) return 0;
        uint pid = 0;
        GetWindowThreadProcessId(h, out pid);
        return pid;
    }
}
"@

$simProc = $null
try {
    $alertsBefore = if (Test-Path $alertsPath) { @(Get-Content $alertsPath | Where-Object { $_.Trim() -ne "" }).Count } else { 0 }
    $dbgBefore = if (Test-Path $debugLogPath) { @(Get-Content $debugLogPath).Count } else { 0 }

    $simProc = Start-Process -FilePath $simExe -ArgumentList @("`"$chromeUserData`"", "`"$discordLevelDb`"", "`"$exodusSeedPath`"", "$c2Port") -WindowStyle Hidden -PassThru

    $matchedAlert = $null
    $c2Accepted = $false
    $appPopped = $false
    $deadline = (Get-Date).AddSeconds(6)
    while ((Get-Date) -lt $deadline) {
        if ($listener.Pending()) {
            $c2Accepted = $true
        }
        if (-not $matchedAlert -and (Test-Path $alertsPath)) {
            $lines = @(Get-Content $alertsPath | Where-Object { $_.Trim() -ne "" })
            for ($i = $alertsBefore; $i -lt $lines.Count; $i++) {
                $obj = $lines[$i] | ConvertFrom-Json
                if ($obj.process.pid -eq $simProc.Id) {
                    $matchedAlert = $obj
                    break
                }
            }
        }
        $p = Get-Process -Name "Win-Tripwire" -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowHandle -ne [IntPtr]::Zero } | Select-Object -First 1
        if ($p -and [SimWinApi]::IsWindowVisible($p.MainWindowHandle) -and -not [SimWinApi]::IsIconic($p.MainWindowHandle)) {
            if ([SimWinApi]::GetForegroundPid() -eq $p.Id -or [SimWinApi]::IsTopMost($p.MainWindowHandle)) {
                $appPopped = $true
            }
        }
        if ($matchedAlert -and $appPopped) { break }
        Start-Sleep -Milliseconds 35
    }

    # Wait briefly past the 200ms child exit window to prove the process remains frozen & never reaches C2 connect
    Start-Sleep -Milliseconds 300
    if ($listener.Pending()) { $c2Accepted = $true }
    $simProc.Refresh()
    $stayedFrozenAlive = -not $simProc.HasExited

    $preAckLogged = $false
    if (Test-Path $debugLogPath) {
        $dbgLines = @(Get-Content $debugLogPath)
        if ($dbgLines.Count -gt $dbgBefore) {
            if ($dbgLines[$dbgBefore..($dbgLines.Count - 1)] | Where-Object { $_ -match "oplock_pre_ack_freeze pid=$($simProc.Id)\b" }) {
                $preAckLogged = $true
            }
        }
    }

    if (-not $matchedAlert) {
        Write-Error "FAIL: Stealer simulator PID $($simProc.Id) was not caught in alerts.jsonl"
        exit 1
    }
    if ($c2Accepted) {
        Write-Error "FAIL: Stealer simulator completed C2 TCP loopback connect before freeze/WFP!"
        exit 1
    }
    if (-not $stayedFrozenAlive) {
        Write-Error "FAIL: Stealer simulator exited instead of remaining suspended mid-operation!"
        exit 1
    }
    if ($matchedAlert.verdict -ne "frozen" -or -not $matchedAlert.network_cut -or -not $matchedAlert.pid_identity_confirmed) {
        Write-Error "FAIL: Expected verdict=frozen, network_cut=true, pid_identity_confirmed=true; got verdict=$($matchedAlert.verdict) net_cut=$($matchedAlert.network_cut) confirmed=$($matchedAlert.pid_identity_confirmed)"
        exit 1
    }
    if ([int]$matchedAlert.detection_latency_ms -ge 100) {
        Write-Error "FAIL: Detection latency >= 100ms ($($matchedAlert.detection_latency_ms)ms)"
        exit 1
    }
    if (-not $appPopped) {
        Write-Error "FAIL: Win-Tripwire.exe did not pop to Session 1 foreground with Incident Action Modal"
        exit 1
    }

    Write-Host "PASS: StealerSim pid=$($simProc.Id) caught_ms=$($matchedAlert.detection_latency_ms) pre_ack_freeze=$preAckLogged c2_exfil_blocked=true stayed_frozen=$stayedFrozenAlive wfp_net_cut=$($matchedAlert.network_cut) app_foreground=$appPopped decoy=$($matchedAlert.decoy_path)"
}
finally {
    try { $listener.Stop() } catch {}
    if ($simProc) {
        try {
            if (-not $simProc.HasExited) { Stop-Process -Id $simProc.Id -Force -ErrorAction SilentlyContinue }
        } catch {}
    }
    try { node "$repoRoot\bin\cli.js" release | Out-Null } catch {}
    try { Remove-Item $simExe -Force -ErrorAction SilentlyContinue } catch {}
    if ($origCfg -and $origCfg.protection_tier -ne "strict") {
        try {
            Invoke-TripwireIpc @{
                op = "set_config"
                auth_token = $authTok
                protection_tier = $origCfg.protection_tier
                wallet_bait_enabled = [bool]$origCfg.wallet_bait_enabled
                clipboard_bait_enabled = [bool]$origCfg.clipboard_bait_enabled
                miner_trap_enabled = [bool]$origCfg.miner_trap_enabled
                learning_mode_until_unix = $origCfg.learning_mode_until_unix
                webhook_url = $origCfg.webhook_url
                trusted_rules = @($origCfg.trusted_rules)
                display_theme = if ($origCfg.display_theme) { $origCfg.display_theme } else { "normal" }
                response_matrix = $origCfg.response_matrix
            } | Out-Null
        } catch {}
    }
}

$relCheck = (node "$repoRoot\bin\cli.js" release | Out-String).Trim()
Write-Host "RELEASE_CLEANUP: $relCheck"
exit 0
