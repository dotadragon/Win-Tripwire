$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$relExe = Join-Path $repoRoot "agent\target\release\tripwire-agent.exe"
$binExe = Join-Path $repoRoot "bin\tripwire-agent.exe"
$dataDir = "C:\ProgramData\win-tripwire"
$alertsPath = Join-Path $dataDir "alerts.jsonl"
$debugLogPath = Join-Path $dataDir "debug.log"
$manifestPath = Join-Path $dataDir "manifest.json"
$envDecoy = $null
if (Test-Path $manifestPath) {
    try {
        $mf = Get-Content $manifestPath -Raw | ConvertFrom-Json
        $envDecoy = ($mf.entries | Where-Object { $_.category -eq "env-secrets" } | Select-Object -First 1).path
    } catch {}
}
if (-not $envDecoy) {
    $envDecoy = Join-Path $env:USERPROFILE "Documents\.env.backup"
}

$isAdmin = ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "Run this script from an Administrator PowerShell (required to read C:\ProgramData\win-tripwire and Security audit SACLs)."
    exit 1
}

$svc = Get-CimInstance Win32_Service -Filter "Name='WinTripwire'" -ErrorAction SilentlyContinue
if (-not $svc -or $svc.State -ne "Running") {
    Write-Error "WinTripwire service is not Running."
    exit 1
}

$relHash = (Get-FileHash -Algorithm SHA256 $relExe).Hash
$binHash = (Get-FileHash -Algorithm SHA256 $binExe).Hash
if ($relHash -ne $binHash) {
    Write-Error "Hash mismatch: bin\tripwire-agent.exe ($binHash) != agent\target\release\tripwire-agent.exe ($relHash). Stop service and copy release binary first."
    exit 1
}

$auditOut = (& auditpol /get /subcategory:"{0CCE921D-69AE-11D9-BED3-505054503030}" 2>&1 | Out-String)
if ($auditOut -notmatch "Success") {
    Write-Error "Audit File System (Success) is not enabled:`n$auditOut"
    exit 1
}

if (-not (Test-Path $envDecoy)) {
    Write-Error "Decoy file missing: $envDecoy"
    exit 1
}

$aclAudit = (Get-Acl -Audit $envDecoy).AuditToString
if ($aclAudit -notmatch "Everyone|S-1-1-0") {
    Write-Error "Decoy file $envDecoy missing Everyone read audit SACL:`n$aclAudit"
    exit 1
}

$statusJson = (& $binExe status --json | Out-String) | ConvertFrom-Json
if ($statusJson.overall -ne "ARMED" -or $statusJson.sacl_verified_count -lt 1) {
    Write-Error "Agent status is $($statusJson.overall) ($($statusJson.detail))"
    exit 1
}

$cfgPath = Join-Path $dataDir "config.json"
$cfg = if (Test-Path $cfgPath) { Get-Content $cfgPath -Raw | ConvertFrom-Json } else { $null }
$expectFrozen = $cfg -and ($cfg.protection_tier -eq "balanced" -or $cfg.protection_tier -eq "strict")

$beforeCount = if (Test-Path $alertsPath) { @(Get-Content $alertsPath | Where-Object { $_.Trim() -ne "" }).Count } else { 0 }

$cmdArgs = "/c type `"$envDecoy`" >nul & ping -n 6 127.0.0.1 >nul"
$child = Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList $cmdArgs -WindowStyle Hidden -PassThru

$matchedAlert = $null
$deadline = (Get-Date).AddSeconds(5)
while ((Get-Date) -lt $deadline) {
    if (Test-Path $alertsPath) {
        $lines = @(Get-Content $alertsPath | Where-Object { $_.Trim() -ne "" })
        if ($lines.Count -gt $beforeCount) {
            for ($i = $beforeCount; $i -lt $lines.Count; $i++) {
                $obj = $lines[$i] | ConvertFrom-Json
                if ($obj.decoy_path -ieq $envDecoy -or $obj.process.pid -eq $child.Id) {
                    $matchedAlert = $obj
                    break
                }
            }
        }
    }
    if ($matchedAlert) { break }
    Start-Sleep -Milliseconds 150
}

try {
    if (-not $child.HasExited) {
        Stop-Process -Id $child.Id -Force -ErrorAction SilentlyContinue
    }
} catch {}

if (-not $matchedAlert) {
    if (Test-Path $debugLogPath) {
        Write-Host "--- debug.log tail ---"
        Get-Content $debugLogPath -Tail 25
    }
    Write-Error "FAIL: No live alert written to $alertsPath within 5s for child PID $($child.Id) reading $envDecoy."
    exit 1
}

if (-not $matchedAlert.pid_identity_confirmed) {
    Write-Error "FAIL: Alert $($matchedAlert.alert_id) fired but pid_identity_confirmed was false."
    exit 1
}

if ($expectFrozen -and $matchedAlert.verdict -ne "frozen") {
    if (Test-Path $debugLogPath) {
        Write-Host "--- debug.log tail ---"
        Get-Content $debugLogPath -Tail 25
    }
    Write-Error "FAIL: Config tier is $($cfg.protection_tier) but alert verdict was '$($matchedAlert.verdict)' instead of 'frozen'."
    exit 1
}

$userTokPath = Join-Path $dataDir "user-ipc.token"
if (-not (Test-Path $userTokPath)) {
    Write-Error "FAIL: Missing scoped user-ipc.token at $userTokPath"
    exit 1
}

if (-not $matchedAlert.process.exe_sha256) {
    Write-Warning "Alert $($matchedAlert.alert_id) missing exe_sha256 (process exited fast or unreadable)."
}

Write-Host "PASS: Live alert fired id=$($matchedAlert.alert_id) pid=$($matchedAlert.process.pid) parent=$($matchedAlert.process.parent_pid) sha=$($matchedAlert.process.exe_sha256) verdict=$($matchedAlert.verdict) net_cut=$($matchedAlert.network_cut) pid_confirmed=$($matchedAlert.pid_identity_confirmed) summary=$($matchedAlert.summary)"

# Safe-Test Latency Gate (< 100 ms)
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

$safeRes = Invoke-TripwireIpc @{ op = "safe_test" }
if (-not $safeRes.ok -or [int]$safeRes.total_ms -ge 100) {
    Write-Error "FAIL: Safe-test gate failed: $($safeRes | ConvertTo-Json -Compress)"
    exit 1
}
Write-Host "PASS: Safe-test ok=$($safeRes.ok) oplock_ms=$($safeRes.oplock_ms) evt4663_ms=$($safeRes.evt4663_ms) total_ms=$($safeRes.total_ms)"

Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class TripwireWinApi {
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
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

# Scenario A: App Closed -> Tier 2 Session 0 -> Session 1 auto-spawn
Get-Process -Name "Win-Tripwire" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 1700
$dbgBeforeA = if (Test-Path $debugLogPath) { @(Get-Content $debugLogPath).Count } else { 0 }
$cmdA = Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList "/c type `"$envDecoy`" >nul & ping -n 4 127.0.0.1 >nul" -WindowStyle Hidden -PassThru
$tier2Ack = $false
$fgA = $false
$topA = $false
$visA = $false
$spawnPid = $null
$deadlineA = (Get-Date).AddSeconds(6)
while ((Get-Date) -lt $deadlineA) {
    $p = Get-Process -Name "Win-Tripwire" -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowHandle -ne [IntPtr]::Zero } | Select-Object -First 1
    if ($p) {
        $spawnPid = $p.Id
        if ([TripwireWinApi]::IsWindowVisible($p.MainWindowHandle) -and -not [TripwireWinApi]::IsIconic($p.MainWindowHandle)) {
            $visA = $true
            if ([TripwireWinApi]::GetForegroundPid() -eq $p.Id) { $fgA = $true }
            if ([TripwireWinApi]::IsTopMost($p.MainWindowHandle)) { $topA = $true }
        }
    }
    if (Test-Path $debugLogPath) {
        $lines = @(Get-Content $debugLogPath)
        if ($lines.Count -gt $dbgBeforeA) {
            if ($lines[$dbgBeforeA..($lines.Count - 1)] | Where-Object { $_ -match "alert_cascade tier=2 status=acked" }) {
                $tier2Ack = $true
            }
        }
    }
    if ($spawnPid -and $tier2Ack -and ($fgA -or ($visA -and $topA))) { break }
    Start-Sleep -Milliseconds 50
}
try { if (-not $cmdA.HasExited) { Stop-Process -Id $cmdA.Id -Force -ErrorAction SilentlyContinue } } catch {}
if (-not $spawnPid -or -not $tier2Ack -or (-not $fgA -and -not ($visA -and $topA))) {
    Write-Error "FAIL: Scenario A Tier 2 failover failed (spawnPid=$spawnPid tier2Ack=$tier2Ack fgA=$fgA visA=$visA topA=$topA)"
    exit 1
}
Write-Host "PASS: Scenario A Tier 2 spawned Win-Tripwire.exe PID=$spawnPid visible=$visA foreground=$fgA topmost=$topA tier2_acked=$tier2Ack"

# Scenario B: App Minimized -> Tier 1 restore < 500 ms
Start-Sleep -Milliseconds 2200
$appProc = Get-Process -Name "Win-Tripwire" -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowHandle -ne [IntPtr]::Zero } | Select-Object -First 1
if ($appProc) {
    [void][TripwireWinApi]::ShowWindow($appProc.MainWindowHandle, 6)
    Start-Sleep -Milliseconds 1200
    $dbgBeforeB = if (Test-Path $debugLogPath) { @(Get-Content $debugLogPath).Count } else { 0 }
    $alertsBeforeB = if (Test-Path $alertsPath) { @(Get-Content $alertsPath | Where-Object { $_.Trim() -ne "" }).Count } else { 0 }
    $cmdB = Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList "/c (ping -n 4 127.0.0.1 >nul) < `"$envDecoy`"" -WindowStyle Hidden -PassThru
    $restoredAtUtc = $null
    $fgB = $false
    $topB = $false
    $tier1Ack = $false
    $alertB = $null
    $deadlineB = (Get-Date).AddSeconds(5)
    while ((Get-Date) -lt $deadlineB) {
        $appProc.Refresh()
        $unminimized = -not [TripwireWinApi]::IsIconic($appProc.MainWindowHandle) -and [TripwireWinApi]::IsWindowVisible($appProc.MainWindowHandle)
        if ($unminimized) {
            $fgNow = [TripwireWinApi]::GetForegroundPid() -eq $appProc.Id
            $topNow = [TripwireWinApi]::IsTopMost($appProc.MainWindowHandle)
            if ($fgNow) { $fgB = $true }
            if ($topNow) { $topB = $true }
            if (($fgNow -or $topNow) -and $null -eq $restoredAtUtc) { $restoredAtUtc = [DateTime]::UtcNow }
        }
        if (Test-Path $debugLogPath) {
            $lines = @(Get-Content $debugLogPath)
            if ($lines.Count -gt $dbgBeforeB) {
                if ($lines[$dbgBeforeB..($lines.Count - 1)] | Where-Object { $_ -match "alert_cascade tier=1(_coalesced)? status=acked" }) {
                    $tier1Ack = $true
                }
            }
        }
        if (-not $alertB -and (Test-Path $alertsPath)) {
            $alLines = @(Get-Content $alertsPath | Where-Object { $_.Trim() -ne "" })
            for ($k = $alertsBeforeB; $k -lt $alLines.Count; $k++) {
                $cand = $alLines[$k] | ConvertFrom-Json
                if ($cand.process.pid -eq $cmdB.Id -or $cand.decoy_path -ieq $envDecoy) {
                    $alertB = $cand
                    break
                }
            }
        }
        if ($null -ne $restoredAtUtc -and $tier1Ack -and $null -ne $alertB) { break }
        Start-Sleep -Milliseconds 15
    }
    try { if (-not $cmdB.HasExited) { Stop-Process -Id $cmdB.Id -Force -ErrorAction SilentlyContinue } } catch {}
    $restoredMs = if ($null -ne $restoredAtUtc -and $null -ne $alertB) {
        [Math]::Max(0, [int][Math]::Round(($restoredAtUtc - [DateTime]::Parse($alertB.timestamp_utc).ToUniversalTime()).TotalMilliseconds))
    } else { $null }
    if ($null -eq $restoredMs -or $restoredMs -ge 500 -or -not $tier1Ack) {
        Write-Error "FAIL: Scenario B Tier 1 restore failed (restoredMs=$restoredMs fgB=$fgB topB=$topB tier1Ack=$tier1Ack)"
        exit 1
    }
    Write-Host "PASS: Scenario B Tier 1 restored in ${restoredMs}ms from bait-touch (foreground=$fgB topmost=$topB tier1_acked=$tier1Ack)"
}

try { node "$repoRoot\bin\cli.js" release | Out-Null } catch {}

$agentP = Get-Process -Name "tripwire-agent" -ErrorAction SilentlyContinue | Select-Object -First 1
$appP = Get-Process -Name "Win-Tripwire" -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowHandle -ne [IntPtr]::Zero } | Select-Object -First 1
Write-Host ("RAM: tripwire-agent.exe WS={0:N2}MB Priv={1:N2}MB | Win-Tripwire.exe WS={2:N2}MB Priv={3:N2}MB" -f ($agentP.WorkingSet64/1MB), ($agentP.PrivateMemorySize64/1MB), ($appP.WorkingSet64/1MB), ($appP.PrivateMemorySize64/1MB))

if (Test-Path $debugLogPath) {
    Write-Host "--- debug.log tail ---"
    Get-Content $debugLogPath -Tail 15
}
exit 0
