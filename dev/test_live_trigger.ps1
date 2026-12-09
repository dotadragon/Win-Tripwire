$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$relExe = Join-Path $repoRoot "agent\target\release\tripwire-agent.exe"
$binExe = Join-Path $repoRoot "bin\tripwire-agent.exe"
$dataDir = "C:\ProgramData\win-tripwire"
$alertsPath = Join-Path $dataDir "alerts.jsonl"
$debugLogPath = Join-Path $dataDir "debug.log"
$envDecoy = Join-Path $env:USERPROFILE "Documents\.env.backup"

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
if (Test-Path $debugLogPath) {
    Write-Host "--- debug.log tail ---"
    Get-Content $debugLogPath -Tail 12
}
exit 0
