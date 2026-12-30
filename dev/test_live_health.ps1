#requires -Version 5.1
<#
.SYNOPSIS
  Non-destructive live health verification for Win-Tripwire (zero UAC prompts).
#>
$ErrorActionPreference = 'Continue'

$repoRoot = Split-Path -Parent $PSScriptRoot
$installedDir = 'C:\Program Files\Win-Tripwire'
$installedBin = Join-Path $installedDir 'bin'
$repoBin = Join-Path $repoRoot 'bin'
$repoDist = Join-Path $repoRoot 'dist'
$failures = 0
$warnings = 0

function Write-Check {
    param([string]$Level, [string]$Title, [string]$Detail)
    Write-Host ("[{0}] {1}: {2}" -f $Level, $Title, $Detail)
}

Write-Host "=== Win-Tripwire Live Health Check ==="

# 1. Service state (sc.exe query WinTripwire)
$scOut = (& sc.exe query WinTripwire 2>&1 | Out-String).Trim()
if ($scOut -match 'STATE\s*:\s*4\s+RUNNING') {
    Write-Check 'PASS' 'SCM Service' 'WinTripwire state is 4 RUNNING'
} else {
    Write-Check 'FAIL' 'SCM Service' "Unexpected sc.exe output:`n$scOut"
    $failures++
}

# 2. Installed vs repo binary SHA-256 comparison
$pairs = @(
    @('tripwire-agent.exe', (Join-Path $installedBin 'tripwire-agent.exe'), (Join-Path $repoBin 'tripwire-agent.exe')),
    @('wtw.exe',            (Join-Path $installedBin 'wtw.exe'),            (Join-Path $repoBin 'wtw.exe')),
    @('Win-Tripwire.exe',   (Join-Path $installedDir 'Win-Tripwire.exe'),   (Join-Path $repoDist 'Win-Tripwire.exe'))
)
$hashMismatch = $false
foreach ($pair in $pairs) {
    $name = $pair[0]
    $instPath = $pair[1]
    $repoPath = $pair[2]
    if (-not (Test-Path $instPath)) {
        Write-Check 'WARN' "Binary ($name)" "Installed file missing: $instPath"
        $warnings++
        $hashMismatch = $true
        continue
    }
    if (-not (Test-Path $repoPath)) {
        Write-Check 'WARN' "Binary ($name)" "Repo release file missing: $repoPath (run npm run build:release)"
        $warnings++
        $hashMismatch = $true
        continue
    }
    $hInst = (Get-FileHash $instPath -Algorithm SHA256).Hash
    $hRepo = (Get-FileHash $repoPath -Algorithm SHA256).Hash
    if ($hInst -eq $hRepo) {
        Write-Check 'PASS' "Binary ($name)" "Installed matches repo ($hInst)"
    } elseif ($name -eq 'Win-Tripwire.exe') {
        $instBytes = [System.IO.File]::ReadAllBytes($instPath)
        $repoBytes = [System.IO.File]::ReadAllBytes($repoPath)
        $normMatch = $false
        if ($instBytes.Length -eq $repoBytes.Length) {
            $pos = [System.Text.Encoding]::ASCII.GetString($instBytes).LastIndexOf('BUNDLE_TYPE_VAR_NSS', [System.StringComparison]::Ordinal)
            if ($pos -ge 0) {
                $unkTag = [System.Text.Encoding]::ASCII.GetBytes('BUNDLE_TYPE_VAR_UNK')
                [Array]::Copy($unkTag, 0, $instBytes, $pos, $unkTag.Length)
                $sha = [System.Security.Cryptography.SHA256]::Create()
                $hInstNorm = ([BitConverter]::ToString($sha.ComputeHash($instBytes))).Replace('-', '')
                if ($hInstNorm -eq $hRepo) { $normMatch = $true }
            }
        }
        if ($normMatch) {
            Write-Check 'PASS' "Binary ($name)" "Installed NSIS binary matches repo ($hRepo + BUNDLE_TYPE_VAR_NSS)"
        } else {
            Write-Check 'WARN' "Binary ($name)" "Installed ($hInst) differs from repo ($hRepo) - run updated installer as Administrator after waking up"
            $warnings++
            $hashMismatch = $true
        }
    } else {
        Write-Check 'WARN' "Binary ($name)" "Installed ($hInst) differs from repo ($hRepo) - run updated installer as Administrator after waking up"
        $warnings++
        $hashMismatch = $true
    }
}

# 3. PATH shadowing check
$pathEntries = ($env:Path -split ';') | ForEach-Object { $_.Trim().TrimEnd('\') } | Where-Object { $_ -ne '' }
$repoBinIdx = -1
$instBinIdx = -1
for ($i = 0; $i -lt $pathEntries.Count; $i++) {
    if ($repoBinIdx -lt 0 -and $pathEntries[$i].Equals($repoBin, [System.StringComparison]::OrdinalIgnoreCase)) {
        $repoBinIdx = $i
    }
    if ($instBinIdx -lt 0 -and $pathEntries[$i].Equals($installedBin, [System.StringComparison]::OrdinalIgnoreCase)) {
        $instBinIdx = $i
    }
}
if ($repoBinIdx -ge 0 -and ($instBinIdx -lt 0 -or $repoBinIdx -lt $instBinIdx)) {
    Write-Check 'WARN' 'PATH Shadowing' "$repoBin precedes $installedBin in PATH (dev repo wtw.exe shadows installed binary)"
    $warnings++
} else {
    Write-Check 'PASS' 'PATH Shadowing' "$installedBin is not shadowed by $repoBin"
}

# 4. Named pipe existence + GetStatus probe
$pipes = [System.IO.Directory]::GetFiles('\\.\pipe\') | Where-Object { $_ -match 'tripwire' }
if ($pipes -contains '\\.\pipe\win-tripwire-ipc') {
    Write-Check 'PASS' 'Named Pipe' '\\.\pipe\win-tripwire-ipc exists'
} else {
    Write-Check 'FAIL' 'Named Pipe' "\\.\pipe\win-tripwire-ipc missing (found: $($pipes -join ', '))"
    $failures++
}

$tokPath = 'C:\ProgramData\win-tripwire\user-ipc.token'
$token = $null
try {
    $token = (Get-Content $tokPath -Raw -ErrorAction Stop).Trim()
} catch {
    Write-Check 'FAIL' 'IPC Token' "Failed reading ${tokPath}: $($_.Exception.Message)"
    $failures++
}

function Invoke-GetStatusPipe {
    param([string]$AuthToken, [int]$TimeoutMs = 2000)
    $req = if ($AuthToken) {
        "{`"op`":`"get_status`",`"auth_token`":`"$AuthToken`"}"
    } else {
        '{"op":"get_status"}'
    }
    $pipe = New-Object System.IO.Pipes.NamedPipeClientStream(
        '.',
        'win-tripwire-ipc',
        [System.IO.Pipes.PipeDirection]::InOut,
        [System.IO.Pipes.PipeOptions]::Asynchronous
    )
    try {
        $pipe.Connect($TimeoutMs)
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($req + "`n")
        $wTask = $pipe.WriteAsync($bytes, 0, $bytes.Length)
        if (-not $wTask.Wait($TimeoutMs)) {
            throw "Write timed out after ${TimeoutMs}ms"
        }
        $sr = New-Object System.IO.StreamReader($pipe, [System.Text.Encoding]::UTF8, $false, 4096, $true)
        $rTask = $sr.ReadLineAsync()
        if (-not $rTask.Wait($TimeoutMs)) {
            throw "Read timed out after ${TimeoutMs}ms"
        }
        return $rTask.Result
    } finally {
        $pipe.Dispose()
    }
}

$getStatusOk = $false
try {
    $raw = Invoke-GetStatusPipe -AuthToken $token -TimeoutMs 2000
    $json = $raw | ConvertFrom-Json
    if ($json.ok -eq $true -and $json.service_running -eq $true -and ($json.health_issues.Count -eq 0) -and ($json.sacls_verified -gt 0) -and ($json.oplock_armed -gt 0)) {
        Write-Check 'PASS' 'IPC GetStatus' "service_running=true, sacls_verified=$($json.sacls_verified)/$($json.sacls_total), oplock_armed=$($json.oplock_armed), health_issues=[]"
        $getStatusOk = $true
    } else {
        Write-Check 'FAIL' 'IPC GetStatus' "Unexpected payload: $raw"
        $failures++
    }
} catch {
    Write-Check 'FAIL' 'IPC GetStatus' $_.Exception.Message
    $failures++
}

# 5. Rapid 15x GetStatus IPC burst
$burstSw = [System.Diagnostics.Stopwatch]::StartNew()
$burstOk = 0
$burstErr = $null
for ($n = 1; $n -le 15; $n++) {
    try {
        $r = Invoke-GetStatusPipe -AuthToken $token -TimeoutMs 2000
        $parsed = $r | ConvertFrom-Json
        if ($parsed.ok -eq $true) {
            $burstOk++
        } elseif (-not $burstErr) {
            $burstErr = $r
        }
    } catch {
        if (-not $burstErr) { $burstErr = $_.Exception.Message }
    }
}
$burstSw.Stop()
if ($burstOk -eq 15) {
    Write-Check 'PASS' '15x GetStatus Burst' "15/15 succeeded in $($burstSw.ElapsedMilliseconds)ms"
} else {
    Write-Check 'FAIL' '15x GetStatus Burst' "$burstOk/15 succeeded in $($burstSw.ElapsedMilliseconds)ms (first error: $burstErr)"
    $failures++
}

# 6. Installed wtw.exe doctor & repo bin\wtw.exe doctor
$installedWtw = Join-Path $installedBin 'wtw.exe'
if (Test-Path $installedWtw) {
    $docOut = (& $installedWtw doctor --no-color 2>&1 | Out-String)
    $warnLines = @($docOut -split "`r?`n" | Where-Object { $_ -match '\[WARN\]' })
    if ($warnLines.Count -eq 0) {
        Write-Check 'PASS' 'Installed wtw doctor' '0 [WARN] lines'
    } else {
        Write-Check 'FAIL' 'Installed wtw doctor' "$($warnLines.Count) [WARN] line(s):`n$($warnLines -join "`n")"
        $failures++
    }
} else {
    Write-Check 'FAIL' 'Installed wtw doctor' "Missing $installedWtw"
    $failures++
}

$repoWtw = Join-Path $repoBin 'wtw.exe'
if (Test-Path $repoWtw) {
    $repoDocOut = (& $repoWtw doctor --no-color 2>&1 | Out-String)
    $repoSensorWarns = @($repoDocOut -split "`r?`n" | Where-Object { $_ -match '\[WARN\]' -and $_ -notmatch 'CLI PATH' })
    Write-Check $(if ($repoSensorWarns.Count -eq 0) { 'PASS' } else { 'WARN' }) 'Repo wtw doctor' "$($repoSensorWarns.Count) sensor/service [WARN] line(s)"
}

Write-Host "`nSummary: failures=$failures warnings=$warnings hash_mismatch=$hashMismatch"
if ($failures -gt 0) {
    exit 1
}
exit 0
