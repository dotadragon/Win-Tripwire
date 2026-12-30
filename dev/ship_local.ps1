[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Push-Location $Root

try {
    Write-Host "=== [1/4] Stopping running Win-Tripwire UI processes ===" -ForegroundColor Cyan
    Get-Process -Name "Win-Tripwire","tripwire" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 400

    $prevSigningKey = $env:TAURI_SIGNING_PRIVATE_KEY
    $prevSigningPwd = $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD
    $loadedLocalKey = $false

    if ([string]::IsNullOrWhiteSpace($env:TAURI_SIGNING_PRIVATE_KEY)) {
        $localKeyPath = Join-Path $env:USERPROFILE ".tauri\win-tripwire.key"
        if (Test-Path $localKeyPath) {
            $env:TAURI_SIGNING_PRIVATE_KEY = (Get-Content $localKeyPath -Raw).Trim()
            if ($null -eq $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD) {
                $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = ""
            }
            $loadedLocalKey = $true
            Write-Host "[INFO] Loaded Tauri updater signing key from local ~/.tauri/win-tripwire.key (build process only)." -ForegroundColor DarkCyan
        } else {
            Write-Warning "TAURI_SIGNING_PRIVATE_KEY is not set and $localKeyPath was not found. Signed updater artifacts require a local signing key."
        }
    }

    Write-Host "=== [2/4] Running npm run build:release ===" -ForegroundColor Cyan
    npm run build:release
    $buildExit = $LASTEXITCODE
    if ($loadedLocalKey) {
        if ($null -eq $prevSigningKey) { Remove-Item Env:TAURI_SIGNING_PRIVATE_KEY -ErrorAction SilentlyContinue } else { $env:TAURI_SIGNING_PRIVATE_KEY = $prevSigningKey }
        if ($null -eq $prevSigningPwd) { Remove-Item Env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD -ErrorAction SilentlyContinue } else { $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = $prevSigningPwd }
    }
    if ($buildExit -ne 0) {
        throw "npm run build:release failed with exit code $buildExit"
    }

    $setupExe = Join-Path $Root "dist\Win-Tripwire-Setup.exe"
    if (-not (Test-Path $setupExe)) {
        throw "Missing freshly built installer: $setupExe"
    }

    $installedExe = Join-Path $env:ProgramFiles "Win-Tripwire\Win-Tripwire.exe"
    $prevWrite = if (Test-Path $installedExe) { (Get-Item $installedExe).LastWriteTimeUtc } else { [DateTime]::MinValue }

    Write-Host "=== [3/4] Installing dist/Win-Tripwire-Setup.exe /S ===" -ForegroundColor Cyan
    $isAdmin = ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($isAdmin) {
        $proc = Start-Process -FilePath $setupExe -ArgumentList "/S" -Wait -PassThru
    } else {
        $proc = Start-Process -FilePath $setupExe -ArgumentList "/S" -Verb RunAs -Wait -PassThru
    }
    if ($proc.ExitCode -ne 0) {
        throw "Installer exited with code $($proc.ExitCode)"
    }

    $installDir = Join-Path $env:ProgramFiles "Win-Tripwire"
    $installedExe = Join-Path $installDir "Win-Tripwire.exe"
    $installedAgent = Join-Path $installDir "bin\tripwire-agent.exe"
    $installedWtw = Join-Path $installDir "bin\wtw.exe"
    if (-not (Test-Path $installedExe)) {
        throw "Installation verification failed: expected installed binary not found at $installedExe (no development fallback permitted)."
    }

    $distExe = Join-Path $Root "dist\Win-Tripwire.exe"
    $agentBuilt = Join-Path $Root "agent\target\release\tripwire-agent.exe"
    $wtwBuilt = Join-Path $Root "agent\target\release\wtw.exe"

    $installedItem = Get-Item $installedExe
    $distItem = Get-Item $distExe
    $hashInstalledExe = (Get-FileHash -Algorithm SHA256 $installedExe).Hash.ToLowerInvariant()
    $hashDistExe = (Get-FileHash -Algorithm SHA256 $distExe).Hash.ToLowerInvariant()
    if ($hashInstalledExe -ne $hashDistExe) {
        # Tauri v2 NSIS bundler patches a 3-byte bundle-type tag in-place: bytes
        # 0x42C49A..0x42C49C change from "UNK" (55 4E 4B) to "NSI" (4E 53 49).
        # Verify the installed exe differs from dist ONLY at those 3 bytes with
        # exactly those values. Any other difference = tamper/corruption.
        if ($installedItem.Length -ne $distItem.Length) {
            throw "Installed Win-Tripwire.exe length $($installedItem.Length) != release $($distItem.Length)."
        }
        $distBytes = [System.IO.File]::ReadAllBytes($distExe)
        $instBytes = [System.IO.File]::ReadAllBytes($installedExe)
        $allowed = @{ 0x42C49A = 0x4E; 0x42C49B = 0x53; 0x42C49C = 0x49 }
        for ($bi = 0; $bi -lt $distBytes.Length; $bi++) {
            if ($distBytes[$bi] -ne $instBytes[$bi]) {
                if ($allowed.ContainsKey($bi) -and $instBytes[$bi] -eq $allowed[$bi]) {
                    continue
                }
                throw "Installed Win-Tripwire.exe differs at unexpected offset 0x$($bi.ToString('X')) (dist=0x$($distBytes[$bi].ToString('X2')) installed=0x$($instBytes[$bi].ToString('X2')))."
            }
        }
        Write-Host "[OK] Installed Win-Tripwire.exe matches release except the documented 3-byte NSI bundle tag." -ForegroundColor DarkCyan
    }
    if ((Test-Path $installedAgent) -and (Test-Path $agentBuilt)) {
        $ha1 = (Get-FileHash -Algorithm SHA256 $installedAgent).Hash.ToLowerInvariant()
        $ha2 = (Get-FileHash -Algorithm SHA256 $agentBuilt).Hash.ToLowerInvariant()
        if ($ha1 -ne $ha2) {
            throw "Stale or mismatched installed tripwire-agent.exe (installed=$ha1 != release=$ha2)."
        }
    } else {
        throw "Missing installed tripwire-agent.exe at $installedAgent"
    }
    if ((Test-Path $installedWtw) -and (Test-Path $wtwBuilt)) {
        $hw1 = (Get-FileHash -Algorithm SHA256 $installedWtw).Hash.ToLowerInvariant()
        $hw2 = (Get-FileHash -Algorithm SHA256 $wtwBuilt).Hash.ToLowerInvariant()
        if ($hw1 -ne $hw2) {
            throw "Stale or mismatched installed wtw.exe (installed=$hw1 != release=$hw2)."
        }
    } else {
        throw "Missing installed wtw.exe at $installedWtw"
    }

    $svcRunning = $false
    for ($i = 0; $i -lt 10; $i++) {
        $svc = Get-Service -Name "WinTripwire" -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -eq "Running") {
            $svcRunning = $true
            break
        }
        Start-Sleep -Seconds 1
    }
    if (-not $svcRunning) {
        Write-Warning "WinTripwire service is not reporting Running after install verification."
    } else {
        Write-Host "[OK] WinTripwire service is Running." -ForegroundColor Green
    }

    Write-Host "[OK] Verified installed binaries match release SHA-256 hashes at $installDir" -ForegroundColor Green

    Write-Host "=== [4/4] Relaunching $installedExe ===" -ForegroundColor Cyan
    $launched = Start-Process -FilePath $installedExe -PassThru
    Start-Sleep -Milliseconds 600
    $procCheck = Get-Process -Id $launched.Id -ErrorAction SilentlyContinue
    if ($procCheck -and $procCheck.Path -and ($procCheck.Path -ne $installedExe)) {
        throw "Launched process path mismatch: $($procCheck.Path) != $installedExe"
    }
    Write-Host "SHIP_LOCAL COMPLETE (verified installed binaries at $installedExe)." -ForegroundColor Green
} finally {
    Pop-Location
}
