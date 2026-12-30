[CmdletBinding()]
param(
    [switch]$Live
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
if ((Test-Path $cargoBin) -and -not ($env:PATH -split ";" | Where-Object { $_ -ieq $cargoBin })) {
    $env:PATH = "$cargoBin;$env:PATH"
}
Push-Location $Root

$Failures = New-Object System.Collections.Generic.List[string]

function Invoke-Step {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$Action
    )
    Write-Host "`n=== [$Name] ===" -ForegroundColor Cyan
    $global:LASTEXITCODE = 0
    try {
        & $Action
        if ($null -ne $global:LASTEXITCODE -and $global:LASTEXITCODE -ne 0) {
            throw "Exited with code $global:LASTEXITCODE"
        }
        Write-Host "[PASS] $Name" -ForegroundColor Green
    } catch {
        $msg = $_.Exception.Message
        Write-Host "[FAIL] $Name : $msg" -ForegroundColor Red
        $Failures.Add("${Name}: $msg") | Out-Null
    }
}

try {
    Invoke-Step "Static hygiene: unsafe DOM & eval in ui/src" {
        $uiFiles = Get-ChildItem -Path (Join-Path $Root "ui\src") -Recurse -File -Include *.js,*.html,*.css
        $hits = $uiFiles | Select-String -Pattern "\b(innerHTML|insertAdjacentHTML|eval)\b|\bnew\s+Function\b"
        if ($hits) {
            $detail = ($hits | ForEach-Object { "$($_.Filename):$($_.LineNumber): $($_.Line.Trim())" }) -join "`n"
            throw "Forbidden DOM/eval usage:`n$detail"
        }
    }

    Invoke-Step "Static hygiene: personal path, aba.exe & trademark leaks" {
        $scanFiles = @()
        $scanFiles += Get-ChildItem -Path (Join-Path $Root "ui\src") -Recurse -File
        $scanFiles += Get-ChildItem -Path (Join-Path $Root "agent\src") -Recurse -File -Include *.rs
        $scanFiles += Get-ChildItem -Path (Join-Path $Root "app\src-tauri\src") -Recurse -File -Include *.rs
        $scanFiles += Get-ChildItem -Path (Join-Path $Root "app\src-tauri\nsis") -Recurse -File
        $scanFiles += Get-ChildItem -Path (Join-Path $Root "bin") -File -Include *.js
        $leaks = $scanFiles | Select-String -Pattern "Desktop\\T3-WintripWire|aba\.exe|edgerunners|cyberpunk\s*2077|arasaka|militech" -CaseSensitive:$false
        if ($leaks) {
            $detail = ($leaks | ForEach-Object { "$($_.Filename):$($_.LineNumber): $($_.Line.Trim())" }) -join "`n"
            throw "Personal path/trademark/aba.exe leak:`n$detail"
        }
    }

    Invoke-Step "Static hygiene: qualified Windows binary paths in hooks.nsh" {
        $hooksPath = Join-Path $Root "app\src-tauri\nsis\hooks.nsh"
        if (-not (Test-Path $hooksPath)) {
            throw "Missing $hooksPath"
        }
        $bad = @()
        $lines = Get-Content $hooksPath
        for ($i = 0; $i -lt $lines.Count; $i++) {
            $ln = $lines[$i].Trim()
            if ($ln.StartsWith(";")) { continue }
            if ($ln -match '(?<!\$SYSDIR\\)\b(cmd\.exe|sc\.exe|taskkill(?:\.exe)?)\b') {
                $bad += "hooks.nsh:$($i + 1): $ln"
            }
        }
        if ($bad.Count -gt 0) {
            throw "Unqualified system binaries in hooks.nsh:`n$($bad -join "`n")"
        }
    }

    Invoke-Step "Node syntax & UI build" {
        $global:LASTEXITCODE = 0
        node -c (Join-Path $Root "bin\cli.js")
        if ($LASTEXITCODE -ne 0) { throw "node -c bin/cli.js failed ($LASTEXITCODE)" }
        node -c (Join-Path $Root "ui\server.js")
        if ($LASTEXITCODE -ne 0) { throw "node -c ui/server.js failed ($LASTEXITCODE)" }
        npm run build:ui
        if ($LASTEXITCODE -ne 0) { throw "npm run build:ui failed ($LASTEXITCODE)" }
    }

    Invoke-Step "JS dependency graph (madge --circular)" {
        $global:LASTEXITCODE = 0
        npx --yes madge --circular ui/src
        if ($LASTEXITCODE -ne 0) { throw "madge detected circular deps or failed ($LASTEXITCODE)" }
    }

    Invoke-Step "Dead code & unused exports (knip)" {
        $global:LASTEXITCODE = 0
        npx --yes knip
        if ($LASTEXITCODE -ne 0) { throw "knip failed ($LASTEXITCODE)" }
    }

    Invoke-Step "Code duplication (< 2.5% threshold via jscpd)" {
        $global:LASTEXITCODE = 0
        npx --yes jscpd --config .jscpd.json --threshold 2.5 ui/src agent/src app/src-tauri/src bin
        if ($LASTEXITCODE -ne 0) { throw "jscpd duplication check failed ($LASTEXITCODE)" }
    }

    Invoke-Step "Rust agent: cargo clippy & cargo test" {
        $global:LASTEXITCODE = 0
        cargo clippy --manifest-path agent/Cargo.toml --all-targets -- -D warnings
        if ($LASTEXITCODE -ne 0) { throw "agent clippy failed ($LASTEXITCODE)" }
        cargo test --manifest-path agent/Cargo.toml
        if ($LASTEXITCODE -ne 0) { throw "agent test failed ($LASTEXITCODE)" }
    }

    Invoke-Step "Rust Tauri shell: cargo clippy & cargo test --release --lib" {
        $global:LASTEXITCODE = 0
        node app/build-tauri.js --check-only
        if ($LASTEXITCODE -ne 0) { throw "build-tauri --check-only failed ($LASTEXITCODE)" }

        $prevPath = $env:PATH
        $prevLinker = $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER
        try {
            $toolsDir = Join-Path $Root "app\src-tauri\target\tools"
            if (Test-Path $toolsDir) {
                $env:PATH = "$toolsDir;$prevPath"
            }
            $hostLine = (rustc -vV | Where-Object { $_ -like "host:*" }) -replace "^host:\s*", ""
            if ($hostLine -match "windows-gnu") {
                $sysroot = (rustc --print sysroot).Trim()
                $lld = Join-Path $sysroot "lib\rustlib\x86_64-pc-windows-gnu\bin\rust-lld.exe"
                if (Test-Path $lld) {
                    $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = $lld
                }
            }
            cargo clippy --manifest-path app/src-tauri/Cargo.toml --all-targets -- -D warnings
            if ($LASTEXITCODE -ne 0) { throw "tauri clippy failed ($LASTEXITCODE)" }
            cargo test --release --manifest-path app/src-tauri/Cargo.toml --lib
            if ($LASTEXITCODE -ne 0) { throw "tauri lib tests failed ($LASTEXITCODE)" }
        } finally {
            $env:PATH = $prevPath
            $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = $prevLinker
        }
    }

    if ($Live) {
        Invoke-Step "Live health gate (dev/test_live_health.ps1)" {
            $global:LASTEXITCODE = 0
            powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Root "dev\test_live_health.ps1")
            if ($LASTEXITCODE -ne 0) { throw "test_live_health.ps1 failed ($LASTEXITCODE)" }
        }

        $isAdmin = ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if ($isAdmin) {
            Invoke-Step "Live detection & containment trigger (dev/test_live_trigger.ps1)" {
                $global:LASTEXITCODE = 0
                powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Root "dev\test_live_trigger.ps1")
                if ($LASTEXITCODE -ne 0) { throw "test_live_trigger.ps1 failed ($LASTEXITCODE)" }
            }
        } else {
            Write-Host "`n=== [Live detection & containment trigger (dev/test_live_trigger.ps1)] ===" -ForegroundColor Yellow
            Write-Host "[SKIP] Requires Administrator shell to inspect ProgramData/auditpol/Security SACLs cleanly." -ForegroundColor Yellow
        }
    }
} finally {
    Pop-Location
}

if ($Failures.Count -gt 0) {
    Write-Host "`nVERIFY_ALL FAILED ($($Failures.Count) step(s)):" -ForegroundColor Red
    foreach ($f in $Failures) {
        Write-Host " - $f" -ForegroundColor Red
    }
    exit 1
}

Write-Host "`nVERIFY_ALL PASSED (Live=$Live)." -ForegroundColor Green
exit 0
