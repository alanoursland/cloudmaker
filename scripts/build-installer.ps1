param(
    [switch]$Offline
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

try {
    # Auto-locate MSVC & Windows 10/11 SDK if MSVC link.exe or Windows SDK rc.exe is not on PATH
    # (Ignore Git for Windows's /usr/bin/link.exe on GitHub Actions runners)
    $existingLink = Get-Command link.exe -ErrorAction SilentlyContinue
    $hasMsvcLink = $existingLink -and ($existingLink.Source -like "*\VC\Tools\MSVC\*")
    $hasSdkRc = [bool](Get-Command rc.exe -ErrorAction SilentlyContinue)
    if ((-not $hasMsvcLink) -or (-not $hasSdkRc)) {
        $vsRoots = @(
            "C:\Program Files\Microsoft Visual Studio",
            "C:\Program Files (x86)\Microsoft Visual Studio"
        )
        $linkExe = $null
        foreach ($root in $vsRoots) {
            if (Test-Path $root) {
                $found = Get-ChildItem $root -Recurse -Filter "link.exe" -ErrorAction SilentlyContinue |
                    Where-Object { $_.FullName -like "*\Hostx64\x64\link.exe" } |
                    Sort-Object FullName -Descending |
                    Select-Object -First 1
                if ($found) {
                    $linkExe = $found
                    break
                }
            }
        }
        if ($linkExe) {
            $msvcRoot = $linkExe.Directory.Parent.Parent.Parent.FullName
            $vcRoot = $linkExe.Directory.Parent.Parent.Parent.Parent.Parent.Parent.FullName
            $sdkRoot = "C:\Program Files (x86)\Windows Kits\10"
            $sdkVer = Get-ChildItem "$sdkRoot\Lib" -Directory |
                Sort-Object Name -Descending |
                Select-Object -First 1 -ExpandProperty Name

            $env:PATH = "$msvcRoot\bin\Hostx64\x64;$sdkRoot\bin\$sdkVer\x64;$env:PATH"
            $env:INCLUDE = "$msvcRoot\include;$sdkRoot\Include\$sdkVer\ucrt;$sdkRoot\Include\$sdkVer\um;$sdkRoot\Include\$sdkVer\shared"
            $env:LIB = "$msvcRoot\lib\x64;$sdkRoot\Lib\$sdkVer\ucrt\x64;$sdkRoot\Lib\$sdkVer\um\x64"
            $env:VCINSTALLDIR = "$vcRoot\"
        }
    }

    # Check if target\release\cloudmaker.exe is currently open/locked by Windows
    $targetDir = Join-Path $RepoRoot "target"
    $defaultAppExe = Join-Path $targetDir "release\cloudmaker.exe"
    if (Test-Path $defaultAppExe) {
        try {
            $fs = [System.IO.File]::Open($defaultAppExe, 'Open', 'ReadWrite', 'None')
            $fs.Close()
        } catch {
            Write-Host "==> Note: target\release\cloudmaker.exe is currently running; building installer in target\installer_build..." -ForegroundColor Yellow
            $targetDir = Join-Path $RepoRoot "target\installer_build"
        }
    }

    $cargoArgs = @("build", "--release", "--bin", "cloudmaker", "--target-dir", $targetDir)
    if ($Offline) { $cargoArgs += "--offline" }

    Write-Host "==> Building release binary: cloudmaker.exe..." -ForegroundColor Cyan
    Remove-Item Env:CLOUDMAKER_PAYLOAD_GZ -ErrorAction SilentlyContinue
    & cargo @cargoArgs
    if ($LASTEXITCODE -ne 0) { throw "cargo build --bin cloudmaker failed" }

    $appExe = Join-Path $targetDir "release\cloudmaker.exe"
    $payloadDir = Join-Path $targetDir "payload"
    New-Item -ItemType Directory -Force -Path $payloadDir | Out-Null
    $payloadGz = Join-Path $payloadDir "cloudmaker.exe.gz"

    Write-Host "==> Compressing payload ($appExe)..." -ForegroundColor Cyan
    $inStream = [System.IO.File]::OpenRead($appExe)
    $outStream = [System.IO.File]::Create($payloadGz)
    $gzip = New-Object System.IO.Compression.GZipStream($outStream, [System.IO.Compression.CompressionLevel]::Optimal)
    $inStream.CopyTo($gzip)
    $gzip.Close()
    $outStream.Close()
    $inStream.Close()

    Write-Host "==> Building Windows Setup installer: cloudmaker_setup.exe..." -ForegroundColor Cyan
    $env:CLOUDMAKER_PAYLOAD_GZ = $payloadGz
    $setupArgs = @("build", "--release", "--bin", "cloudmaker_setup", "--target-dir", $targetDir)
    if ($Offline) { $setupArgs += "--offline" }
    & cargo @setupArgs
    if ($LASTEXITCODE -ne 0) { throw "cargo build --bin cloudmaker_setup failed" }

    # Read version from Cargo.toml
    $cargoToml = Get-Content (Join-Path $RepoRoot "Cargo.toml") -Raw
    if ($cargoToml -match 'version\s*=\s*"([^"]+)"') {
        $version = $Matches[1]
    } else {
        $version = "0.1.0"
    }

    $distDir = Join-Path $RepoRoot "dist"
    New-Item -ItemType Directory -Force -Path $distDir | Out-Null
    $installerOut = Join-Path $distDir "Cloudmaker-Setup-$version-x64.exe"
    Copy-Item (Join-Path $targetDir "release\cloudmaker_setup.exe") $installerOut -Force

    $sizeMb = [math]::Round((Get-Item $installerOut).Length / 1MB, 2)
    Write-Host "==> Built Windows installer: $installerOut ($sizeMb MB)" -ForegroundColor Green
}
finally {
    Remove-Item Env:CLOUDMAKER_PAYLOAD_GZ -ErrorAction SilentlyContinue
    Pop-Location
}
