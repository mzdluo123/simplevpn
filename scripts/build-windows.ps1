<#
.SYNOPSIS
Builds the Windows CLI, app, service and, if Inno Setup is installed, the installer.

.DESCRIPTION
Needs Rust (MSVC), Flutter and Visual Studio's C++ tools, but no administrator rights. The
results are placed in dist\windows.

.PARAMETER CliOnly
Builds just the standalone CLI with Wintun. Does not need Flutter or Inno Setup.

.PARAMETER CertificateThumbprint
Signs the executables and the installer with this certificate of the current user or computer.
#>
[CmdletBinding()]
param(
    [string]$CertificateThumbprint,
    [string]$TimestampUrl = 'http://timestamp.digicert.com',
    [switch]$CliOnly
)

$ErrorActionPreference = 'Stop'
# The progress bar makes downloads many times slower.
$ProgressPreference = 'SilentlyContinue'

$WintunVersion = '0.14.1'
$WintunSha256 = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
$Target = 'x86_64-pc-windows-msvc'

$Root = Split-Path -Parent $PSScriptRoot
if (-not $CliOnly -and $Root.StartsWith('\\')) {
    throw 'Flutter cannot build on a network path such as \\wsl$. Copy the repository to a local drive.'
}
$Dist = Join-Path $Root 'dist\windows'
$Stage = if ($CliOnly) { Join-Path $Dist 'cli' } else { Join-Path $Dist 'stage' }

function Invoke-Tool([string]$Tool, [string[]]$Arguments) {
    & $Tool @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Tool failed with exit code $LASTEXITCODE" }
}

function Find-SignTool {
    $kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
    $tool = Get-ChildItem -Path $kits -Filter '10.*' -Directory |
        Sort-Object { [version]$_.Name } -Descending |
        ForEach-Object { Join-Path $_.FullName 'x64\signtool.exe' } |
        Where-Object { Test-Path $_ } |
        Select-Object -First 1
    if (-not $tool) { throw 'signtool.exe not found; install the Windows SDK' }
    $tool
}

function Find-InnoSetup {
    $command = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }
    foreach ($base in ${env:ProgramFiles(x86)}, $env:ProgramFiles, "$env:LOCALAPPDATA\Programs") {
        foreach ($major in 7, 6) {
            $path = Join-Path $base "Inno Setup $major\ISCC.exe"
            if (Test-Path $path) { return $path }
        }
    }
}

# Must run in the app's directory.
function Build-App {
    & flutter build windows --release "--build-name=$Version"
    if ($LASTEXITCODE -eq 0) { return }
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    $query = @('-latest', '-products', '*', '-requires', 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64', '-property')
    $installed = & $vswhere @query installationVersion
    if (-not $installed -or ([version]$installed).Major -le 17) { throw 'flutter build failed' }
    # Flutter 3.32 takes any version after 2022 for 2019, and CMake then finds nothing. By that
    # point Flutter has prepared the rest, so CMake can choose the version and finish the build.
    Write-Warning 'Retrying without Flutter''s choice of Visual Studio'
    $cmake = Join-Path (& $vswhere @query installationPath) 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe'
    $build = 'build\windows\x64'
    if (Test-Path $build) { Remove-Item -Recurse -Force $build }
    Invoke-Tool $cmake @('-S', 'windows', '-B', $build, '-A', 'x64', '-DFLUTTER_TARGET_PLATFORM=windows-x64')
    Invoke-Tool $cmake @('--build', $build, '--config', 'Release', '--target', 'INSTALL')
}

$cargoToml = Get-Content -Raw (Join-Path $Root 'Cargo.toml')
if ($cargoToml -notmatch '(?m)^version = "([0-9.]+)"') { throw 'no version in Cargo.toml' }
$Version = $Matches[1]

if (-not $CliOnly -and (Test-Path $Stage)) { Remove-Item -Recurse -Force $Stage }
New-Item -ItemType Directory -Force $Stage | Out-Null

Write-Host '== Rust'
$packages = @('-p', 'tunnel-cli')
if (-not $CliOnly) { $packages += @('-p', 'tunnel-winsvc') }
$oldFlags = $env:RUSTFLAGS
# The service must not depend on an installed C++ runtime.
$env:RUSTFLAGS = '-C target-feature=+crt-static'
try {
    Push-Location $Root
    Invoke-Tool 'cargo' (@('build', '--release', '--locked', '--target', $Target) + $packages)
} finally {
    Pop-Location
    $env:RUSTFLAGS = $oldFlags
}
$cargoTarget = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $Root 'target' }
Copy-Item (Join-Path $cargoTarget "$Target\release\tunnel-cli.exe") $Stage
if (-not $CliOnly) { Copy-Item (Join-Path $cargoTarget "$Target\release\tunnel-service.exe") $Stage }

Write-Host '== Wintun'
$zip = Join-Path $cargoTarget "wintun-$WintunVersion.zip"
if (-not (Test-Path $zip)) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -UseBasicParsing "https://www.wintun.net/builds/wintun-$WintunVersion.zip" -OutFile $zip
}
if ((Get-FileHash -Algorithm SHA256 $zip).Hash -ne $WintunSha256) {
    Remove-Item $zip
    throw 'The downloaded Wintun archive is not the expected one'
}
$wintun = Join-Path $cargoTarget "wintun-$WintunVersion"
Expand-Archive -Force $zip $wintun
Copy-Item (Join-Path $wintun 'wintun\bin\amd64\wintun.dll') $Stage
Copy-Item (Join-Path $wintun 'wintun\LICENSE.txt') (Join-Path $Stage 'wintun-license.txt')

$executables = @('tunnel-cli.exe')
if (-not $CliOnly) {
    Write-Host '== App'
    try {
        Push-Location (Join-Path $Root 'app')
        Build-App
    } finally {
        Pop-Location
    }
    Copy-Item -Recurse (Join-Path $Root 'app\build\windows\x64\runner\Release\*') $Stage
    $executables += @('SimpleVPN.exe', 'tunnel-service.exe')
}

if ($CertificateThumbprint) {
    Write-Host '== Signing'
    $signTool = Find-SignTool
    $signArguments = @('sign', '/sha1', $CertificateThumbprint, '/fd', 'sha256', '/tr', $TimestampUrl, '/td', 'sha256')
    $ours = $executables | ForEach-Object { Join-Path $Stage $_ }
    Invoke-Tool $signTool ($signArguments + $ours)
}

if ($CliOnly) {
    Write-Host "Done: $Stage\tunnel-cli.exe"
    return
}

$inno = Find-InnoSetup
if (-not $inno) {
    Write-Warning "Inno Setup is not installed, so no installer was built. The files are in $Stage"
    return
}
Write-Host '== Installer'
$innoArguments = @("/DAppVersion=$Version", "/DStageDir=$Stage")
if ($CertificateThumbprint) {
    # Inno Setup replaces $q by a quotation mark and $f by the file to sign.
    $innoArguments += '/DSign', ('/Ssigntool=$q' + $signTool + '$q ' + ($signArguments -join ' ') + ' $f')
}
Invoke-Tool $inno ($innoArguments + (Join-Path $Root 'installer\windows\simplevpn.iss'))
Write-Host "Done: $Dist\SimpleVPN-$Version-setup.exe"
