<#
.SYNOPSIS
    Installs the tools EIRA's deep (memory forensics) scan needs.

.DESCRIPTION
    - WinPMem $WinPmemVersion (memory acquisition) from the official Velocidex GitHub release.
      The download must carry a valid Authenticode signature or it is deleted.
    - Volatility 3 $VolatilityVersion (memory analysis) from PyPI, into its own Python
      virtual environment so it doesn't touch other Python installs. Requires Python 3.8+.

    Tools go to C:\ProgramData\EIRA\tools by default, matching config.json's DeepScan paths.
    Run from an elevated PowerShell 7 prompt.

.EXAMPLE
    pwsh -File .\Scripts\Install-DeepScanTools.ps1
#>
[CmdletBinding()]
param(
    [string]$ToolsRoot = 'C:\ProgramData\EIRA\tools',
    [string]$WinPmemVersion = 'v4.0.rc1',
    [string]$WinPmemAsset = 'winpmem_mini_x64_rc2.exe',
    [string]$VolatilityVersion = '2.28.2',
    [string]$Python = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$null = New-Item -ItemType Directory -Path $ToolsRoot -Force

# 1. WinPMem
$winpmem = Join-Path $ToolsRoot $WinPmemAsset
if (Test-Path -LiteralPath $winpmem) {
    Write-Host "WinPMem already present: $winpmem"
} else {
    $url = "https://github.com/Velocidex/WinPmem/releases/download/$WinPmemVersion/$WinPmemAsset"
    Write-Host "Downloading $url"
    Invoke-WebRequest -Uri $url -OutFile $winpmem -UseBasicParsing
}
$sig = Get-AuthenticodeSignature -LiteralPath $winpmem
if ($sig.Status -ne 'Valid') {
    Remove-Item -LiteralPath $winpmem -Force
    throw "WinPMem signature is $($sig.Status); the file was deleted. Check the download source."
}
Write-Host ("WinPMem OK: signed by {0}, SHA256 {1}" -f $sig.SignerCertificate.GetNameInfo('SimpleName', $false), (Get-FileHash -LiteralPath $winpmem).Hash)

# 2. Volatility 3 in a dedicated virtual environment
$venv = Join-Path $ToolsRoot 'volatility3'
$vol = Join-Path $venv 'Scripts\vol.exe'
if (-not $Python) {
    foreach ($candidate in @('py', 'python')) {
        if (Get-Command $candidate -ErrorAction SilentlyContinue) { $Python = $candidate; break }
    }
    if (-not $Python) { throw 'Python 3.8+ not found. Install it from python.org, then rerun.' }
}
$pyArgs = @(); if ($Python -eq 'py') { $pyArgs = @('-3') }

if (-not (Test-Path -LiteralPath $vol)) {
    Write-Host "Creating virtual environment $venv"
    & $Python @pyArgs -m venv $venv
    if ($LASTEXITCODE) { throw "venv creation failed ($LASTEXITCODE)" }
}
$venvPython = Join-Path $venv 'Scripts\python.exe'
Write-Host "Installing volatility3==$VolatilityVersion from PyPI"
& $venvPython -m pip install --disable-pip-version-check --quiet "volatility3==$VolatilityVersion"
if ($LASTEXITCODE) { throw "pip install failed ($LASTEXITCODE)" }

& $vol -h | Select-Object -First 1 | Out-Null
if ($LASTEXITCODE) { throw "Volatility didn't start ($LASTEXITCODE)" }
Write-Host "Volatility 3 OK: $vol"

Write-Host ''
Write-Host 'Deep scan tools are installed. Run the EIRA backend as administrator to enable deep scans.'
