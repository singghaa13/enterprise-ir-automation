Set-StrictMode -Version Latest

function Get-IRProjectRoot {
    [CmdletBinding()]
    param()

    # Assumes scripts live under <root>\Scripts\...
    return (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
}

function Get-IRConfig {
    [CmdletBinding()]
    param(
        [string]$ConfigPath
    )

    $root = Get-IRProjectRoot
    if (-not $ConfigPath) {
        $ConfigPath = Join-Path $root 'config.json'
    }

    if (-not (Test-Path -LiteralPath $ConfigPath)) {
        throw "Config file not found: $ConfigPath"
    }

    $raw = Get-Content -LiteralPath $ConfigPath -Raw -ErrorAction Stop
    $cfg = $raw | ConvertFrom-Json -ErrorAction Stop

    # Normalize paths relative to project root when config uses .\
    foreach ($k in @('EvidenceRoot','ReportsRoot','LogsRoot')) {
        if ($cfg.$k -and ($cfg.$k -match '^[.][\\/]')) {
            $cfg.$k = Join-Path $root $cfg.$k
        }
    }

    return $cfg
}

function Get-IRHostList {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$HostsPath
    )

    if (-not (Test-Path -LiteralPath $HostsPath)) {
        throw "Hosts file not found: $HostsPath"
    }

    $hosts = Get-Content -LiteralPath $HostsPath -ErrorAction Stop |
        ForEach-Object { $_.Trim() } |
        Where-Object { $_ -and -not $_.StartsWith('#') } |
        Select-Object -Unique

    return @($hosts)
}

