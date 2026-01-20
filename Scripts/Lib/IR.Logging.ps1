Set-StrictMode -Version Latest

function New-IRLogger {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$LogPath,

        [switch]$VerboseToHost
    )

    $null = New-Item -ItemType Directory -Path (Split-Path -Parent $LogPath) -Force -ErrorAction SilentlyContinue

    $state = [pscustomobject]@{
        LogPath       = $LogPath
        VerboseToHost = [bool]$VerboseToHost
    }

    return $state
}

function Write-IRLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [pscustomobject]$Logger,

        [Parameter(Mandatory)]
        [ValidateSet('INFO','WARN','ERROR','DEBUG')]
        [string]$Level,

        [Parameter(Mandatory)]
        [string]$Message,

        [hashtable]$Data
    )

    $ts = (Get-Date).ToString('o')
    $entry = [ordered]@{
        Timestamp = $ts
        Level     = $Level
        Message   = $Message
    }
    if ($Data) { $entry.Data = $Data }

    try {
        ($entry | ConvertTo-Json -Depth 6 -Compress) + [Environment]::NewLine | Add-Content -Path $Logger.LogPath -Encoding UTF8
    } catch {
        # Best-effort logging; never hard-fail the run due to logging issues.
    }

    if ($Logger.VerboseToHost) {
        $prefix = "[$ts][$Level]"
        switch ($Level) {
            'ERROR' { Write-Host "$prefix $Message" -ForegroundColor Red }
            'WARN'  { Write-Host "$prefix $Message" -ForegroundColor Yellow }
            'DEBUG' { Write-Verbose "$prefix $Message" }
            default { Write-Host "$prefix $Message" }
        }
    }
}

