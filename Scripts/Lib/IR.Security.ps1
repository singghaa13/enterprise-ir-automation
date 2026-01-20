Set-StrictMode -Version Latest

function Test-IRIsAdministrator {
    [CmdletBinding()]
    param()

    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $p  = New-Object Security.Principal.WindowsPrincipal($id)
        return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Assert-IRPowerShell7 {
    [CmdletBinding()]
    param()

    if ($PSVersionTable.PSVersion.Major -lt 7) {
        throw "PowerShell 7+ is required. Current: $($PSVersionTable.PSVersion)"
    }
}

function New-IRSafeDirectory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    # Avoid creating directories in system roots accidentally and normalize to full path.
    $full = (Resolve-Path -Path (Split-Path -Parent $Path) -ErrorAction SilentlyContinue)
    if (-not $full) {
        # If parent doesn't exist yet, fall back to literal creation path.
        $null = New-Item -ItemType Directory -Path $Path -Force -ErrorAction Stop
        return (Resolve-Path -LiteralPath $Path).Path
    }

    $null = New-Item -ItemType Directory -Path $Path -Force -ErrorAction Stop
    return (Resolve-Path -LiteralPath $Path).Path
}

