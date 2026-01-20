<#
.SYNOPSIS
    Backwards-compatible wrapper.

.DESCRIPTION
    This project has been refactored into an enterprise workflow runner:
    `Invoke-IRWorkflow.ps1`.

    This wrapper preserves the original command (`pwsh .\Collect-Artifacts.ps1`),
    but runs the new workflow in local-only mode and writes evidence under the
    configured evidence root.
#>
[CmdletBinding()]
param()

& (Join-Path $PSScriptRoot 'Invoke-IRWorkflow.ps1') -LocalOnly
