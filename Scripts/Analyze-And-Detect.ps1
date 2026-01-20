<#
.SYNOPSIS
    Backwards-compatible wrapper.

.DESCRIPTION
    The detection and reporting pipeline is now driven by `Invoke-IRWorkflow.ps1`.
    This wrapper keeps the original command (`pwsh .\Analyze-And-Detect.ps1`)
    but runs the workflow in local-only mode and produces JSON + CSV reports.
#>
[CmdletBinding()]
param()

& (Join-Path $PSScriptRoot 'Invoke-IRWorkflow.ps1') -LocalOnly
