Set-StrictMode -Version Latest

. "$PSScriptRoot\IR.Logging.ps1"

function Write-IRReports {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.Generic.List[object]]$Findings,

        [Parameter(Mandatory)]
        [pscustomobject]$Config,

        [Parameter(Mandatory)]
        [pscustomobject]$Logger,

        # Optional: include per-host metadata in the report (collected from SystemInfo when available)
        [hashtable]$HostMetadata
    )

    $root     = $Config.ReportsRoot
    $null = New-Item -ItemType Directory -Path $root -Force -ErrorAction SilentlyContinue

    $timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $jsonPath  = Join-Path $root "incident_findings_$timestamp.json"
    $csvPath   = Join-Path $root "incident_findings_$timestamp.csv"
    $legacySummaryPath = Join-Path $root "incident_summary.json"

    # Executive summary
    $bySeverity = $Findings | Group-Object Severity | Sort-Object Name
    $byCategory = $Findings | Group-Object Category | Sort-Object Name

    $summary = [ordered]@{
        GeneratedAt          = (Get-Date)
        TotalFindings        = $Findings.Count
        FindingsBySeverity   = @{}
        FindingsByCategory   = @{}
        HighOrCriticalHosts  = @()
    }

    foreach ($g in $bySeverity) {
        $summary.FindingsBySeverity[$g.Name] = $g.Count
    }
    foreach ($g in $byCategory) {
        $summary.FindingsByCategory[$g.Name] = $g.Count
    }

    $highHosts = $Findings |
        Where-Object { $_.Severity -in 'High','Critical' } |
        Group-Object HostName
    foreach ($hh in $highHosts) {
        $summary.HighOrCriticalHosts += [pscustomobject]@{
            HostName      = $hh.Name
            FindingCount  = $hh.Count
        }
    }

    $reportObject = [ordered]@{
        ExecutiveSummary = $summary
        HostMetadata     = $HostMetadata
        Findings         = $Findings
    }

    try {
        $reportObject | ConvertTo-Json -Depth 6 | Out-File -LiteralPath $jsonPath -Encoding UTF8
        Write-IRLog -Logger $Logger -Level INFO -Message "JSON report written" -Data @{ Path = $jsonPath }
    } catch {
        Write-IRLog -Logger $Logger -Level ERROR -Message "Failed to write JSON report" -Data @{ Error = $_.Exception.Message }
    }

    try {
        $Findings | Select-Object HostName,DetectedAt,Category,Title,Severity,TechniqueId,TechniqueName,Tactic,Description,Recommendation |
            Export-Csv -LiteralPath $csvPath -Encoding UTF8
        Write-IRLog -Logger $Logger -Level INFO -Message "CSV report written" -Data @{ Path = $csvPath }
    } catch {
        Write-IRLog -Logger $Logger -Level ERROR -Message "Failed to write CSV report" -Data @{ Error = $_.Exception.Message }
    }

    # Backwards-compatible lightweight summary (keeps older workflows working)
    try {
        $legacy = [ordered]@{
            GeneratedAt         = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
            TotalFindings       = $Findings.Count
            SuspiciousProcesses = @()
            ExternalConnections = @()
            PersistenceFindings = @()
            SecurityEvents      = @()
        }

        foreach ($f in $Findings) {
            switch ($f.Category) {
                'ProcessTree' {
                    $legacy.SuspiciousProcesses += [pscustomobject]@{
                        Title    = $f.Title
                        Severity = $f.Severity
                    }
                }
                'BinarySigning' {
                    $legacy.SuspiciousProcesses += [pscustomobject]@{
                        Title    = $f.Title
                        Severity = $f.Severity
                    }
                }
                'Network' {
                    $legacy.ExternalConnections += [pscustomobject]@{
                        Title    = $f.Title
                        Severity = $f.Severity
                    }
                }
                'Persistence' {
                    $legacy.PersistenceFindings += [pscustomobject]@{
                        Title    = $f.Title
                        Severity = $f.Severity
                    }
                }
                # The detections report these as AccountManipulation and PrivilegedLogon;
                # 'PrivilegeEscalation' is kept for reports from older versions.
                { $_ -in 'AccountManipulation', 'PrivilegedLogon', 'PrivilegeEscalation' } {
                    $legacy.SecurityEvents += [pscustomobject]@{
                        Title    = $f.Title
                        Severity = $f.Severity
                    }
                }
            }
        }

        $legacy | ConvertTo-Json -Depth 6 | Out-File -LiteralPath $legacySummaryPath -Encoding UTF8
        Write-IRLog -Logger $Logger -Level INFO -Message "Legacy incident_summary.json written" -Data @{ Path = $legacySummaryPath }
    } catch {
        Write-IRLog -Logger $Logger -Level WARN -Message "Failed to write legacy incident_summary.json" -Data @{ Error = $_.Exception.Message }
    }
}

