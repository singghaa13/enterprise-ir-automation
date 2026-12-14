<#
.SYNOPSIS
    Orchestrates enterprise-style incident response collection, detection, and reporting.

.DESCRIPTION
    - Loads configuration from config.json.
    - Enumerates target hosts (hosts.txt) and performs local or WinRM-based artifact collection.
    - Runs advanced detection logic with MITRE ATT&CK mappings and severity ratings.
    - Writes JSON + CSV reports and structured logs suitable for SOC usage.

    PowerShell 7 only. No third-party modules required.
#>
[CmdletBinding()]
param(
    [string]$ConfigPath,

    # Relative paths are resolved from the project root, where hosts.txt lives.
    [string]$TargetHostsPath = "hosts.txt",

    [switch]$LocalOnly,

    # Also capture and analyze physical memory (local host only, needs admin and the
    # tools from Install-DeepScanTools.ps1). See Lib\IR.MemoryForensics.ps1.
    [switch]$DeepScan,

    # Print whether a deep scan can run on this machine as JSON, then exit.
    [switch]$CheckDeepScan
)

Set-StrictMode -Version Latest

# $ErrorActionPreference = 'Stop'

# Import shared libraries
. "$PSScriptRoot\Lib\IR.Config.ps1"
. "$PSScriptRoot\Lib\IR.Logging.ps1"
. "$PSScriptRoot\Lib\IR.Security.ps1"
. "$PSScriptRoot\Lib\IR.Collection.ps1"
. "$PSScriptRoot\Lib\IR.Detections.ps1"
. "$PSScriptRoot\Lib\IR.Reporting.ps1"
. "$PSScriptRoot\Lib\IR.MemoryForensics.ps1"

try {
    Assert-IRPowerShell7
} catch {
    Write-Error $_.Exception.Message
    exit 1
}

try {
    $config = Get-IRConfig -ConfigPath $ConfigPath
} catch {
    Write-Error "Failed to load configuration: $($_.Exception.Message)"
    exit 1
}

if ($CheckDeepScan) {
    Get-IRDeepScanReadiness -Config $config | ConvertTo-Json -Depth 4
    exit 0
}

$runTimestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$logsRoot = $config.LogsRoot
$null = New-Item -ItemType Directory -Path $logsRoot -Force -ErrorAction SilentlyContinue

$sessionLogPath = Join-Path $logsRoot "ir_run_$runTimestamp.log"
$logger = New-IRLogger -LogPath $sessionLogPath -VerboseToHost

Write-IRLog -Logger $logger -Level INFO -Message "IR workflow starting" -Data @{
    RunId      = $runTimestamp
    LocalHost  = $env:COMPUTERNAME
    LocalOnly  = [bool]$LocalOnly
    DeepScan   = [bool]$DeepScan
    IsAdmin    = (Test-IRIsAdministrator)
}

# Resolve target hosts
if ($LocalOnly) {
    $TargetHosts = @($env:COMPUTERNAME)
} else {
    try {
        $root = Get-IRProjectRoot
        if (Split-Path $TargetHostsPath -IsAbsolute) {
            $TargetHostsFilePath = $TargetHostsPath
        } else {
            $TargetHostsFilePath = Join-Path $root $TargetHostsPath
        }
        $TargetHosts = Get-IRHostList -HostsPath $TargetHostsFilePath
    } catch {
        Write-IRLog -Logger $logger -Level ERROR -Message "Failed to load hosts list" -Data @{ Error = $_.Exception.Message }
        exit 1
    }
}

if (-not $TargetHosts -or @($TargetHosts).Count -eq 0) {
    Write-IRLog -Logger $logger -Level ERROR -Message "No hosts to process"
    exit 1
}

$allFindings = New-Object System.Collections.Generic.List[object]
$TargetHostMetadata = @{}

foreach ($TargetHost in $TargetHosts) {
    Write-IRLog -Logger $logger -Level INFO -Message "Processing host" -Data @{ Host = $TargetHost }

    # Same names the backend treats as this machine (execution/runner.py is_local_host)
    $isLocal = ($LocalOnly -or $TargetHost -in @($env:COMPUTERNAME, 'localhost', '127.0.0.1', '::1', '.'))

    $collection = $null

    if ($isLocal) {
        try {
            $collection = Get-IRLocalCollection -Config $config
        } catch {
            Write-IRLog -Logger $logger -Level ERROR -Message "Local collection failed" -Data @{ Host = $TargetHost; Error = $_.Exception.Message }
            continue
        }
    } else {
        if (-not $config.Remote.Enabled -or -not $config.Remote.UseWinRM) {
            Write-IRLog -Logger $logger -Level WARN -Message "Remote collection disabled in config; skipping host" -Data @{ Host = $TargetHost }
            continue
        }

        try {
            # Ship the same collection code used locally, so both paths collect identical data.
            $collectionSource = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Lib\IR.Collection.ps1') -Raw
            $scriptBlock = [scriptblock]::Create($collectionSource + "`nGet-IRLocalCollection -Config `$args[0]")

            $configForRemote = $config | ConvertTo-Json -Depth 6
            $configObjRemote = $configForRemote | ConvertFrom-Json

            if ($env:WINRM_USER -and $env:WINRM_PASS) {
                # Convert explicitly to a SecureString
                $secPass = ConvertTo-SecureString $env:WINRM_PASS -AsPlainText -Force
                $cred = New-Object System.Management.Automation.PSCredential ($env:WINRM_USER, $secPass)
                
                $collection = Invoke-Command -ComputerName $TargetHost -Credential $cred -ScriptBlock $scriptBlock -ArgumentList $configObjRemote -ErrorAction Stop
                
                # Zero out password variables to minimize exposure duration in session memory
                $secPass = $null
                $cred = $null
            } else {
                $collection = Invoke-Command -ComputerName $TargetHost -ScriptBlock $scriptBlock -ArgumentList $configObjRemote -ErrorAction Stop
            }
            
            Write-IRLog -Logger $logger -Level INFO -Message "Remote collection successful" -Data @{ Host = $TargetHost }
        } catch {
            $msg = $_.Exception.Message
            Write-IRLog -Logger $logger -Level ERROR -Message "Remote collection failed" -Data @{ Host = $TargetHost; Error = $msg }
            if (-not $config.Remote.SkipUnreachableHosts) {
                throw
            } else {
                continue
            }
        }
    }

    if (-not $collection) {
        continue
    }

    # Surface problems the collector hit (it runs remotely too, so it can't log directly)
    foreach ($note in @($collection.CollectionNotes)) {
        if (-not $note) { continue }
        $noteData = @{ Host = $collection.HostName }
        if ($note.Data) { $noteData.Details = $note.Data }
        Write-IRLog -Logger $logger -Level $note.Level -Message $note.Message -Data $noteData
    }

    # Capture metadata for reporting
    try {
        $TargetHostMetadata[$collection.HostName] = [pscustomobject]@{
            CollectedAt = $collection.CollectedAt
            CsName      = $collection.SystemInfo.CsName
            OsName      = $collection.SystemInfo.OsName
            OsVersion   = $collection.SystemInfo.OsVersion
            OsBuild     = $collection.SystemInfo.OsBuildNumber
        }
    } catch { }

    # Persist evidence centrally per host
    $evidenceRoot = $config.EvidenceRoot
    try {
        $evidenceRoot = New-IRSafeDirectory -Path $evidenceRoot
    } catch {
        Write-IRLog -Logger $logger -Level ERROR -Message "Failed to create evidence root" -Data @{ Path = $config.EvidenceRoot; Error = $_.Exception.Message }
        continue
    }

    $TargetHostDirName = "{0}_{1}" -f $collection.HostName, $runTimestamp
    $TargetHostOutDir  = Join-Path $evidenceRoot $TargetHostDirName
    try {
        $TargetHostOutDir = New-IRSafeDirectory -Path $TargetHostOutDir
    } catch {
        Write-IRLog -Logger $logger -Level ERROR -Message "Failed to create host evidence folder" -Data @{ Path = $TargetHostOutDir; Error = $_.Exception.Message }
        continue
    }

    try { $collection.SystemInfo        | ConvertTo-Json -Depth 4 | Out-File (Join-Path $TargetHostOutDir 'system_info.json') -Encoding UTF8 } catch { }
    try { $collection.Processes         | ConvertTo-Json -Depth 4 | Out-File (Join-Path $TargetHostOutDir 'processes.json') -Encoding UTF8 } catch { }
    try { $collection.NetworkConnections| ConvertTo-Json -Depth 4 | Out-File (Join-Path $TargetHostOutDir 'network_connections.json') -Encoding UTF8 } catch { }
    try { $collection.SecurityEvents    | ConvertTo-Json -Depth 4 | Out-File (Join-Path $TargetHostOutDir 'security_events.json') -Encoding UTF8 } catch { }
    try { $collection.RegistryRunKeys   | ConvertTo-Json -Depth 4 | Out-File (Join-Path $TargetHostOutDir 'registry_run_keys.json') -Encoding UTF8 } catch { }
    try { $collection.Services          | ConvertTo-Json -Depth 4 | Out-File (Join-Path $TargetHostOutDir 'services.json') -Encoding UTF8 } catch { }
    try { $collection.ScheduledTasks    | ConvertTo-Json -Depth 4 | Out-File (Join-Path $TargetHostOutDir 'scheduled_tasks.json') -Encoding UTF8 } catch { }
    try { $collection.KernelDrivers     | ConvertTo-Json -Depth 4 | Out-File (Join-Path $TargetHostOutDir 'kernel_drivers.json') -Encoding UTF8 } catch { }
    try { $collection.KernelSecurity    | ConvertTo-Json -Depth 4 | Out-File (Join-Path $TargetHostOutDir 'kernel_security.json') -Encoding UTF8 } catch { }
    try { $collection.KernelEvents      | ConvertTo-Json -Depth 4 | Out-File (Join-Path $TargetHostOutDir 'kernel_events.json') -Encoding UTF8 } catch { }

    if ($collection.Autoruns) {
        try {
            $collection.Autoruns | Export-Csv -LiteralPath (Join-Path $TargetHostOutDir 'autoruns.csv') -Encoding UTF8
        } catch { }
    }

    # Run detection logic for this host
    try {
        $TargetHostFindings = Get-IRDetections -Collection $collection -Config $config -Logger $logger
        foreach ($f in $TargetHostFindings) { $allFindings.Add($f) }
    } catch {
        Write-IRLog -Logger $logger -Level ERROR -Message "Detection phase failed" -Data @{ Host = $TargetHost; Error = $_.Exception.Message }
    }

    if ($DeepScan) {
        if (-not $isLocal) {
            Write-IRLog -Logger $logger -Level ERROR -Message "Deep scan failed: memory capture only runs on the machine EIRA runs on" -Data @{ Host = $TargetHost }
            continue
        }
        $readiness = Get-IRDeepScanReadiness -Config $config
        if (-not $readiness.Ready) {
            Write-IRLog -Logger $logger -Level ERROR -Message "Deep scan failed: not ready" -Data @{ Host = $TargetHost; Problems = $readiness.Problems }
            continue
        }

        $settings = Get-IRDeepScanSettings $config
        $image = $null
        try {
            Write-IRLog -Logger $logger -Level INFO -Message "Deep scan: capturing physical memory" -Data @{ Host = $TargetHost; RamGB = $readiness.RamGB; ImageDirectory = $settings.ImageDirectory }
            $clock = [Diagnostics.Stopwatch]::StartNew()
            $image = Invoke-IRMemoryCapture -Config $config -RunId $runTimestamp
            Write-IRLog -Logger $logger -Level INFO -Message "Deep scan: memory captured" -Data @{ Host = $TargetHost; Seconds = [int]$clock.Elapsed.TotalSeconds; SizeGB = [math]::Round((Get-Item -LiteralPath $image).Length / 1GB, 1) }

            $volOut = Join-Path $TargetHostOutDir 'memory'
            $analysis = Invoke-IRMemoryAnalysis -Config $config -ImagePath $image -OutputDirectory $volOut -OnProgress {
                param($line) Write-IRLog -Logger $logger -Level INFO -Message "Deep scan: $line" -Data @{ Host = $TargetHost }
            }
            $memoryFindings = @(Get-IRMemoryDetections -Analysis $analysis -HostName $collection.HostName)
            foreach ($f in $memoryFindings) { $allFindings.Add($f) }

            if ($analysis.Errors.Count -gt 0) {
                Write-IRLog -Logger $logger -Level ERROR -Message "Deep scan failed: some memory checks didn't run" -Data @{ Host = $TargetHost; Errors = $analysis.Errors }
            }
            if (-not $analysis.Results.Contains('windows.info')) {
                Write-IRLog -Logger $logger -Level ERROR -Message "Deep scan failed: Volatility could not read the memory image" -Data @{ Host = $TargetHost }
            }
            Write-IRLog -Logger $logger -Level INFO -Message "Deep scan: analysis finished" -Data @{ Host = $TargetHost; FindingCount = $memoryFindings.Count; Seconds = [int]$clock.Elapsed.TotalSeconds }
        } catch {
            Write-IRLog -Logger $logger -Level ERROR -Message "Deep scan failed" -Data @{ Host = $TargetHost; Error = $_.Exception.Message }
        } finally {
            if ($image -and (Test-Path -LiteralPath $image)) {
                if ($settings.KeepMemoryImage) {
                    Write-IRLog -Logger $logger -Level WARN -Message "Deep scan: memory image kept. It contains everything that was in RAM, including credentials; delete it when done" -Data @{ Path = $image }
                } else {
                    Remove-Item -LiteralPath $image -Force -ErrorAction SilentlyContinue
                    Write-IRLog -Logger $logger -Level INFO -Message "Deep scan: memory image deleted" -Data @{ Host = $TargetHost }
                }
            }
        }
    }
}

if ($allFindings.Count -eq 0) {
    Write-IRLog -Logger $logger -Level INFO -Message "No findings generated across all hosts"
} else {
    try {
        Write-IRReports -Findings $allFindings -Config $config -Logger $logger -HostMetadata $TargetHostMetadata
    } catch {
        Write-IRLog -Logger $logger -Level ERROR -Message "Reporting failed" -Data @{ Error = $_.Exception.Message }
    }
}

Write-IRLog -Logger $logger -Level INFO -Message "IR workflow completed"

