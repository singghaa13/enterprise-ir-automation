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

    [string]$HostsPath = "..\hosts.txt",

    [switch]$LocalOnly
)

Set-StrictMode -Version Latest

$ErrorActionPreference = 'Stop'

# Import shared libraries
. "$PSScriptRoot\Lib\IR.Config.ps1"
. "$PSScriptRoot\Lib\IR.Logging.ps1"
. "$PSScriptRoot\Lib\IR.Security.ps1"
. "$PSScriptRoot\Lib\IR.Collection.ps1"
. "$PSScriptRoot\Lib\IR.Detections.ps1"
. "$PSScriptRoot\Lib\IR.Reporting.ps1"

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

$runTimestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$logsRoot = $config.LogsRoot
$null = New-Item -ItemType Directory -Path $logsRoot -Force -ErrorAction SilentlyContinue

$sessionLogPath = Join-Path $logsRoot "ir_run_$runTimestamp.log"
$logger = New-IRLogger -LogPath $sessionLogPath -VerboseToHost

Write-IRLog -Logger $logger -Level INFO -Message "IR workflow starting" -Data @{
    RunId      = $runTimestamp
    LocalHost  = $env:COMPUTERNAME
    LocalOnly  = [bool]$LocalOnly
    IsAdmin    = (Test-IRIsAdministrator)
}

# Resolve target hosts
if ($LocalOnly) {
    $hosts = @($env:COMPUTERNAME)
} else {
    try {
        $root = Get-IRProjectRoot
        $hostsFilePath = if ([IO.Path]::IsPathRooted($HostsPath)) { $HostsPath } else { Join-Path $root $HostsPath }
        $hosts = Get-IRHostList -HostsPath $hostsFilePath
    } catch {
        Write-IRLog -Logger $logger -Level ERROR -Message "Failed to load hosts list" -Data @{ Error = $_.Exception.Message }
        exit 1
    }
}

if (-not $hosts -or $hosts.Count -eq 0) {
    Write-IRLog -Logger $logger -Level ERROR -Message "No hosts to process"
    exit 1
}

$allFindings = New-Object System.Collections.Generic.List[object]
$hostMetadata = @{}

foreach ($host in $hosts) {
    Write-IRLog -Logger $logger -Level INFO -Message "Processing host" -Data @{ Host = $host }

    $isLocal = ($host -eq $env:COMPUTERNAME -or $host -eq 'localhost' -or $LocalOnly)

    $collection = $null

    if ($isLocal) {
        try {
            $collection = Get-IRLocalCollection -Config $config -Logger $logger
        } catch {
            Write-IRLog -Logger $logger -Level ERROR -Message "Local collection failed" -Data @{ Host = $host; Error = $_.Exception.Message }
            continue
        }
    } else {
        if (-not $config.Remote.Enabled -or -not $config.Remote.UseWinRM) {
            Write-IRLog -Logger $logger -Level WARN -Message "Remote collection disabled in config; skipping host" -Data @{ Host = $host }
            continue
        }

        try {
            $scriptBlock = {
                param($configData)

                # Minimal inline implementation equivalent to Get-IRLocalCollection, to avoid remote file dependencies.
                $hostName  = $env:COMPUTERNAME
                $now       = Get-Date
                $lookback  = $now.AddHours(-[double]$configData.Collection.SecurityLookbackHours)
                $maxEvents = [int]$configData.Collection.MaxSecurityEvents

                $systemInfo = $null
                try {
                    $systemInfo = Get-ComputerInfo | Select-Object CsName, OsName, OsVersion, OsBuildNumber, WindowsInstallDateFromRegistry
                } catch { }

                $processes = @()
                try {
                    $cimProcs = Get-CimInstance Win32_Process
                    foreach ($p in $cimProcs) {
                        $path = $p.ExecutablePath
                        $isSigned = $false
                        $isMicrosoft = $false
                        $sigStatus = $null

                        if ($path -and (Test-Path -LiteralPath $path)) {
                            try {
                                $sig = Get-AuthenticodeSignature -FilePath $path -ErrorAction Stop
                                $sigStatus = $sig.Status.ToString()
                                if ($sig.Status -eq 'Valid') {
                                    $isSigned = $true
                                    $subject = $sig.SignerCertificate.Subject
                                    if ($subject -match 'CN=Microsoft') {
                                        $isMicrosoft = $true
                                    }
                                }
                            } catch {
                                $sigStatus = 'UnknownError'
                            }
                        }

                        $processes += [pscustomobject]@{
                            Name             = $p.Name
                            ProcessId        = $p.ProcessId
                            ParentProcessId  = $p.ParentProcessId
                            CommandLine      = $p.CommandLine
                            ExecutablePath   = $path
                            IsSigned         = $isSigned
                            IsMicrosoftSigned= $isMicrosoft
                            SignatureStatus  = $sigStatus
                        }
                    }
                } catch { }

                $netConns = @()
                try {
                    $netConns = Get-NetTCPConnection | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess
                } catch { }

                $secEvents = @()
                try {
                    $filter = @{ LogName='Security'; StartTime=$lookback }
                    $secEvents = Get-WinEvent -FilterHashtable $filter -MaxEvents $maxEvents -ErrorAction Stop |
                        Select-Object TimeCreated, Id, LevelDisplayName, ProviderName, LogName, Message
                } catch { }

                $autoruns = @()
                if ($configData.Collection.CollectAutoruns -and (Test-Path -LiteralPath $configData.Collection.SysinternalsAutorunsPath)) {
                    try {
                        $tmp = New-TemporaryFile
                        & $configData.Collection.SysinternalsAutorunsPath -accepteula -a * -c -o $tmp.FullName | Out-Null
                        $autoruns = Import-Csv -LiteralPath $tmp.FullName -ErrorAction Stop
                        Remove-Item -LiteralPath $tmp.FullName -ErrorAction SilentlyContinue
                    } catch { }
                }

                $runKeys = @()
                $runPaths = @(
                    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
                    'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
                    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
                    'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
                )
                foreach ($rk in $runPaths) {
                    if (Test-Path -LiteralPath $rk) {
                        try {
                            $props = Get-ItemProperty -LiteralPath $rk
                            foreach ($name in $props.PSObject.Properties.Name) {
                                if ($name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
                                $runKeys += [pscustomobject]@{
                                    Hive    = $rk
                                    Name    = $name
                                    Command = $props.$name
                                }
                            }
                        } catch { }
                    }
                }

                $services = @()
                try {
                    $svcCim = Get-CimInstance Win32_Service
                    foreach ($s in $svcCim) {
                        $services += [pscustomobject]@{
                            Name       = $s.Name
                            DisplayName= $s.DisplayName
                            State      = $s.State
                            StartMode  = $s.StartMode
                            PathName   = $s.PathName
                        }
                    }
                } catch { }

                $tasks = @()
                try {
                    $rawTasks = Get-ScheduledTask -ErrorAction Stop
                    foreach ($t in $rawTasks) {
                        $info = $null
                        try {
                            $info = Get-ScheduledTaskInfo -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction SilentlyContinue
                        } catch { }
                        $actions = ($t.Actions | ForEach-Object { $_.Execute + ' ' + $_.Arguments }) -join '; '
                        $tasks += [pscustomobject]@{
                            TaskName   = $t.TaskName
                            TaskPath   = $t.TaskPath
                            State      = $t.State
                            Actions    = $actions
                            LastRunTime= $info.LastRunTime
                            NextRunTime= $info.NextRunTime
                        }
                    }
                } catch { }

                return [pscustomobject]@{
                    HostName          = $hostName
                    CollectedAt       = $now
                    SystemInfo        = $systemInfo
                    Processes         = $processes
                    NetworkConnections= $netConns
                    SecurityEvents    = $secEvents
                    Autoruns          = $autoruns
                    RegistryRunKeys   = $runKeys
                    Services          = $services
                    ScheduledTasks    = $tasks
                }
            }

            $configForRemote = $config | ConvertTo-Json -Depth 6
            $configObjRemote = $configForRemote | ConvertFrom-Json

            $collection = Invoke-Command -ComputerName $host -ScriptBlock $scriptBlock -ArgumentList $configObjRemote -ErrorAction Stop
            Write-IRLog -Logger $logger -Level INFO -Message "Remote collection successful" -Data @{ Host = $host }
        } catch {
            $msg = $_.Exception.Message
            Write-IRLog -Logger $logger -Level ERROR -Message "Remote collection failed" -Data @{ Host = $host; Error = $msg }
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

    # Capture metadata for reporting
    try {
        $hostMetadata[$collection.HostName] = [pscustomobject]@{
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

    $hostDirName = "{0}_{1}" -f $collection.HostName, $runTimestamp
    $hostOutDir  = Join-Path $evidenceRoot $hostDirName
    try {
        $hostOutDir = New-IRSafeDirectory -Path $hostOutDir
    } catch {
        Write-IRLog -Logger $logger -Level ERROR -Message "Failed to create host evidence folder" -Data @{ Path = $hostOutDir; Error = $_.Exception.Message }
        continue
    }

    try { $collection.SystemInfo        | ConvertTo-Json -Depth 4 | Out-File (Join-Path $hostOutDir 'system_info.json') -Encoding UTF8 } catch { }
    try { $collection.Processes         | ConvertTo-Json -Depth 4 | Out-File (Join-Path $hostOutDir 'processes.json') -Encoding UTF8 } catch { }
    try { $collection.NetworkConnections| ConvertTo-Json -Depth 4 | Out-File (Join-Path $hostOutDir 'network_connections.json') -Encoding UTF8 } catch { }
    try { $collection.SecurityEvents    | ConvertTo-Json -Depth 4 | Out-File (Join-Path $hostOutDir 'security_events.json') -Encoding UTF8 } catch { }
    try { $collection.RegistryRunKeys   | ConvertTo-Json -Depth 4 | Out-File (Join-Path $hostOutDir 'registry_run_keys.json') -Encoding UTF8 } catch { }
    try { $collection.Services          | ConvertTo-Json -Depth 4 | Out-File (Join-Path $hostOutDir 'services.json') -Encoding UTF8 } catch { }
    try { $collection.ScheduledTasks    | ConvertTo-Json -Depth 4 | Out-File (Join-Path $hostOutDir 'scheduled_tasks.json') -Encoding UTF8 } catch { }

    if ($collection.Autoruns) {
        try {
            $collection.Autoruns | Export-Csv -LiteralPath (Join-Path $hostOutDir 'autoruns.csv') -NoTypeInformation -Encoding UTF8
        } catch { }
    }

    # Run detection logic for this host
    try {
        $hostFindings = Get-IRDetections -Collection $collection -Config $config -Logger $logger
        foreach ($f in $hostFindings) { $allFindings.Add($f) }
    } catch {
        Write-IRLog -Logger $logger -Level ERROR -Message "Detection phase failed" -Data @{ Host = $host; Error = $_.Exception.Message }
    }
}

if ($allFindings.Count -eq 0) {
    Write-IRLog -Logger $logger -Level INFO -Message "No findings generated across all hosts"
} else {
    try {
        Write-IRReports -Findings $allFindings -Config $config -Logger $logger -HostMetadata $hostMetadata
    } catch {
        Write-IRLog -Logger $logger -Level ERROR -Message "Reporting failed" -Data @{ Error = $_.Exception.Message }
    }
}

Write-IRLog -Logger $logger -Level INFO -Message "IR workflow completed"

