Set-StrictMode -Version Latest

. "$PSScriptRoot\IR.Logging.ps1"

function Get-IRLocalCollection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [pscustomobject]$Config,

        [Parameter(Mandatory)]
        [pscustomobject]$Logger
    )

    Write-IRLog -Logger $Logger -Level INFO -Message "Starting local artifact collection" -Data @{ Host = $env:COMPUTERNAME }

    $hostName  = $env:COMPUTERNAME
    $now       = Get-Date
    $lookback  = $now.AddHours(-[double]$Config.Collection.SecurityLookbackHours)
    $maxEvents = [int]$Config.Collection.MaxSecurityEvents

    # 1. System information
    try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
        $systemInfo = [pscustomobject]@{
            CsName = $os.CSName
            OsName = $os.Caption
            OsVersion = $os.Version
            OsBuildNumber = $os.BuildNumber
            WindowsInstallDateFromRegistry = $os.InstallDate
        }
    } catch {
        Write-IRLog -Logger $Logger -Level ERROR -Message "Failed to collect system information" -Data @{ Error = $_.Exception.Message }
        $systemInfo = $null
    }

    # 2. Processes with parent/command line and signature information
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
    } catch {
        Write-IRLog -Logger $Logger -Level ERROR -Message "Failed to collect process list" -Data @{ Error = $_.Exception.Message }
    }

    # 3. Network connections
    $netConns = @()
    try {
        $netConns = Get-NetTCPConnection | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess
    } catch {
        Write-IRLog -Logger $Logger -Level ERROR -Message "Failed to collect network connections" -Data @{ Error = $_.Exception.Message }
    }

    # 4. Security events
    $secEvents = @()
    try {
        $filter = @{
            LogName   = 'Security'
            StartTime = $lookback
        }
        $secEvents = Get-WinEvent -FilterHashtable $filter -MaxEvents $maxEvents -ErrorAction Stop |
            Select-Object TimeCreated, Id, LevelDisplayName, ProviderName, LogName, Message
    } catch {
        Write-IRLog -Logger $Logger -Level WARN -Message "Security log collection failed or access denied" -Data @{ Error = $_.Exception.Message }
    }

    # 5. Autoruns (if available)
    $autoruns = @()
    if ($Config.Collection.CollectAutoruns -and (Test-Path -LiteralPath $Config.Collection.SysinternalsAutorunsPath)) {
        try {
            $tmp = New-TemporaryFile
            & $Config.Collection.SysinternalsAutorunsPath -accepteula -a * -c -o $tmp.FullName | Out-Null
            $autoruns = Import-Csv -LiteralPath $tmp.FullName -ErrorAction Stop
            Remove-Item -LiteralPath $tmp.FullName -ErrorAction SilentlyContinue
        } catch {
            Write-IRLog -Logger $Logger -Level WARN -Message "Autoruns collection failed" -Data @{ Error = $_.Exception.Message }
        }
    } else {
        Write-IRLog -Logger $Logger -Level DEBUG -Message "Autoruns collection skipped (disabled or tool missing)"
    }

    # 6. Registry run keys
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
                        Hive      = $rk
                        Name      = $name
                        Command   = $props.$name
                    }
                }
            } catch {
                Write-IRLog -Logger $Logger -Level WARN -Message "Failed to read run key" -Data @{ Path = $rk; Error = $_.Exception.Message }
            }
        }
    }

    # 7. Services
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
    } catch {
        Write-IRLog -Logger $Logger -Level WARN -Message "Failed to collect services" -Data @{ Error = $_.Exception.Message }
    }

    # 8. Scheduled tasks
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
    } catch {
        Write-IRLog -Logger $Logger -Level WARN -Message "Failed to collect scheduled tasks" -Data @{ Error = $_.Exception.Message }
    }

    Write-IRLog -Logger $Logger -Level INFO -Message "Local artifact collection completed"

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

