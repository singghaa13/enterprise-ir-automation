Set-StrictMode -Version Latest

. "$PSScriptRoot\IR.Logging.ps1"

function New-IRFinding {
    param(
        [Parameter(Mandatory)][string]$HostName,
        [Parameter(Mandatory)][string]$Category,
        [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][ValidateSet('Low','Medium','High','Critical')][string]$Severity,
        [string]$TechniqueId,
        [string]$TechniqueName,
        [string]$Tactic,
        [string]$Description,
        [hashtable]$Evidence,
        [string]$Recommendation
    )

    return [pscustomobject]@{
        HostName       = $HostName
        DetectedAt     = Get-Date
        Category       = $Category
        Title          = $Title
        Severity       = $Severity
        TechniqueId    = $TechniqueId
        TechniqueName  = $TechniqueName
        Tactic         = $Tactic
        Description    = $Description
        Evidence       = $Evidence
        Recommendation = $Recommendation
    }
}

function Get-IRDetections {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][pscustomobject]$Collection,
        [Parameter(Mandatory)][pscustomobject]$Config,
        [Parameter(Mandatory)][pscustomobject]$Logger
    )

    $findings = New-Object System.Collections.Generic.List[object]
    $targetHost = $Collection.HostName

    # 1. Privilege escalation attempts via security events
    if ($Collection.SecurityEvents) {
        $interestingIds = @($Config.Detection.PrivEscEventIds)
        foreach ($e in $Collection.SecurityEvents) {
            if ($interestingIds -contains [int]$e.Id) {
                $sev = 'High'
                $techId = 'T1068'
                $techName = 'Exploitation for Privilege Escalation'
                $tactic = 'Privilege Escalation'

                $findings.Add((New-IRFinding -HostName $targetHost -Category 'PrivilegeEscalation' `
                    -Title "Privilege-related security event $($e.Id)" -Severity $sev `
                    -TechniqueId $techId -TechniqueName $techName -Tactic $tactic `
                    -Description "Security event $($e.Id) observed at $($e.TimeCreated)." `
                    -Evidence @{
                        EventId   = $e.Id
                        Time      = $e.TimeCreated
                        Level     = $e.LevelDisplayName
                        Provider  = $e.ProviderName
                        Message   = $e.Message
                    } `
                    -Recommendation "Review the event in the Security log, validate if the privilege change or logon was expected, and if not, disable the account and perform full triage on associated sessions and source hosts."))
            }
        }
    }

    # 2. Suspicious parent-child processes
    if ($Collection.Processes -and $Config.Detection.SuspiciousParentChild) {
        $procById = @{}
        foreach ($p in $Collection.Processes) {
            $procById[[int]$p.ProcessId] = $p
        }

        foreach ($rule in $Config.Detection.SuspiciousParentChild) {
            foreach ($p in $Collection.Processes) {
                $parent = $null
                if ($p.ParentProcessId -and $procById.ContainsKey([int]$p.ParentProcessId)) {
                    $parent = $procById[[int]$p.ParentProcessId]
                }

                if (-not $parent) { continue }

                $parentImg = $parent.ExecutablePath
                $childImg  = $p.ExecutablePath

                if ($parentImg -and $childImg -and
                    ($parentImg -match $rule.ParentImageRegex) -and
                    ($childImg  -match $rule.ChildImageRegex)) {

                    $severity = $rule.Severity
                    $techId = $rule.TechniqueId
                    $techName = $rule.TechniqueName
                    $tactic = 'Execution'

                    $findings.Add((New-IRFinding -HostName $targetHost -Category 'ProcessTree' `
                        -Title "Suspicious parent-child process chain: $($parent.Name) -> $($p.Name)" `
                        -Severity $severity -TechniqueId $techId -TechniqueName $techName -Tactic $tactic `
                        -Description "Process $($parent.Name) (PID $($parent.ProcessId)) spawned $($p.Name) (PID $($p.ProcessId)), which is unusual for this parent process." `
                        -Evidence @{
                            ParentName  = $parent.Name
                            ParentId    = $parent.ProcessId
                            ParentPath  = $parent.ExecutablePath
                            ChildName   = $p.Name
                            ChildId     = $p.ProcessId
                            ChildPath   = $p.ExecutablePath
                            ChildCmd    = $p.CommandLine
                        } `
                        -Recommendation "Capture full command line and binaries, confirm with the user or application owner whether this behavior is expected, and if not, terminate the process tree and acquire a memory/image sample for deeper analysis."))
                }
            }
        }
    }

    # 3. Unsigned or non-Microsoft binaries
    if ($Collection.Processes) {
        foreach ($p in $Collection.Processes) {
            if (-not $p.ExecutablePath) { continue }

            $isSigned     = [bool]$p.IsSigned
            $isMs         = [bool]$p.IsMicrosoftSigned
            $sigStatus    = $p.SignatureStatus
            $suspect      = $false
            $severity     = 'Medium'

            if (-not $isSigned -and $Config.Detection.UnsignedBinary.TreatNoSignatureAsSuspicious) {
                $suspect = $true
                $severity = 'High'
            } elseif ($Config.Detection.UnsignedBinary.AllowMicrosoftSignedOnly -and -not $isMs) {
                $suspect = $true
            } elseif ($sigStatus -and $sigStatus -ne 'Valid' -and $sigStatus -ne '') {
                $suspect = $true
            }

            if ($suspect) {
                $findings.Add((New-IRFinding -HostName $targetHost -Category 'BinarySigning' `
                    -Title "Suspicious or unsigned binary: $($p.Name)" `
                    -Severity $severity -TechniqueId 'T1055' -TechniqueName 'Process Injection (potential unsigned payload)' `
                    -Tactic 'Defense Evasion' `
                    -Description "Process $($p.Name) (PID $($p.ProcessId)) is running from $($p.ExecutablePath) with non-trusted or missing signature status ($sigStatus)." `
                    -Evidence @{
                        ProcessId   = $p.ProcessId
                        Path        = $p.ExecutablePath
                        IsSigned    = $p.IsSigned
                        IsMicrosoft = $p.IsMicrosoftSigned
                        Signature   = $sigStatus
                    } `
                    -Recommendation "Validate the file against known-good software inventory, submit hash to threat intel or sandbox, and if malicious, quarantine the binary and kill associated processes." ))
            }
        }
    }

    # 4. Abnormal network ports and potential C2
    if ($Collection.NetworkConnections) {
        $cfgNet = $Config.Detection.Network
        foreach ($n in $Collection.NetworkConnections) {
            $remote = $n.RemoteAddress
            if (-not $remote -or $remote -eq '0.0.0.0' -or $remote -eq '::') { continue }

            $port = [int]$n.RemotePort
            if ($port -eq 0) { continue }

            $isPrivateV4 = $false
            if ($remote -match '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)') {
                $isPrivateV4 = $true
            }

            $isSuspiciousPort = $cfgNet.SuspiciousRemotePorts -contains $port
            $isKnownGoodPort  = $cfgNet.KnownGoodRemotePorts -contains $port

            if ($cfgNet.AllowPrivateRangesOnly -and -not $isPrivateV4) {
                $isSuspiciousPort = $true
            }

            if ($isSuspiciousPort -and -not $isKnownGoodPort) {
                $severity = if ($port -in 4444, 1337, 31337) { 'High' } else { 'Medium' }

                $findings.Add((New-IRFinding -HostName $targetHost -Category 'Network' `
                    -Title "Suspicious outbound connection to ${remote}:${port}" `
                    -Severity $severity -TechniqueId 'T1071' -TechniqueName 'Application Layer Protocol' `
                    -Tactic 'Command and Control' `
                    -Description "Outbound TCP connection to $remote on port $port in state $($n.State) may represent C2 or tunneling traffic." `
                    -Evidence @{
                        RemoteAddress = $remote
                        RemotePort    = $port
                        LocalAddress  = $n.LocalAddress
                        LocalPort     = $n.LocalPort
                        State         = $n.State
                        OwningProcess = $n.OwningProcess
                    } `
                    -Recommendation "Correlate with firewall/proxy logs, identify owning process on the endpoint, and if unapproved, block the destination and acquire additional forensic artifacts (memory, disk, PCAP)."))
            }
        }
    }

    # 5. Suspicious persistence mechanisms
    # 5a. Autoruns pointing to temp/AppData or user writeable locations
    if ($Collection.Autoruns) {
        foreach ($a in $Collection.Autoruns) {
            $img = $a.ImagePath
            if ($img -and ($img -match '(?i)\\AppData\\|\\Temp\\|\\Users\\.*\\Downloads\\')) {
                $findings.Add((New-IRFinding -HostName $targetHost -Category 'Persistence' `
                    -Title "Suspicious autorun entry $($a.Entry)" `
                    -Severity 'High' -TechniqueId 'T1060' -TechniqueName 'Registry Run Keys / Startup Folder' `
                    -Tactic 'Persistence' `
                    -Description "Autorun entry $($a.Entry) loads executable from $img which points to a user-writable path." `
                    -Evidence @{
                        Entry     = $a.Entry
                        Location  = $a.Location
                        ImagePath = $img
                    } `
                    -Recommendation "Confirm whether the autorun is required, and if not, disable the entry, remove the binary, and review for additional persistence mechanisms."))
            }
        }
    }

    # 5b. Registry run keys
    if ($Collection.RegistryRunKeys) {
        foreach ($rk in $Collection.RegistryRunKeys) {
            if ($rk.Command -and ($rk.Command -match '(?i)\\AppData\\|\\Temp\\|\\Users\\.*\\Downloads\\')) {
                $findings.Add((New-IRFinding -HostName $targetHost -Category 'Persistence' `
                    -Title "Suspicious Run key: $($rk.Hive) -> $($rk.Name)" `
                    -Severity 'High' -TechniqueId 'T1060' -TechniqueName 'Registry Run Keys / Startup Folder' `
                    -Tactic 'Persistence' `
                    -Description "Run key $($rk.Name) under $($rk.Hive) points to command $($rk.Command) in a user-writable path." `
                    -Evidence @{
                        Hive    = $rk.Hive
                        Name    = $rk.Name
                        Command = $rk.Command
                    } `
                    -Recommendation "Export the key for backup, then disable or delete it if unauthorized, and perform a sweep across the fleet for similar keys or binaries."))
            }
        }
    }

    # 5c. Services with auto start from non-standard locations
    if ($Collection.Services) {
        foreach ($s in $Collection.Services) {
            $path = $s.PathName
            if (-not $path) { continue }

            $isAuto = $s.StartMode -in 'Auto','Automatic','AutomaticDelayedStart'
            $isSystemPath = $path -match '(?i)\\Windows\\System32\\|\\Program Files( \(x86\))?\\'

            if ($isAuto -and -not $isSystemPath) {
                $findings.Add((New-IRFinding -HostName $targetHost -Category 'Persistence' `
                    -Title "Auto-start service from non-standard path: $($s.Name)" `
                    -Severity 'Medium' -TechniqueId 'T1543.003' -TechniqueName 'Create or Modify System Process: Windows Service' `
                    -Tactic 'Persistence' `
                    -Description "Service $($s.Name) ($($s.DisplayName)) set to auto-start from path $path, which is outside typical system or Program Files locations." `
                    -Evidence @{
                        Name       = $s.Name
                        DisplayName= $s.DisplayName
                        StartMode  = $s.StartMode
                        PathName   = $path
                    } `
                    -Recommendation "Validate the service against change records and software inventory, and if unapproved, disable and remove it, then search for the binary elsewhere in the environment."))
            }
        }
    }

    # 5d. Suspicious scheduled tasks executing from temp/AppData or using scripts
    if ($Collection.ScheduledTasks) {
        foreach ($t in $Collection.ScheduledTasks) {
            $acts = $t.Actions
            if (-not $acts) { continue }
            if ($acts -match '(?i)\\AppData\\|\\Temp\\|\\.ps1\b|\\.vbs\b|\\.js\b') {
                $findings.Add((New-IRFinding -HostName $targetHost -Category 'Persistence' `
                    -Title "Suspicious scheduled task: $($t.TaskPath)$($t.TaskName)" `
                    -Severity 'Medium' -TechniqueId 'T1053.005' -TechniqueName 'Scheduled Task' `
                    -Tactic 'Persistence' `
                    -Description "Scheduled task $($t.TaskPath)$($t.TaskName) executes action '$acts' which references a script or user-writable path." `
                    -Evidence @{
                        TaskName    = $t.TaskName
                        TaskPath    = $t.TaskPath
                        State       = $t.State
                        Actions     = $acts
                        LastRunTime = $t.LastRunTime
                        NextRunTime = $t.NextRunTime
                    } `
                    -Recommendation "Export the task definition for backup, disable it if not legitimate, and investigate the referenced scripts or binaries for malicious behavior."))
            }
        }
    }

    Write-IRLog -Logger $Logger -Level INFO -Message "Detections generated for host" -Data @{ Host = $targetHost; FindingCount = $findings.Count }

    return $findings
}

