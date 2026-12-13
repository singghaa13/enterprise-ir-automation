Set-StrictMode -Version Latest

. "$PSScriptRoot\IR.Logging.ps1"

# Paths any standard user can write to. Code that autostarts from here deserves scrutiny.
$script:IRUserWritablePattern = '\\Users\\[^\\]+\\(AppData|Downloads|Desktop|Documents)\\|\\Users\\Public\\|\\Windows\\Temp\\|\\Temp\\|\\ProgramData\\(?!Microsoft\\)'
# Locations that only the system or an installer can write to by default.
$script:IRProtectedPathPattern = '^[A-Za-z]:\\Windows\\|^[A-Za-z]:\\Program Files( \(x86\))?\\|^[A-Za-z]:\\ProgramData\\Microsoft\\Windows Defender\\'
# Folders kernel drivers normally load from.
$script:IRDriverPathPattern = '^[A-Za-z]:\\Windows\\System32\\(drivers|DriverStore)\\|^[A-Za-z]:\\Windows\\System32\\[^\\]+\.(sys|exe|dll)$|^[A-Za-z]:\\ProgramData\\Microsoft\\Windows Defender\\'
# Script hosts and LOLBins that malware commonly launches from autostart locations.
$script:IRScriptHostPattern = '(?i)(^|\\|")(powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32)(\.exe)?("|\s|$)'

function Test-IRRiskyScriptLaunch {
    <#
        True when a command line runs an encoded command, downloads something, or runs a script
        that isn't in a protected system folder. Windows itself schedules .ps1 files under
        C:\Windows, so script files alone aren't suspicious.
    #>
    param([string]$Text)
    if (-not $Text) { return $false }
    if ($Text -match '(?i)\s-(e|ec|enc|encodedcommand)\s|https?://|\bFromBase64String\b|\bIEX\b|Invoke-Expression') { return $true }
    if ($Text -match $script:IRUserWritablePattern) { return $true }
    $scripts = [regex]::Matches($Text, '(?i)[^\s"'']*\.(ps1|vbs|vbe|js|jse|hta|sct)\b')
    foreach ($m in $scripts) {
        $path = $m.Value -replace '^&', ''
        $expanded = $path -replace '(?i)^%(windir|SystemRoot)%', 'C:\Windows' -replace '(?i)^%ProgramFiles(\(x86\))?%', 'C:\Program Files$1'
        if ($expanded -notmatch $script:IRProtectedPathPattern) { return $true }
    }
    return $false
}

# Drivers with public, weaponized vulnerabilities used in "bring your own vulnerable driver"
# attacks. Name matches are a lead, not proof: verify the hash against the Microsoft
# vulnerable driver blocklist or loldrivers.io. Override with Detection.Kernel.VulnerableDriverNames.
$script:IRDefaultVulnerableDrivers = @(
    'RTCore64.sys', 'RTCore32.sys', 'gdrv.sys', 'AsIO.sys', 'AsIO2.sys', 'AsIO3.sys',
    'dbutil_2_3.sys', 'iqvw64e.sys', 'WinRing0x64.sys', 'WinRing0.sys', 'mhyprot2.sys',
    'aswArPot.sys', 'kprocesshacker.sys', 'zamguard64.sys', 'zam64.sys', 'truesight.sys',
    'AsrDrv103.sys', 'AsrDrv104.sys', 'cpuz141.sys'
)

function Get-IRProp {
    <# Reads a property that may be missing (e.g. evidence collected by an older version). #>
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    $prop = $Object.PSObject.Properties[$Name]
    if ($prop) { return $prop.Value }
    return $null
}

function Get-IRConfigValue {
    param($Config, [string[]]$Path, $Default)
    $node = $Config
    foreach ($segment in $Path) {
        $node = Get-IRProp $node $segment
        if ($null -eq $node) { return $Default }
    }
    return $node
}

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

    # 1. Security events
    $securityEvents = @(Get-IRProp $Collection 'SecurityEvents' | Where-Object { $_ })
    if ($securityEvents.Count -gt 0) {
        $wanted = @($Config.Detection.PrivEscEventIds | ForEach-Object { [int]$_ })

        # 1a. Account added to a privileged security group
        foreach ($e in $securityEvents) {
            $id = [int]$e.Id
            if ($id -notin 4728, 4732, 4756 -or $id -notin $wanted) { continue }
            $group  = Get-IRProp $e 'TargetGroup'
            $member = Get-IRProp $e 'MemberName'
            if (-not $member) { $member = Get-IRProp $e 'MemberSid' }
            $actor  = Get-IRProp $e 'SubjectUserName'
            $label  = if ($group) { $group } else { 'a security group' }
            $isAdminGroup = [string]$group -match '(?i)^(Administrators|Domain Admins|Enterprise Admins|Schema Admins|Backup Operators|Remote Desktop Users|Remote Management Users)$'

            $findings.Add((New-IRFinding -HostName $targetHost -Category 'AccountManipulation' `
                -Title "Account added to $label" `
                -Severity $(if ($isAdminGroup) { 'High' } else { 'Medium' }) `
                -TechniqueId 'T1098' -TechniqueName 'Account Manipulation' -Tactic 'Persistence' `
                -Description "Security event $id at $($e.TimeCreated): $actor added $member to $label." `
                -Evidence @{ EventId = $id; Time = $e.TimeCreated; Group = $group; Member = $member; AddedBy = $actor } `
                -Recommendation "Confirm the change with the account owner or a change ticket. If unauthorized, remove the membership, reset the affected credentials and review what the account did since."))
        }

        # 1b. Special privileges at logon (4672): routine for service accounts, so only
        #     interactive accounts are reported, once per account.
        if (4672 -in $wanted) {
            $groups = $securityEvents |
                Where-Object { [int]$_.Id -eq 4672 } |
                Where-Object {
                    $sid  = [string](Get-IRProp $_ 'SubjectUserSid')
                    $name = [string](Get-IRProp $_ 'SubjectUserName')
                    $sid -and $sid -notin 'S-1-5-18', 'S-1-5-19', 'S-1-5-20' -and
                        $name -notmatch '\$$|^(DWM|UMFD)-\d+$'
                } |
                Group-Object { '{0}\{1}' -f (Get-IRProp $_ 'SubjectDomainName'), (Get-IRProp $_ 'SubjectUserName') }

            foreach ($g in $groups) {
                $times = @($g.Group | ForEach-Object { $_.TimeCreated } | Sort-Object)
                $findings.Add((New-IRFinding -HostName $targetHost -Category 'PrivilegedLogon' `
                    -Title "Privileged logons by $($g.Name)" -Severity 'Low' `
                    -TechniqueId 'T1078' -TechniqueName 'Valid Accounts' -Tactic 'Privilege Escalation' `
                    -Description "$($g.Name) logged on with administrative privileges $($g.Count) time(s) between $($times[0]) and $($times[-1])." `
                    -Evidence @{ Account = $g.Name; Count = $g.Count; First = $times[0]; Last = $times[-1] } `
                    -Recommendation "Confirm this account is expected to hold admin rights on this host. Unexpected admin logons warrant a review of where the account logged on from."))
            }
        }
    }

    # 2. Suspicious parent-child processes
    $processes = @(Get-IRProp $Collection 'Processes' | Where-Object { $_ })
    if ($processes.Count -gt 0 -and $Config.Detection.SuspiciousParentChild) {
        $procById = @{}
        foreach ($p in $processes) { $procById[[int]$p.ProcessId] = $p }

        foreach ($rule in $Config.Detection.SuspiciousParentChild) {
            foreach ($p in $processes) {
                if (-not $p.ParentProcessId -or -not $procById.ContainsKey([int]$p.ParentProcessId)) { continue }
                $parent = $procById[[int]$p.ParentProcessId]
                $parentImg = $parent.ExecutablePath
                $childImg  = $p.ExecutablePath

                if ($parentImg -and $childImg -and ($parentImg -match $rule.ParentImageRegex) -and ($childImg -match $rule.ChildImageRegex)) {
                    $findings.Add((New-IRFinding -HostName $targetHost -Category 'ProcessTree' `
                        -Title "Suspicious parent-child process chain: $($parent.Name) -> $($p.Name)" `
                        -Severity $rule.Severity -TechniqueId $rule.TechniqueId -TechniqueName $rule.TechniqueName -Tactic 'Execution' `
                        -Description "Process $($parent.Name) (PID $($parent.ProcessId)) spawned $($p.Name) (PID $($p.ProcessId)), which is unusual for this parent process." `
                        -Evidence @{
                            ParentName = $parent.Name; ParentId = $parent.ProcessId; ParentPath = $parent.ExecutablePath
                            ChildName  = $p.Name;      ChildId  = $p.ProcessId;      ChildPath  = $p.ExecutablePath
                            ChildCmd   = $p.CommandLine
                        } `
                        -Recommendation "Capture the full command line and binaries, confirm with the user or application owner whether this behavior is expected, and if not, terminate the process tree and acquire a memory/image sample for deeper analysis."))
                }
            }
        }
    }

    # 3. Running binaries with missing or broken signatures (one finding per file)
    if ($processes.Count -gt 0) {
        $treatUnsigned = [bool](Get-IRConfigValue $Config @('Detection', 'UnsignedBinary', 'TreatNoSignatureAsSuspicious') $true)
        $msOnly        = [bool](Get-IRConfigValue $Config @('Detection', 'UnsignedBinary', 'AllowMicrosoftSignedOnly') $false)

        foreach ($group in ($processes | Where-Object { $_.ExecutablePath } | Group-Object ExecutablePath)) {
            $p = $group.Group[0]
            $path   = $p.ExecutablePath
            $status = [string](Get-IRProp $p 'SignatureStatus')
            $pids   = ($group.Group | ForEach-Object { $_.ProcessId }) -join ', '
            $evidence = @{ Path = $path; ProcessIds = $pids; Signature = $status; Signer = (Get-IRProp $p 'Signer') }

            if ($status -in 'HashMismatch', 'NotTrusted') {
                # A signature exists but fails validation: the file was altered or the signer is untrusted.
                $findings.Add((New-IRFinding -HostName $targetHost -Category 'BinarySigning' `
                    -Title "Invalid code signature: $($p.Name)" -Severity 'High' `
                    -TechniqueId 'T1036.001' -TechniqueName 'Masquerading: Invalid Code Signature' -Tactic 'Defense Evasion' `
                    -Description "$path (PID $pids) carries a signature that fails validation ($status). Legitimate software rarely does this; it often means the file was modified after signing." `
                    -Evidence $evidence `
                    -Recommendation "Collect the file and its hash, check it against threat intelligence or a sandbox, and if malicious, isolate the host and remove the binary."))
            } elseif ($status -in 'NotSigned', 'UnknownError' -and $treatUnsigned) {
                $userPath = $path -match $script:IRUserWritablePattern
                $findings.Add((New-IRFinding -HostName $targetHost -Category 'BinarySigning' `
                    -Title "Unsigned program running: $($p.Name)" `
                    -Severity $(if ($userPath) { 'Medium' } else { 'Low' }) `
                    -Description "$path (PID $pids) has no digital signature$(if ($userPath) { ' and runs from a user-writable folder' }). Unsigned code is common for small tools but is also how most malware runs." `
                    -Evidence $evidence `
                    -Recommendation "Confirm the program is known and approved. If not, collect the file and hash for analysis before removing it."))
            } elseif ($msOnly -and $status -eq 'Valid' -and -not [bool](Get-IRProp $p 'IsMicrosoftSigned')) {
                $findings.Add((New-IRFinding -HostName $targetHost -Category 'BinarySigning' `
                    -Title "Non-Microsoft program running: $($p.Name)" -Severity 'Low' `
                    -Description "$path (PID $pids) is signed by $($evidence.Signer), and policy allows Microsoft-signed code only." `
                    -Evidence $evidence `
                    -Recommendation "Approve the publisher or remove the program to comply with the allow-list policy."))
            }
        }
    }

    # 4. Unusual outbound ports (loopback traffic is local and skipped)
    $connections = @(Get-IRProp $Collection 'NetworkConnections' | Where-Object { $_ })
    if ($connections.Count -gt 0) {
        $cfgNet = $Config.Detection.Network
        $seen = @{}
        foreach ($n in $connections) {
            $remote = [string]$n.RemoteAddress
            if (-not $remote -or $remote -in '0.0.0.0', '::', '::1' -or $remote -match '^127\.') { continue }
            $port = [int]$n.RemotePort
            if ($port -eq 0) { continue }

            $isPrivateV4 = $remote -match '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)'
            $isSuspiciousPort = $cfgNet.SuspiciousRemotePorts -contains $port
            $isKnownGoodPort  = $cfgNet.KnownGoodRemotePorts -contains $port
            if ($cfgNet.AllowPrivateRangesOnly -and -not $isPrivateV4) { $isSuspiciousPort = $true }
            if (-not $isSuspiciousPort -or $isKnownGoodPort) { continue }

            $key = '{0}:{1}:{2}' -f $remote, $port, $n.OwningProcess
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true

            $owner = $processes | Where-Object { [int]$_.ProcessId -eq [int]$n.OwningProcess } | Select-Object -First 1
            $ownerName = if ($owner) { $owner.Name } else { "PID $($n.OwningProcess)" }

            if ($port -in 5985, 5986) {
                $severity = 'Medium'; $techId = 'T1021.006'; $techName = 'Remote Services: Windows Remote Management'; $tactic = 'Lateral Movement'
            } else {
                $severity = if ($port -in 4444, 1337, 31337) { 'High' } else { 'Medium' }
                $techId = 'T1071'; $techName = 'Application Layer Protocol'; $tactic = 'Command and Control'
            }

            $findings.Add((New-IRFinding -HostName $targetHost -Category 'Network' `
                -Title "Connection to ${remote}:${port} from $ownerName" `
                -Severity $severity -TechniqueId $techId -TechniqueName $techName -Tactic $tactic `
                -Description "$ownerName has a TCP connection to $remote on port $port (state $($n.State)), a port often used for remote control or command-and-control traffic." `
                -Evidence @{
                    RemoteAddress = $remote; RemotePort = $port
                    LocalAddress  = $n.LocalAddress; LocalPort = $n.LocalPort
                    State = $n.State; OwningProcess = $n.OwningProcess; ProcessName = $ownerName
                    ProcessPath = $(if ($owner) { $owner.ExecutablePath })
                } `
                -Recommendation "Identify why this process talks to that address. If it isn't approved, block the destination, and correlate with firewall and proxy logs."))
        }
    }

    # 5a. Autoruns (Sysinternals output) pointing to user-writable locations
    foreach ($a in @(Get-IRProp $Collection 'Autoruns' | Where-Object { $_ })) {
        $img = [string](Get-IRProp $a 'Image Path')
        if (-not $img) { $img = [string](Get-IRProp $a 'ImagePath') }
        $missing = $img -match '^File not found:\s*'
        if ($missing) { $img = $img -replace '^File not found:\s*', '' }
        if (-not $img -or $img -notmatch $script:IRUserWritablePattern) { continue }
        $signer = [string](Get-IRProp $a 'Signer')
        if (-not $missing -and $signer -match '^\(Verified\)') { continue }

        $entry = Get-IRProp $a 'Entry'
        $evidence = @{ Entry = $entry; Location = (Get-IRProp $a 'Entry Location'); ImagePath = $img; Signer = $signer; LaunchString = (Get-IRProp $a 'Launch String') }
        if ($missing) {
            $findings.Add((New-IRFinding -HostName $targetHost -Category 'Persistence' `
                -Title "Autorun entry points to a missing file: $entry" -Severity 'Low' `
                -TechniqueId 'T1547.001' -TechniqueName 'Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder' -Tactic 'Persistence' `
                -Description "Autorun entry $entry starts $img, which no longer exists in a user-writable folder. Usually left behind by an uninstall, but anyone who creates that file gets it run automatically." `
                -Evidence $evidence `
                -Recommendation "Remove the leftover entry if the application is no longer installed."))
        } else {
            $findings.Add((New-IRFinding -HostName $targetHost -Category 'Persistence' `
                -Title "Unverified autorun entry: $entry" -Severity 'High' `
                -TechniqueId 'T1547.001' -TechniqueName 'Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder' -Tactic 'Persistence' `
                -Description "Autorun entry $entry starts $img from a user-writable folder and its signature isn't verified." `
                -Evidence $evidence `
                -Recommendation "Confirm whether the autorun is required. If not, disable it, remove the binary, and look for other persistence on the host."))
        }
    }

    # 5b. Registry run keys
    foreach ($rk in @(Get-IRProp $Collection 'RegistryRunKeys' | Where-Object { $_ })) {
        $command = [string]$rk.Command
        if (-not $command) { continue }
        $image   = Get-IRProp $rk 'ImagePath'
        $trusted = [bool](Get-IRProp $rk 'IsTrusted')
        $status  = Get-IRProp $rk 'SignatureStatus'

        $reason = $null
        $severity = 'High'
        if ($command -match $script:IRScriptHostPattern -and (Test-IRRiskyScriptLaunch $command)) {
            $reason = 'launches a script host with an encoded command, a download, or a script outside system folders'
        } elseif ($status -eq 'NotFound' -and $command -match $script:IRUserWritablePattern) {
            $reason = 'points to a file that no longer exists in a user-writable folder; anyone who creates that file gets it run at logon'
            $severity = 'Low'
        } elseif ($command -match '\\(Temp|Downloads)\\') {
            $reason = 'starts a program from a Temp or Downloads folder'
        } elseif ($command -match $script:IRUserWritablePattern -and -not $trusted) {
            $reason = "starts an unsigned program ($status) from a user-writable folder"
        } elseif (-not $trusted -and $status -in 'HashMismatch', 'NotTrusted') {
            $reason = "starts a program whose signature fails validation ($status)"
        }
        if (-not $reason) { continue }

        $findings.Add((New-IRFinding -HostName $targetHost -Category 'Persistence' `
            -Title "Suspicious Run key: $($rk.Name)" -Severity $severity `
            -TechniqueId 'T1547.001' -TechniqueName 'Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder' -Tactic 'Persistence' `
            -Description "Run key value $($rk.Name) under $($rk.Hive) $reason. Command: $command" `
            -Evidence @{ Hive = $rk.Hive; Name = $rk.Name; Command = $command; ImagePath = $image; Signature = $status; Signer = (Get-IRProp $rk 'Signer') } `
            -Recommendation "Export the key for evidence, then remove the value if it isn't an approved application, and sweep other hosts for the same entry or binary."))
    }

    # 5c. Auto-start services running unsigned or unprotected binaries
    foreach ($s in @(Get-IRProp $Collection 'Services' | Where-Object { $_ })) {
        if (-not $s.PathName) { continue }
        if ($s.StartMode -notin 'Auto', 'Automatic', 'AutomaticDelayedStart') { continue }

        $image   = Get-IRProp $s 'ImagePath'
        if (-not $image) { $image = $s.PathName }
        $trusted = Get-IRProp $s 'IsTrusted'
        $status  = Get-IRProp $s 'SignatureStatus'
        $userPath = $image -match $script:IRUserWritablePattern
        $protectedPath = $image -match $script:IRProtectedPathPattern

        if ($null -eq $trusted) {
            # Evidence from an older collector without signature data: fall back to path only
            if ($protectedPath) { continue }
            $severity = if ($userPath) { 'High' } else { 'Medium' }
            $why = 'runs from outside the Windows and Program Files folders'
            $headline = 'Auto-start service outside system folders'
        } elseif ($userPath) {
            $severity = if ($trusted) { 'Medium' } else { 'High' }
            $why = "runs from a user-writable folder (signature: $status)"
            $headline = 'Auto-start service in a user-writable folder'
        } elseif (-not $trusted -and $status -ne 'NotFound') {
            $severity = if ($protectedPath) { 'Low' } else { 'Medium' }
            $why = "runs an unsigned or invalidly signed binary ($status)"
            $headline = 'Auto-start service with unsigned binary'
        } else {
            continue
        }

        $findings.Add((New-IRFinding -HostName $targetHost -Category 'Persistence' `
            -Title "$headline`: $($s.Name)" -Severity $severity `
            -TechniqueId 'T1543.003' -TechniqueName 'Create or Modify System Process: Windows Service' -Tactic 'Persistence' `
            -Description "Service $($s.Name) ($($s.DisplayName)) starts automatically and $why. Path: $($s.PathName)" `
            -Evidence @{ Name = $s.Name; DisplayName = $s.DisplayName; StartMode = $s.StartMode; PathName = $s.PathName; Signature = $status; Signer = (Get-IRProp $s 'Signer') } `
            -Recommendation "Validate the service against software inventory and change records. If unapproved, stop and disable it, then collect the binary for analysis."))
    }

    # 5d. Scheduled tasks running scripts or unsigned programs from user-writable paths
    foreach ($t in @(Get-IRProp $Collection 'ScheduledTasks' | Where-Object { $_ })) {
        $acts = [string]$t.Actions
        if (-not $acts) { continue }
        $trusted = Get-IRProp $t 'IsTrusted'
        $status  = Get-IRProp $t 'SignatureStatus'

        $reason = $null
        $severity = 'Medium'
        if ($acts -match $script:IRScriptHostPattern -and (Test-IRRiskyScriptLaunch $acts)) {
            $reason = 'runs a script host with an encoded command, a download, or a script outside system folders'
        } elseif ($acts -match '\.(ps1|vbs|vbe|js|jse|hta)\b' -and (Test-IRRiskyScriptLaunch $acts)) {
            $reason = 'runs a script file outside system folders'
        } elseif ($acts -match $script:IRUserWritablePattern -and $status -eq 'NotFound') {
            $reason = 'points to a missing program in a user-writable folder; anyone who creates that file gets it run'
            $severity = 'Low'
        } elseif ($acts -match $script:IRUserWritablePattern -and $trusted -ne $true) {
            $reason = "runs an unsigned program ($status) from a user-writable folder"
        }
        if (-not $reason) { continue }

        $findings.Add((New-IRFinding -HostName $targetHost -Category 'Persistence' `
            -Title "Suspicious scheduled task: $($t.TaskPath)$($t.TaskName)" -Severity $severity `
            -TechniqueId 'T1053.005' -TechniqueName 'Scheduled Task/Job: Scheduled Task' -Tactic 'Persistence' `
            -Description "Scheduled task $($t.TaskPath)$($t.TaskName) $reason. Action: $acts" `
            -Evidence @{ TaskName = $t.TaskName; TaskPath = $t.TaskPath; State = $t.State; Actions = $acts; ImagePath = (Get-IRProp $t 'ImagePath'); Signature = $status; LastRunTime = $t.LastRunTime; NextRunTime = $t.NextRunTime } `
            -Recommendation "Export the task definition for evidence, disable it if it isn't legitimate, and analyze the referenced scripts or binaries."))
    }

    # 6. Kernel
    $vulnerableNames = @(Get-IRConfigValue $Config @('Detection', 'Kernel', 'VulnerableDriverNames') $script:IRDefaultVulnerableDrivers)

    # 6a. Loaded kernel drivers
    foreach ($d in @(Get-IRProp $Collection 'KernelDrivers' | Where-Object { $_ })) {
        $image  = [string]$d.ImagePath
        $file   = if ($image) { Split-Path -Leaf $image } else { "$($d.Name).sys" }
        $status = [string]$d.SignatureStatus
        $evidence = @{
            Name = $d.Name; DisplayName = $d.DisplayName; ImagePath = $image
            Signature = $status; Signer = $d.Signer; Sha256 = $d.Sha256
        }

        if ($vulnerableNames -contains $file) {
            $findings.Add((New-IRFinding -HostName $targetHost -Category 'Kernel' `
                -Title "Known vulnerable driver loaded: $file" -Severity 'High' `
                -TechniqueId 'T1068' -TechniqueName 'Exploitation for Privilege Escalation' -Tactic 'Privilege Escalation' `
                -Description "Driver $file is loaded. Versions of this driver have public vulnerabilities that attackers abuse to run code in the kernel and switch off security tools (a 'bring your own vulnerable driver' attack). Hardware tuning and monitoring utilities sometimes install it legitimately." `
                -Evidence $evidence `
                -Recommendation "Check the SHA256 against loldrivers.io or the Microsoft vulnerable driver blocklist. If the version is vulnerable, remove or update the software that installed it, and turn on the vulnerable driver blocklist."))
        }

        if ($status -in 'HashMismatch', 'NotTrusted') {
            $findings.Add((New-IRFinding -HostName $targetHost -Category 'Kernel' `
                -Title "Kernel driver with invalid signature: $file" -Severity 'Critical' `
                -TechniqueId 'T1014' -TechniqueName 'Rootkit' -Tactic 'Defense Evasion' `
                -Description "Loaded driver $image has a signature that fails validation ($status). Windows normally refuses such drivers, so this suggests tampering or disabled signature enforcement." `
                -Evidence $evidence `
                -Recommendation "Treat the host as compromised: isolate it, capture memory for kernel analysis, and reimage after collecting evidence."))
        } elseif ($status -eq 'NotSigned') {
            $findings.Add((New-IRFinding -HostName $targetHost -Category 'Kernel' `
                -Title "Unsigned kernel driver loaded: $file" -Severity 'High' `
                -TechniqueId 'T1014' -TechniqueName 'Rootkit' -Tactic 'Defense Evasion' `
                -Description "Loaded driver $image has no valid signature. 64-bit Windows requires signed drivers, so an unsigned one usually means test-signing mode or a bypass of driver signature enforcement." `
                -Evidence $evidence `
                -Recommendation "Identify which software installed the driver. If it can't be explained, isolate the host and capture memory for kernel analysis."))
        } elseif ($status -eq 'NotFound' -and $image) {
            $findings.Add((New-IRFinding -HostName $targetHost -Category 'Kernel' `
                -Title "Loaded driver's file is missing: $file" -Severity 'Medium' `
                -TechniqueId 'T1014' -TechniqueName 'Rootkit' -Tactic 'Defense Evasion' `
                -Description "Driver $($d.Name) is running but its file $image could not be found on disk. Rootkits sometimes delete their driver after loading it; an uninstall that hasn't rebooted yet can look the same." `
                -Evidence $evidence `
                -Recommendation "Reboot and rescan. If the driver is still loaded without a file, capture memory for kernel analysis."))
        }

        if ($image -and $image -notmatch $script:IRDriverPathPattern) {
            $userPath = $image -match $script:IRUserWritablePattern
            if ($userPath -or $d.IsTrusted -ne $true) {
                $findings.Add((New-IRFinding -HostName $targetHost -Category 'Kernel' `
                    -Title "Kernel driver loaded from unusual folder: $file" `
                    -Severity $(if ($userPath) { 'High' } else { 'Medium' }) `
                    -TechniqueId 'T1543.003' -TechniqueName 'Create or Modify System Process: Windows Service' -Tactic 'Persistence' `
                    -Description "Driver $($d.Name) loads from $image rather than the Windows driver folders$(if ($userPath) { ', in a location any user can write to' })." `
                    -Evidence $evidence `
                    -Recommendation "Identify the software that registered the driver and confirm it's approved; attacker-dropped drivers are often placed in Temp, AppData or ProgramData."))
            }
        }
    }

    # 6b. Kernel protection settings
    $ks = Get-IRProp $Collection 'KernelSecurity'
    if ($ks) {
        if ($ks.TestSigning -or $ks.IntegrityChecksDisabled) {
            $mode = @(); if ($ks.TestSigning) { $mode += 'test signing' }; if ($ks.IntegrityChecksDisabled) { $mode += 'integrity checks disabled' }
            $findings.Add((New-IRFinding -HostName $targetHost -Category 'KernelHardening' `
                -Title "Driver signature enforcement weakened ($($mode -join ', '))" -Severity 'High' `
                -TechniqueId 'T1553.006' -TechniqueName 'Subvert Trust Controls: Code Signing Policy Modification' -Tactic 'Defense Evasion' `
                -Description "The current boot allows unsigned kernel code ($($mode -join ', ')). Attackers enable this to load rootkits. Start options: $($ks.SystemStartOptions)" `
                -Evidence @{ SystemStartOptions = $ks.SystemStartOptions } `
                -Recommendation "Unless this is a driver development machine, run 'bcdedit /set testsigning off' and 'bcdedit /set nointegritychecks off' as administrator, reboot, then rescan for unsigned drivers."))
        }
        if ($ks.KernelDebug) {
            $findings.Add((New-IRFinding -HostName $targetHost -Category 'KernelHardening' `
                -Title 'Kernel debugging is enabled' -Severity 'Medium' `
                -TechniqueId 'T1562' -TechniqueName 'Impair Defenses' -Tactic 'Defense Evasion' `
                -Description "The system booted with kernel debugging on, which lets an attached debugger read and patch kernel memory and turns off some protections. Start options: $($ks.SystemStartOptions)" `
                -Evidence @{ SystemStartOptions = $ks.SystemStartOptions } `
                -Recommendation "Unless this is a debugging machine, run 'bcdedit /debug off' as administrator and reboot."))
        }
        if ($ks.SecureBootEnabled -eq $false) {
            $findings.Add((New-IRFinding -HostName $targetHost -Category 'KernelHardening' `
                -Title 'Secure Boot is off' -Severity 'Medium' `
                -TechniqueId 'T1542' -TechniqueName 'Pre-OS Boot' -Tactic 'Defense Evasion' `
                -Description 'Secure Boot is supported but turned off, so bootkits can load before Windows and its security tools start.' `
                -Evidence @{ SecureBootEnabled = $false } `
                -Recommendation 'Turn Secure Boot on in the UEFI firmware settings.'))
        }
        if ($ks.VulnerableDriverBlocklist -eq $false) {
            $findings.Add((New-IRFinding -HostName $targetHost -Category 'KernelHardening' `
                -Title 'Microsoft vulnerable driver blocklist is turned off' -Severity 'Medium' `
                -TechniqueId 'T1068' -TechniqueName 'Exploitation for Privilege Escalation' -Tactic 'Privilege Escalation' `
                -Description 'The blocklist that stops known vulnerable drivers from loading has been explicitly disabled, leaving the host open to "bring your own vulnerable driver" attacks.' `
                -Evidence @{ VulnerableDriverBlocklistEnable = 0 } `
                -Recommendation 'Turn on "Microsoft Vulnerable Driver Blocklist" under Windows Security > Device security > Core isolation.'))
        }
        if ($ks.MemoryIntegrityRunning -eq $false) {
            $findings.Add((New-IRFinding -HostName $targetHost -Category 'KernelHardening' `
                -Title 'Memory integrity (HVCI) is off' -Severity 'Low' `
                -Description 'Hypervisor-protected code integrity is not running, so kernel memory is easier to tamper with if an attacker gets kernel access.' `
                -Evidence @{ MemoryIntegrityRunning = $false } `
                -Recommendation 'Turn on Memory integrity under Windows Security > Device security > Core isolation, after checking driver compatibility.'))
        }
        if ($ks.LsaProtection -eq $false) {
            $findings.Add((New-IRFinding -HostName $targetHost -Category 'KernelHardening' `
                -Title 'LSA protection is off' -Severity 'Low' `
                -TechniqueId 'T1003.001' -TechniqueName 'OS Credential Dumping: LSASS Memory' -Tactic 'Credential Access' `
                -Description 'LSASS does not run as a protected process, which makes credential dumping easier for an attacker with admin rights.' `
                -Evidence @{ RunAsPPL = 0 } `
                -Recommendation 'Turn on Local Security Authority protection under Windows Security > Device security > Core isolation.'))
        }
    }

    # 6c. Kernel events: new drivers and Code Integrity failures
    foreach ($e in @(Get-IRProp $Collection 'KernelEvents' | Where-Object { $_ })) {
        $image = [string]$e.ImagePath
        $evidence = @{ Source = $e.Source; EventId = $e.Id; Time = $e.TimeCreated; Name = $e.Name; ImagePath = $image; Detail = $e.Detail }
        if ($e.Source -eq 'DriverInstall') {
            $userPath = $image -match $script:IRUserWritablePattern
            $findings.Add((New-IRFinding -HostName $targetHost -Category 'Kernel' `
                -Title "New kernel driver installed: $($e.Name)" -Severity $(if ($userPath) { 'High' } else { 'Low' }) `
                -TechniqueId 'T1543.003' -TechniqueName 'Create or Modify System Process: Windows Service' -Tactic 'Persistence' `
                -Description "A kernel driver service '$($e.Name)' was installed at $($e.TimeCreated) from $image$(if ($userPath) { ', a user-writable folder' })." `
                -Evidence $evidence `
                -Recommendation 'Match the install to a known software or driver update. Unexplained new drivers should be collected and analyzed.'))
        } elseif ($e.Source -eq 'CodeIntegrity') {
            $findings.Add((New-IRFinding -HostName $targetHost -Category 'Kernel' `
                -Title "Windows rejected or flagged a driver: $($e.Name)" -Severity 'Medium' `
                -TechniqueId 'T1014' -TechniqueName 'Rootkit' -Tactic 'Defense Evasion' `
                -Description "Code Integrity event $($e.Id) at $($e.TimeCreated): $($e.Detail)" `
                -Evidence $evidence `
                -Recommendation 'Find what tried to load the driver. Repeated attempts to load an unsigned or blocked driver can indicate a rootkit install attempt.'))
        }
    }

    # Autoruns and the built-in collectors see the same Run keys and tasks. Report each
    # entry (name + non-system target) once, keeping the most severe finding (built-in ones win ties).
    $rank = @{ Low = 0; Medium = 1; High = 2; Critical = 3 }
    $byTarget = [ordered]@{}
    $result = New-Object System.Collections.Generic.List[object]
    $ordered = @($findings | Where-Object { -not $_.Evidence -or -not $_.Evidence.ContainsKey('LaunchString') }) +
               @($findings | Where-Object { $_.Evidence -and $_.Evidence.ContainsKey('LaunchString') })
    foreach ($f in $ordered) {
        $target = $null
        if ($f.Category -eq 'Persistence' -and $f.Evidence -and $f.Evidence['ImagePath']) {
            $image = ([string]$f.Evidence['ImagePath']).Trim('"')
            # Shared system binaries (powershell.exe, wscript.exe...) launch many different
            # entries, so only programs outside system folders identify a single target.
            if ($image -notmatch $script:IRProtectedPathPattern) {
                # Same entry seen by two collectors: Run key/service Name, task path+name, or Autoruns Entry
                $e = $f.Evidence
                $label = if ($e['TaskName']) { '{0}{1}' -f $e['TaskPath'], $e['TaskName'] } elseif ($e['Entry']) { $e['Entry'] } else { $e['Name'] }
                $target = ('{0}|{1}' -f $label, $image).ToLowerInvariant()
            }
        }
        if (-not $target) { $result.Add($f); continue }
        if (-not $byTarget.Contains($target)) {
            $byTarget[$target] = $f
        } elseif ($rank[$f.Severity] -gt $rank[$byTarget[$target].Severity]) {
            $byTarget[$target] = $f
        }
    }
    foreach ($f in $byTarget.Values) { $result.Add($f) }

    Write-IRLog -Logger $Logger -Level INFO -Message "Detections generated for host" -Data @{ Host = $targetHost; FindingCount = $result.Count }

    return $result
}
