Set-StrictMode -Version Latest

# This file must stay self-contained: Invoke-IRWorkflow sends its text to remote hosts
# over WinRM, where the default endpoint runs Windows PowerShell 5.1. So:
#   - no dependencies on other IR.* modules (problems are returned as CollectionNotes)
#   - Windows PowerShell 5.1 syntax only (no ternary, ??, ?., -Parallel)
#   - keep returned objects flat, because remoting serializes nested objects shallowly

function Get-IRRegValue {
    param([string]$Path, [string]$Name)
    try {
        $key = Get-Item -LiteralPath $Path -ErrorAction Stop
        return $key.GetValue($Name, $null)
    } catch {
        return $null
    }
}

function Resolve-IRImagePath {
    <# Extracts the executable path from a command line, service PathName or driver path. #>
    param([string]$CommandLine)

    if (-not $CommandLine) { return $null }
    $cmd = [Environment]::ExpandEnvironmentVariables($CommandLine.Trim())

    if ($cmd.StartsWith('"')) {
        $end = $cmd.IndexOf('"', 1)
        if ($end -gt 1) { $cmd = $cmd.Substring(1, $end - 1) } else { $cmd = $cmd.Trim('"') }
    } elseif ($cmd -match '^(?<p>.+?\.(exe|com|bat|cmd|ps1|vbs|js|hta|dll|sys|scr))(\s|,|$)') {
        $cmd = $Matches['p']
    } else {
        $cmd = ($cmd -split '\s+')[0]
    }

    # Kernel-style paths used by drivers and some services
    if ($cmd -match '^\\SystemRoot\\') {
        $cmd = Join-Path $env:SystemRoot $cmd.Substring(12)
    } elseif ($cmd -match '^\\\?\?\\') {
        $cmd = $cmd.Substring(4)
    } elseif ($cmd -match '^system32\\') {
        $cmd = Join-Path $env:SystemRoot $cmd
    } elseif (-not [System.IO.Path]::IsPathRooted($cmd)) {
        # Bare names such as "rundll32.exe" resolve from System32
        $candidate = Join-Path (Join-Path $env:SystemRoot 'System32') $cmd
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { $cmd = $candidate }
    }
    return $cmd
}

function Get-IRFileTrust {
    <#
        Returns signature details for a file, cached by path. Packaged (MSIX) apps under
        WindowsApps/SystemApps carry no embedded Authenticode signature; the package itself
        is signed and those folders are writable only by the system, so they count as trusted.
    #>
    param([string]$Path, [hashtable]$Cache)

    if (-not $Path) {
        return [pscustomobject]@{ Path = $Path; Exists = $false; Status = 'NoPath'; Signer = $null; IsMicrosoft = $false; IsTrusted = $false }
    }
    $key = $Path.ToLowerInvariant()
    if ($Cache -and $Cache.ContainsKey($key)) { return $Cache[$key] }

    $result = [pscustomobject]@{ Path = $Path; Exists = $false; Status = 'NotFound'; Signer = $null; IsMicrosoft = $false; IsTrusted = $false }
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        $result.Exists = $true
        if ($Path -match '\\Program Files\\WindowsApps\\|\\Windows\\SystemApps\\') {
            $result.Status = 'PackageSigned'
            $result.Signer = 'Windows app package'
            $result.IsTrusted = $true
        } else {
            try {
                $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
                $result.Status = $sig.Status.ToString()
                if ($sig.SignerCertificate) {
                    $result.Signer = $sig.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
                }
                $result.IsTrusted = ($sig.Status -eq 'Valid')
                $result.IsMicrosoft = ($result.IsTrusted -and $result.Signer -match '^Microsoft ')
            } catch {
                $result.Status = 'UnknownError'
            }
        }
    }
    if ($Cache) { $Cache[$key] = $result }
    return $result
}

function ConvertFrom-IREventXml {
    <# Returns the event's EventData as a hashtable of Name -> value. #>
    param($Event)
    $data = @{}
    try {
        $xml = [xml]$Event.ToXml()
        foreach ($d in @($xml.Event.EventData.Data)) {
            if ($d -and $d.Attributes['Name']) { $data[$d.Attributes['Name'].Value] = $d.InnerText }
        }
    } catch { }
    return $data
}

function Get-IRLocalCollection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [pscustomobject]$Config,

        # Accepted for backwards compatibility; problems are returned in CollectionNotes.
        [pscustomobject]$Logger
    )

    $notes = New-Object System.Collections.Generic.List[object]
    $addNote = {
        param([string]$Level, [string]$Message, [hashtable]$Data)
        $json = $null
        if ($Data) { try { $json = $Data | ConvertTo-Json -Compress } catch { } }
        $notes.Add([pscustomobject]@{ Level = $Level; Message = $Message; Data = $json })
    }
    # Progress lines land in the scan log (and come back over WinRM), so a slow step is visible.
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $progress = {
        param([string]$Step)
        Write-Host ('[collect] {0} done ({1:N1}s)' -f $Step, $clock.Elapsed.TotalSeconds)
    }

    $hostName  = $env:COMPUTERNAME
    $now       = Get-Date
    $lookback  = $now.AddHours(-[double]$Config.Collection.SecurityLookbackHours)
    $maxEvents = [int]$Config.Collection.MaxSecurityEvents
    $trustCache = @{}

    $isAdmin = $false
    try {
        $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
        $isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { }

    # 1. System information
    $systemInfo = $null
    try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $systemInfo = [pscustomobject]@{
            CsName = $os.CSName
            OsName = $os.Caption
            OsVersion = $os.Version
            OsBuildNumber = $os.BuildNumber
            WindowsInstallDateFromRegistry = $os.InstallDate
            CollectedAsAdmin = $isAdmin
        }
    } catch {
        & $addNote 'ERROR' 'Failed to collect system information' @{ Error = $_.Exception.Message }
    }

    & $progress 'system info'

    # 2. Processes with parent/command line and signature information
    $processes = @()
    try {
        foreach ($p in Get-CimInstance Win32_Process -ErrorAction Stop) {
            $trust = Get-IRFileTrust -Path $p.ExecutablePath -Cache $trustCache
            $processes += [pscustomobject]@{
                Name              = $p.Name
                ProcessId         = $p.ProcessId
                ParentProcessId   = $p.ParentProcessId
                CommandLine       = $p.CommandLine
                ExecutablePath    = $p.ExecutablePath
                IsSigned          = $trust.IsTrusted
                IsMicrosoftSigned = $trust.IsMicrosoft
                SignatureStatus   = $(if ($p.ExecutablePath) { $trust.Status } else { $null })
                Signer            = $trust.Signer
            }
        }
    } catch {
        & $addNote 'ERROR' 'Failed to collect process list' @{ Error = $_.Exception.Message }
    }

    & $progress 'processes'

    # 3. Network connections
    $netConns = @()
    try {
        $netConns = @(Get-NetTCPConnection -ErrorAction Stop |
            Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess)
    } catch {
        & $addNote 'ERROR' 'Failed to collect network connections' @{ Error = $_.Exception.Message }
    }

    & $progress 'network'

    # 4. Security events (only the IDs detections use; the Security log needs admin rights)
    $secEvents = @()
    $eventIds = @($Config.Detection.PrivEscEventIds | ForEach-Object { [int]$_ })
    if (-not $isAdmin) {
        & $addNote 'INFO' 'Security log skipped: reading it requires running EIRA as administrator' $null
    } elseif ($eventIds.Count -gt 0) {
        try {
            $raw = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = $eventIds; StartTime = $lookback } -MaxEvents $maxEvents -ErrorAction Stop
            foreach ($e in $raw) {
                $d = ConvertFrom-IREventXml $e
                $secEvents += [pscustomobject]@{
                    TimeCreated       = $e.TimeCreated
                    Id                = $e.Id
                    LevelDisplayName  = $e.LevelDisplayName
                    ProviderName      = $e.ProviderName
                    LogName           = $e.LogName
                    Message           = $e.Message
                    SubjectUserSid    = $d['SubjectUserSid']
                    SubjectUserName   = $d['SubjectUserName']
                    SubjectDomainName = $d['SubjectDomainName']
                    MemberName        = $d['MemberName']
                    MemberSid         = $d['MemberSid']
                    TargetGroup       = $d['TargetUserName']
                }
            }
        } catch {
            if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') {
                & $addNote 'WARN' 'Security log collection failed' @{ Error = $_.Exception.Message }
            }
        }
    }

    & $progress 'security events'

    # 5. Autoruns (if available). Only the console build (autorunsc) works unattended: the
    #    windowed Autoruns.exe waits for a user forever, so a configured GUI path is swapped
    #    for the console build next to it, and the run is capped by a timeout.
    $autoruns = @()
    $autorunsExe = [string]$Config.Collection.SysinternalsAutorunsPath
    if ($autorunsExe -and (Split-Path -Leaf $autorunsExe) -match '^autoruns(64)?\.exe$') {
        $dir = Split-Path -Parent $autorunsExe
        $console = @('autorunsc64.exe', 'autorunsc.exe') | ForEach-Object { Join-Path $dir $_ } |
            Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        if ($console) { $autorunsExe = $console } else { $autorunsExe = $null }
    }
    if ($Config.Collection.CollectAutoruns -and $autorunsExe -and (Test-Path -LiteralPath $autorunsExe)) {
        $timeout = 120
        if ($Config.Collection.PSObject.Properties['AutorunsTimeoutSeconds']) { $timeout = [int]$Config.Collection.AutorunsTimeoutSeconds }
        $tmp = $null
        try {
            $tmp = [System.IO.Path]::ChangeExtension((New-TemporaryFile).FullName, '.csv')
            $proc = Start-Process -FilePath $autorunsExe -ArgumentList @('-accepteula', '-nobanner', '-a', '*', '-c', '-s', '-o', "`"$tmp`"", '*') -WindowStyle Hidden -PassThru
            if (-not $proc.WaitForExit($timeout * 1000)) {
                try { $proc.Kill() } catch { }
                & $addNote 'WARN' 'Autoruns timed out and was stopped' @{ TimeoutSeconds = $timeout }
            } elseif (Test-Path -LiteralPath $tmp) {
                $autoruns = @(Import-Csv -LiteralPath $tmp -ErrorAction Stop)
            }
        } catch {
            & $addNote 'WARN' 'Autoruns collection failed' @{ Error = $_.Exception.Message }
        } finally {
            if ($tmp) { Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue }
        }
    } elseif ($Config.Collection.CollectAutoruns) {
        & $addNote 'INFO' 'Autoruns skipped: console build (autorunsc64.exe) not found' @{ Path = $Config.Collection.SysinternalsAutorunsPath }
    }

    & $progress 'autoruns'

    # 6. Registry run keys (read via the registry API so empty keys don't break enumeration)
    $runKeys = @()
    $runPaths = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    foreach ($rk in $runPaths) {
        try {
            $key = Get-Item -LiteralPath $rk -ErrorAction Stop
        } catch {
            continue
        }
        try {
            foreach ($name in $key.GetValueNames()) {
                if (-not $name) { continue }   # the key's (Default) value
                $command = [string]$key.GetValue($name, $null, 'DoNotExpandEnvironmentNames')
                $image = Resolve-IRImagePath $command
                $trust = Get-IRFileTrust -Path $image -Cache $trustCache
                $runKeys += [pscustomobject]@{
                    Hive            = $rk
                    Name            = $name
                    Command         = $command
                    ImagePath       = $image
                    SignatureStatus = $trust.Status
                    Signer          = $trust.Signer
                    IsTrusted       = $trust.IsTrusted
                }
            }
        } catch {
            & $addNote 'WARN' 'Failed to read run key' @{ Path = $rk; Error = $_.Exception.Message }
        }
    }

    & $progress 'run keys'

    # 7. Services
    $services = @()
    try {
        foreach ($s in Get-CimInstance Win32_Service -ErrorAction Stop) {
            $image = Resolve-IRImagePath $s.PathName
            $trust = Get-IRFileTrust -Path $image -Cache $trustCache
            $services += [pscustomobject]@{
                Name            = $s.Name
                DisplayName     = $s.DisplayName
                State           = $s.State
                StartMode       = $s.StartMode
                PathName        = $s.PathName
                ImagePath       = $image
                SignatureStatus = $trust.Status
                Signer          = $trust.Signer
                IsTrusted       = $trust.IsTrusted
            }
        }
    } catch {
        & $addNote 'WARN' 'Failed to collect services' @{ Error = $_.Exception.Message }
    }

    & $progress 'services'

    # 8. Scheduled tasks (actions can be programs or COM handlers; only programs have Execute)
    $tasks = @()
    try {
        foreach ($t in Get-ScheduledTask -ErrorAction Stop) {
            $info = $null
            try { $info = Get-ScheduledTaskInfo -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction Stop } catch { }

            $actionText = @()
            $firstImage = $null
            foreach ($a in @($t.Actions)) {
                if (-not $a) { continue }
                if ($a.CimClass.CimClassName -eq 'MSFT_TaskExecAction') {
                    $actionText += ('{0} {1}' -f $a.Execute, $a.Arguments).Trim()
                    if (-not $firstImage) { $firstImage = Resolve-IRImagePath ('"{0}"' -f $a.Execute) }
                } elseif ($a.CimClass.CimClassName -eq 'MSFT_TaskComHandlerAction') {
                    $actionText += 'COM handler {0}' -f $a.ClassId
                }
            }
            $trust = Get-IRFileTrust -Path $firstImage -Cache $trustCache

            $lastRun = $null; $nextRun = $null
            if ($info) { $lastRun = $info.LastRunTime; $nextRun = $info.NextRunTime }

            $tasks += [pscustomobject]@{
                TaskName        = $t.TaskName
                TaskPath        = $t.TaskPath
                State           = [string]$t.State
                Actions         = ($actionText -join '; ')
                ImagePath       = $firstImage
                SignatureStatus = $trust.Status
                Signer          = $trust.Signer
                IsTrusted       = $trust.IsTrusted
                LastRunTime     = $lastRun
                NextRunTime     = $nextRun
            }
        }
    } catch {
        & $addNote 'WARN' 'Failed to collect scheduled tasks' @{ Error = $_.Exception.Message }
    }

    & $progress 'scheduled tasks'

    # 9. Kernel: loaded drivers with signature and hash
    $drivers = @()
    try {
        foreach ($d in Get-CimInstance Win32_SystemDriver -ErrorAction Stop) {
            if ($d.State -ne 'Running') { continue }
            $image = Resolve-IRImagePath $d.PathName
            $trust = Get-IRFileTrust -Path $image -Cache $trustCache
            $hash = $null
            if ($trust.Exists) {
                try { $hash = (Get-FileHash -LiteralPath $image -Algorithm SHA256 -ErrorAction Stop).Hash } catch { }
            }
            $drivers += [pscustomobject]@{
                Name              = $d.Name
                DisplayName       = $d.DisplayName
                ServiceType       = $d.ServiceType
                StartMode         = $d.StartMode
                PathName          = $d.PathName
                ImagePath         = $image
                FileExists        = $trust.Exists
                SignatureStatus   = $trust.Status
                Signer            = $trust.Signer
                IsMicrosoftSigned = $trust.IsMicrosoft
                IsTrusted         = $trust.IsTrusted
                Sha256            = $hash
            }
        }
    } catch {
        & $addNote 'WARN' 'Failed to collect kernel drivers' @{ Error = $_.Exception.Message }
    }

    & $progress 'kernel drivers'

    # 10. Kernel: protection settings (all readable without admin rights)
    $kernelSecurity = $null
    try {
        $startOptions = [string](Get-IRRegValue 'HKLM:\SYSTEM\CurrentControlSet\Control' 'SystemStartOptions')
        $tokens = @($startOptions.Trim() -split '\s+' | Where-Object { $_ })

        $hvci = $null
        try {
            $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
            $hvci = (@($dg.SecurityServicesRunning) -contains 2)
        } catch {
            $reg = Get-IRRegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' 'Enabled'
            if ($null -ne $reg) { $hvci = ([int]$reg -eq 1) }
        }

        $secureBoot = Get-IRRegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'
        $blocklist  = Get-IRRegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' 'VulnerableDriverBlocklistEnable'
        $runAsPpl   = Get-IRRegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'

        $kernelSecurity = [pscustomobject]@{
            SystemStartOptions        = $startOptions.Trim()
            TestSigning               = ($tokens -contains 'TESTSIGNING')
            IntegrityChecksDisabled   = ($tokens -contains 'DISABLE_INTEGRITY_CHECKS')
            KernelDebug               = [bool]($tokens | Where-Object { $_ -match '^DEBUG($|PORT|=)' })
            SecureBootEnabled         = $(if ($null -eq $secureBoot) { $null } else { [int]$secureBoot -eq 1 })
            MemoryIntegrityRunning    = $hvci
            VulnerableDriverBlocklist = $(if ($null -eq $blocklist) { $null } else { [int]$blocklist -eq 1 })
            LsaProtection             = $(if ($null -eq $runAsPpl) { $false } else { [int]$runAsPpl -in 1, 2 })
        }
    } catch {
        & $addNote 'WARN' 'Failed to collect kernel protection settings' @{ Error = $_.Exception.Message }
    }

    & $progress 'kernel protections'

    # 11. Kernel: driver installs and Code Integrity failures in the lookback window
    $kernelEvents = @()
    try {
        $installs = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; Id = 7045; StartTime = $lookback } -MaxEvents 500 -ErrorAction Stop
        foreach ($e in $installs) {
            $d = ConvertFrom-IREventXml $e
            if ([string]$d['ServiceType'] -notmatch 'driver') { continue }
            $kernelEvents += [pscustomobject]@{
                Source      = 'DriverInstall'
                TimeCreated = $e.TimeCreated
                Id          = $e.Id
                Name        = $d['ServiceName']
                ImagePath   = Resolve-IRImagePath $d['ImagePath']
                Detail      = $d['ServiceType']
            }
        }
    } catch {
        if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') {
            & $addNote 'WARN' 'Failed to read driver install events' @{ Error = $_.Exception.Message }
        }
    }
    try {
        $ci = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; Id = 3004, 3033, 3077; StartTime = $lookback } -MaxEvents 500 -ErrorAction Stop
        foreach ($e in $ci) {
            # Only kernel images; user-mode DLL signing-level events are routine noise
            if ($e.Message -notmatch '(?<file>[^\s"]+\.sys)\b') { continue }
            $kernelEvents += [pscustomobject]@{
                Source      = 'CodeIntegrity'
                TimeCreated = $e.TimeCreated
                Id          = $e.Id
                Name        = Split-Path -Leaf $Matches['file']
                ImagePath   = $Matches['file']
                Detail      = ($e.Message -split "`r?`n")[0]
            }
        }
    } catch {
        if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') {
            & $addNote 'WARN' 'Failed to read Code Integrity events' @{ Error = $_.Exception.Message }
        }
    }

    & $progress 'kernel events'

    return [pscustomobject]@{
        HostName           = $hostName
        CollectedAt        = $now
        CollectedAsAdmin   = $isAdmin
        SystemInfo         = $systemInfo
        Processes          = $processes
        NetworkConnections = $netConns
        SecurityEvents     = $secEvents
        Autoruns           = $autoruns
        RegistryRunKeys    = $runKeys
        Services           = $services
        ScheduledTasks     = $tasks
        KernelDrivers      = $drivers
        KernelSecurity     = $kernelSecurity
        KernelEvents       = $kernelEvents
        CollectionNotes    = $notes.ToArray()
    }
}
