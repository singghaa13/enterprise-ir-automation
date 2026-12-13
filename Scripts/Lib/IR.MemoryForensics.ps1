Set-StrictMode -Version Latest

<#
    Deep scan: capture physical memory with WinPMem and analyze it with Volatility 3 to find
    what live-system APIs can't see (hidden processes and drivers, kernel hooks, injected code).

    Local machine only, administrator only. The memory image holds everything in RAM,
    including passwords and keys, so it's written outside synced folders and deleted after
    analysis unless DeepScan.KeepMemoryImage is true. Volatility downloads Windows symbol
    files from Microsoft's symbol server the first time it sees a Windows build.
#>

$script:IRDeepScanDefaults = [ordered]@{
    WinPmemPath           = 'C:\ProgramData\EIRA\tools\winpmem_mini_x64_rc2.exe'
    VolatilityPath        = 'C:\ProgramData\EIRA\tools\volatility3\Scripts\vol.exe'
    ImageDirectory        = 'C:\ProgramData\EIRA\memory'
    KeepMemoryImage       = $false
    CaptureTimeoutMinutes = 30
    PluginTimeoutMinutes  = 20
    Plugins               = @('windows.info', 'windows.pslist', 'windows.psscan', 'windows.modules', 'windows.modscan', 'windows.ssdt', 'windows.callbacks', 'windows.malfind')
    # Processes that legitimately create executable memory (JIT compilers). Their malfind hits
    # are only reported when the region holds a full PE image.
    JitProcesses          = @('chrome.exe', 'msedge.exe', 'msedgewebview2.exe', 'firefox.exe', 'opera.exe', 'brave.exe', 'Code.exe', 'Teams.exe', 'ms-teams.exe', 'slack.exe', 'discord.exe', 'MsMpEng.exe', 'node.exe', 'java.exe', 'javaw.exe', 'dotnet.exe', 'powershell.exe', 'pwsh.exe', 'Figma.exe', 'Medal.exe', 'Spotify.exe', 'SearchHost.exe', 'Widgets.exe', 'WidgetService.exe')
}

function Get-IRDeepScanSettings {
    param([pscustomobject]$Config)
    $settings = [ordered]@{}
    $section = $null
    if ($Config -and $Config.PSObject.Properties['DeepScan']) { $section = $Config.DeepScan }
    foreach ($k in $script:IRDeepScanDefaults.Keys) {
        $value = $script:IRDeepScanDefaults[$k]
        if ($section -and $section.PSObject.Properties[$k] -and $null -ne $section.$k) { $value = $section.$k }
        $settings[$k] = $value
    }
    return [pscustomobject]$settings
}

function Get-IRDeepScanReadiness {
    <# Checks everything a deep scan needs. Problems are plain sentences for the UI. #>
    [CmdletBinding()]
    param([pscustomobject]$Config)

    $s = Get-IRDeepScanSettings $Config
    $problems = New-Object System.Collections.Generic.List[string]

    $isAdmin = $false
    try {
        $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
        $isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { }
    if (-not $isAdmin) { $problems.Add('EIRA must run as administrator to read physical memory.') }

    $winpmemOk = $false
    if (-not (Test-Path -LiteralPath $s.WinPmemPath -PathType Leaf)) {
        $problems.Add("WinPMem not found at $($s.WinPmemPath). Run Scripts\Install-DeepScanTools.ps1.")
    } else {
        $sig = Get-AuthenticodeSignature -LiteralPath $s.WinPmemPath
        if ($sig.Status -ne 'Valid') { $problems.Add("WinPMem's signature is not valid ($($sig.Status)); reinstall it.") }
        else { $winpmemOk = $true }
    }

    $volOk = Test-Path -LiteralPath $s.VolatilityPath -PathType Leaf
    if (-not $volOk) { $problems.Add("Volatility 3 not found at $($s.VolatilityPath). Run Scripts\Install-DeepScanTools.ps1.") }

    $ramBytes = [double](Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory
    $freeBytes = $null
    try {
        $drive = New-Object System.IO.DriveInfo ([System.IO.Path]::GetPathRoot($s.ImageDirectory))
        $freeBytes = [double]$drive.AvailableFreeSpace
    } catch { }
    $neededBytes = $ramBytes * 1.1 + 1GB
    if ($null -eq $freeBytes) {
        $problems.Add("Can't read free space for $($s.ImageDirectory).")
    } elseif ($freeBytes -lt $neededBytes) {
        $problems.Add(('Not enough disk space for the memory image: {0:N1} GB free, {1:N1} GB needed.' -f ($freeBytes / 1GB), ($neededBytes / 1GB)))
    }

    $synced = @($env:OneDrive, $env:OneDriveConsumer, $env:OneDriveCommercial) | Where-Object { $_ } |
        Where-Object { $s.ImageDirectory.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }
    if ($synced -or $s.ImageDirectory -match '\\OneDrive( - [^\\]+)?\\') {
        $problems.Add('DeepScan.ImageDirectory is inside OneDrive; the memory image would be uploaded to the cloud. Choose a local folder.')
    }

    return [pscustomobject]@{
        Ready           = ($problems.Count -eq 0)
        Problems        = $problems.ToArray()
        IsAdmin         = $isAdmin
        WinPmemFound    = $winpmemOk
        VolatilityFound = $volOk
        RamGB           = [math]::Round($ramBytes / 1GB, 1)
        FreeGB          = $(if ($null -ne $freeBytes) { [math]::Round($freeBytes / 1GB, 1) } else { $null })
        ImageDirectory  = $s.ImageDirectory
        LocalHostNames  = @($env:COMPUTERNAME, 'localhost', '127.0.0.1')
    }
}

function Invoke-IRProcessWithTimeout {
    <# Runs a program, sending stdout/stderr to files, and kills it after the timeout. #>
    param([string]$FilePath, [string[]]$Arguments, [double]$TimeoutMinutes, [string]$StdOutPath, [string]$StdErrPath)

    $proc = Start-Process -FilePath $FilePath -ArgumentList $Arguments -NoNewWindow -PassThru `
        -RedirectStandardOutput $StdOutPath -RedirectStandardError $StdErrPath
    $null = $proc.Handle   # keeps ExitCode available after exit
    if (-not $proc.WaitForExit($TimeoutMinutes * 60 * 1000)) {
        try { $proc.Kill($true) } catch { }
        throw "$(Split-Path -Leaf $FilePath) timed out after $TimeoutMinutes minutes"
    }
    $proc.WaitForExit()
    return $proc.ExitCode
}

function Invoke-IRMemoryCapture {
    [CmdletBinding()]
    param([pscustomobject]$Config, [string]$RunId)

    $s = Get-IRDeepScanSettings $Config
    $null = New-Item -ItemType Directory -Path $s.ImageDirectory -Force
    # The image holds every secret in RAM: only Administrators and SYSTEM may open the folder.
    # (ProgramData subfolders otherwise inherit read access for all users.)
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-32-544', 'S-1-5-18') {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier $sid), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    }
    Set-Acl -LiteralPath $s.ImageDirectory -AclObject $acl
    $image = Join-Path $s.ImageDirectory ("{0}_{1}.raw" -f $env:COMPUTERNAME, $RunId)
    $out = "$image.capture.log"
    $err = "$image.capture.err"

    $exit = Invoke-IRProcessWithTimeout -FilePath $s.WinPmemPath -Arguments @("`"$image`"") `
        -TimeoutMinutes ([double]$s.CaptureTimeoutMinutes) -StdOutPath $out -StdErrPath $err
    $tail = ((Get-Content -LiteralPath $out, $err -ErrorAction SilentlyContinue) | Select-Object -Last 5) -join ' | '
    Remove-Item -LiteralPath $out, $err -ErrorAction SilentlyContinue

    $ram = [double](Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory
    $size = if (Test-Path -LiteralPath $image) { (Get-Item -LiteralPath $image).Length } else { 0 }
    if ($exit -ne 0 -or $size -lt ($ram * 0.5)) {
        Remove-Item -LiteralPath $image -ErrorAction SilentlyContinue
        throw ("WinPMem exited with code {0} and wrote {1:N1} GB of {2:N1} GB RAM. {3}" -f $exit, ($size / 1GB), ($ram / 1GB), $tail)
    }
    return $image
}

function ConvertTo-IRFlatRows {
    <# Volatility's JSON renderer nests tree rows under __children; flatten them. #>
    param($Rows)
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $r
        if ($r.PSObject.Properties['__children'] -and $r.__children) { ConvertTo-IRFlatRows $r.__children }
    }
}

function Invoke-IRVolatilityPlugin {
    param([pscustomobject]$Settings, [string]$ImagePath, [string]$Plugin, [string]$WorkDir)

    $out = Join-Path $WorkDir "$Plugin.json"
    $err = Join-Path $WorkDir "$Plugin.err"
    $exit = Invoke-IRProcessWithTimeout -FilePath $Settings.VolatilityPath `
        -Arguments @('-q', '-r', 'json', '-f', "`"$ImagePath`"", $Plugin) `
        -TimeoutMinutes ([double]$Settings.PluginTimeoutMinutes) -StdOutPath $out -StdErrPath $err
    $raw = Get-Content -LiteralPath $out -Raw -ErrorAction SilentlyContinue
    if ($exit -ne 0 -or -not $raw) {
        $msg = (Get-Content -LiteralPath $err -ErrorAction SilentlyContinue | Select-Object -Last 3) -join ' | '
        throw "exit code $exit. $msg"
    }
    return @(ConvertTo-IRFlatRows ($raw | ConvertFrom-Json -Depth 100))
}

function Invoke-IRMemoryAnalysis {
    <# Runs each configured plugin; a failing plugin is recorded and the rest still run. #>
    [CmdletBinding()]
    param([pscustomobject]$Config, [string]$ImagePath, [string]$OutputDirectory, [scriptblock]$OnProgress)

    $s = Get-IRDeepScanSettings $Config
    $null = New-Item -ItemType Directory -Path $OutputDirectory -Force
    $results = [ordered]@{}
    $errors = [ordered]@{}
    foreach ($plugin in @($s.Plugins)) {
        $clock = [Diagnostics.Stopwatch]::StartNew()
        try {
            $results[$plugin] = Invoke-IRVolatilityPlugin -Settings $s -ImagePath $ImagePath -Plugin $plugin -WorkDir $OutputDirectory
            if ($OnProgress) { & $OnProgress ("{0}: {1} rows ({2:N0}s)" -f $plugin, @($results[$plugin]).Count, $clock.Elapsed.TotalSeconds) }
        } catch {
            $errors[$plugin] = $_.Exception.Message
            if ($OnProgress) { & $OnProgress ("{0}: failed ({1})" -f $plugin, $_.Exception.Message) }
        }
    }
    return [pscustomobject]@{ Results = $results; Errors = $errors; JitProcesses = @($s.JitProcesses) }
}

function Get-IRRowValue {
    param($Row, [string[]]$Names)
    foreach ($n in $Names) {
        $p = $Row.PSObject.Properties[$n]
        if ($p -and $null -ne $p.Value -and [string]$p.Value -ne 'N/A') { return $p.Value }
    }
    return $null
}

function Get-IRMemoryDetections {
    <# Turns Volatility results into findings. Requires IR.Detections.ps1 (New-IRFinding). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][pscustomobject]$Analysis, [Parameter(Mandatory)][string]$HostName)

    $findings = New-Object System.Collections.Generic.List[object]
    $r = $Analysis.Results
    $has = { param($name) $r.Contains($name) -and $null -ne $r[$name] }

    # 1. Processes found by pool scanning but missing from the kernel's process list
    #    (unlinked from the list to hide them: direct kernel object manipulation).
    if ((& $has 'windows.pslist') -and (& $has 'windows.psscan')) {
        $listed = @{}
        foreach ($p in $r['windows.pslist']) { $listed[[string](Get-IRRowValue $p 'PID')] = $true }
        foreach ($p in $r['windows.psscan']) {
            $procId = [string](Get-IRRowValue $p 'PID')
            if (-not $procId -or $listed.ContainsKey($procId)) { continue }
            if (Get-IRRowValue $p 'ExitTime') { continue }   # exited process still in memory: normal
            $name = Get-IRRowValue $p 'ImageFileName'
            $findings.Add((New-IRFinding -HostName $HostName -Category 'Memory' `
                -Title "Hidden process: $name (PID $procId)" -Severity 'High' `
                -TechniqueId 'T1014' -TechniqueName 'Rootkit' -Tactic 'Defense Evasion' `
                -Description "Process $name (PID $procId) exists in memory but is missing from the kernel's active process list, so Task Manager and security tools can't see it. This is a classic rootkit technique." `
                -Evidence @{ PID = $procId; Name = $name; PPID = (Get-IRRowValue $p 'PPID'); CreateTime = (Get-IRRowValue $p 'CreateTime'); Offset = (Get-IRRowValue $p @('Offset(V)', 'Offset(P)', 'Offset')) } `
                -Recommendation 'Isolate the host. Keep the memory image (DeepScan.KeepMemoryImage) and dump the process with Volatility for analysis before reimaging.'))
        }
    }

    # 2. Kernel modules found by scanning but missing from the loaded-module list
    if ((& $has 'windows.modules') -and (& $has 'windows.modscan')) {
        $loaded = @{}
        foreach ($m in $r['windows.modules']) { $loaded[([string](Get-IRRowValue $m 'Name')).ToLowerInvariant()] = $true }
        $seen = @{}
        foreach ($m in $r['windows.modscan']) {
            $name = [string](Get-IRRowValue $m 'Name')
            $key = $name.ToLowerInvariant()
            if (-not $name -or $loaded.ContainsKey($key) -or $seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            $findings.Add((New-IRFinding -HostName $HostName -Category 'Memory' `
                -Title "Kernel module not in the loaded list: $name" -Severity 'Medium' `
                -TechniqueId 'T1014' -TechniqueName 'Rootkit' -Tactic 'Defense Evasion' `
                -Description "Driver $name was found by scanning kernel memory but isn't in the list of loaded modules. Rootkits unlink themselves this way; a driver that was recently unloaded can leave the same trace." `
                -Evidence @{ Name = $name; Path = (Get-IRRowValue $m 'Path'); Base = (Get-IRRowValue $m 'Base'); Size = (Get-IRRowValue $m 'Size') } `
                -Recommendation 'Check whether the driver was unloaded recently (driver updates, uninstalls). If not, treat it as a hidden driver and analyze the memory image.'))
        }
    }

    # 3. System call table entries that point outside the kernel
    if (& $has 'windows.ssdt') {
        $kernelModules = '^(ntoskrnl|ntkrnlmp|ntkrnlpa|ntkrpamp|win32k|win32kbase|win32kfull)(\.(exe|sys))?$'
        foreach ($e in $r['windows.ssdt']) {
            $module = [string](Get-IRRowValue $e 'Module')
            if ($module -match $kernelModules) { continue }
            $findings.Add((New-IRFinding -HostName $HostName -Category 'Memory' `
                -Title "System call hooked: $(Get-IRRowValue $e 'Symbol') -> $module" -Severity 'Critical' `
                -TechniqueId 'T1014' -TechniqueName 'Rootkit' -Tactic 'Defense Evasion' `
                -Description "System service table entry $(Get-IRRowValue $e 'Index') points into $module instead of the Windows kernel. Modern Windows protects this table, so a hook means kernel compromise." `
                -Evidence @{ Index = (Get-IRRowValue $e 'Index'); Address = (Get-IRRowValue $e 'Address'); Module = $module; Symbol = (Get-IRRowValue $e 'Symbol') } `
                -Recommendation 'Treat the host as compromised: isolate it, preserve the memory image, and reimage after evidence collection.'))
        }
    }

    # 4. Kernel callbacks pointing to memory that belongs to no driver
    if (& $has 'windows.callbacks') {
        foreach ($c in $r['windows.callbacks']) {
            $module = [string](Get-IRRowValue $c 'Module')
            if ($module -and $module -ne 'UNKNOWN') { continue }
            $type = Get-IRRowValue $c 'Type'
            $findings.Add((New-IRFinding -HostName $HostName -Category 'Memory' `
                -Title "Kernel callback in unbacked memory ($type)" -Severity 'High' `
                -TechniqueId 'T1014' -TechniqueName 'Rootkit' -Tactic 'Defense Evasion' `
                -Description "A $type kernel callback at $(Get-IRRowValue $c 'Callback') runs code that doesn't belong to any loaded driver, which is typical of rootkits that load themselves manually." `
                -Evidence @{ Type = $type; Callback = (Get-IRRowValue $c 'Callback'); Detail = (Get-IRRowValue $c 'Detail') } `
                -Recommendation 'Isolate the host and analyze the memory image around the callback address.'))
        }
    }

    # 5. Injected code: executable private memory, one finding per process
    if (& $has 'windows.malfind') {
        $jit = @($Analysis.JitProcesses | ForEach-Object { ([string]$_).ToLowerInvariant() })
        foreach ($g in ($r['windows.malfind'] | Group-Object { [string](Get-IRRowValue $_ 'PID') })) {
            $first = $g.Group[0]
            $name = [string](Get-IRRowValue $first 'Process')
            $peRegions = @($g.Group | Where-Object {
                ([string](Get-IRRowValue $_ 'Hexdump')) -match '^\s*4d 5a' -or ([string](Get-IRRowValue $_ 'Notes')) -match 'MZ'
            })
            $isJit = $jit -contains $name.ToLowerInvariant()
            if ($isJit -and $peRegions.Count -eq 0) { continue }

            $severity = if ($peRegions.Count -gt 0) { 'High' } else { 'Medium' }
            $what = if ($peRegions.Count -gt 0) { "$($peRegions.Count) region(s) holding a full program image (MZ header)" } else { "$($g.Count) executable private region(s)" }
            $findings.Add((New-IRFinding -HostName $HostName -Category 'Memory' `
                -Title "Possible code injection in $name (PID $($g.Name))" -Severity $severity `
                -TechniqueId 'T1055' -TechniqueName 'Process Injection' -Tactic 'Defense Evasion' `
                -Description "$name has $what that aren't backed by a file on disk. Malware injects code this way to hide inside a legitimate process; some software that generates code at runtime does the same." `
                -Evidence @{ PID = $g.Name; Process = $name; Regions = $g.Count; PeRegions = $peRegions.Count; Protection = (Get-IRRowValue $first 'Protection'); Start = (Get-IRRowValue $first @('Start VPN', 'Start')) } `
                -Recommendation 'Dump the regions with Volatility (windows.malfind --dump) and scan them with antivirus or YARA. Confirm whether this process is expected to generate code.'))
        }
    }

    return $findings
}
