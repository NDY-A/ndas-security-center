param(
    [Parameter(Mandatory = $true)][string]$JobDir,
    [switch]$Light
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$agentVersion = 'ndas-vm-agent-1'

$jobJson = Join-Path $JobDir 'job.json'
$reportPath = Join-Path $JobDir 'report.json'
$logPath = Join-Path $JobDir 'agent.log'

$script:errors = New-Object System.Collections.Generic.List[string]
$script:events = New-Object System.Collections.Generic.List[object]
$script:seenPids = New-Object 'System.Collections.Generic.HashSet[int]'
$script:sampleTree = New-Object 'System.Collections.Generic.HashSet[int]'
$script:sampleExitAt = $null
$script:startedAt = Get-Date
$global:ndasWatchQueue = New-Object 'System.Collections.Concurrent.ConcurrentQueue[string]'
$global:ndasProcQueue = New-Object 'System.Collections.Concurrent.ConcurrentQueue[object]'

$canScreenshot = $false
try {
    Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
    Add-Type -AssemblyName System.Drawing -ErrorAction Stop
    $canScreenshot = $true
} catch {
}

$inputReady = $false
try {
    Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class NdasInput {
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint dx, uint dy, uint data, UIntPtr extra);
    [DllImport("user32.dll")] public static extern void keybd_event(byte vk, byte scan, uint flags, UIntPtr extra);
    [DllImport("user32.dll")] public static extern int GetSystemMetrics(int index);
}
"@ -ErrorAction Stop | Out-Null
    $inputReady = $true
} catch {
}

function Invoke-HumanInput {
    if (-not $inputReady) {
        return
    }
    try {
        $width = [NdasInput]::GetSystemMetrics(0)
        $height = [NdasInput]::GetSystemMetrics(1)
        if ($width -le 0 -or $height -le 0) {
            return
        }
        $x = Get-Random -Minimum 40 -Maximum ([Math]::Max(41, $width - 40))
        $y = Get-Random -Minimum 40 -Maximum ([Math]::Max(41, $height - 40))
        for ($step = 1; $step -le 6; $step++) {
            [NdasInput]::SetCursorPos([int]($x * $step / 6), [int]($y * $step / 6)) | Out-Null
            Start-Sleep -Milliseconds 25
        }
        $dice = Get-Random -Minimum 0 -Maximum 100
        if ($dice -lt 30) {
            [NdasInput]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
            [NdasInput]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
        } elseif ($dice -lt 60) {
            [NdasInput]::keybd_event(0x0D, 0, 0, [UIntPtr]::Zero)
            Start-Sleep -Milliseconds 40
            [NdasInput]::keybd_event(0x0D, 0, 2, [UIntPtr]::Zero)
        }
    } catch {
    }
}

function Save-Screenshot([string]$path) {
    if (-not $canScreenshot) {
        return
    }
    try {
        $bounds = [System.Windows.Forms.SystemInformation]::VirtualScreen
        $bitmap = New-Object System.Drawing.Bitmap $bounds.Width, $bounds.Height
        $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
        $graphics.CopyFromScreen($bounds.Left, $bounds.Top, 0, 0, $bitmap.Size)
        $bitmap.Save($path, [System.Drawing.Imaging.ImageFormat]::Png)
        $graphics.Dispose()
        $bitmap.Dispose()
        Write-Log ('screenshot: ' + $path)
    } catch {
        Add-AgentError ('screenshot failed: ' + $_.Exception.Message)
    }
}

function Write-Log([string]$message) {
    try {
        Add-Content -LiteralPath $logPath -ErrorAction SilentlyContinue `
            -Value ((Get-Date -Format 'HH:mm:ss.fff') + ' ' + $message)
    } catch {
    }
}

function Add-AgentError([string]$message) {
    $script:errors.Add($message) | Out-Null
    Write-Log ('ERR ' + $message)
}

function Add-Event([hashtable]$data) {
    if ($script:events.Count -lt 20000) {
        $script:events.Add([pscustomobject]$data) | Out-Null
    }
}

function Get-RunKeySnapshot {
    $result = @{}
    $roots = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    foreach ($root in $roots) {
        try {
            $item = Get-ItemProperty -LiteralPath $root -ErrorAction Stop
            foreach ($property in $item.PSObject.Properties) {
                if ($property.Name -notmatch '^PS') {
                    $result[($root + '|' + $property.Name)] = [string]$property.Value
                }
            }
        } catch {
        }
    }
    $result
}

function Get-ServiceSnapshot {
    $result = @{}
    try {
        Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | ForEach-Object {
            $result[$_.Name] = [string]$_.PathName
        }
    } catch {
    }
    $result
}

function Get-TaskSnapshot {
    $result = @{}
    try {
        Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object {
            $result[($_.TaskPath + $_.TaskName)] = [string]$_.State
        }
    } catch {
    }
    $result
}

function Get-DefenderSnapshot {
    $result = @{}
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths',
        'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions',
        'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes'
    )
    foreach ($key in $keys) {
        try {
            $item = Get-ItemProperty -LiteralPath $key -ErrorAction Stop
            foreach ($property in $item.PSObject.Properties) {
                if ($property.Name -notmatch '^PS') {
                    $result[($key + '|' + $property.Name)] = [string]$property.Value
                }
            }
        } catch {
        }
    }
    $result
}

if ($Light) {
    # Host-side smoke testing only: a minimal hotspot set so the agent does not
    # crawl a developer machine's AppData/ProgramData under WMI noise.
    $hotspotRoots = @(
        $env:PUBLIC,
        $env:TEMP,
        'C:\Windows\Temp',
        'C:\Windows\System32\Tasks',
        "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
        'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup'
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
} else {
    $hotspotRoots = @(
        $env:PUBLIC,
        $env:TEMP,
        'C:\Windows\Temp',
        'C:\Users',
        'C:\ProgramData',
        'C:\Windows\System32\Tasks',
        'C:\Windows\System32\CodeIntegrity',
        'C:\Windows\System32\drivers',
        $env:ProgramFiles,
        ${env:ProgramFiles(x86)},
        "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
        'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup'
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
}

function Get-FileIndex([string]$root) {
    $result = @{}
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $depth = -1
    if ($root -like '*ProgramData*' -or $root -like '*Program Files*') {
        $depth = 2
    }
    try {
        if ($depth -ge 0) {
            $items = Get-ChildItem -LiteralPath $root -File -Recurse -Depth $depth -Force -ErrorAction SilentlyContinue
        } else {
            $items = Get-ChildItem -LiteralPath $root -File -Recurse -Force -ErrorAction SilentlyContinue
        }
        foreach ($item in $items) {
            if ($result.Count -ge 60000 -or $watch.Elapsed.TotalSeconds -ge 45) {
                break
            }
            $result[$item.FullName] = ([string]$item.Length) + '|' + ([string]$item.LastWriteTimeUtc.Ticks)
        }
    } catch {
    }
    $result
}

function Drain-ProcessEvents {
    $item = $null
    while ($global:ndasProcQueue.TryDequeue([ref]$item)) {
        $procId = [int]$item.pid
        if ($script:seenPids.Contains($procId)) {
            continue
        }
        $script:seenPids.Add($procId) | Out-Null
        if ($item.name -and $item.name -ieq 'WmiPrvSE.exe') {
            continue
        }

        $info = $null
        try {
            $info = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $procId) -ErrorAction SilentlyContinue
        } catch {
        }

        Add-Event @{
            kind = 'process_create'
            pid = $procId
            ppid = [int]$item.ppid
            process = $item.name
            path = $(if ($info) { [string]$info.ExecutablePath } else { $null })
            command_line = $(if ($info) { [string]$info.CommandLine } else { $null })
        }

        if (-not $script:sampleTree.Contains($procId) -and $script:sampleTree.Contains([int]$item.ppid)) {
            $script:sampleTree.Add($procId) | Out-Null
        }
    }
}

$watchers = New-Object System.Collections.Generic.List[object]
$subscriptions = New-Object System.Collections.Generic.List[string]
foreach ($root in $hotspotRoots) {
    try {
        $watcher = New-Object System.IO.FileSystemWatcher $root
        $watcher.IncludeSubdirectories = $true
        $watcher.InternalBufferSize = 65536
        foreach ($eventName in @('Created', 'Changed', 'Renamed')) {
            $identifier = 'ndas_vm_' + $eventName + '_' + [guid]::NewGuid().ToString('N')
            Register-ObjectEvent -InputObject $watcher -EventName $eventName -SourceIdentifier $identifier -Action {
                try {
                    $global:ndasWatchQueue.Enqueue($Event.SourceEventArgs.FullPath)
                } catch {
                }
            } | Out-Null
            $subscriptions.Add($identifier) | Out-Null
        }
        $watcher.EnableRaisingEvents = $true
        $watchers.Add($watcher) | Out-Null
    } catch {
        Add-AgentError ('watcher failed for ' + $root + ': ' + $_.Exception.Message)
    }
}

# ETW-backed process start events catch short-lived children that a polling
# sweep would miss (schtasks / cmd / conhost chains).
try {
    Register-CimIndicationEvent -Query 'SELECT * FROM Win32_ProcessStartTrace' `
        -SourceIdentifier 'ndas_procstart' -Action {
            try {
                $traceEvent = $Event.SourceEventArgs.NewEvent
                $global:ndasProcQueue.Enqueue([pscustomobject]@{
                    pid = [int]$traceEvent.ProcessID
                    ppid = [int]$traceEvent.ParentProcessID
                    name = [string]$traceEvent.ProcessName
                })
            } catch {
            }
        } -ErrorAction Stop | Out-Null
} catch {
    Add-AgentError ('process trace subscription failed: ' + $_.Exception.Message)
}

try {
    $job = $null
    if (Test-Path -LiteralPath $jobJson) {
        try {
            $job = Get-Content -LiteralPath $jobJson -Raw -ErrorAction Stop | ConvertFrom-Json
        } catch {
            Add-AgentError ('job.json parse failed: ' + $_.Exception.Message)
        }
    }

    $sampleName = 'sample.exe'
    if ($job -and $job.sample) {
        $sampleName = [System.IO.Path]::GetFileName([string]$job.sample)
    }
    if ([string]::IsNullOrWhiteSpace($sampleName)) {
        $sampleName = 'sample.exe'
    }

    $runSeconds = 120
    if ($job -and $job.runSeconds) {
        $runSeconds = [int]$job.runSeconds
    }
    $minimumRun = if ($Light) { 20 } else { 30 }
    $runSeconds = [Math]::Min([Math]::Max($runSeconds, $minimumRun), 300)

    # Read-only environment fingerprint for the report (helps compare VM runs
    # with external sandboxes).
    $environmentInfo = [ordered]@{}
    if (-not $Light) {
        try {
            $osInfo = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
            $environmentInfo.os = [string]$osInfo.Caption
            $environmentInfo.build = [string]$osInfo.BuildNumber
        } catch {
        }
        try {
            $environmentInfo.enable_lua = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -ErrorAction SilentlyContinue).EnableLUA
            $environmentInfo.defender_realtime = -not [bool](Get-MpPreference -ErrorAction SilentlyContinue).DisableRealtimeMonitoring
        } catch {
        }
    }

    $stage = 'C:\ndas_run'
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    $sourceSample = Join-Path $JobDir 'sample.bin'
    $localSample = Join-Path $stage $sampleName

    # Real-machine persona (VM mode only): detonate as a normal administrator
    # account instead of WDAGUtilityAccount. SilverFox-class samples check the
    # sandbox account name and its C:\Users\WDAGUtilityAccount profile path and
    # silently exit when they see them.
    $runCredential = $null
    $runViaTask = $false
    $taskName = $null
    if (-not $Light) {
        try {
            $adminUser = Get-LocalUser -Name 'Administrator' -ErrorAction SilentlyContinue
            if (-not $adminUser) {
                New-LocalUser -Name 'Administrator' `
                    -Password (ConvertTo-SecureString 'Ndas#2026!vm' -AsPlainText -Force) `
                    -AccountNeverExpires -PasswordNeverExpires -ErrorAction Stop | Out-Null
                $adminUser = Get-LocalUser -Name 'Administrator' -ErrorAction Stop
            }
            if (-not $adminUser.Enabled) {
                Enable-LocalUser -Name 'Administrator' -ErrorAction SilentlyContinue
            }
            $plain = 'Ndas#' + (Get-Random -Minimum 100000 -Maximum 999999) + '!vm'
            & net.exe user Administrator $plain 2>$null | Out-Null
            Add-LocalGroupMember -Group 'Administrators' -Member 'Administrator' -ErrorAction SilentlyContinue
            $secure = ConvertTo-SecureString $plain -AsPlainText -Force
            $runCredential = New-Object System.Management.Automation.PSCredential('Administrator', $secure)

            # Force the Administrator profile to exist so the sample lives in a
            # realistic C:\Users\Administrator\Desktop path from the start.
            $adminDesktop = 'C:\Users\Administrator\Desktop'
            if (-not (Test-Path -LiteralPath $adminDesktop)) {
                Start-Process -FilePath 'C:\Windows\System32\cmd.exe' `
                    -ArgumentList ('/c mkdir "' + $adminDesktop + '"') `
                    -Credential $runCredential -WindowStyle Hidden -Wait -ErrorAction Stop | Out-Null
            }
            $localSample = Join-Path $adminDesktop $sampleName
            Copy-Item -LiteralPath $sourceSample -Destination $localSample -Force

            # Launch through Task Scheduler with RunLevel Highest: this grants
            # the sample a full-elevated administrator token without touching
            # UAC policy (scheduled tasks bypass the consent prompt by design).
            $taskName = 'NDASDetonation'
            $action = New-ScheduledTaskAction -Execute $localSample -WorkingDirectory (Split-Path -LiteralPath $localSample)
            $principal = New-ScheduledTaskPrincipal -UserId ($env:COMPUTERNAME + '\Administrator') `
                -LogonType Password -RunLevel Highest
            $task = New-ScheduledTask -Action $action -Principal $principal
            Register-ScheduledTask -TaskName $taskName -InputObject $task `
                -User ($env:COMPUTERNAME + '\Administrator') -Password $plain -Force `
                -ErrorAction Stop | Out-Null
            $runViaTask = $true
            Write-Log ('persona: Administrator (elevated via scheduled task); sample at ' + $localSample)
        } catch {
            Add-AgentError ('persona setup failed, falling back to sandbox user: ' + $_.Exception.Message)
            $runCredential = $null
            Copy-Item -LiteralPath $sourceSample -Destination $localSample -Force
        }
    } else {
        Copy-Item -LiteralPath $sourceSample -Destination $localSample -Force
    }
    Write-Log ('sample copied: ' + $localSample + ' runSeconds=' + $runSeconds)

    $runKeysBaseline = Get-RunKeySnapshot
    $servicesBaseline = Get-ServiceSnapshot
    $tasksBaseline = Get-TaskSnapshot
    $defenderBaseline = Get-DefenderSnapshot
    $fileBaseline = @{}
    $baselineBudget = [System.Diagnostics.Stopwatch]::StartNew()
    foreach ($root in $hotspotRoots) {
        if ($baselineBudget.Elapsed.TotalSeconds -ge 90) {
            Write-Log ('baseline budget exceeded before ' + $root)
            break
        }
        $rootIndex = Get-FileIndex $root
        foreach ($entry in $rootIndex.GetEnumerator()) {
            $fileBaseline[$entry.Key] = $entry.Value
        }
        Write-Log ('baseline root ' + $root + ' items=' + $rootIndex.Count)
    }
    Write-Log ('baseline files: ' + $fileBaseline.Count)

    # Pre-existing processes/connections/DNS entries are baseline noise, not
    # behavior. Baseline them so only post-launch activity is reported.
    try {
        Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object {
            $script:seenPids.Add([int]$_.ProcessId) | Out-Null
        }
    } catch {
    }

    $seenConnections = @{}
    try {
        Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $_.RemoteAddress } | ForEach-Object {
            $seenConnections[([string]$_.RemoteAddress + '|' + [string]$_.RemotePort + '|' + [string]$_.OwningProcess)] = $true
        }
    } catch {
    }

    $seenDns = @{}
    try {
        Get-DnsClientCache -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.Entry) {
                $seenDns[[string]$_.Entry] = $true
            }
        }
    } catch {
    }

    if (-not $Light) {
        # A never-touched desktop is itself a sandbox tell: keep human input
        # flowing right up to launch so GetLastInputInfo looks recent.
        for ($warm = 0; $warm -lt 20; $warm++) {
            Invoke-HumanInput
            Start-Sleep -Milliseconds 250
        }
    }

    $sampleProcess = $null
    try {
        if ($runCredential) {
            # Interactive same-session launch (CreateProcessWithLogonW): the
            # sample shares the agent's desktop so simulated input reaches it,
            # and with UAC filtering off the token is fully elevated.
            $sampleProcess = Start-Process -FilePath $localSample -WorkingDirectory (Split-Path -LiteralPath $localSample) `
                -PassThru -Credential $runCredential -ErrorAction Stop
        } elseif ($runViaTask -and $taskName) {
            Start-ScheduledTask -TaskName $taskName -ErrorAction Stop
            $waitUntil = (Get-Date).AddSeconds(15)
            while ((Get-Date) -lt $waitUntil -and -not $sampleProcess) {
                Start-Sleep -Milliseconds 500
                foreach ($candidate in (Get-Process -ErrorAction SilentlyContinue)) {
                    try {
                        if ($candidate.Path -eq $localSample) {
                            $sampleProcess = $candidate
                            break
                        }
                    } catch {
                    } finally {
                        if ($sampleProcess -ne $candidate) {
                            $candidate.Dispose()
                        }
                    }
                }
            }
            if (-not $sampleProcess) {
                throw 'sample did not start via scheduled task'
            }
        } else {
            $sampleProcess = Start-Process -FilePath $localSample -WorkingDirectory $stage -PassThru -ErrorAction Stop
        }
        $script:seenPids.Add([int]$sampleProcess.Id) | Out-Null
        $script:sampleTree.Add([int]$sampleProcess.Id) | Out-Null
        Add-Event @{
            kind = 'process_create'
            pid = [int]$sampleProcess.Id
            ppid = $PID
            process = $sampleName
            path = $localSample
            command_line = $localSample
        }
        Write-Log ('launched pid=' + $sampleProcess.Id)
    } catch {
        Add-AgentError ('failed to launch sample: ' + $_.Exception.Message)
    }

    $processCache = @{}
    $loopStart = Get-Date
    $lastAlive = Get-Date
    $screenshotTaken = $false

    while (((Get-Date) - $loopStart).TotalSeconds -lt $runSeconds) {
        Start-Sleep -Milliseconds 1000

        if ($sampleProcess -and -not $script:sampleExitAt) {
            try {
                if ($sampleProcess.HasExited) {
                    $script:sampleExitAt = ((Get-Date) - $loopStart).TotalSeconds
                    Write-Log ('sample exited after ' + [Math]::Round($script:sampleExitAt, 1) + 's')
                }
            } catch {
            }
        }

        if (-not $Light) {
            Invoke-HumanInput
            if ($sampleProcess) {
                try {
                    $wshell = New-Object -ComObject WScript.Shell
                    $wshell.AppActivate($sampleProcess.Id) | Out-Null
                    [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($wshell)
                } catch {
                }
            }
        }

        if (-not $screenshotTaken -and ((Get-Date) - $loopStart).TotalSeconds -ge 30) {
            Save-Screenshot (Join-Path $JobDir 'screenshot-30s.png')
            $screenshotTaken = $true
        }

        try {
            $processes = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
                Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine
            foreach ($process in $processes) {
                $processId = [int]$process.ProcessId
                $processCache[$processId] = $process
                if (-not $script:seenPids.Contains($processId)) {
                    $script:seenPids.Add($processId) | Out-Null

                    # Querying WMI starts its own provider host; that is agent
                    # noise, not sample behavior.
                    if ($process.Name -and $process.Name -ieq 'WmiPrvSE.exe') {
                        continue
                    }

                    Add-Event @{
                        kind = 'process_create'
                        pid = $processId
                        ppid = [int]$process.ParentProcessId
                        process = $process.Name
                        path = $process.ExecutablePath
                        command_line = $process.CommandLine
                    }
                }
            }

            # Close the sample-tree set (children may be enumerated before parents).
            $grew = $true
            $guard = 0
            while ($grew -and $guard -lt 5) {
                $grew = $false
                $guard++
                foreach ($process in $processes) {
                    $childId = [int]$process.ProcessId
                    $parentId = [int]$process.ParentProcessId
                    if ($parentId -gt 0 -and -not $script:sampleTree.Contains($childId) -and
                        $script:sampleTree.Contains($parentId)) {
                        $script:sampleTree.Add($childId) | Out-Null
                        $grew = $true
                    }
                }
            }
        } catch {
        }

        Drain-ProcessEvents

        try {
            Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object {
                $_.RemoteAddress -and $_.RemoteAddress -notmatch '^(127\.|0\.0\.0\.0|::1|::$|169\.254\.)'
            } | ForEach-Object {
                $key = [string]$_.RemoteAddress + '|' + [string]$_.RemotePort + '|' + [string]$_.OwningProcess
                if (-not $seenConnections.ContainsKey($key)) {
                    $seenConnections[$key] = $true
                    $ownerId = [int]$_.OwningProcess
                    $owner = $processCache[$ownerId]
                    $ownerName = $null
                    $ownerPath = $null
                    if ($ownerId -eq 0) {
                        $ownerName = 'System'
                    } elseif ($owner) {
                        $ownerName = [string]$owner.Name
                        $ownerPath = [string]$owner.ExecutablePath
                    }
                    Add-Event @{
                        kind = 'network_connect'
                        protocol = 'tcp'
                        dst = [string]$_.RemoteAddress
                        dport = [int]$_.RemotePort
                        pid = [int]$_.OwningProcess
                        process = $ownerName
                        path = $ownerPath
                    }
                }
            }
        } catch {
        }

        try {
            Get-DnsClientCache -ErrorAction SilentlyContinue | ForEach-Object {
                $entry = [string]$_.Entry
                if ($entry -and -not $seenDns.ContainsKey($entry)) {
                    $seenDns[$entry] = $true
                    Add-Event @{
                        kind = 'dns_query'
                        host = $entry
                        data = [string]$_.Data
                    }
                }
            }
        } catch {
        }

        $anyAlive = $false
        if ($sampleProcess) {
            try {
                $anyAlive = -not $sampleProcess.HasExited
            } catch {
                $anyAlive = $false
            }
        }
        if (-not $anyAlive) {
            foreach ($treePid in $script:sampleTree) {
                if ($treePid -eq $PID) {
                    continue
                }
                if (Get-Process -Id $treePid -ErrorAction SilentlyContinue) {
                    $anyAlive = $true
                    break
                }
            }
        }
        if ($anyAlive) {
            $lastAlive = Get-Date
        } elseif (((Get-Date) - $lastAlive).TotalSeconds -gt 15 -and
                  ((Get-Date) - $loopStart).TotalSeconds -ge 60) {
            # Keep observing for at least a minute even after the launcher exits:
            # droppers routinely schedule delayed persistence/payload stages.
            Write-Log 'early exit: sample tree inactive'
            break
        }
    }

    Save-Screenshot (Join-Path $JobDir 'screenshot-end.png')

    $windowSnapshot = @()
    try {
        $windowSnapshot = Get-Process -ErrorAction SilentlyContinue |
            Where-Object { $_.MainWindowTitle } |
            Select-Object ProcessName, Id, MainWindowTitle
    } catch {
    }

    Drain-ProcessEvents
    Unregister-Event -SourceIdentifier 'ndas_procstart' -ErrorAction SilentlyContinue

    if ($taskName) {
        try {
            Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
        } catch {
        }
    }

    if ($sampleProcess) {
        try {
            & taskkill.exe /PID $sampleProcess.Id /T /F 2>$null | Out-Null
        } catch {
        }
    }
    foreach ($treePid in $script:sampleTree) {
        if ($treePid -eq $PID) {
            continue
        }
        try {
            Stop-Process -Id $treePid -Force -ErrorAction SilentlyContinue
        } catch {
        }
    }

    foreach ($subscription in $subscriptions) {
        Unregister-Event -SourceIdentifier $subscription -ErrorAction SilentlyContinue
    }
    foreach ($watcher in $watchers) {
        try {
            $watcher.EnableRaisingEvents = $false
            $watcher.Dispose()
        } catch {
        }
    }

    $afterServices = Get-ServiceSnapshot
    foreach ($key in $afterServices.Keys) {
        if (-not $servicesBaseline.ContainsKey($key)) {
            Add-Event @{ kind = 'service_created'; name = $key; path = $afterServices[$key] }
        }
    }

    $afterTasks = Get-TaskSnapshot
    foreach ($key in $afterTasks.Keys) {
        if (-not $tasksBaseline.ContainsKey($key)) {
            Add-Event @{ kind = 'task_created'; name = $key; path = $key }
        }
    }

    $afterRunKeys = Get-RunKeySnapshot
    foreach ($key in $afterRunKeys.Keys) {
        if (-not $runKeysBaseline.ContainsKey($key) -or $runKeysBaseline[$key] -ne $afterRunKeys[$key]) {
            $parts = $key -split '\|', 2
            Add-Event @{ kind = 'runkey_set'; name = $parts[1]; value = $afterRunKeys[$key]; path = $parts[0] }
        }
    }

    $afterDefender = Get-DefenderSnapshot
    foreach ($key in $afterDefender.Keys) {
        if (-not $defenderBaseline.ContainsKey($key)) {
            $parts = $key -split '\|', 2
            Add-Event @{ kind = 'defender_exclusion'; name = $parts[1]; value = $afterDefender[$key]; path = $parts[0] }
        }
    }

    $changed = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $afterFiles = @{}
    $afterBudget = [System.Diagnostics.Stopwatch]::StartNew()
    foreach ($root in $hotspotRoots) {
        if ($afterBudget.Elapsed.TotalSeconds -ge 90) {
            Write-Log ('after-scan budget exceeded before ' + $root)
            break
        }
        foreach ($entry in (Get-FileIndex $root).GetEnumerator()) {
            $afterFiles[$entry.Key] = $entry.Value
        }
    }
    foreach ($key in $afterFiles.Keys) {
        if (-not $fileBaseline.ContainsKey($key) -or $fileBaseline[$key] -ne $afterFiles[$key]) {
            $changed.Add($key) | Out-Null
        }
    }

    $watchPath = $null
    while ($global:ndasWatchQueue.TryDequeue([ref]$watchPath)) {
        if ($watchPath -and (Test-Path -LiteralPath $watchPath -PathType Leaf)) {
            $changed.Add($watchPath) | Out-Null
        }
    }

    $dropDir = Join-Path $JobDir 'dropped'
    New-Item -ItemType Directory -Force -Path $dropDir | Out-Null
    $dropped = New-Object System.Collections.Generic.List[object]
    $copied = 0
    $totalBytes = 0
    foreach ($filePath in $changed) {
        try {
            if (-not (Test-Path -LiteralPath $filePath -PathType Leaf)) {
                continue
            }
            if ($filePath -like ($stage + '*') -or $filePath -like (Join-Path $JobDir '*')) {
                continue
            }
            $info = Get-Item -LiteralPath $filePath -Force -ErrorAction Stop
            if ($info.Length -gt 268435456 -or $totalBytes -gt 419430400 -or $copied -ge 300) {
                Add-Event @{ kind = 'file_write'; path = $filePath }
                continue
            }
            $hash = (Get-FileHash -LiteralPath $filePath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
            $copied++
            $totalBytes += $info.Length
            $target = Join-Path $dropDir (('{0:D3}_' -f $copied) + [System.IO.Path]::GetFileName($filePath))
            Copy-Item -LiteralPath $filePath -Destination $target -Force -ErrorAction SilentlyContinue
            $dropped.Add([pscustomobject]@{ path = $filePath; sha256 = $hash; size = $info.Length }) | Out-Null
            Add-Event @{ kind = 'file_write'; path = $filePath; sha256 = $hash }
        } catch {
        }
    }
    Write-Log ('changed files: ' + $changed.Count + ' dropped captured: ' + $dropped.Count)

    $sampleExitCode = $null
    if ($sampleProcess) {
        try {
            if ($sampleProcess.HasExited) {
                $sampleExitCode = $sampleProcess.ExitCode
            }
        } catch {
        }
    }

    $report = [ordered]@{
        report_version = 'ndas-vm-1'
        agent_version = $agentVersion
        sha256 = $null
        sample = $sampleName
        runtime_seconds = [Math]::Round(((Get-Date) - $script:startedAt).TotalSeconds, 1)
        errors = $script:errors.ToArray()
        events = $script:events.ToArray()
        dropped = $dropped.ToArray()
        windows = $windowSnapshot
        environment = $environmentInfo
        sample_exit_seconds = $script:sampleExitAt
        sample_exit_code = $sampleExitCode
        truncated = ($script:events.Count -ge 20000)
        vm_stats = [ordered]@{
            network = $false
            process_count = $script:seenPids.Count
            run_seconds = $runSeconds
            exit = 'ok'
        }
    }
    if ($job -and $job.sha256) {
        $report.sha256 = [string]$job.sha256
    }
    if ($job -and $job.network) {
        $report.vm_stats.network = [bool]$job.network
    }

    $json = $report | ConvertTo-Json -Depth 8
    $temporary = $reportPath + '.tmp'
    [System.IO.File]::WriteAllText($temporary, $json, (New-Object System.Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $temporary -Destination $reportPath -Force
    Write-Log ('report written: events=' + $script:events.Count + ' dropped=' + $dropped.Count)
} catch {
    $message = $_.Exception.Message
    Add-AgentError ('agent failure: ' + $message)
    try {
        $report = [ordered]@{
            report_version = 'ndas-vm-1'
            agent_version = $agentVersion
            sha256 = $null
            sample = $null
            runtime_seconds = [Math]::Round(((Get-Date) - $script:startedAt).TotalSeconds, 1)
            errors = $script:errors.ToArray()
            events = @()
            dropped = @()
            truncated = $false
            vm_stats = [ordered]@{ network = $false; process_count = 0; run_seconds = 0; exit = 'agent_error' }
        }
        $json = $report | ConvertTo-Json -Depth 8
        $temporary = $reportPath + '.tmp'
        [System.IO.File]::WriteAllText($temporary, $json, (New-Object System.Text.UTF8Encoding($false)))
        Move-Item -LiteralPath $temporary -Destination $reportPath -Force
    } catch {
    }
}
