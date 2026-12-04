# Read-only checks for activation tampering, autostart binaries, scheduled tasks and traces of admin tools.
# These are indicators for a person to review, not verdicts.

function Get-WBIndicator {
    Get-Content (Join-Path $script:ModuleRoot 'data\indicators.json') -Raw -Encoding UTF8 | ConvertFrom-Json
}

# The program file from a service, task or Run command line. Returns nothing if it cannot be resolved.
function Resolve-WBExecutablePath {
    param([string]$CommandLine)
    if (-not $CommandLine) { return }
    $text = $CommandLine.Trim()
    # Under Administrator protection these variables would otherwise point into the elevated account's profile.
    if ($text -match '%(userprofile|appdata|localappdata)%') {
        $userProfile = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$(Get-WBUserSid)" -ErrorAction SilentlyContinue).ProfileImagePath
        if ($userProfile) {
            $text = $text -ireplace '%userprofile%', $userProfile -ireplace '%appdata%', "$userProfile\AppData\Roaming" -ireplace '%localappdata%', "$userProfile\AppData\Local"
        }
    }
    $text = [Environment]::ExpandEnvironmentVariables($text)
    $text = $text -replace '^\\\?\?\\', '' -replace '^\\SystemRoot\\', "$env:SystemRoot\" -replace '^System32\\', "$env:SystemRoot\System32\"
    if ($text.StartsWith('"')) { $candidate = $text.Substring(1).Split('"')[0] }
    elseif ($text -match '^(.+?\.(exe|dll|sys|com|bat|cmd|ps1|vbs|scr))(\s|,|$)') { $candidate = $Matches[1] }
    else { $candidate = $text.Split(' ')[0] }
    if (-not [IO.Path]::IsPathRooted($candidate)) {
        $found = Get-Command $candidate -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $found) { return }
        $candidate = $found.Source
    }
    if (Test-Path -LiteralPath $candidate -PathType Leaf) { $candidate }
}

function Test-WBUserWritablePath {
    param([string]$Path)
    $Path -match '^[A-Za-z]:\\(Users|ProgramData|Temp|Windows\\Temp)\\'
}

# A name has to start a word: "DataActivity" contains "aAct" but is not the AAct activator.
function Get-WBActivatorPattern {
    '(?<![A-Za-z])(' + (((Get-WBIndicator).activatorNames | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')'
}

function Test-WBKmsLocalHost {
    param([string]$Name)
    [bool]($Name -match '^(localhost|127\.|0\.0\.0\.0|::1)' -or ($env:COMPUTERNAME -and $Name -eq $env:COMPUTERNAME))
}

# Every program that starts by itself or is running now, with where it was found.
function Get-WBSignatureStatus {
    param([string]$Path)
    # Some system files refuse to be opened; one of them must not fail the whole check.
    try { "$((Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop).Status)" } catch { 'NotReadable' }
}

# Being in a user folder is common for legitimate updaters; it is alarming only without a valid signature.
function Get-WBTaskStatus {
    param([bool]$ThirdParty, [bool]$OddArguments, [bool]$Writable, [string]$Signature)
    if (($ThirdParty -and $OddArguments) -or ($Writable -and $Signature -notin 'Valid', 'NotReadable')) { 'Problem' }
    elseif ($ThirdParty -or $Writable) { 'Warning' }
    else { 'OK' }
}

function Get-WBStartupBinary {
    $items = @{}
    $missing = @{}
    $add = {
        param($source, $command)
        if (-not "$command".Trim('" ')) { return }
        $path = Resolve-WBExecutablePath $command
        if (-not $path) { $missing["$command"] = $source }
        elseif (-not $items.ContainsKey($path)) { $items[$path] = $source }
    }
    foreach ($s in Get-CimInstance Win32_Service) { & $add "service $($s.Name)" $s.PathName }
    foreach ($t in Get-ScheduledTask) {
        foreach ($action in $t.Actions) { if ($action.Execute) { & $add "task $($t.TaskPath)$($t.TaskName)" "`"$($action.Execute.Trim('"'))`"" } }
    }
    $user = "Registry::HKEY_USERS\$(Get-WBUserSid)"
    foreach ($key in "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "$user\Software\Microsoft\Windows\CurrentVersion\Run", "$user\Software\Microsoft\Windows\CurrentVersion\RunOnce") {
        $handle = Get-Item -LiteralPath $key -ErrorAction SilentlyContinue
        if ($handle) { foreach ($name in $handle.GetValueNames()) { & $add "autorun $name" ([string]$handle.GetValue($name)) } }
    }
    foreach ($p in Get-Process) { if ($p.Path) { & $add "process $($p.ProcessName)" "`"$($p.Path)`"" } }
    $items.GetEnumerator() | ForEach-Object { [pscustomobject]@{ Path = $_.Key; Source = $_.Value; Found = $true } }
    # What could not be found was not checked, and the report has to say so.
    $missing.GetEnumerator() | ForEach-Object { [pscustomobject]@{ Path = $_.Key; Source = $_.Value; Found = $false } }
}

function Get-WBTraceFinding {
    $indicator = Get-WBIndicator
    $admin = Test-WBAdmin

    Invoke-WBAuditCheck 'kms' {
        $notes = @()
        $status = 'OK'
        $key = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform'
        $hosts = @(Get-WBRegistryData $key 'KeyManagementServiceName')
        $products = @(Get-CimInstance SoftwareLicensingProduct -Filter 'PartialProductKey IS NOT NULL')
        foreach ($p in $products) {
            $notes += "$($p.Name): $($p.Description -replace '^.*,\s*', ''), license status $($p.LicenseStatus)"
            $hosts += $p.KeyManagementServiceMachine, $p.DiscoveredKeyManagementServiceMachineName
        }
        $hosts = @($hosts | Where-Object { $_ } | Sort-Object -Unique)
        foreach ($name in $hosts) { $notes += "KMS server: $name" }
        if ($hosts.Count -and -not (Get-CimInstance Win32_ComputerSystem).PartOfDomain) { $status = 'Warning' }
        if (@($hosts | Where-Object { Test-WBKmsLocalHost $_ }).Count) { $status = 'Problem' }

        $pattern = Get-WBActivatorPattern
        $traces = @(
            Get-CimInstance Win32_Service | Where-Object { "$($_.Name) $($_.PathName)" -match $pattern } | ForEach-Object { "service $($_.Name)" }
            Get-ScheduledTask | Where-Object { "$($_.TaskName) $($_.Actions.Execute)" -match $pattern } | ForEach-Object { "task $($_.TaskPath)$($_.TaskName)" }
            Get-ChildItem $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, $env:SystemRoot -ErrorAction SilentlyContinue |
                Where-Object Name -match $pattern | ForEach-Object FullName
            foreach ($target in $indicator.activatorHooks) {
                $hook = "SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$target"
                foreach ($value in 'Debugger', 'VerifierDlls') { if (Get-WBRegistryData $hook $value) { "$target is redirected ($value)" } }
            }
        )
        if ($traces.Count) { $status = 'Problem'; $notes += $traces }
        New-WBFinding 'kms' $status $notes
    }

    Invoke-WBAuditCheck 'tasks' {
        $status = 'OK'
        $notes = foreach ($t in Get-ScheduledTask | Where-Object { "$($_.State)" -ne 'Disabled' }) {
            foreach ($action in $t.Actions | Where-Object Execute) {
                $line = "$($action.Execute) $($action.Arguments)".Trim()
                $path = Resolve-WBExecutablePath "`"$($action.Execute.Trim('"'))`""
                $odd = @($indicator.taskArguments | Where-Object { "$($action.Arguments) " -match $_ }).Count -gt 0
                $writable = [bool]($path -and (Test-WBUserWritablePath $path) -and $path -notmatch '\\Microsoft\\Windows Defender\\')
                $thirdParty = $t.TaskPath -notlike '\Microsoft\*'
                $result = Get-WBTaskStatus -ThirdParty $thirdParty -OddArguments $odd -Writable $writable -Signature $(if ($writable) { Get-WBSignatureStatus $path })
                if ($result -eq 'OK') { continue }
                if ($result -eq 'Problem' -or $status -eq 'OK') { $status = $result }
                "[$result] $($t.TaskPath)$($t.TaskName) [$($t.Principal.UserId)$($t.Principal.GroupId)]: $line"
            }
        }
        New-WBFinding 'tasks' $status $notes
    }

    Invoke-WBAuditCheck 'unsigned' {
        $status = 'OK'
        $binaries = @(Get-WBStartupBinary)
        $notes = foreach ($b in $binaries) {
            if (-not $b.Found) {
                # Windows itself ships tasks pointing at files that are not there; they are listed without raising the status.
                if ($status -eq 'OK' -and $b.Source -notlike 'task \Microsoft\*') { $status = 'Warning' }
                "File not found, not checked: $($b.Path) [$($b.Source)]"
                continue
            }
            $signature = Get-WBSignatureStatus $b.Path
            if ($signature -eq 'Valid') { continue }
            # Store apps are signed as a package, not file by file; only the system can write to this folder.
            if ($signature -eq 'NotSigned' -and $b.Path.StartsWith("$env:ProgramFiles\WindowsApps\", [StringComparison]::OrdinalIgnoreCase)) { continue }
            if ($signature -eq 'HashMismatch' -or ($signature -ne 'NotReadable' -and (Test-WBUserWritablePath $b.Path))) { $status = 'Problem' }
            elseif ($status -eq 'OK') { $status = 'Warning' }
            "$($b.Path) [$signature; $($b.Source)]"
        }
        New-WBFinding 'unsigned' $status (@("Files checked: $(@($binaries | Where-Object Found).Count)") + @($notes | Sort-Object))
    }

    Invoke-WBAuditCheck 'sysinternals' {
        $skipped = 0
        $found = @(
            # Accepting the licence leaves a key in the profile of whoever ran the tool.
            # The .NET API lists all profiles even when some of them cannot be opened.
            foreach ($sid in [Microsoft.Win32.Registry]::Users.GetSubKeyNames() | Where-Object { $_ -match '^S-1-5-21-[\d-]+$' }) {
                # Without elevation other users' profiles refuse access.
                try {
                    $key = [Microsoft.Win32.Registry]::Users.OpenSubKey("$sid\Software\Sysinternals")
                    if (-not $key) { continue }
                    try { foreach ($tool in $key.GetSubKeyNames()) { [pscustomobject]@{ Tool = $tool; Text = "${tool}: licence key, user $sid" } } }
                    finally { $key.Close() }
                } catch { $skipped++ }
            }
            if ($admin) {
                $pattern = '^(' + (($indicator.sysinternalsTools) -join '|') + ')(64a?)?\.EXE-'
                foreach ($file in Get-ChildItem "$env:SystemRoot\Prefetch" -Filter *.pf -ErrorAction Stop | Where-Object Name -match $pattern) {
                    $tool = [regex]::Match($file.Name, $pattern, 'IgnoreCase').Groups[1].Value
                    [pscustomobject]@{ Tool = $tool; Text = "${tool}: Prefetch, last run $($file.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))" }
                }
            }
            if (Get-Service PSEXESVC -ErrorAction SilentlyContinue) { [pscustomobject]@{ Tool = 'PsExesvc'; Text = 'PsExec service is installed' } }
        )
        if (-not $found.Count -and -not $admin) { throw "No traces in readable profiles ($skipped not readable); Prefetch needs administrator rights." }
        $status = 'OK'
        if ($found.Count) { $status = 'Info' }
        if (@($found | Where-Object { $indicator.sysinternalsSensitive -contains $_.Tool }).Count) { $status = 'Warning' }
        New-WBFinding 'sysinternals' $status ($found | ForEach-Object Text)
    }
}
