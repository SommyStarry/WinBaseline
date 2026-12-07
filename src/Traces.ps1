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
    param([bool]$ThirdParty, [bool]$OddArguments, [bool]$Writable, [string]$Signature, [bool]$Trusted, [bool]$WritableScript)
    if (($ThirdParty -and $OddArguments) -or $WritableScript -or ($Writable -and $Signature -notin 'Valid', 'NotReadable')) { 'Problem' }
    # A Microsoft updater in its usual folder is listed for information, not hidden.
    elseif ($Trusted -and -not $OddArguments) { 'Info' }
    elseif ($ThirdParty -or $Writable) { 'Warning' }
    else { 'OK' }
}

# Signed by Microsoft and located where Edge and OneDrive install themselves.
function Test-WBMicrosoftUpdater {
    param([string]$Path)
    if ($Path -notmatch '\\(Program Files( \(x86\))?\\Microsoft|AppData\\Local\\Microsoft\\OneDrive|Program Files\\Microsoft OneDrive)\\') { return $false }
    try { $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop } catch { return $false }
    "$($signature.Status)" -eq 'Valid' -and $signature.SignerCertificate.Subject -match 'O=Microsoft Corporation'
}

# The script a script host is asked to run, if the command names one. Inline commands have no file.
function Get-WBScriptArgument {
    param([string]$Program, [string]$Arguments, [string]$WorkingDirectory)
    if ("$Program".Trim('" ') -notmatch '(^|\\)(powershell|pwsh|cmd|wscript|cscript|mshta)(\.exe)?$') { return }
    $match = [regex]::Match("$Arguments", '(?i)"([^"]+\.(ps1|vbs|vbe|js|jse|wsf|hta|bat|cmd))"|([^\s"]+\.(ps1|vbs|vbe|js|jse|wsf|hta|bat|cmd))(?=\s|"|$)')
    if (-not $match.Success) { return }
    $script = if ($match.Groups[1].Success) { $match.Groups[1].Value } else { $match.Groups[3].Value }
    $script = [Environment]::ExpandEnvironmentVariables($script)
    if (-not [IO.Path]::IsPathRooted($script) -and $WorkingDirectory) {
        $script = Join-Path ([Environment]::ExpandEnvironmentVariables($WorkingDirectory.Trim('"'))) $script
    }
    $script
}

# Whether ordinary users may change the file: by its location or by its permissions.
function Test-WBWritableByUser {
    param([string]$Path)
    if (Test-WBUserWritablePath $Path) { return $true }
    try {
        $rules = (Get-Acl -LiteralPath $Path -ErrorAction Stop).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
    } catch { return $false }
    $ordinary = 'S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', (Get-WBUserSid)
    $write = [int][Security.AccessControl.FileSystemRights]'WriteData, AppendData, ChangePermissions, TakeOwnership'
    [bool]@($rules | Where-Object { "$($_.AccessControlType)" -eq 'Allow' -and $ordinary -contains $_.IdentityReference.Value -and ([int]$_.FileSystemRights -band $write) }).Count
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
        foreach ($action in $t.Actions) {
            if (-not $action.Execute) { continue }
            & $add "task $($t.TaskPath)$($t.TaskName)" "`"$($action.Execute.Trim('"'))`""
            $script = Get-WBScriptArgument $action.Execute $action.Arguments $action.WorkingDirectory
            if ($script) { & $add "script of task $($t.TaskPath)$($t.TaskName)" "`"$script`"" }
        }
    }
    $user = "Registry::HKEY_USERS\$(Get-WBUserSid)"
    foreach ($key in "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "$user\Software\Microsoft\Windows\CurrentVersion\Run", "$user\Software\Microsoft\Windows\CurrentVersion\RunOnce") {
        $handle = Get-Item -LiteralPath $key -ErrorAction SilentlyContinue
        if ($handle) {
            foreach ($name in $handle.GetValueNames()) {
                $command = [string]$handle.GetValue($name)
                & $add "autorun $name" $command
                if ($command -match '^\s*("[^"]+"|\S+)\s+(.*)$') {
                    $script = Get-WBScriptArgument $Matches[1] $Matches[2]
                    if ($script) { & $add "script of autorun $name" "`"$script`"" }
                }
            }
        }
    }
    foreach ($p in Get-Process) { if ($p.Path) { & $add "process $($p.ProcessName)" "`"$($p.Path)`"" } }
    $items.GetEnumerator() | ForEach-Object { [pscustomobject]@{ Path = $_.Key; Source = $_.Value; Found = $true } }
    # What could not be found was not checked, and the report has to say so.
    $missing.GetEnumerator() | ForEach-Object { [pscustomobject]@{ Path = $_.Key; Source = $_.Value; Found = $false } }
}

# SoftwareLicensingProduct.LicenseStatus
function Get-WBLicenseName {
    param([int]$Status)
    switch ($Status) {
        0 { 'Unlicensed' } 1 { 'Licensed' } 2 { 'OOBGrace' } 3 { 'OOTGrace' } 4 { 'NonGenuineGrace' } 5 { 'Notification' } 6 { 'ExtendedGrace' }
        default { "Status$Status" }
    }
}

# Activated is fine; a grace period or no activation needs attention; "non-genuine" is a problem.
function Get-WBLicenseStatus {
    param([int[]]$Status)
    if ($Status -contains 4) { 'Problem' } elseif (@($Status | Where-Object { $_ -ne 1 }).Count) { 'Warning' } else { 'OK' }
}

function Get-WBTraceFinding {
    $indicator = Get-WBIndicator
    $admin = Test-WBAdmin

    Invoke-WBAuditCheck 'activation' {
        $products = @(Get-CimInstance SoftwareLicensingProduct -Filter 'PartialProductKey IS NOT NULL')
        if (-not $products.Count) { throw 'No installed product key was found.' }
        $notes = foreach ($p in $products) { "$($p.Name): $($p.Description -replace '^.*,\s*', ''), license: $(Get-WBLicenseName $p.LicenseStatus)" }
        New-WBFinding 'activation' (Get-WBLicenseStatus @($products | ForEach-Object { [int]$_.LicenseStatus })) $notes
    }

    Invoke-WBAuditCheck 'kms' {
        $notes = @()
        $status = 'OK'
        $key = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform'
        $hosts = @(Get-WBRegistryData $key 'KeyManagementServiceName')
        $products = @(Get-CimInstance SoftwareLicensingProduct -Filter 'PartialProductKey IS NOT NULL')
        # The licence itself is the 'activation' check; here only where activation comes from.
        foreach ($p in $products) { $hosts += $p.KeyManagementServiceMachine, $p.DiscoveredKeyManagementServiceMachineName }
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
        New-WBFinding 'kms' $status $(if ($notes.Count) { $notes } else { 'No KMS server and no activator traces' })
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
                $script = Get-WBScriptArgument $action.Execute $action.Arguments $action.WorkingDirectory
                $writableScript = [bool]($script -and (Test-Path -LiteralPath $script) -and (Test-WBWritableByUser $script))
                $result = Get-WBTaskStatus -ThirdParty $thirdParty -OddArguments $odd -Writable $writable -Signature $(if ($writable) { Get-WBSignatureStatus $path }) `
                    -Trusted ([bool]($path -and (Test-WBMicrosoftUpdater $path))) -WritableScript $writableScript
                if ($result -eq 'OK') { continue }
                $rank = @{ OK = 0; Info = 1; Warning = 2; Problem = 3 }
                if ($rank[$result] -gt $rank[$status]) { $status = $result }
                if ($writableScript) { $line += " (the script can be changed without administrator rights)" }
                "[$result] $($t.TaskPath)$($t.TaskName) [$($t.Principal.UserId)$($t.Principal.GroupId)]: $line"
            }
        }
        New-WBFinding 'tasks' $status $(if (@($notes).Count) { $notes } else { 'No unusual tasks' })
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
            if ($signature -eq 'HashMismatch' -or ($signature -ne 'NotReadable' -and (Test-WBUserWritablePath $b.Path)) -or ($b.Source -like 'script of *' -and (Test-WBWritableByUser $b.Path))) { $status = 'Problem' }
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
        New-WBFinding 'sysinternals' $status $(if ($found.Count) { $found | ForEach-Object Text } else { 'No traces found' })
    }
}
