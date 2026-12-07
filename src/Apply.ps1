# Backup, apply (the steps of Microsoft's Baseline-LocalInstall.ps1) and restore of the previous state.

# Settings Invoke-WBBaseline applies on top of the Microsoft package, at the user's request. Not part of
# the baseline itself and not compared against it; backed up and restored the same way as the real settings.
function Get-WBExtraSetting {
    [pscustomobject]@{
        Scope = 'Computer'; Key = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        Name  = 'DontDisplayLastUserName'; Type = 'DWord'; Value = 1
        Label = 'Hide the last signed-in user at sign-in'
    }
}

$script:XboxTaskPath = '\Microsoft\XblGameSave\'
$script:XboxTaskName = 'XblGameSaveTask'

function New-WBRestorePoint {
    <#
    .SYNOPSIS
    Creates a System Restore point on the system drive and limits its storage to 10 GB. Throws if no new point appears.
    #>
    param([string]$Drive = "$env:SystemDrive")
    Enable-ComputerRestore -Drive "$Drive\" -ErrorAction Stop

    # Windows silently skips a new point if one was made in the last 24 hours; lift that limit for this call only.
    $key = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore'
    $name = 'SystemRestorePointCreationFrequency'
    $previous = Get-WBRegistryValue 'Computer' $key $name
    $last = (Get-ComputerRestorePoint -ErrorAction Stop | Measure-Object SequenceNumber -Maximum).Maximum
    try {
        New-ItemProperty -Path "HKLM:\$key" -Name $name -Value 0 -PropertyType DWord -Force -ErrorAction Stop | Out-Null
        $description = "WinBaseline $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
        Checkpoint-Computer -Description $description -RestorePointType MODIFY_SETTINGS -ErrorAction Stop
    } finally {
        if ($previous.Exists) { Set-ItemProperty -Path "HKLM:\$key" -Name $name -Value $previous.Value }
        else { Remove-ItemProperty -Path "HKLM:\$key" -Name $name -ErrorAction SilentlyContinue }
    }
    # Checkpoint-Computer can finish with only a warning, so look for the point itself.
    $new = Get-ComputerRestorePoint -ErrorAction Stop | Where-Object { $_.SequenceNumber -gt $last -and $_.Description -eq $description }
    if (-not $new) { throw 'The restore point was not created. Nothing has been changed by the baseline.' }

    # Resize after creating: the storage association may not exist before the first point.
    Invoke-WBNative vssadmin.exe @('resize', 'shadowstorage', "/for=$Drive", "/on=$Drive", '/maxsize=10GB')
    $description
}

# All values of one registry key (not its subkeys).
function Get-WBKeyValue {
    param([string]$Scope, [string]$Key)
    $location = Resolve-WBRegistryKey $Scope $Key
    $handle = $location.Hive.OpenSubKey($location.Path)
    if (-not $handle) { return }
    try { $names = $handle.GetValueNames() } finally { $handle.Close() }
    foreach ($name in $names) {
        $r = Get-WBRegistryValue $Scope $Key $name
        if ($r.Exists) { [pscustomobject]@{ Name = $name; Type = $r.Type; Value = $r.Value } }
    }
}

# A value read back from state.json, in the .NET type the registry expects.
function ConvertFrom-WBSavedValue {
    param([string]$Type, $Value)
    switch ($Type) {
        'DWord' { [int]$Value }
        'QWord' { [long]$Value }
        'MultiString' { , [string[]]@($Value) }
        'Binary' { , [byte[]]@($Value) }
        default { [string]$Value }
    }
}

function Set-WBSavedValue {
    param([string]$Scope, [string]$Key, $Saved)
    $location = Resolve-WBRegistryKey $Scope $Key
    $value = ConvertFrom-WBSavedValue $Saved.Type $Saved.Value
    $handle = $location.Hive.CreateSubKey($location.Path)
    try { $handle.SetValue($Saved.Name, $value, [Microsoft.Win32.RegistryValueKind]$Saved.Type) } finally { $handle.Close() }
}

function Remove-WBValue {
    param([string]$Scope, [string]$Key, [string]$Name)
    if (-not (Get-WBRegistryValue $Scope $Key $Name).Exists) { return }
    $location = Resolve-WBRegistryKey $Scope $Key
    $handle = $location.Hive.OpenSubKey($location.Path, $true)
    # The whole key can disappear between the check above and here.
    if (-not $handle) { return }
    # Windows may have removed it in the meantime, which is the state we want.
    try { $handle.DeleteValue($Name, $false) } finally { $handle.Close() }
}

function Backup-WBState {
    <#
    .SYNOPSIS
    Saves everything Invoke-WBBaseline is about to change, so Restore-WBState can put it back.
    #>
    param([Parameter(Mandatory)][string]$BaselinePath, [Parameter(Mandatory)][object[]]$Setting, [string]$Version)
    $dir = Join-Path (Initialize-WBDataRoot) ('backup\' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
    New-Item -ItemType Directory -Path $dir -Force | Out-Null

    $folders = foreach ($name in 'GroupPolicy', 'GroupPolicyUsers') {
        $src = Join-Path $env:SystemRoot "System32\$name"
        if (Test-Path $src) { Copy-Item $src (Join-Path $dir $name) -Recurse -Force -ErrorAction Stop; $name }
    }
    Invoke-WBNative secedit.exe @('/export', '/cfg', "$dir\secpol.inf", '/quiet')
    Invoke-WBNative auditpol.exe @('/backup', "/file:$dir\audit.csv")

    $registry = foreach ($s in $Setting | Where-Object { $_.Kind -in 'Registry', 'Service' }) {
        $key = $s.Key; $name = $s.Name; $scope = $s.Scope
        if ($s.Kind -eq 'Service') { $key = "SYSTEM\CurrentControlSet\Services\$($s.Name)"; $name = 'Start' }
        $r = Get-WBRegistryValue $scope $key $name
        [pscustomobject]@{ Scope = $scope; Key = $key; Name = $name; Exists = $r.Exists; Type = $r.Type; Value = $r.Value }
    }

    # Not part of the Microsoft package: our own addition, backed up and restored the same way.
    $extra = foreach ($x in Get-WBExtraSetting) {
        $r = Get-WBRegistryValue $x.Scope $x.Key $x.Name
        [pscustomobject]@{ Scope = $x.Scope; Key = $x.Key; Name = $x.Name; Exists = $r.Exists; Type = $r.Type; Value = $r.Value }
    }

    $keys = foreach ($k in Get-WBClearedKey -BaselinePath $BaselinePath) {
        [pscustomobject]@{ Scope = $k.Scope; Key = $k.Key; Values = @(Get-WBKeyValue $k.Scope $k.Key) }
    }

    $templates = foreach ($file in Get-ChildItem (Join-Path $BaselinePath 'Templates') -Recurse -File) {
        $relative = $file.FullName.Substring((Join-Path $BaselinePath 'Templates').Length + 1)
        $target = Join-Path $env:SystemRoot "PolicyDefinitions\$relative"
        $existed = Test-Path $target
        if ($existed) {
            $copy = Join-Path $dir "templates\$relative"
            New-Item -ItemType Directory -Path (Split-Path $copy) -Force | Out-Null
            Copy-Item $target $copy -Force
        }
        [pscustomobject]@{ Path = $relative; Existed = $existed }
    }

    $task = Get-ScheduledTask -TaskPath $script:XboxTaskPath -TaskName $script:XboxTaskName -ErrorAction SilentlyContinue

    [pscustomobject]@{
        Created         = (Get-Date).ToString('s')
        Version         = $Version
        User            = Get-WBUserSid
        Keys            = @($keys)
        Folders         = @($folders)
        Registry        = @($registry)
        Extra           = @($extra)
        Templates       = @($templates)
        XboxTaskEnabled = [bool]($task -and $task.State -ne 'Disabled')
        Rights          = @($Setting | Where-Object Kind -eq 'Right' | ForEach-Object Name)
    } | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $dir 'state.json') -Encoding UTF8
    $dir
}

function Get-WBBackup {
    $root = Join-Path (Get-WBDataRoot) 'backup'
    # state.json is written last: a folder without it is an interrupted backup.
    Get-ChildItem $root -Directory -ErrorAction SilentlyContinue |
        Where-Object { Test-Path (Join-Path $_.FullName 'state.json') } | Sort-Object Name -Descending
}

function Get-WBBackupInfo {
    <#
    .SYNOPSIS
    Lists backups, newest first. IsOriginal marks the one to restore by default.
    .DESCRIPTION
    The original is the oldest backup not yet rolled back: later ones already contain baseline settings.
    #>
    $list = @(foreach ($dir in Get-WBBackup) {
        $state = Get-Content (Join-Path $dir.FullName 'state.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        [pscustomobject]@{
            Name = $dir.Name; Path = $dir.FullName; Created = $state.Created; Version = $state.Version
            Restored = Test-Path (Join-Path $dir.FullName 'restored.txt'); IsOriginal = $false
        }
    })
    $original = $list | Where-Object { -not $_.Restored } | Select-Object -Last 1
    if ($original) { $original.IsOriginal = $true }
    $list
}

function Compare-WBBackup {
    <#
    .SYNOPSIS
    Lists what on this machine differs from a backup. Changes nothing. Returns nothing when everything matches.
    #>
    param([Parameter(Mandatory)][string]$BackupPath)
    if (-not (Test-Path (Join-Path $BackupPath 'state.json'))) { throw "No backup in $BackupPath." }
    $state = Get-Content (Join-Path $BackupPath 'state.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $system = Get-WBSystemState
    if (-not $system) { throw 'Administrator rights are required.' }
    $describe = { param($exists, $type, $value) if ($exists) { "${type}:$(ConvertTo-WBText $value)" } else { 'absent' } }

    foreach ($r in @($state.Registry) + @($state.Extra | Where-Object { $_ })) {
        $now = Get-WBRegistryValue $r.Scope $r.Key $r.Name
        $was = & $describe $r.Exists $r.Type $(if ($r.Exists) { ConvertFrom-WBSavedValue $r.Type $r.Value })
        $is = & $describe $now.Exists $now.Type $now.Value
        if ($was -cne $is) { "Registry $($r.Key)\$($r.Name): saved $was, now $is" }
    }
    foreach ($k in $state.Keys) {
        $was = @($k.Values | ForEach-Object { "$($_.Name)=$(& $describe $true $_.Type (ConvertFrom-WBSavedValue $_.Type $_.Value))" }) | Sort-Object
        $is = @(Get-WBKeyValue $k.Scope $k.Key | ForEach-Object { "$($_.Name)=$(& $describe $true $_.Type $_.Value)" }) | Sort-Object
        if (($was -join ';') -cne ($is -join ';')) { "Registry key $($k.Key): saved [$($was -join '; ')], now [$($is -join '; ')]" }
    }

    $saved = Read-WBInfFile (Join-Path $BackupPath 'secpol.inf')
    foreach ($section in 'System Access', 'Privilege Rights') {
        $names = @($saved[$section].Keys) + @($system.Security[$section].Keys) | Sort-Object -Unique
        foreach ($name in $names) {
            $was = $saved[$section][$name]; $is = $system.Security[$section][$name]
            if ($section -eq 'Privilege Rights') { $was = ConvertTo-WBSidList $was; $is = ConvertTo-WBSidList $is }
            if ("$was" -ne "$is") { "Security policy ${name}: saved '$was', now '$is'" }
        }
    }

    $audit = @{}
    foreach ($row in Import-Csv (Join-Path $BackupPath 'audit.csv')) {
        if ($row.'Subcategory GUID') { $audit[$row.'Subcategory GUID'.ToLowerInvariant()] = $row.'Setting Value' }
    }
    foreach ($guid in @($audit.Keys) + @($system.Audit.Keys) | Sort-Object -Unique) {
        if ("$($audit[$guid])" -ne "$($system.Audit[$guid])") { "Audit ${guid}: saved '$($audit[$guid])', now '$($system.Audit[$guid])'" }
    }

    foreach ($name in 'GroupPolicy', 'GroupPolicyUsers') {
        # gpt.ini holds version counters that Windows rewrites by itself.
        $list = {
            param($folder)
            if (Test-Path $folder) {
                $full = (Get-Item $folder -Force).FullName
                Get-ChildItem $full -Recurse -File -Force | Where-Object Name -ne 'gpt.ini' |
                    ForEach-Object { "$($_.FullName.Substring($full.Length + 1)) $((Get-FileHash -LiteralPath $_.FullName).Hash)" }
            }
        }
        $was = @(& $list (Join-Path $BackupPath $name)) | Sort-Object
        $is = @(& $list (Join-Path $env:SystemRoot "System32\$name")) | Sort-Object
        if (($was -join ';') -ne ($is -join ';')) { "Folder ${name}: files differ from the backup" }
    }

    foreach ($t in $state.Templates) {
        $target = Join-Path $env:SystemRoot "PolicyDefinitions\$($t.Path)"
        if (-not $t.Existed) { if (Test-Path $target) { "Template $($t.Path): should be absent" } }
        elseif (-not (Test-Path $target) -or (Get-FileHash $target).Hash -ne (Get-FileHash (Join-Path $BackupPath "templates\$($t.Path)")).Hash) {
            "Template $($t.Path): differs from the backup"
        }
    }

    if ($state.XboxTaskEnabled) {
        $task = Get-ScheduledTask -TaskPath $script:XboxTaskPath -TaskName $script:XboxTaskName -ErrorAction SilentlyContinue
        if (-not $task -or $task.State -eq 'Disabled') { 'Xbox game save task: should be enabled' }
    }
}

function Invoke-WBBaseline {
    <#
    .SYNOPSIS
    Applies a Microsoft security baseline to local group policy, unchanged.
    .DESCRIPTION
    Downloads and verifies the package, creates a System Restore point, takes a backup, then performs the same steps as Microsoft's
    Baseline-LocalInstall.ps1. Stops at the first failed step.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)][ValidateSet('24H2', '25H2', '26H2')][string]$Version,
        [bool]$DomainJoined = (Get-CimInstance Win32_ComputerSystem).PartOfDomain,
        [switch]$AllowVersionMismatch,
        [scriptblock]$OnProgress = { param($message) Write-Verbose $message -Verbose }
    )
    if (-not (Test-WBAdmin)) { throw 'Administrator rights are required.' }
    if ((Get-CimInstance Win32_OperatingSystem).ProductType -ne 1) { throw 'Only client editions of Windows 11 are supported.' }
    if (-not $AllowVersionMismatch -and (Get-WBMatchingVersion) -ne $Version) {
        throw "Baseline $Version does not match this Windows build ($([Environment]::OSVersion.Version.Build)). Use -AllowVersionMismatch to override."
    }
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Apply Microsoft security baseline $Version")) { return }

    & $OnProgress 'Downloading and verifying the Microsoft packages'
    $path = Install-WBBaseline -Version $Version
    $lgpo = Get-WBLgpoPath
    $settings = @(Get-WBBaselineSetting -BaselinePath $path -DomainJoined:$DomainJoined)

    & $OnProgress 'Creating a System Restore point (10 GB limit)'
    & $OnProgress "Restore point: $(New-WBRestorePoint)"

    & $OnProgress 'Saving the current state'
    $backup = Backup-WBState -BaselinePath $path -Setting $settings -Version $Version
    & $OnProgress "Backup: $backup"

    & $OnProgress 'Copying administrative templates'
    Copy-Item (Join-Path $path 'Templates\*.admx') (Join-Path $env:SystemRoot 'PolicyDefinitions') -Force -ErrorAction Stop
    Copy-Item (Join-Path $path 'Templates\en-US\*.adml') (Join-Path $env:SystemRoot 'PolicyDefinitions\en-US') -Force -ErrorAction Stop

    & $OnProgress 'Enabling group policy extensions'
    Invoke-WBNative $lgpo @('/q', '/e', 'mitigation', '/e', 'audit', '/e', 'zone', '/e', 'DGVBS')

    if (Get-ScheduledTask -TaskPath $script:XboxTaskPath -TaskName $script:XboxTaskName -ErrorAction SilentlyContinue) {
        & $OnProgress 'Disabling the Xbox game save task'
        Disable-ScheduledTask -TaskPath $script:XboxTaskPath -TaskName $script:XboxTaskName -ErrorAction Stop | Out-Null
    }

    foreach ($gpo in Get-WBGpoList -BaselinePath $path) {
        & $OnProgress "Applying: $($gpo.Name)"
        Invoke-WBNative $lgpo @('/q', '/g', $gpo.Path)
    }

    if (-not $DomainJoined) {
        & $OnProgress 'Applying the delta for non-domain-joined computers'
        $config = Join-Path $path 'Scripts\ConfigFiles'
        Invoke-WBNative $lgpo @('/q', '/s', (Join-Path $config 'DeltaForNonDomainJoined.inf'), '/t', (Join-Path $config 'DeltaForNonDomainJoined.txt'))
    }

    foreach ($x in Get-WBExtraSetting) {
        & $OnProgress "Setting (not part of the Microsoft package): $($x.Label)"
        Set-WBSavedValue $x.Scope $x.Key $x
    }

    & $OnProgress 'Done. Reboot the computer.'
    $backup
}

function Restore-WBState {
    <#
    .SYNOPSIS
    Returns the machine to the state saved before a baseline was applied.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)][string]$BackupPath,
        [scriptblock]$OnProgress = { param($message) Write-Verbose $message -Verbose }
    )
    if (-not (Test-WBAdmin)) { throw 'Administrator rights are required.' }
    $state = Get-Content (Join-Path $BackupPath 'state.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    # Missing in a backup made before Get-WBExtraSetting existed; @($null) would not be an empty array.
    $extra = @($state.Extra | Where-Object { $_ })
    if ($state.User -ne (Get-WBUserSid)) {
        throw 'This backup belongs to another Windows user. Sign in as that user to restore it.'
    }
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Restore state from $($state.Created)")) { return }
    $failed = New-Object System.Collections.Generic.List[string]
    # Restore continues past individual errors so that one locked value does not block the rest.
    $step = {
        param($label, $action)
        try { & $action } catch { $failed.Add("${label}: $($_.Exception.Message)") }
    }

    & $OnProgress 'Restoring local group policy folders'
    foreach ($name in 'GroupPolicy', 'GroupPolicyUsers') {
        & $step $name {
            $target = Join-Path $env:SystemRoot "System32\$name"
            if (Test-Path $target) { Remove-Item $target -Recurse -Force -ErrorAction Stop }
            if ($state.Folders -contains $name) { Copy-Item (Join-Path $BackupPath $name) $target -Recurse -Force -ErrorAction Stop }
        }
    }

    & $OnProgress 'Restoring security policy and user rights'
    & $step 'secedit' {
        $inf = Join-Path $BackupPath 'secpol.inf'
        # secedit omits rights that nobody held; list them as empty so they are cleared again.
        $saved = Read-WBInfFile $inf
        $empty = @($state.Rights | Where-Object { -not $saved['Privilege Rights'].Contains($_) } | ForEach-Object { "$_ =" })
        $lines = foreach ($line in Get-Content $inf) { $line; if ($line.Trim() -eq '[Privilege Rights]') { $empty } }
        $merged = Join-Path $BackupPath 'secpol-restore.inf'
        $lines | Set-Content $merged -Encoding Unicode
        Invoke-WBNative secedit.exe @('/configure', '/db', (Join-Path $BackupPath 'restore.sdb'), '/cfg', $merged, '/overwrite', '/quiet')
    }

    & $OnProgress 'Restoring registry values'
    foreach ($r in @($state.Registry) + $extra) {
        & $step "$($r.Key)\$($r.Name)" {
            if ($r.Exists) { Set-WBSavedValue $r.Scope $r.Key $r } else { Remove-WBValue $r.Scope $r.Key $r.Name }
        }
    }
    # Keys the baseline emptied: put back exactly the saved set of values.
    foreach ($k in $state.Keys) {
        & $step $k.Key {
            $names = @($k.Values | ForEach-Object Name)
            foreach ($v in @(Get-WBKeyValue $k.Scope $k.Key)) {
                if ($names -notcontains $v.Name) { Remove-WBValue $k.Scope $k.Key $v.Name }
            }
            foreach ($v in $k.Values) { Set-WBSavedValue $k.Scope $k.Key $v }
        }
    }
    & $OnProgress 'Restoring templates and scheduled task'
    foreach ($t in $state.Templates) {
        & $step $t.Path {
            $target = Join-Path $env:SystemRoot "PolicyDefinitions\$($t.Path)"
            if ($t.Existed) { Copy-Item (Join-Path $BackupPath "templates\$($t.Path)") $target -Force -ErrorAction Stop }
            elseif (Test-Path $target) { Remove-Item $target -Force -ErrorAction Stop }
        }
    }
    if ($state.XboxTaskEnabled) {
        & $step 'Xbox task' { Enable-ScheduledTask -TaskPath $script:XboxTaskPath -TaskName $script:XboxTaskName -ErrorAction Stop | Out-Null }
    }
    & $step 'gpupdate' { Invoke-WBNative gpupdate.exe @('/force') }

    # Must come after gpupdate: processing the removed group policy clears the advanced audit policy.
    & $OnProgress 'Restoring audit policy'
    & $step 'auditpol' { Invoke-WBNative auditpol.exe @('/restore', "/file:$(Join-Path $BackupPath 'audit.csv')") }

    & $OnProgress 'Comparing with the backup'
    & $step 'comparison' {
        foreach ($difference in Compare-WBBackup -BackupPath $BackupPath) { $failed.Add($difference) }
    }

    if ($failed.Count) {
        foreach ($line in $failed) { & $OnProgress $line }
        $shown = ($failed | Select-Object -First 15) -join "`n"
        throw "Restore finished, but $($failed.Count) item(s) failed or differ from the backup. Reboot the computer.`n$shown"
    }
    # This backup and any newer one are rolled back: they are no longer candidates for "original".
    $name = Split-Path $BackupPath -Leaf
    Get-WBBackup | Where-Object { $_.Name -ge $name } |
        ForEach-Object { Set-Content (Join-Path $_.FullName 'restored.txt') (Get-Date).ToString('s') }
    & $OnProgress 'Restored and matches the backup. Reboot the computer.'
}
