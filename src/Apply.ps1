# Backup, apply (the steps of Microsoft's Baseline-LocalInstall.ps1) and restore of the previous state.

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

function Backup-WBState {
    <#
    .SYNOPSIS
    Saves everything Invoke-WBBaseline is about to change, so Restore-WBState can put it back.
    #>
    param([Parameter(Mandatory)][string]$BaselinePath, [Parameter(Mandatory)][object[]]$Setting)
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
        User            = Get-WBUserSid
        Folders         = @($folders)
        Registry        = @($registry)
        Templates       = @($templates)
        XboxTaskEnabled = [bool]($task -and $task.State -ne 'Disabled')
        Rights          = @($Setting | Where-Object Kind -eq 'Right' | ForEach-Object Name)
    } | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $dir 'state.json') -Encoding UTF8
    $dir
}

function Get-WBBackup {
    $root = Join-Path (Get-WBDataRoot) 'backup'
    # state.json is written last: a folder without it is an interrupted backup.
    Get-ChildItem $root -Directory -ErrorAction SilentlyContinue |
        Where-Object { Test-Path (Join-Path $_.FullName 'state.json') } | Sort-Object Name -Descending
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
    $backup = Backup-WBState -BaselinePath $path -Setting $settings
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
    foreach ($r in $state.Registry) {
        & $step "$($r.Key)\$($r.Name)" {
            $location = Resolve-WBRegistryKey $r.Scope $r.Key
            if ($r.Exists) {
                $kind = [Microsoft.Win32.RegistryValueKind]$r.Type
                $value = switch ($r.Type) {
                    'DWord' { [int]$r.Value }
                    'QWord' { [long]$r.Value }
                    'MultiString' { , [string[]]@($r.Value) }
                    'Binary' { , [byte[]]@($r.Value) }
                    default { [string]$r.Value }
                }
                $handle = $location.Hive.CreateSubKey($location.Path)
                try { $handle.SetValue($r.Name, $value, $kind) } finally { $handle.Close() }
            } elseif ((Get-WBRegistryValue $r.Scope $r.Key $r.Name).Exists) {
                $handle = $location.Hive.OpenSubKey($location.Path, $true)
                # Windows may have removed it in the meantime, which is the state we want.
                try { $handle.DeleteValue($r.Name, $false) } finally { $handle.Close() }
            }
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

    if ($failed.Count) { throw "Restore finished with $($failed.Count) error(s):`n$($failed -join "`n")" }
    & $OnProgress 'Restored. Reboot the computer.'
}
