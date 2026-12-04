# Optional application allow-listing. Not part of the Microsoft baseline and never enabled by it.

# Folders under %WINDIR% where standard users can typically create files.
$script:WritableWindowsPaths = @(
    '%WINDIR%\Tasks\*'
    '%WINDIR%\Temp\*'
    '%WINDIR%\tracing\*'
    '%WINDIR%\Registration\CRMLog\*'
    '%SYSTEM32%\Tasks\*'
    '%SYSTEM32%\spool\drivers\color\*'
    '%SYSTEM32%\spool\PRINTERS\*'
    '%SYSTEM32%\Microsoft\Crypto\RSA\MachineKeys\*'
)

function Get-WBAppLockerXml {
    <#
    .SYNOPSIS
    Builds the policy: standard users run only what is installed in Windows and Program Files; administrators run anything.
    #>
    param(
        [ValidateSet('Audit', 'Enforce')][string]$Mode = 'Audit',
        # Collected rules (see AppLockerRules.ps1) to allow on top of the built-in ones.
        [object[]]$Rule = @()
    )
    $enforcement = if ($Mode -eq 'Enforce') { 'Enabled' } else { 'AuditOnly' }
    $everyone = 'S-1-1-0'
    $admins = 'S-1-5-32-544'

    $pathRule = {
        param($name, $sid, $path, $exceptions)
        $except = if ($exceptions) { '<Exceptions>' + (($exceptions | ForEach-Object { "<FilePathCondition Path=`"$_`" />" }) -join '') + '</Exceptions>' }
        "<FilePathRule Id=`"$([guid]::NewGuid())`" Name=`"$name`" Description=`"`" UserOrGroupSid=`"$sid`" Action=`"Allow`"><Conditions><FilePathCondition Path=`"$path`" /></Conditions>$except</FilePathRule>"
    }

    $collections = foreach ($type in 'Exe', 'Msi', 'Script') {
        $rules = if ($type -eq 'Msi') {
            & $pathRule 'Windows Installer cache' $everyone '%WINDIR%\Installer\*' $null
        } else {
            & $pathRule 'Program Files' $everyone '%PROGRAMFILES%\*' $null
            & $pathRule 'Windows, except user-writable folders' $everyone '%WINDIR%\*' $script:WritableWindowsPaths
        }
        # Defender keeps its updated programs outside Program Files; without this rule parts of it are blocked.
        if ($type -eq 'Exe') { $rules = @($rules) + (& $pathRule 'Microsoft Defender platform' $everyone '%OSDRIVE%\ProgramData\Microsoft\Windows Defender\Platform\*' $null) }
        $all = if ($type -eq 'Msi') { '*.*' } else { '*' }
        $rules = @($rules) + @($Rule | Where-Object { $_.Collection -eq $type } | ForEach-Object { $_.Xml })
        "<RuleCollection Type=`"$type`" EnforcementMode=`"$enforcement`">$($rules -join '')$(& $pathRule 'Administrators' $admins $all $null)</RuleCollection>"
    }

    # Without an allow rule here, enforced Exe rules would also block every Store app.
    $appx = "<RuleCollection Type=`"Appx`" EnforcementMode=`"$enforcement`"><FilePublisherRule Id=`"$([guid]::NewGuid())`" Name=`"Signed packaged apps`" Description=`"`" UserOrGroupSid=`"$everyone`" Action=`"Allow`"><Conditions><FilePublisherCondition PublisherName=`"*`" ProductName=`"*`" BinaryName=`"*`"><BinaryVersionRange LowSection=`"0.0.0.0`" HighSection=`"*`" /></FilePublisherCondition></Conditions></FilePublisherRule></RuleCollection>"

    "<AppLockerPolicy Version=`"1`">$($collections -join '')$appx</AppLockerPolicy>"
}

# AppIDSvc is a protected service. Windows lets sc.exe make it automatic but refuses (access denied) to change
# it back, and Set-Service is refused too; the previous start type can only be written to the registry.
function Enable-WBAppIdService { Invoke-WBNative sc.exe @('config', 'AppIDSvc', 'start=', 'auto') }

function Restore-WBAppIdService {
    param([Parameter(Mandatory)][ValidateRange(2, 4)][int]$Start)
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\AppIDSvc' -Name Start -Value $Start -ErrorAction Stop
}

# The previous policy with every collection it lacked switched off explicitly. A policy that merely lacks a
# collection leaves that collection enforced: an empty policy released programs but kept scripts blocked.
# It has to be one policy: applying "all off" and then the previous one in a row loses the first step.
function Get-WBAppLockerRestoreXml {
    param([Parameter(Mandatory)][string]$PreviousXml)
    $policy = [xml]$PreviousXml
    $present = @($policy.DocumentElement.ChildNodes | ForEach-Object { $_.GetAttribute('Type') })
    foreach ($type in 'Appx', 'Dll', 'Exe', 'Msi', 'Script') {
        if ($present -contains $type) { continue }
        $collection = $policy.CreateElement('RuleCollection')
        $collection.SetAttribute('Type', $type)
        $collection.SetAttribute('EnforcementMode', 'NotConfigured')
        $null = $policy.DocumentElement.AppendChild($collection)
    }
    $policy.OuterXml
}
function Get-WBAppLockerBackupPath { Join-Path (Get-WBDataRoot) 'applocker' }

function Test-WBAppLockerBackup { Test-Path (Join-Path (Get-WBAppLockerBackupPath) 'state.json') }

function Enable-WBAppLocker {
    <#
    .SYNOPSIS
    Replaces the local AppLocker policy. Audit mode (default) only logs what would be blocked.
    .DESCRIPTION
    The policy that existed before the first call is saved once; Disable-WBAppLocker brings it back,
    also after switching from Audit to Enforce.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([ValidateSet('Audit', 'Enforce')][string]$Mode = 'Audit')
    if (-not (Test-WBAdmin)) { throw 'Administrator rights are required.' }
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Replace the local AppLocker policy ($Mode)")) { return }

    $root = Initialize-WBDataRoot
    $dir = Get-WBAppLockerBackupPath
    if (-not (Test-WBAppLockerBackup)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        Get-AppLockerPolicy -Local -Xml -ErrorAction Stop | Set-Content (Join-Path $dir 'previous.xml') -Encoding UTF8
        $start = (Get-WBRegistryValue 'Computer' 'SYSTEM\CurrentControlSet\Services\AppIDSvc' 'Start').Value
        @{ ServiceStart = $start } | ConvertTo-Json | Set-Content (Join-Path $dir 'state.json') -Encoding UTF8
    }

    $policy = Join-Path $root 'applocker-policy.xml'
    Get-WBAppLockerXml -Mode $Mode -Rule @(Get-WBAppLockerRule) | Set-Content $policy -Encoding UTF8
    Set-AppLockerPolicy -XmlPolicy $policy -ErrorAction Stop
    Enable-WBAppIdService
    Start-Service AppIDSvc -ErrorAction Stop
}

function Disable-WBAppLocker {
    <#
    .SYNOPSIS
    Restores the AppLocker policy and service start type saved by Enable-WBAppLocker.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param()
    if (-not (Test-WBAdmin)) { throw 'Administrator rights are required.' }
    if (-not (Test-WBAppLockerBackup)) { throw 'There is nothing to restore: AppLocker was not enabled by WinBaseline.' }
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Restore the previous AppLocker policy')) { return }

    $dir = Get-WBAppLockerBackupPath
    $state = Get-Content (Join-Path $dir 'state.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $restore = Join-Path $dir 'restore.xml'
    Get-WBAppLockerRestoreXml -PreviousXml (Get-Content (Join-Path $dir 'previous.xml') -Raw -Encoding UTF8) | Set-Content $restore -Encoding UTF8
    Set-AppLockerPolicy -XmlPolicy $restore -ErrorAction Stop
    $start = if ($state.ServiceStart -in 2, 3, 4) { [int]$state.ServiceStart } else { 3 }
    Restore-WBAppIdService $start
    Remove-Item $dir -Recurse -Force
}

function Get-WBAppLockerEvent {
    <#
    .SYNOPSIS
    Lists what AppLocker blocked, or would have blocked in audit mode.
    #>
    param([int]$Days = 7)
    $filter = @{
        LogName   = 'Microsoft-Windows-AppLocker/EXE and DLL', 'Microsoft-Windows-AppLocker/MSI and Script', 'Microsoft-Windows-AppLocker/Packaged app-Execution'
        Id        = 8003, 8004, 8006, 8007, 8021, 8022
        StartTime = (Get-Date).AddDays(-$Days)
    }
    try { $events = Get-WinEvent -FilterHashtable $filter -ErrorAction Stop }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return }
        throw
    }
    foreach ($e in $events) {
        # PowerShell creates and runs these probe files itself to learn which language mode to use.
        if ($e.Message -match '__PSSCRIPTPOLICYTEST_') { continue }
        [pscustomobject]@{
            Time    = $e.TimeCreated
            Result  = $(if ($e.Id -in 8003, 8006, 8021) { 'WouldBlock' } else { 'Blocked' })
            Message = $e.Message
        }
    }
}
