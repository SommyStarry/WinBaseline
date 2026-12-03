# Read-only comparison of the current machine with the baseline.

function Get-WBRegistryValue {
    param([string]$Scope, [string]$Key, [string]$Name)
    $location = Resolve-WBRegistryKey $Scope $Key
    $handle = $location.Hive.OpenSubKey($location.Path)
    if (-not $handle) { return [pscustomobject]@{ Exists = $false; Type = $null; Value = $null } }
    try {
        # Ask for the one value: listing all names can fail while Windows is rewriting a policy key.
        $missing = New-Object object
        $value = $handle.GetValue($Name, $missing, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ([object]::ReferenceEquals($value, $missing)) { return [pscustomobject]@{ Exists = $false; Type = $null; Value = $null } }
        [pscustomobject]@{ Exists = $true; Type = $handle.GetValueKind($Name).ToString(); Value = $value }
    } finally { $handle.Close() }
}

function ConvertTo-WBText {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [byte[]]) { return [BitConverter]::ToString($Value) }
    if ($Value -is [array]) { return ($Value -join '|') }
    # The registry returns DWORD/QWORD as signed numbers.
    if ($Value -is [int]) { return [string][BitConverter]::ToUInt32([BitConverter]::GetBytes($Value), 0) }
    if ($Value -is [long]) { return [string][BitConverter]::ToUInt64([BitConverter]::GetBytes($Value), 0) }
    [string]$Value
}

# User rights list ("*S-1-5-32-544,Guest") to a sorted list of SIDs, so both notations compare equal.
function ConvertTo-WBSidList {
    param([string]$Value)
    $items = foreach ($entry in ($Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
        if ($entry.StartsWith('*')) { $entry.Substring(1) }
        else {
            try { (New-Object Security.Principal.NTAccount($entry)).Translate([Security.Principal.SecurityIdentifier]).Value }
            catch { $entry }
        }
    }
    (@($items) | Sort-Object -Unique) -join ','
}

# Snapshot of security policy and audit policy. Both need elevation.
function Get-WBSystemState {
    if (-not (Test-WBAdmin)) { return $null }
    $tmp = Join-Path (Initialize-WBDataRoot) ('tmp-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        Invoke-WBNative secedit.exe @('/export', '/cfg', "$tmp\secpol.inf", '/quiet')
        Invoke-WBNative auditpol.exe @('/backup', "/file:$tmp\audit.csv")
        $audit = @{}
        foreach ($row in Import-Csv "$tmp\audit.csv") {
            if ($row.'Subcategory GUID') { $audit[$row.'Subcategory GUID'.ToLowerInvariant()] = $row.'Setting Value' }
        }
        [pscustomobject]@{ Security = (Read-WBInfFile "$tmp\secpol.inf"); Audit = $audit }
    } finally { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue }
}

function Compare-WBSetting {
    param($Setting, $State)
    $current = $null
    $status = 'Fail'
    switch ($Setting.Kind) {
        'Registry' {
            $r = Get-WBRegistryValue $Setting.Scope $Setting.Key $Setting.Name
            if ($r.Exists) { $current = ConvertTo-WBText $r.Value }
            if ($null -eq $Setting.Value) { if (-not $r.Exists) { $status = 'Pass' } }
            elseif ($r.Exists -and $current -ceq $Setting.Value) { $status = 'Pass' }
        }
        'Service' {
            $r = Get-WBRegistryValue 'Computer' "SYSTEM\CurrentControlSet\Services\$($Setting.Name)" 'Start'
            # A service that does not exist cannot run, which satisfies "Disabled".
            if (-not $r.Exists) { $status = if ($Setting.Value -eq '4') { 'Pass' } else { 'Fail' } }
            else { $current = ConvertTo-WBText $r.Value; if ($current -eq $Setting.Value) { $status = 'Pass' } }
        }
        'Account' {
            if (-not $State) { $status = 'Unknown'; break }
            $current = $State.Security['System Access'][$Setting.Name]
            if ($current -eq $Setting.Value) { $status = 'Pass' }
        }
        'Right' {
            if (-not $State) { $status = 'Unknown'; break }
            $current = ConvertTo-WBSidList $State.Security['Privilege Rights'][$Setting.Name]
            if ($current -eq (ConvertTo-WBSidList $Setting.Value)) { $status = 'Pass' }
        }
        'Audit' {
            if (-not $State) { $status = 'Unknown'; break }
            $current = $State.Audit[$Setting.Key.ToLowerInvariant()]
            # Setting Value is a bit mask: 1 success, 2 failure. 4 means "no auditing".
            if ("$current" -eq $Setting.Value) { $status = 'Pass' }
        }
    }
    [pscustomobject]@{
        Status = $status; Kind = $Setting.Kind; Scope = $Setting.Scope; Key = $Setting.Key; Name = $Setting.Name
        Expected = $Setting.Value; Current = $current; Gpo = $Setting.Gpo
    }
}

function Test-WBCompliance {
    <#
    .SYNOPSIS
    Compares this machine with a Microsoft security baseline. Changes nothing.
    .DESCRIPTION
    Account policy, user rights and audit settings need elevation; without it they are reported as Unknown.
    User-scope settings are checked for the signed-in user only.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Version,
        [bool]$DomainJoined = (Get-CimInstance Win32_ComputerSystem).PartOfDomain
    )
    $path = Get-WBBaselinePath -Version $Version
    if (-not $path) { throw "Baseline $Version is not downloaded. Run Install-WBBaseline -Version $Version." }
    $state = Get-WBSystemState
    foreach ($s in Get-WBBaselineSetting -BaselinePath $path -DomainJoined:$DomainJoined) { Compare-WBSetting $s $state }
}

function Export-WBReport {
    param([Parameter(Mandatory)][object[]]$Result, [Parameter(Mandatory)][string]$Path)
    if ([IO.Path]::GetExtension($Path) -eq '.csv') {
        # The module does not inherit the caller's ErrorActionPreference: a failed write must not look like success.
        $Result | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
        return
    }
    $style = '<style>body{font-family:Segoe UI,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px;font-size:13px}</style>'
    $summary = ($Result | Group-Object Status | ForEach-Object { "$($_.Name): $($_.Count)" }) -join ', '
    $Result | ConvertTo-Html -Head "<meta charset='utf-8'><title>WinBaseline report</title>$style" -PreContent "<h2>WinBaseline report</h2><p>$summary</p>" |
        Set-Content -LiteralPath $Path -Encoding UTF8 -ErrorAction Stop
}
