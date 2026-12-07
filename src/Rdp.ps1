function Get-WBLocalAccountRdpDenial {
    <#
    .SYNOPSIS
    Returns the SIDs of the "Deny log on through Remote Desktop Services" right that cover local accounts,
    or $null if that right is not set at all.
    #>
    if (-not (Test-WBAdmin)) { throw 'Administrator rights are required.' }
    $dir = Join-Path (Initialize-WBDataRoot) ('tmp-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir | Out-Null
    try {
        $inf = Join-Path $dir 'secpol.inf'
        Invoke-WBNative secedit.exe @('/export', '/cfg', $inf, '/areas', 'USER_RIGHTS', '/quiet')
        $value = "$((Read-WBInfFile $inf)['Privilege Rights']['SeDenyRemoteInteractiveLogonRight'])".Trim()
        if (-not $value) { return @() }
        @($value -split ',' | Where-Object { $_ -match '^\*S-1-5-11[34]$' })
    } finally { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
}

# Writes a new comma-separated SID list for one Privilege Rights entry, inserting the line right after the
# section header when the right has no line of its own yet (secedit omits a right with nobody assigned to
# it), so there is never more than one line for the same right.
function Set-WBPrivilegeRightSidList {
    param(
        [Parameter(Mandatory)][string]$Dir,
        [Parameter(Mandatory)][string]$Inf,
        [Parameter(Mandatory)][string]$Right,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Value
    )
    $content = Get-Content $Inf
    $hasLine = @($content | Where-Object { $_.Trim() -match "^$Right\s*=" }).Count -gt 0
    $lines = if ($hasLine) {
        foreach ($line in $content) { if ($line.Trim() -match "^$Right\s*=") { "$Right = $Value" } else { $line } }
    } else {
        foreach ($line in $content) {
            $line
            if ($line.Trim() -eq '[Privilege Rights]') { "$Right = $Value" }
        }
    }
    $merged = Join-Path $Dir 'secpol-fix.inf'
    $lines | Set-Content $merged -Encoding Unicode
    Invoke-WBNative secedit.exe @('/configure', '/db', (Join-Path $Dir 'fix.sdb'), '/cfg', $merged, '/areas', 'USER_RIGHTS', '/overwrite', '/quiet')
}

function Enable-WBLocalAccountRdp {
    <#
    .SYNOPSIS
    Lets local accounts log on through Remote Desktop again.
    .DESCRIPTION
    The Microsoft baseline denies the "Local account" (and, if present, "Local account and member of
    Administrators group") SIDs the right to log on through Remote Desktop Services; it is meant for domain
    members, where domain accounts are used instead. On a workgroup computer that still needs RDP with
    local accounts, this removes only those two SIDs from the deny right and leaves everything else
    (including who the right still denies) untouched. It does not turn RDP on, require Network Level
    Authentication, or add anyone to the "Remote Desktop Users" group.

    Disable-WBLocalAccountRdp only ever restores "Local account" (the SID the Microsoft baseline itself
    sets): if "Local account and member of Administrators group" was denied from some other source, removing
    it here is not reversible through that function.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param()
    if (-not (Test-WBAdmin)) { throw 'Administrator rights are required.' }
    $dir = Join-Path (Initialize-WBDataRoot) ('tmp-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir | Out-Null
    try {
        $inf = Join-Path $dir 'secpol.inf'
        Invoke-WBNative secedit.exe @('/export', '/cfg', $inf, '/areas', 'USER_RIGHTS', '/quiet')
        $right = 'SeDenyRemoteInteractiveLogonRight'
        $current = "$((Read-WBInfFile $inf)['Privilege Rights'][$right])".Trim()
        $kept = @($current -split ',' | Where-Object { $_ -and $_ -notmatch '^\*S-1-5-11[34]$' })
        $new = $kept -join ','
        if ($new -eq $current) { return $false }
        if (-not $PSCmdlet.ShouldProcess($right, 'Allow local accounts to log on through Remote Desktop')) { return $false }
        Set-WBPrivilegeRightSidList -Dir $dir -Inf $inf -Right $right -Value $new
        $true
    } finally { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
}

function Disable-WBLocalAccountRdp {
    <#
    .SYNOPSIS
    Denies local accounts the right to log on through Remote Desktop again, matching the Microsoft baseline.
    .DESCRIPTION
    Adds the "Local account" SID back to the "Deny log on through Remote Desktop Services" right, the way
    the Microsoft baseline itself sets it, and leaves everything else in that right untouched. Use this once
    local accounts no longer need Remote Desktop on this computer. It is not a full undo of
    Enable-WBLocalAccountRdp: see that function's notes on "Local account and member of Administrators group".
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param()
    if (-not (Test-WBAdmin)) { throw 'Administrator rights are required.' }
    $dir = Join-Path (Initialize-WBDataRoot) ('tmp-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir | Out-Null
    try {
        $inf = Join-Path $dir 'secpol.inf'
        Invoke-WBNative secedit.exe @('/export', '/cfg', $inf, '/areas', 'USER_RIGHTS', '/quiet')
        $right = 'SeDenyRemoteInteractiveLogonRight'
        $sid = '*S-1-5-113'
        $current = "$((Read-WBInfFile $inf)['Privilege Rights'][$right])".Trim()
        $kept = @($current -split ',' | Where-Object { $_ })
        if ($sid -in $kept) { return $false }
        $new = ($kept + $sid) -join ','
        if (-not $PSCmdlet.ShouldProcess($right, 'Deny local accounts the right to log on through Remote Desktop')) { return $false }
        Set-WBPrivilegeRightSidList -Dir $dir -Inf $inf -Right $right -Value $new
        $true
    } finally { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
}
