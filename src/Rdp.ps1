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
        $lines = foreach ($line in Get-Content $inf) {
            if ($line.Trim() -match "^$right\s*=") { "$right = $new" } else { $line }
        }
        $merged = Join-Path $dir 'secpol-fix.inf'
        $lines | Set-Content $merged -Encoding Unicode
        Invoke-WBNative secedit.exe @('/configure', '/db', (Join-Path $dir 'fix.sdb'), '/cfg', $merged, '/areas', 'USER_RIGHTS', '/overwrite', '/quiet')
        $true
    } finally { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
}

function Disable-WBLocalAccountRdp {
    <#
    .SYNOPSIS
    Denies local accounts the right to log on through Remote Desktop again, matching the Microsoft baseline.
    .DESCRIPTION
    The reverse of Enable-WBLocalAccountRdp: adds the "Local account" SID back to the "Deny log on through
    Remote Desktop Services" right, the way the Microsoft baseline sets it, and leaves everything else in
    that right untouched. Use this once local accounts no longer need Remote Desktop on this computer.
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
        $lines = if ($current) {
            foreach ($line in Get-Content $inf) {
                if ($line.Trim() -match "^$right\s*=") { "$right = $new" } else { $line }
            }
        } else {
            foreach ($line in Get-Content $inf) {
                $line
                if ($line.Trim() -eq '[Privilege Rights]') { "$right = $new" }
            }
        }
        $merged = Join-Path $dir 'secpol-fix.inf'
        $lines | Set-Content $merged -Encoding Unicode
        Invoke-WBNative secedit.exe @('/configure', '/db', (Join-Path $dir 'fix.sdb'), '/cfg', $merged, '/areas', 'USER_RIGHTS', '/overwrite', '/quiet')
        $true
    } finally { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
}
