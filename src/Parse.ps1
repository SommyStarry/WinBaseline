# Readers for the files inside a GPO backup, merged into one list of expected settings.

function New-WBSetting {
    param($Kind, $Scope, $Key, $Name, $Type, $Value, $Gpo)
    [pscustomobject]@{ Kind = $Kind; Scope = $Scope; Key = $Key; Name = $Name; Type = $Type; Value = $Value; Gpo = $Gpo }
}

# registry.pol: "PReg" header, version 1, then UTF-16LE records [key;name;type;size;data].
function Read-WBPolFile {
    param([Parameter(Mandatory)][string]$Path)
    $b = [IO.File]::ReadAllBytes($Path)
    if ($b.Length -lt 8 -or [Text.Encoding]::ASCII.GetString($b, 0, 4) -ne 'PReg') { throw "Not a registry.pol file: $Path" }
    $pos = 8
    $readText = {
        $start = $script:pos
        while ($b[$script:pos] -ne 0 -or $b[$script:pos + 1] -ne 0) { $script:pos += 2 }
        $text = [Text.Encoding]::Unicode.GetString($b, $start, $script:pos - $start)
        $script:pos += 2
        $text
    }
    $script:pos = $pos
    while ($script:pos -lt $b.Length) {
        $script:pos += 2                       # [
        $key = & $readText
        $script:pos += 2                       # ;
        $name = & $readText
        $script:pos += 2                       # ;
        $type = [BitConverter]::ToUInt32($b, $script:pos); $script:pos += 6
        $size = [BitConverter]::ToUInt32($b, $script:pos); $script:pos += 6
        $data = New-Object byte[] $size
        [Array]::Copy($b, $script:pos, $data, 0, $size)
        $script:pos += $size + 2               # data ]
        $value = switch ($type) {
            { $_ -in 1, 2 } { [Text.Encoding]::Unicode.GetString($data).TrimEnd([char]0) }
            4 { [BitConverter]::ToUInt32($data, 0) }
            7 { [Text.Encoding]::Unicode.GetString($data).TrimEnd([char]0) -replace "`0", '|' }
            11 { [BitConverter]::ToUInt64($data, 0) }
            default { [BitConverter]::ToString($data) }
        }
        [pscustomobject]@{ Key = $key; Name = $name; Type = [int]$type; Value = "$value" }
    }
}

# INI-style security template: returns an ordered table of sections, each an ordered table of key/value.
function Read-WBInfFile {
    param([Parameter(Mandatory)][string]$Path)
    $result = [ordered]@{}
    $section = $null
    foreach ($line in Get-Content -LiteralPath $Path) {
        $t = $line.Trim()
        if (-not $t -or $t.StartsWith(';')) { continue }
        if ($t -match '^\[(.+)\]$') {
            $section = $Matches[1]
            if (-not $result.Contains($section)) { $result[$section] = [ordered]@{} }
        } elseif ($section) {
            # [Service General Setting] uses "name",mode,"sddl"; the other sections use key = value.
            if ($section -eq 'Service General Setting') {
                $parts = $t -split ',', 3
                $result[$section][$parts[0].Trim('"')] = $parts[1].Trim()
            } else {
                $parts = $t -split '=', 2
                $value = if ($parts.Count -gt 1) { $parts[1].Trim() } else { '' }
                $result[$section][$parts[0].Trim()] = $value
            }
        }
    }
    $result
}

# LGPO text format: blocks of 4 lines (scope, key, value name, TYPE:data).
function Read-WBLgpoText {
    param([Parameter(Mandatory)][string]$Path)
    $lines = @(Get-Content -LiteralPath $Path | Where-Object { $_.Trim() -and -not $_.StartsWith(';') })
    for ($i = 0; $i + 3 -lt $lines.Count; $i += 4) {
        $type, $value = $lines[$i + 3] -split ':', 2
        [pscustomobject]@{
            Scope = $lines[$i].Trim(); Key = $lines[$i + 1].Trim(); Name = $lines[$i + 2].Trim()
            Type = $(if ($type -eq 'DWORD') { 4 } else { 1 }); Value = $value
        }
    }
}

# Converts a security template [Registry Values] entry ("MACHINE\...\Name = type,value") to a setting.
function ConvertFrom-WBInfRegistry {
    param([string]$FullName, [string]$Data, [string]$Gpo)
    $relative = $FullName -replace '^MACHINE\\', ''
    $split = $relative.LastIndexOf('\')
    $type, $value = $Data -split ',', 2
    $value = "$value".Trim('"')
    if ([int]$type -eq 7) { $value = $value -replace ',', '|' }
    New-WBSetting 'Registry' 'Computer' $relative.Substring(0, $split) $relative.Substring($split + 1) ([int]$type) $value $Gpo
}

# Keys the baseline empties before writing its own values ("**delvals."): all their values are lost on Apply.
function Get-WBClearedKey {
    param([Parameter(Mandatory)][string]$BaselinePath)
    foreach ($gpo in Get-WBGpoList -BaselinePath $BaselinePath) {
        foreach ($pair in @(@('Machine', 'Computer'), @('User', 'User'))) {
            $pol = Join-Path $gpo.Path "DomainSysvol\GPO\$($pair[0])\registry.pol"
            if (-not (Test-Path -LiteralPath $pol)) { continue }
            foreach ($r in Read-WBPolFile $pol) {
                if ($r.Name -eq '**delvals.') { [pscustomobject]@{ Scope = $pair[1]; Key = $r.Key } }
            }
        }
    }
}

# All settings a baseline expects on this kind of machine. Later GPOs and the non-domain delta override earlier ones.
function Get-WBBaselineSetting {
    param([Parameter(Mandatory)][string]$BaselinePath, [switch]$DomainJoined)
    $map = [ordered]@{}
    $add = { param($s) $map["$($s.Kind)|$($s.Scope)|$($s.Key)|$($s.Name)".ToLowerInvariant()] = $s }

    foreach ($gpo in Get-WBGpoList -BaselinePath $BaselinePath) {
        $root = Join-Path $gpo.Path 'DomainSysvol\GPO'
        foreach ($pair in @(@('Machine', 'Computer'), @('User', 'User'))) {
            $pol = Join-Path $root "$($pair[0])\registry.pol"
            if (Test-Path -LiteralPath $pol) {
                foreach ($r in Read-WBPolFile $pol) {
                    if ($r.Name -like '`*`*del.*') { & $add (New-WBSetting 'Registry' $pair[1] $r.Key $r.Name.Substring(6) 0 $null $gpo.Name) }
                    elseif ($r.Name -and -not $r.Name.StartsWith('**')) { & $add (New-WBSetting 'Registry' $pair[1] $r.Key $r.Name $r.Type $r.Value $gpo.Name) }
                }
            }
        }
        $inf = Join-Path $root 'Machine\microsoft\windows nt\SecEdit\GptTmpl.inf'
        if (Test-Path -LiteralPath $inf) {
            $t = Read-WBInfFile $inf
            foreach ($section in 'System Access', 'Privilege Rights', 'Service General Setting', 'Registry Values') {
                if (-not $t.Contains($section)) { continue }
                foreach ($k in $t[$section].Keys) {
                    $v = $t[$section][$k]
                    switch ($section) {
                        'System Access' { & $add (New-WBSetting 'Account' 'Computer' '' $k 0 $v $gpo.Name) }
                        'Privilege Rights' { & $add (New-WBSetting 'Right' 'Computer' '' $k 0 $v $gpo.Name) }
                        'Service General Setting' { & $add (New-WBSetting 'Service' 'Computer' '' $k 4 $v $gpo.Name) }
                        'Registry Values' { & $add (ConvertFrom-WBInfRegistry $k $v $gpo.Name) }
                    }
                }
            }
        }
        $audit = Join-Path $root 'Machine\microsoft\windows nt\Audit\audit.csv'
        if (Test-Path -LiteralPath $audit) {
            foreach ($row in Import-Csv -LiteralPath $audit) {
                & $add (New-WBSetting 'Audit' 'Computer' $row.'Subcategory GUID' $row.Subcategory 0 $row.'Setting Value' $gpo.Name)
            }
        }
    }

    if (-not $DomainJoined) {
        $config = Join-Path $BaselinePath 'Scripts\ConfigFiles'
        $delta = Read-WBInfFile (Join-Path $config 'DeltaForNonDomainJoined.inf')
        if ($delta.Contains('Privilege Rights')) {
            foreach ($k in $delta['Privilege Rights'].Keys) { & $add (New-WBSetting 'Right' 'Computer' '' $k 0 $delta['Privilege Rights'][$k] 'Non-domain delta') }
        }
        foreach ($r in Read-WBLgpoText (Join-Path $config 'DeltaForNonDomainJoined.txt')) {
            & $add (New-WBSetting 'Registry' $r.Scope $r.Key $r.Name $r.Type $r.Value 'Non-domain delta')
        }
    }
    $map.Values
}
