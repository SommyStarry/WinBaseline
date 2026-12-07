# A copy of the results with names removed. It reduces what a report reveals; it cannot promise there is nothing left.

function Get-WBKnownName {
    $names = @{}
    $add = { param($value, $with) if ($value -and "$value".Length -ge 3 -and -not $names.ContainsKey("$value")) { $names["$value"] = $with } }
    & $add $env:COMPUTERNAME '<computer>'
    $computer = Get-CimInstance Win32_ComputerSystem
    if ($computer.PartOfDomain) { & $add $computer.Domain '<domain>'; & $add $computer.Domain.Split('.')[0] '<domain>' }
    & $add $env:USERNAME '<user>'
    foreach ($u in Get-LocalUser -ErrorAction SilentlyContinue) {
        if ("$($u.SID)" -notmatch '-50[0134]$') { & $add $u.Name '<user>' }
    }
    foreach ($folder in Get-ChildItem (Split-Path $env:PUBLIC) -Directory -ErrorAction SilentlyContinue) {
        if ($folder.Name -notin 'Public', 'Default') { & $add $folder.Name '<user>' }
    }
    $names
}

function Hide-WBText {
    param($Text, [hashtable]$Name)
    if ($null -eq $Text) { return $null }
    $result = "$Text"
    $result = $result -replace 'S-1-(5-21|12-1)-[\d-]+', '<sid>'
    $result = $result -replace '(?i)([A-Z]:\\Users\\)(?!Public\\)[^\\\]";]+', '$1<user>'
    # Longest first, so that a name containing another one is replaced whole.
    foreach ($key in $Name.Keys | Sort-Object Length -Descending) {
        $result = $result -replace [regex]::Escape($key), $Name[$key]
    }
    $result -replace '\b(\d{1,3}\.){3}\d{1,3}\b', '<address>'
}

# Returns anonymized copies; the originals are not touched.
function Protect-WBReportData {
    param([object[]]$Result, $Audit, [hashtable]$Name = (Get-WBKnownName))
    $rows = foreach ($r in $Result) {
        $copy = $r.PSObject.Copy()
        $copy.Expected = Hide-WBText $r.Expected $Name
        $copy.Current = Hide-WBText $r.Current $Name
        $copy
    }
    $safe = $null
    if ($Audit) {
        $findings = foreach ($f in $Audit.Findings) {
            $detail = @($f.Detail)
            # These lists consist of names, so only their size is kept.
            if ($f.Id -in 'admins', 'accounts', 'shares', 'exclusions' -and $f.Status -ne 'Unknown') {
                # Summary lines carry no names and stay.
                $summary = '^(Enabled accounts: \d+|No exclusions|No shared folders)$'
                $names = @($detail | Where-Object { $_ -and $_ -notmatch $summary })
                $detail = @($detail | Where-Object { $_ -match $summary }) + @(if ($names.Count -or -not @($detail | Where-Object { $_ -match $summary }).Count) { "Entries: $($names.Count)" })
            }
            else { $detail = @($detail | ForEach-Object { (Hide-WBText $_ $Name) -replace '^KMS server: .*', 'KMS server: <hidden>' }) }
            [pscustomobject]@{ Id = $f.Id; Status = $f.Status; Detail = $detail }
        }
        $inventory = [ordered]@{}
        foreach ($key in $Audit.Inventory.Keys) { $inventory[$key] = Hide-WBText $Audit.Inventory[$key] $Name }
        $inventory['domain'] = '<hidden>'
        $software = foreach ($s in $Audit.Software) { [pscustomobject]@{ Name = Hide-WBText $s.Name $Name; Version = $s.Version; Publisher = Hide-WBText $s.Publisher $Name } }
        $safe = [pscustomobject]@{ Elevated = $Audit.Elevated; Inventory = $inventory; Software = @($software); Findings = @($findings) }
    }
    [pscustomobject]@{ Result = @($rows); Audit = $safe }
}
