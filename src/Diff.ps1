# Every HTML report carries its data, so that two reports can be compared later.

function ConvertTo-WBSnapshot {
    param([object[]]$Result, $Audit, [string]$Computer, [string]$Version)
    $data = [ordered]@{
        computer = $Computer
        created  = (Get-Date).ToString('yyyy-MM-dd HH:mm')
        baseline = $Version
        settings = @($Result | ForEach-Object { [ordered]@{ id = "$($_.Kind)|$($_.Scope)|$($_.Key)|$($_.Name)"; status = $_.Status; current = $_.Current } })
        findings = @($(if ($Audit) { $Audit.Findings | ForEach-Object { [ordered]@{ id = $_.Id; status = $_.Status; detail = @($_.Detail) } } }))
        software = @($(if ($Audit) { $Audit.Software | ForEach-Object { [ordered]@{ name = $_.Name; version = $_.Version } } }))
    }
    # "<" must not appear inside a script element.
    (ConvertTo-Json $data -Depth 5 -Compress).Replace('<', '\u003c')
}

function Read-WBSnapshot {
    param([Parameter(Mandatory)][string]$Path)
    $html = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction Stop
    $match = [regex]::Match($html, '(?s)<script type="application/json" id="winbaseline-data">(.*?)</script>')
    if (-not $match.Success) { throw "$Path is not a WinBaseline report with comparison data." }
    $match.Groups[1].Value | ConvertFrom-Json
}

function Compare-WBSnapshot {
    param([Parameter(Mandatory)]$Old, [Parameter(Mandatory)]$New)
    $change = { param($area, $name, $before, $after) [pscustomobject]@{ Area = $area; Name = $name; Before = $before; After = $after } }
    $index = { param($items, $key) $table = @{}; foreach ($i in $items) { if ($i) { $table["$($i.$key)"] = $i } }; $table }

    $a = & $index $Old.settings 'id'; $b = & $index $New.settings 'id'
    foreach ($id in @($a.Keys) + @($b.Keys) | Sort-Object -Unique) {
        if ($a[$id].status -ne $b[$id].status) { & $change 'settings' $id $a[$id].status $b[$id].status }
    }

    # Lists whose content matters even when the verdict stays the same. Others contain ages that change daily.
    $listed = 'admins', 'accounts', 'shares', 'exclusions', 'tasks', 'unsigned', 'sysinternals', 'kms', 'outdated', 'ports'
    $a = & $index $Old.findings 'id'; $b = & $index $New.findings 'id'
    foreach ($id in @($a.Keys) + @($b.Keys) | Sort-Object -Unique) {
        $before = $a[$id]; $after = $b[$id]
        # This check is optional: absent from one report means it was not requested, not that something changed.
        if ($id -eq 'outdated' -and (-not $before -or -not $after)) { continue }
        if ($before.status -ne $after.status) { & $change 'findings' $id $before.status $after.status }
        if ($id -in $listed -and $before -and $after) {
            foreach ($line in @($after.detail) | Where-Object { $_ -and @($before.detail) -notcontains $_ -and $_ -notlike 'Files checked:*' }) { & $change 'findings' $id '' $line }
            foreach ($line in @($before.detail) | Where-Object { $_ -and @($after.detail) -notcontains $_ -and $_ -notlike 'Files checked:*' }) { & $change 'findings' $id $line '' }
        }
    }

    # One name can be installed in several versions.
    $versions = { param($items) $table = @{}; foreach ($i in $items) { if ($i) { $table["$($i.name)"] = @($table["$($i.name)"]) + "$($i.version)" | Where-Object { $_ -ne $null } } }; $table }
    $a = & $versions $Old.software; $b = & $versions $New.software
    # Software is compared only when both reports contain an inventory.
    if ($a.Count -and $b.Count) {
        foreach ($name in @($a.Keys) + @($b.Keys) | Sort-Object -Unique) {
            $before = if ($a.ContainsKey($name)) { (@($a[$name]) | Sort-Object) -join ', ' } else { $null }
            $after = if ($b.ContainsKey($name)) { (@($b[$name]) | Sort-Object) -join ', ' } else { $null }
            if ($a.ContainsKey($name) -ne $b.ContainsKey($name) -or $before -ne $after) { & $change 'software' $name $before $after }
        }
    }
}

function Export-WBComparison {
    <#
    .SYNOPSIS
    Writes an HTML page listing what changed between two WinBaseline HTML reports. Returns the number of changes.
    #>
    param(
        [Parameter(Mandatory)][string]$OldPath,
        [Parameter(Mandatory)][string]$NewPath,
        [Parameter(Mandatory)][string]$Path,
        [ValidateSet('en', 'ru', 'uk')][string]$Language = 'en'
    )
    $old = Read-WBSnapshot $OldPath
    $new = Read-WBSnapshot $NewPath
    if (($old.computer -eq '<computer>') -ne ($new.computer -eq '<computer>')) {
        throw 'A report without names cannot be compared with a full one: every hidden name would look like a change. Use two reports of the same kind.'
    }
    $text = (Get-Content (Join-Path $script:ModuleRoot 'data\report.json') -Raw -Encoding UTF8 | ConvertFrom-Json).$Language
    $titles = (Get-Content (Join-Path $script:ModuleRoot 'data\audit.json') -Raw -Encoding UTF8 | ConvertFrom-Json).$Language.checks
    $e = { param($value) [System.Net.WebUtility]::HtmlEncode([string]$value) }
    $changes = @(Compare-WBSnapshot -Old $old -New $new)

    $sections = foreach ($area in 'findings', 'settings', 'software') {
        $items = @($changes | Where-Object Area -eq $area)
        if (-not $items.Count) { continue }
        $rows = foreach ($c in $items) {
            $name = if ($area -eq 'findings' -and $titles.($c.Name)) { $titles.($c.Name)[0] } else { $c.Name }
            "<tr><td>$(& $e $name)</td><td>$(& $e $c.Before)</td><td>$(& $e $c.After)</td></tr>"
        }
        "<h2>$($text."diff_$area") ($($items.Count))</h2><table><tr><th>$($text.setting)</th><th>$($text.before)</th><th>$($text.after)</th></tr>$($rows -join '')</table>"
    }
    $notes = @()
    if ($old.computer -ne $new.computer) { $notes += $text.otherComputer }
    if ($old.baseline -ne $new.baseline) { $notes += $text.otherBaseline }
    if (-not @($old.findings).Count -or -not @($new.findings).Count) { $notes += $text.noAudit }
    $style = 'body{font-family:Segoe UI,sans-serif;max-width:1100px;margin:24px auto;padding:0 16px}table{border-collapse:collapse;width:100%}td,th{border:1px solid #d0d0d0;padding:5px 9px;font-size:13px;text-align:left;vertical-align:top;word-break:break-word}th{background:#f3f3f3}'
    @(
        "<!DOCTYPE html><html lang='$Language'><head><meta charset='utf-8'><title>WinBaseline</title><style>$style</style></head><body><h1>$($text.diffTitle)</h1>"
        "<p>$($text.before): $(& $e $old.computer), $(& $e $old.created), $(& $e $old.baseline)<br>$($text.after): $(& $e $new.computer), $(& $e $new.created), $(& $e $new.baseline)</p>"
        "<p><small>$($text.confidential)</small></p>"
        $notes | ForEach-Object { "<p><b>$_</b></p>" }
        if ($changes.Count) { $sections } else { "<p>$($text.noChanges)</p>" }
        '</body></html>'
    ) | Set-Content -LiteralPath $Path -Encoding UTF8 -ErrorAction Stop
    $changes.Count
}
