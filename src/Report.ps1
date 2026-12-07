# The audit report: totals first, then details by category. Every value is HTML-encoded.

function Get-WBCategory {
    param($Setting)
    switch ($Setting.Kind) {
        'Account' { return 'account' }
        'Right' { return 'rights' }
        'Audit' { return 'audit' }
        'Service' { return 'services' }
    }
    $gpo = "$($Setting.Gpo)"
    $key = "$($Setting.Key)"
    if ($gpo -like '*Internet Explorer*') { return 'browser' }
    if ($gpo -like '*BitLocker*' -or $key -match '\\FVE($|\\)|RemovableStorageDevices') { return 'bitlocker' }
    if ($gpo -like '*Credential Guard*' -or $key -match 'DeviceGuard') { return 'credential' }
    if ($gpo -like '*Defender*' -or $key -match 'Windows Defender') { return 'defender' }
    if ($key -match 'WindowsFirewall') { return 'firewall' }
    if ($key -match 'Terminal Services|\\WinRM') { return 'remote' }
    if ($key -match 'Lanman|Netlogon|\\Lsa($|\\)|Tcpip|NetBT|\\LDAP|Kerberos|NetworkProvider|DNSClient') { return 'network' }
    'other'
}

function ConvertTo-WBReportHtml {
    param(
        [Parameter(Mandatory)][object[]]$Result,
        [string]$Version,
        [ValidateSet('en', 'ru', 'uk')][string]$Language = 'en',
        $Audit,
        [string]$Computer = $env:COMPUTERNAME
    )
    $text = (Get-Content (Join-Path $script:ModuleRoot 'data\report.json') -Raw -Encoding UTF8 | ConvertFrom-Json).$Language
    $e = { param($value) [System.Net.WebUtility]::HtmlEncode([string]$value) }
    $count = { param($items, $status) @($items | Where-Object Status -eq $status).Count }
    $order = 'account', 'rights', 'audit', 'services', 'defender', 'firewall', 'bitlocker', 'credential', 'network', 'remote', 'browser', 'other'
    $groups = @{}
    foreach ($r in $Result) {
        $category = Get-WBCategory $r
        if (-not $groups.ContainsKey($category)) { $groups[$category] = New-Object System.Collections.Generic.List[object] }
        $groups[$category].Add($r)
    }
    $present = @($order | Where-Object { $groups.ContainsKey($_) })

    $table = {
        param($items)
        $rows = foreach ($r in $items) {
            $expected = if ($null -eq $r.Expected) { $text.absent } else { $r.Expected }
            $current = if ($null -eq $r.Current) { $text.absent } else { $r.Current }
            $name = if ($r.Key -and $r.Kind -eq 'Registry') { "<b>$(& $e $r.Name)</b><br><small>$(& $e $r.Key)</small>" } else { "<b>$(& $e $r.Name)</b>" }
            "<tr><td>$name</td><td>$(& $e $expected)</td><td>$(& $e $current)</td><td>$(& $e $r.Gpo)</td></tr>"
        }
        "<table class='details'><tr><th>$($text.setting)</th><th>$($text.expected)</th><th>$($text.current)</th><th>$($text.source)</th></tr>$($rows -join '')</table>"
    }
    $section = {
        param($status, $title, $open)
        "<h2>$title</h2>"
        $found = $false
        foreach ($category in $present) {
            $items = @($groups[$category] | Where-Object Status -eq $status | Sort-Object Key, Name)
            if (-not $items.Count) { continue }
            $found = $true
            "<details$(if ($open) { ' open' })><summary>$($text.$category) ($($items.Count))</summary>$(& $table $items)</details>"
        }
        if (-not $found) { "<p>$($text.none)</p>" }
    }

    $total = @($Result).Count
    $failed = & $count $Result 'Fail'
    $unknown = & $count $Result 'Unknown'
    $summaryRows = foreach ($category in $present) {
        $items = $groups[$category]
        $f = & $count $items 'Fail'
        $u = & $count $items 'Unknown'
        $class = if ($f) { 'bad' } elseif ($u) { 'warn' } else { 'good' }
        "<tr class='$class'><td>$($text.$category)</td><td>$(& $count $items 'Pass') / $($items.Count)</td><td>$f</td><td>$u</td></tr>"
    }
    $build = (Get-WBRegistryValue 'Computer' 'SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'CurrentBuildNumber').Value
    $style = 'body{font-family:Segoe UI,sans-serif;max-width:1100px;margin:24px auto;padding:0 16px;color:#1b1b1b}' +
        'table{border-collapse:collapse;width:100%;margin:8px 0}td,th{border:1px solid #d0d0d0;padding:5px 9px;font-size:13px;text-align:left;vertical-align:top;word-break:break-word}' +
        'th{background:#f3f3f3}.bad td:first-child{border-left:5px solid #c62828}.warn td:first-child{border-left:5px solid #e0a100}.good td:first-child{border-left:5px solid #2e7d32}' +
        '.Problem td:first-child{border-left:5px solid #c62828}.Warning td:first-child{border-left:5px solid #e0a100}.OK td:first-child{border-left:5px solid #2e7d32}' +
        '.badge{display:inline-block;padding:3px 10px;border-radius:4px;background:#eee;font-weight:600}.badge.Problem{background:#fde7e9}.badge.Warning{background:#fff4ce}.badge.OK{background:#e6f4ea}' +
        '.total{font-size:20px;font-weight:600}small{color:#666}summary{cursor:pointer;font-weight:600;margin:8px 0}'

    @(
        "<!DOCTYPE html><html lang='$Language'><head><meta charset='utf-8'><title>WinBaseline: $(& $e $Computer)</title><style>$style</style></head><body>"
        "<h1>$($text.title): $(& $e $Computer)</h1>"
        "<p>$($text.baseline) $(& $e $Version)<br>$($text.build): $(& $e $build)<br>$($text.created): $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>"
        "<p><small>$($text.confidential)</small></p>"
        if ($Audit) { ConvertTo-WBAuditHtml -Audit $Audit -Language $Language }
        "<p class='total'>$($text.total -f (& $count $Result 'Pass'), $total)<br>$($text.notConfigured -f $failed, $total)$(if ($unknown) { '<br>' + ($text.unknown -f $unknown, $total) })</p>"
        "<table><tr><th>$($text.category)</th><th>$($text.pass)</th><th>$($text.fail)</th><th>$($text.skip)</th></tr>$($summaryRows -join '')</table>"
        & $section 'Fail' $text.failTitle $true
        if ($unknown) { & $section 'Unknown' $text.unknownTitle $false }
        & $section 'Pass' $text.passTitle $false
        "<script type=`"application/json`" id=`"winbaseline-data`">$(ConvertTo-WBSnapshot -Result $Result -Audit $Audit -Computer $Computer -Version $Version)</script>"
        '</body></html>'
    ) -join "`n"
}

# Findings keep English details (reports in different languages stay comparable); they are translated when shown.
function ConvertTo-WBLocalText {
    param([string]$Text, [object[]]$Phrase, $Word)
    foreach ($p in $Phrase) {
        $m = [regex]::Match($Text, $p.p)
        if (-not $m.Success) { continue }
        $out = $p.t
        # Highest number first, so that {1} does not touch {10}.
        for ($i = $m.Groups.Count - 1; $i -ge 1; $i--) {
            $value = $m.Groups[$i].Value
            if ($Word -and $Word.PSObject.Properties[$value]) { $value = $Word.$value }
            $out = $out.Replace("{$i}", $value)
        }
        return $out
    }
    $Text
}

# Findings (problems first) and inventory.
function ConvertTo-WBAuditHtml {
    param([Parameter(Mandatory)]$Audit, [string]$Language)
    $audit_ = (Get-Content (Join-Path $script:ModuleRoot 'data\audit.json') -Raw -Encoding UTF8 | ConvertFrom-Json).$Language
    $label = $audit_.labels
    $e = { param($value) [System.Net.WebUtility]::HtmlEncode([string]$value) }
    $statuses = 'Problem', 'Warning', 'Unknown', 'Info', 'OK'

    "<h2>$($label.heading)</h2>"
    if (-not $Audit.Elevated) { "<p><b>$($label.limited)</b></p>" }
    $counts = foreach ($status in $statuses) {
        $number = @($Audit.Findings | Where-Object Status -eq $status).Count
        "<span class='badge $status'>$($label.$status): $number</span>"
    }
    "<p>$($counts -join ' ')</p>"
    foreach ($status in $statuses) {
        $items = @($Audit.Findings | Where-Object Status -eq $status)
        if (-not $items.Count) { continue }
        $rows = foreach ($f in $items) {
            $check = $audit_.checks.($f.Id)
            $found = (@($f.Detail) | Where-Object { $_ } | ForEach-Object { & $e (ConvertTo-WBLocalText $_ @($audit_.phrases) $audit_.words) }) -join '<br>'
            if (-not $found) { $found = '&mdash;' }
            $advice = if ($status -in 'Problem', 'Warning') { "<td>$($check[1])</td><td>$($check[2])</td>" } else { '' }
            "<tr class='$status'><td><b>$($check[0])</b></td><td>$found</td>$advice</tr>"
        }
        $head = if ($status -in 'Problem', 'Warning') { "<th>$($label.risk)</th><th>$($label.action)</th>" } else { '' }
        $open = if ($status -ne 'OK') { ' open' } else { '' }
        "<details$open><summary>$($label.$status) ($($items.Count))</summary><table><tr><th></th><th>$($label.found)</th>$head</tr>$($rows -join '')</table></details>"
    }

    "<h2>$($label.inventory)</h2><table>"
    foreach ($key in $Audit.Inventory.Keys) { "<tr><th>$($label.$key)</th><td>$(& $e $Audit.Inventory[$key])</td></tr>" }
    '</table>'
    $software = foreach ($s in $Audit.Software) { "<tr><td>$(& $e $s.Name)</td><td>$(& $e $s.Version)</td><td>$(& $e $s.Publisher)</td></tr>" }
    "<details><summary>$($label.software) ($(@($Audit.Software).Count))</summary><table><tr><th>$($label.name)</th><th>$($label.version)</th><th>$($label.publisher)</th></tr>$($software -join '')</table></details>"
    "<h2>$($label.baselineHeading)</h2>"
}

function Export-WBReport {
    <#
    .SYNOPSIS
    Saves a check result: a readable HTML audit report, or all rows as CSV.
    #>
    param(
        [Parameter(Mandatory)][object[]]$Result,
        [Parameter(Mandatory)][string]$Path,
        [string]$Version,
        [ValidateSet('en', 'ru', 'uk')][string]$Language = 'en',
        # Result of Get-WBAudit; adds findings and inventory to the HTML report.
        $Audit,
        # Replace computer, user and domain names, SIDs and addresses.
        [switch]$Anonymize
    )
    $computer = $env:COMPUTERNAME
    if ($Anonymize) {
        $safe = Protect-WBReportData -Result $Result -Audit $Audit
        $Result = $safe.Result; $Audit = $safe.Audit; $computer = '<computer>'
    }
    # The module does not inherit the caller's ErrorActionPreference: a failed write must not look like success.
    if ([IO.Path]::GetExtension($Path) -eq '.csv') {
        $Result | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
        return
    }
    ConvertTo-WBReportHtml -Result $Result -Version $Version -Language $Language -Audit $Audit -Computer $computer |
        Set-Content -LiteralPath $Path -Encoding UTF8 -ErrorAction Stop
}
