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
        [ValidateSet('en', 'ru', 'uk')][string]$Language = 'en'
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
        '.total{font-size:20px;font-weight:600}small{color:#666}summary{cursor:pointer;font-weight:600;margin:8px 0}'

    @(
        "<!DOCTYPE html><html lang='$Language'><head><meta charset='utf-8'><title>WinBaseline: $(& $e $env:COMPUTERNAME)</title><style>$style</style></head><body>"
        "<h1>$($text.title): $(& $e $env:COMPUTERNAME)</h1>"
        "<p>$($text.baseline) $(& $e $Version)<br>$($text.build): $(& $e $build)<br>$($text.created): $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>"
        "<p><small>$($text.confidential)</small></p>"
        "<p class='total'>$($text.total -f (& $count $Result 'Pass'), $total)<br>$($text.notConfigured -f $failed, $total)$(if ($unknown) { '<br>' + ($text.unknown -f $unknown, $total) })</p>"
        "<table><tr><th>$($text.category)</th><th>$($text.pass)</th><th>$($text.fail)</th><th>$($text.skip)</th></tr>$($summaryRows -join '')</table>"
        & $section 'Fail' $text.failTitle $true
        if ($unknown) { & $section 'Unknown' $text.unknownTitle $false }
        & $section 'Pass' $text.passTitle $false
        '</body></html>'
    ) -join "`n"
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
        [ValidateSet('en', 'ru', 'uk')][string]$Language = 'en'
    )
    # The module does not inherit the caller's ErrorActionPreference: a failed write must not look like success.
    if ([IO.Path]::GetExtension($Path) -eq '.csv') {
        $Result | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
        return
    }
    ConvertTo-WBReportHtml -Result $Result -Version $Version -Language $Language |
        Set-Content -LiteralPath $Path -Encoding UTF8 -ErrorAction Stop
}
