# Outdated software, as far as the public winget repository knows it. Needs the internet; only on request.

# winget prints a table with localized headers; the columns are fixed by where the header words start.
function ConvertFrom-WBWingetTable {
    param([string[]]$Line)
    $starts = $null
    for ($i = 0; $i -lt $Line.Count; $i++) {
        $text = "$($Line[$i])"
        if ($text -match '^-{10,}\s*$' -and $i -gt 0) {
            $header = $Line[$i - 1] -replace '^.*\r', ''
            $starts = @([regex]::Matches($header, '\S+') | ForEach-Object Index)
            continue
        }
        if (-not $starts -or $starts.Count -lt 4 -or $text.Length -le $starts[3]) { continue }
        # A data row has a space just before every column; summary sentences do not.
        if (@(1..3 | Where-Object { $text[$starts[$_] - 1] -ne ' ' }).Count) { continue }
        $cell = { param($n) $end = if ($n + 1 -lt $starts.Count) { [Math]::Min($starts[$n + 1], $text.Length) } else { $text.Length }; $text.Substring($starts[$n], $end - $starts[$n]).Trim() }
        $item = [pscustomobject]@{ Name = & $cell 0; Id = & $cell 1; Version = & $cell 2; Available = & $cell 3 }
        if ($item.Id -and $item.Available -and $item.Id -notmatch '\s') { $item }
    }
}

function Get-WBWingetPath {
    # Elevated, use only the copy in the protected package folder: the alias in the user profile can be replaced.
    $package = Get-AppxPackage Microsoft.DesktopAppInstaller -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($package) {
        $path = Join-Path $package.InstallLocation 'winget.exe'
        if (Test-Path $path) { return $path }
    }
    if (-not (Test-WBAdmin)) { (Get-Command winget.exe -ErrorAction SilentlyContinue).Source }
}

# "Nothing outdated" only when winget clearly answered; anything unclear is an error, hence Unknown.
function Get-WBWingetFinding {
    param([string[]]$Output, [int]$ExitCode)
    $items = @(ConvertFrom-WBWingetTable $Output)
    if ($items.Count) {
        return New-WBFinding 'outdated' 'Warning' ($items | ForEach-Object { "$($_.Name): $($_.Version) -> $($_.Available)" })
    }
    $said = "$($Output | Where-Object { "$_" -match '\p{L}{3}' } | Select-Object -Last 1)".Trim()
    if ($ExitCode -ne 0 -or -not $said -or @($Output | Where-Object { "$_" -match '^-{10,}' }).Count) {
        throw "winget gave no usable answer (exit code $ExitCode). Run 'winget upgrade' once by hand to see why. $said"
    }
    New-WBFinding 'outdated' 'OK' "winget: $said"
}

function Get-WBOutdatedFinding {
    Invoke-WBAuditCheck 'outdated' {
        $winget = Get-WBWingetPath
        if (-not $winget) { throw 'winget is not available for this account.' }
        $previous = [Console]::OutputEncoding
        try {
            [Console]::OutputEncoding = [Text.Encoding]::UTF8
            $ErrorActionPreference = 'Continue'
            # Only the community repository: its index is downloaded and compared on this computer.
            $output = @(& $winget upgrade --source winget --disable-interactivity)
            $code = $LASTEXITCODE
        } finally { [Console]::OutputEncoding = $previous }
        Get-WBWingetFinding -Output $output -ExitCode $code
    }
}
