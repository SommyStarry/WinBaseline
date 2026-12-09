# Isolated so tests can mock the COM calls without touching the real Windows Update Agent.
function New-WBComObject {
    param([Parameter(Mandatory)][string]$Name)
    New-Object -ComObject $Name
}

function ConvertFrom-WBUpdateResultCode {
    # OperationResultCode from the Windows Update Agent API (IUpdateInstallationResult.ResultCode).
    param([int]$Code)
    switch ($Code) {
        2 { 'Succeeded' }
        3 { 'SucceededWithErrors' }
        4 { 'Failed' }
        5 { 'Aborted' }
        default { 'NotStarted' }
    }
}

function Get-WBWindowsUpdate {
    <#
    .SYNOPSIS
    Searches Windows Update for updates that are not installed yet.
    .DESCRIPTION
    Only searches; does not download or install anything, and does not require administrator rights. Pass the
    returned objects straight to Install-WBWindowsUpdate to install the ones that were picked.
    #>
    param([scriptblock]$OnProgress)
    if ($OnProgress) { & $OnProgress 'Searching for updates...' }
    $searcher = (New-WBComObject 'Microsoft.Update.Session').CreateUpdateSearcher()
    $found = $searcher.Search('IsInstalled=0 and IsHidden=0').Updates
    foreach ($u in $found) {
        [pscustomobject]@{
            UpdateID       = $u.Identity.UpdateID
            RevisionNumber = $u.Identity.RevisionNumber
            Title          = $u.Title
            Kb             = $(if ($u.KBArticleIDs.Count) { "KB$($u.KBArticleIDs.Item(0))" } else { '' })
            SizeMB         = [math]::Round($u.MaxDownloadSize / 1MB, 1)
            RebootRequired = $u.InstallationBehavior.RebootBehavior -ne 0
        }
    }
}

function Install-WBWindowsUpdate {
    <#
    .SYNOPSIS
    Downloads and installs the given updates (as returned by Get-WBWindowsUpdate) and reports the outcome.
    .DESCRIPTION
    Runs a fresh search and matches each entry by UpdateID and RevisionNumber, so the update objects from a
    separate Get-WBWindowsUpdate call never have to be reused directly. Updates that fail to download are
    reported as DownloadFailed and are not installed.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)][object[]]$Update,
        [scriptblock]$OnProgress
    )
    if (-not (Test-WBAdmin)) { throw 'Administrator rights are required.' }
    if (-not $PSCmdlet.ShouldProcess(($Update.Title -join ', '), 'Download and install')) { return }

    $session = New-WBComObject 'Microsoft.Update.Session'
    $found = $session.CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0').Updates
    $wanted = @($Update | ForEach-Object { "$($_.UpdateID)/$($_.RevisionNumber)" })

    $toDownload = New-WBComObject 'Microsoft.Update.UpdateColl'
    foreach ($u in $found) {
        if ("$($u.Identity.UpdateID)/$($u.Identity.RevisionNumber)" -in $wanted) {
            if (-not $u.EulaAccepted) { $u.AcceptEula() }
            [void]$toDownload.Add($u)
        }
    }
    if (-not $toDownload.Count) { return [pscustomobject]@{ Result = @(); RebootRequired = $false } }

    if ($OnProgress) { & $OnProgress "Downloading $($toDownload.Count) update(s)..." }
    $downloader = $session.CreateUpdateDownloader()
    $downloader.Updates = $toDownload
    $downloader.Download() | Out-Null

    $toInstall = New-WBComObject 'Microsoft.Update.UpdateColl'
    $results = @()
    foreach ($u in $toDownload) {
        if ($u.IsDownloaded) { [void]$toInstall.Add($u) }
        else { $results += [pscustomobject]@{ Title = $u.Title; ResultCode = 'DownloadFailed' } }
    }

    $rebootRequired = $false
    if ($toInstall.Count) {
        if ($OnProgress) { & $OnProgress "Installing $($toInstall.Count) update(s)..." }
        $installer = $session.CreateUpdateInstaller()
        $installer.Updates = $toInstall
        $installResult = $installer.Install()
        $rebootRequired = [bool]$installResult.RebootRequired
        $i = 0
        foreach ($u in $toInstall) {
            $results += [pscustomobject]@{
                Title      = $u.Title
                ResultCode = ConvertFrom-WBUpdateResultCode $installResult.GetUpdateResult($i).ResultCode
            }
            $i++
        }
    }
    [pscustomobject]@{ Result = $results; RebootRequired = $rebootRequired }
}
