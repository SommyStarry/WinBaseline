# Entry points for a caller that runs module functions in a background runspace.

function Invoke-WBCheck {
    <#
    .SYNOPSIS
    Downloads the baseline if needed and returns the sorted compliance result.
    #>
    param([Parameter(Mandatory)][string]$Version)
    if (-not (Get-WBBaselinePath -Version $Version)) { Install-WBBaseline -Version $Version | Out-Null }
    Test-WBCompliance -Version $Version | Sort-Object Status, Kind, Name
}

function Invoke-WBOperation {
    <#
    .SYNOPSIS
    Runs one of the listed functions, sending its progress messages to a queue another thread can read.
    #>
    param(
        [Parameter(Mandatory)]
        [ValidateSet('Install-WBBaseline', 'Invoke-WBCheck', 'Invoke-WBBaseline', 'Restore-WBState',
            'Enable-WBAppLocker', 'Disable-WBAppLocker', 'Get-WBAppLockerEvent', 'Get-WBAppLockerCandidate', 'Get-WBAudit',
            'Enable-WBLocalAccountRdp', 'Disable-WBLocalAccountRdp', 'Get-WBWindowsUpdate', 'Install-WBWindowsUpdate')]
        [string]$Name,
        [hashtable]$Parameter = @{},
        [System.Collections.Concurrent.ConcurrentQueue[string]]$ProgressQueue
    )
    $arguments = $Parameter.Clone()
    if ($ProgressQueue -and (Get-Command $Name).Parameters.ContainsKey('OnProgress')) {
        $arguments.OnProgress = { param($message) $ProgressQueue.Enqueue([string]$message) }.GetNewClosure()
    }
    & $Name @arguments
}
