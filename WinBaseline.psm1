$script:ModuleRoot = $PSScriptRoot

foreach ($file in 'Source', 'Parse', 'Compliance', 'Report', 'Audit', 'Traces', 'Software', 'Privacy', 'Diff', 'Apply', 'AppLocker', 'AppLockerRules', 'Rdp', 'WindowsUpdate', 'Operation') { . (Join-Path $PSScriptRoot "src\$file.ps1") }

Export-ModuleMember -Function Test-WBAdmin, Get-WBDefaultLanguage, Get-WBUserDesktop, Get-WBLogPath, Write-WBLog, Invoke-WBCheck, Invoke-WBOperation, Get-WBAudit, Export-WBComparison, Get-WBSource, Get-WBMatchingVersion, Install-WBBaseline, Get-WBBaselinePath,
    Get-WBBaselineSetting, Test-WBCompliance, Export-WBReport, Invoke-WBBaseline, Get-WBBackup, Get-WBBackupInfo, Compare-WBBackup, Restore-WBState,
    Get-WBAppLockerXml, Enable-WBAppLocker, Disable-WBAppLocker, Test-WBAppLockerBackup, Get-WBAppLockerEvent,
    Get-WBAppLockerCandidate, Get-WBAppLockerRule, Add-WBAppLockerRule, Remove-WBAppLockerRule, Export-WBAppLockerRule, Import-WBAppLockerRule,
    Get-WBLocalAccountRdpDenial, Enable-WBLocalAccountRdp, Disable-WBLocalAccountRdp, Get-WBWindowsUpdate, Install-WBWindowsUpdate
