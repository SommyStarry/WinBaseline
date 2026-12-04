$script:ModuleRoot = $PSScriptRoot

foreach ($file in 'Source', 'Parse', 'Compliance', 'Apply', 'AppLocker') { . (Join-Path $PSScriptRoot "src\$file.ps1") }

Export-ModuleMember -Function Test-WBAdmin, Get-WBUserDesktop,Get-WBSource, Get-WBMatchingVersion, Install-WBBaseline, Get-WBBaselinePath,
    Get-WBBaselineSetting, Test-WBCompliance, Export-WBReport, Invoke-WBBaseline, Get-WBBackup, Get-WBBackupInfo, Compare-WBBackup, Restore-WBState,
    Get-WBAppLockerXml, Enable-WBAppLocker, Disable-WBAppLocker, Test-WBAppLockerBackup, Get-WBAppLockerEvent
