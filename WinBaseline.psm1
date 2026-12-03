$script:ModuleRoot = $PSScriptRoot

foreach ($file in 'Source', 'Parse', 'Compliance', 'Apply') { . (Join-Path $PSScriptRoot "src\$file.ps1") }

Export-ModuleMember -Function Test-WBAdmin, Get-WBSource, Get-WBMatchingVersion, Install-WBBaseline, Get-WBBaselinePath,
    Get-WBBaselineSetting, Test-WBCompliance, Export-WBReport, Invoke-WBBaseline, Get-WBBackup, Restore-WBState
