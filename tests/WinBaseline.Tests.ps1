# Pester 3.4 (ships with Windows PowerShell 5.1). Changes nothing on the machine.
Import-Module (Join-Path $PSScriptRoot '..\WinBaseline.psm1') -Force

InModuleScope WinBaseline {
    Describe 'Read-WBPolFile' {
        It 'reads DWORD and string records' {
            $stream = New-Object IO.MemoryStream
            $w = New-Object IO.BinaryWriter($stream)
            $u = [Text.Encoding]::Unicode
            $w.Write([Text.Encoding]::ASCII.GetBytes('PReg')); $w.Write([uint32]1)
            foreach ($rec in @(@('Software\A', 'Num', 4, [BitConverter]::GetBytes([uint32]5)), @('Software\B', 'Text', 1, $u.GetBytes("hi`0")))) {
                $w.Write($u.GetBytes("[$($rec[0])`0;$($rec[1])`0;"))
                $w.Write([uint32]$rec[2]); $w.Write($u.GetBytes(';'))
                $w.Write([uint32]$rec[3].Length); $w.Write($u.GetBytes(';'))
                $w.Write([byte[]]$rec[3]); $w.Write($u.GetBytes(']'))
            }
            $file = Join-Path $TestDrive 'registry.pol'
            [IO.File]::WriteAllBytes($file, $stream.ToArray())
            $result = @(Read-WBPolFile $file)
            $result.Count | Should Be 2
            $result[0].Value | Should Be '5'
            $result[1].Key | Should Be 'Software\B'
            $result[1].Value | Should Be 'hi'
        }
    }

    Describe 'Security template parsing' {
        It 'converts a registry entry' {
            $s = ConvertFrom-WBInfRegistry 'MACHINE\System\X\Name' '4,1' 'gpo'
            $s.Key | Should Be 'System\X'
            $s.Name | Should Be 'Name'
            $s.Value | Should Be '1'
        }
        It 'keeps empty user rights' {
            $file = Join-Path $TestDrive 'a.inf'
            "[Privilege Rights]`r`nSeTcbPrivilege =`r`nSeDebugPrivilege = *S-1-5-32-544" | Set-Content $file
            $t = Read-WBInfFile $file
            $t['Privilege Rights']['SeTcbPrivilege'] | Should Be ''
            $t['Privilege Rights']['SeDebugPrivilege'] | Should Be '*S-1-5-32-544'
        }
    }

    Describe 'Comparison' {
        It 'treats SID order as irrelevant' {
            ConvertTo-WBSidList '*S-1-5-32-545,*S-1-5-32-544' | Should Be (ConvertTo-WBSidList '*S-1-5-32-544,*S-1-5-32-545')
        }
        It 'reports Unknown without elevated state' {
            $s = New-WBSetting 'Account' 'Computer' '' 'MinimumPasswordLength' 0 '14' 'gpo'
            (Compare-WBSetting $s $null).Status | Should Be 'Unknown'
        }
        It 'passes a value that must be absent and is absent' {
            $s = New-WBSetting 'Registry' 'Computer' 'SOFTWARE\WinBaseline-NoSuchKey' 'x' 0 $null 'gpo'
            (Compare-WBSetting $s $null).Status | Should Be 'Pass'
        }
        It 'reads a large DWORD as unsigned' {
            ConvertTo-WBText ([int]-1) | Should Be '4294967295'
        }
    }

    Describe 'Signed-in user' {
        It 'reads user-scope settings from that user hive, not from HKCU of the process' {
            Mock Get-WBUserSid { 'S-1-5-21-1-2-3-1000' }
            $location = Resolve-WBRegistryKey 'User' 'Software\X'
            $location.Hive.Name | Should Be 'HKEY_USERS'
            $location.Path | Should Be 'S-1-5-21-1-2-3-1000\Software\X'
        }
        It 'keeps computer settings in HKLM' {
            (Resolve-WBRegistryKey 'Computer' 'SOFTWARE\X').Hive.Name | Should Be 'HKEY_LOCAL_MACHINE'
        }
        It 'finds the Desktop of the signed-in user' {
            Get-WBUserDesktop | Should Be ([Environment]::GetFolderPath('Desktop'))
        }
    }

    Describe 'Report' {
        It 'throws when the file cannot be written' {
            $result = [pscustomobject]@{ Status = 'Pass' }
            $folder = Join-Path $TestDrive 'folder.html'
            New-Item -ItemType Directory $folder | Out-Null
            { Export-WBReport -Result $result -Path $folder } | Should Throw
        }
    }

    Describe 'Reading one registry value' {
        $key = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        It 'returns type and value' {
            $r = Get-WBRegistryValue 'Computer' $key 'CurrentBuildNumber'
            $r.Exists | Should Be $true
            $r.Type | Should Be 'String'
            $r.Value | Should Match '^\d+$'
        }
        It 'reports a missing value and a missing key' {
            (Get-WBRegistryValue 'Computer' $key 'WinBaseline-NoSuchValue').Exists | Should Be $false
            (Get-WBRegistryValue 'Computer' 'SOFTWARE\WinBaseline-NoSuchKey' 'x').Exists | Should Be $false
        }
    }

    Describe 'Restore order' {
        Mock Test-WBAdmin { $true }
        Mock Get-WBUserSid { 'S-1-5-21-1-2-3-1000' }
        Mock Remove-Item { }
        Mock Compare-WBBackup { }
        Mock Get-WBBackup { }
        Mock Copy-Item { }
        Mock Read-WBInfFile { @{ 'Privilege Rights' = @{} } }
        $script:calls = @()
        Mock Invoke-WBNative { $script:calls += $FilePath }

        It 'restores the audit policy after gpupdate, which would otherwise clear it' {
            $backup = Join-Path $TestDrive 'backup'
            New-Item -ItemType Directory $backup | Out-Null
            '[Privilege Rights]' | Set-Content (Join-Path $backup 'secpol.inf')
            @{ User = 'S-1-5-21-1-2-3-1000'; Created = 'x'; Folders = @(); Registry = @(); Templates = @(); Rights = @(); XboxTaskEnabled = $false } |
                ConvertTo-Json | Set-Content (Join-Path $backup 'state.json')
            Restore-WBState -BackupPath $backup -Confirm:$false -OnProgress { }
            ($script:calls -join ' ') | Should Be 'secedit.exe gpupdate.exe auditpol.exe'
        }
        It 'restores an Extra setting too, and does not choke when an old backup has none' {
            $script:saved = @()
            Mock Set-WBSavedValue { $script:saved += "$Key\$($Saved.Name)" }
            $backup = Join-Path $TestDrive 'backup-extra'
            New-Item -ItemType Directory $backup | Out-Null
            '[Privilege Rights]' | Set-Content (Join-Path $backup 'secpol.inf')
            @{
                User = 'S-1-5-21-1-2-3-1000'; Created = 'x'; Folders = @(); Registry = @(); Templates = @(); Rights = @(); XboxTaskEnabled = $false
                Extra = @(@{ Scope = 'Computer'; Key = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'DontDisplayLastUserName'; Exists = $true; Type = 'DWord'; Value = 0 })
            } | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $backup 'state.json')
            Restore-WBState -BackupPath $backup -Confirm:$false -OnProgress { }
            $script:saved | Should Be @('SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\DontDisplayLastUserName')
        }
    }

    Describe 'Extra settings (not part of the Microsoft package)' {
        It 'is DontDisplayLastUserName=1 under Policies\System' {
            $x = Get-WBExtraSetting
            $x.Scope | Should Be 'Computer'
            $x.Key | Should Be 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
            $x.Name | Should Be 'DontDisplayLastUserName'
            $x.Type | Should Be 'DWord'
            $x.Value | Should Be 1
        }
    }

    Describe 'Native commands' {
        It 'throws on a non-zero exit code' {
            { Invoke-WBNative cmd.exe @('/c', 'exit 3') } | Should Throw
        }
    }

    Describe 'Sources' {
        It 'pins a SHA-256 and a microsoft.com URL for every package' {
            $source = Get-WBSource
            foreach ($item in @($source.lgpo) + @($source.baselines)) {
                $item.sha256 | Should Match '^[0-9A-F]{64}$'
                $item.url | Should Match '^https://download\.microsoft\.com/'
            }
        }
        It 'returns nothing for an unknown build' {
            Get-WBMatchingVersion -Build 1 | Should BeNullOrEmpty
        }
    }
}

Describe 'Optional AppLocker policy' {
    $audit = Join-Path $TestDrive 'audit.xml'
    $enforce = Join-Path $TestDrive 'enforce.xml'
    Get-WBAppLockerXml | Set-Content $audit -Encoding UTF8
    Get-WBAppLockerXml -Mode Enforce | Set-Content $enforce -Encoding UTF8

    It 'is audit-only unless enforcement is requested' {
        @(([xml](Get-Content $audit -Raw)).AppLockerPolicy.RuleCollection | Where-Object { $_.EnforcementMode -ne 'AuditOnly' }).Count | Should Be 0
        @(([xml](Get-Content $enforce -Raw)).AppLockerPolicy.RuleCollection | Where-Object { $_.EnforcementMode -ne 'Enabled' }).Count | Should Be 0
    }
    It 'lets everyone run a Windows program' {
        $r = Test-AppLockerPolicy -XmlPolicy $enforce -Path "$env:SystemRoot\System32\notepad.exe" -User Everyone
        "$($r.PolicyDecision)" | Should Be 'Allowed'
    }
    It 'does not let everyone run a program from a user folder' {
        $copy = Join-Path $env:TEMP 'winbaseline-test.exe'
        Copy-Item "$env:SystemRoot\System32\notepad.exe" $copy -Force
        try { "$((Test-AppLockerPolicy -XmlPolicy $enforce -Path $copy -User Everyone).PolicyDecision)" | Should Be 'DeniedByDefault' }
        finally { Remove-Item $copy -Force }
    }
}
InModuleScope WinBaseline {
    Describe 'New-WBRestorePoint' {
        Mock Enable-ComputerRestore { }
        Mock New-ItemProperty { }
        Mock Set-ItemProperty { }
        Mock Remove-ItemProperty { }
        Mock Invoke-WBNative { }
        Mock Get-WBRegistryValue { [pscustomobject]@{ Exists = $false } }

        It 'throws when Windows does not create a point' {
            Mock Checkpoint-Computer { }
            Mock Get-ComputerRestorePoint { [pscustomobject]@{ SequenceNumber = 5; Description = 'old' } }
            { New-WBRestorePoint -Drive 'C:' } | Should Throw
            Assert-MockCalled Invoke-WBNative -Times 0 -Scope It
        }
        It 'limits storage to 10 GB after a point appears and removes the temporary value' {
            $script:made = $null
            Mock Checkpoint-Computer { $script:made = $Description }
            Mock Get-ComputerRestorePoint {
                [pscustomobject]@{ SequenceNumber = 5; Description = 'old' }
                if ($script:made) { [pscustomobject]@{ SequenceNumber = 6; Description = $script:made } }
            }
            New-WBRestorePoint -Drive 'C:' | Should Match '^WinBaseline '
            Assert-MockCalled Invoke-WBNative -Times 1 -Scope It -ParameterFilter { $Arguments -contains '/maxsize=10GB' }
            Assert-MockCalled Remove-ItemProperty -Times 1 -Scope It
        }
    }
}

InModuleScope WinBaseline {
    Describe 'Backup list' {
        $root = Join-Path $TestDrive 'data'
        foreach ($name in '20260101-000000', '20260102-000000', '20260103-000000') {
            New-Item -ItemType Directory "$root\backup\$name" -Force | Out-Null
            '{"Created":"2026-01-01T00:00:00","Version":"25H2"}' | Set-Content "$root\backup\$name\state.json"
        }
        Mock Get-WBDataRoot { $root }

        It 'marks the oldest backup as the original' {
            (Get-WBBackupInfo | Where-Object IsOriginal).Name | Should Be '20260101-000000'
        }
        It 'skips backups that were already rolled back' {
            'x' | Set-Content "$root\backup\20260101-000000\restored.txt"
            (Get-WBBackupInfo | Where-Object IsOriginal).Name | Should Be '20260102-000000'
        }
    }

    Describe 'Keys the baseline empties' {
        $key = 'Software\WinBaseline-Test'
        Mock Get-WBUserSid { [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }

        It 'saves all values and puts them back with their types' {
            try {
                Set-WBSavedValue 'User' $key ([pscustomobject]@{ Name = 'text'; Type = 'String'; Value = 'a' })
                Set-WBSavedValue 'User' $key ([pscustomobject]@{ Name = 'bytes'; Type = 'Binary'; Value = @(1, 2) })
                $saved = ConvertTo-Json @(Get-WBKeyValue 'User' $key) -Depth 4 | ConvertFrom-Json
                Remove-WBValue 'User' $key 'text'
                Remove-WBValue 'User' $key 'bytes'
                foreach ($v in $saved) { Set-WBSavedValue 'User' $key $v }
                (Get-WBRegistryValue 'User' $key 'text').Value | Should Be 'a'
                (Get-WBRegistryValue 'User' $key 'bytes').Type | Should Be 'Binary'
                ConvertTo-WBText (Get-WBRegistryValue 'User' $key 'bytes').Value | Should Be '01-02'
            } finally { Remove-Item "HKCU:\$key" -Recurse -Force -ErrorAction SilentlyContinue }
        }
    }

    Describe 'Removing a value' {
        It 'accepts a key that disappears right after the existence check' {
            Mock Get-WBRegistryValue { [pscustomobject]@{ Exists = $true } }
            { Remove-WBValue 'Computer' 'SOFTWARE\WinBaseline-NoSuchKey' 'x' } | Should Not Throw
        }
    }

    Describe 'Comparison with a backup' {
        $backup = Join-Path $TestDrive 'cmp'
        New-Item -ItemType Directory $backup | Out-Null
        "[System Access]`r`nMinimumPasswordLength = 0`r`n[Privilege Rights]`r`nSeDebugPrivilege = *S-1-5-32-544" | Set-Content "$backup\secpol.inf"
        "Subcategory GUID,Setting Value`r`n{AAA},1" | Set-Content "$backup\audit.csv"
        @{ Registry = @(@{ Scope = 'Computer'; Key = 'SOFTWARE\WinBaseline-NoSuchKey'; Name = 'x'; Exists = $false }); Keys = @(); Templates = @() } |
            ConvertTo-Json -Depth 5 | Set-Content "$backup\state.json"
        Mock Test-Path { $false } -ParameterFilter { $Path -like '*GroupPolicy*' }

        It 'returns nothing when the machine matches' {
            Mock Get-WBSystemState { [pscustomobject]@{ Security = (Read-WBInfFile "$backup\secpol.inf"); Audit = @{ '{aaa}' = '1' } } }
            @(Compare-WBBackup -BackupPath $backup).Count | Should Be 0
        }
        It 'lists a changed account policy and audit setting' {
            Mock Get-WBSystemState {
                $security = Read-WBInfFile "$backup\secpol.inf"
                $security['System Access']['MinimumPasswordLength'] = '14'
                [pscustomobject]@{ Security = $security; Audit = @{ '{aaa}' = '3' } }
            }
            @(Compare-WBBackup -BackupPath $backup).Count | Should Be 2
        }
    }
}
Describe 'Log file' {
    It 'creates the folder and appends lines' {
        $path = Join-Path $TestDrive 'logs\a.log'
        Write-WBLog -Message 'one' -Path $path
        Write-WBLog -Message 'two' -Path $path
        @(Get-Content $path).Count | Should Be 2
    }
    It 'does not throw when the log cannot be written' {
        { Write-WBLog -Message 'x' -Path $TestDrive.FullName } | Should Not Throw
    }
}

Describe 'Background operation' {
    It 'runs a listed function in another runspace and returns its error message' {
        $worker = [powershell]::Create()
        try {
            [void]$worker.AddCommand('Import-Module').AddParameter('Name', (Join-Path $PSScriptRoot '..\WinBaseline.psm1'))
            [void]$worker.Invoke()
            $worker.Commands.Clear()
            [void]$worker.AddCommand('Invoke-WBOperation').AddParameter('Name', 'Restore-WBState').AddParameter('Parameter', @{ BackupPath = 'Z:\nothing'; Confirm = $false })
            { $worker.Invoke() } | Should Throw
        } finally { $worker.Dispose() }
    }
    It 'refuses a function that is not listed' {
        { Invoke-WBOperation -Name 'Remove-Item' } | Should Throw
    }
}

Describe 'Comparison with a missing backup' {
    It 'throws instead of listing everything as different' {
        { Compare-WBBackup -BackupPath (Join-Path $TestDrive 'none') } | Should Throw 'No backup'
    }
}

InModuleScope WinBaseline {
    Describe 'Audit report' {
        $result = @(
            [pscustomobject]@{ Status = 'Pass'; Kind = 'Account'; Key = ''; Name = 'MinimumPasswordLength'; Expected = '14'; Current = '14'; Gpo = 'x' }
            [pscustomobject]@{ Status = 'Fail'; Kind = 'Registry'; Key = 'SOFTWARE\Policies\Microsoft\WindowsFirewall\X'; Name = '<script>'; Expected = '1'; Current = $null; Gpo = 'x' }
        )
        $html = ConvertTo-WBReportHtml -Result $result -Version '26H2' -Language ru

        It 'shows totals out of all settings' {
            $html | Should Match ([regex]::Escape((([IO.File]::ReadAllText("$script:ModuleRoot\data\report.json") | ConvertFrom-Json).ru.total -f 1, 2)))
        }
        It 'encodes values taken from the machine' {
            $html.Contains('<script>') | Should Be $false
            $html.Contains('&lt;script&gt;') | Should Be $true
        }
        It 'sorts settings into categories' {
            Get-WBCategory $result[0] | Should Be 'account'
            Get-WBCategory $result[1] | Should Be 'firewall'
        }
        It 'has the same texts in every language' {
            $all = Get-Content "$script:ModuleRoot\data\report.json" -Raw -Encoding UTF8 | ConvertFrom-Json
            $keys = ($all.en.PSObject.Properties.Name | Sort-Object) -join ','
            ($all.ru.PSObject.Properties.Name | Sort-Object) -join ',' | Should Be $keys
            ($all.uk.PSObject.Properties.Name | Sort-Object) -join ',' | Should Be $keys
        }
    }
}

InModuleScope WinBaseline {
    Describe 'Audit checks' {
        It 'flags exclusions that hide user-writable places and script hosts' {
            Test-WBRiskyExclusion 'Path' 'C:\' | Should Be $true
            Test-WBRiskyExclusion 'Path' 'C:\Users\a\Downloads' | Should Be $true
            Test-WBRiskyExclusion 'Process' 'powershell.exe' | Should Be $true
            Test-WBRiskyExclusion 'Extension' '.exe' | Should Be $true
            Test-WBRiskyExclusion 'Path' 'D:\SQLData' | Should Be $false
        }
        It 'counts saved credentials in any language without keeping them' {
            Get-WBStoredCredentialCount @('Saved:', '    Target: LegacyGeneric:target=a', '    X: Domain:target=b', '    User: c') | Should Be 2
        }
        It 'grades patch age' {
            Get-WBPatchStatus 10 | Should Be 'OK'
            Get-WBPatchStatus 60 | Should Be 'Warning'
            Get-WBPatchStatus 120 | Should Be 'Problem'
        }
        It 'turns a failing check into Unknown, not OK' {
            (Invoke-WBAuditCheck 'x' { Write-Error 'denied' }).Status | Should Be 'Unknown'
        }
        It 'has a title, risk and action in every language for every check' {
            $ids = [regex]::Matches(((Get-Content "$script:ModuleRoot\src\Audit.ps1", "$script:ModuleRoot\src\Traces.ps1", "$script:ModuleRoot\src\Software.ps1" -Raw) -join "`n"), "Invoke-WBAuditCheck '(\w+)'") | ForEach-Object { $_.Groups[1].Value }
            $texts = Get-Content "$script:ModuleRoot\data\audit.json" -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($language in 'en', 'ru', 'uk') {
                foreach ($id in $ids) { @($texts.$language.checks.$id).Count | Should Be 3 }
            }
        }
    }
}

InModuleScope WinBaseline {
    Describe 'Traces' {
        It 'takes the program file from a command line' {
            Resolve-WBExecutablePath "$env:SystemRoot\System32\svchost.exe -k netsvcs" | Should Be "$env:SystemRoot\System32\svchost.exe"
            Resolve-WBExecutablePath '"%SystemRoot%\System32\notepad.exe" /x' | Should Be "$env:SystemRoot\System32\notepad.exe"
            Resolve-WBExecutablePath 'C:\no such\file.exe' | Should BeNullOrEmpty
        }
        It 'knows places ordinary users can write to' {
            Test-WBUserWritablePath 'C:\Users\a\AppData\x.exe' | Should Be $true
            Test-WBUserWritablePath 'C:\Program Files\x.exe' | Should Be $false
        }
        It 'treats a KMS server on this computer as suspicious' {
            Test-WBKmsLocalHost '127.0.0.2' | Should Be $true
            Test-WBKmsLocalHost 'kms.corp.example' | Should Be $false
        }
        It 'matches encoded and hidden task arguments only' {
            $patterns = (Get-WBIndicator).taskArguments
            $hit = { param($a) @($patterns | Where-Object { "$a " -match $_ }).Count -gt 0 }
            & $hit '-enc AAAA' | Should Be $true
            & $hit '-WindowStyle Hidden -File a' | Should Be $true
            & $hit '/quiet /update' | Should Be $false
        }
    }
}

InModuleScope WinBaseline {
    Describe 'Task grading' {
        It 'does not alarm on a signed program in a user folder' {
            Get-WBTaskStatus -ThirdParty $true -OddArguments $false -Writable $true -Signature 'Valid' | Should Be 'Warning'
        }
        It 'alarms on an unsigned program in a user folder or hidden third-party commands' {
            Get-WBTaskStatus -ThirdParty $false -OddArguments $false -Writable $true -Signature 'NotSigned' | Should Be 'Problem'
            Get-WBTaskStatus -ThirdParty $true -OddArguments $true -Writable $false | Should Be 'Problem'
        }
        It 'ignores ordinary Windows tasks' {
            Get-WBTaskStatus -ThirdParty $false -OddArguments $true -Writable $false | Should Be 'OK'
        }
    }
}

InModuleScope WinBaseline {
    Describe 'winget table' {
        $lines = @(
            'Name                 Id            Version   Available',
            '------------------------------------------------------',
            '7-Zip 26.03 (x64)    7zip.7zip     26.03     26.06',
            'App Installer        Microsoft.App 1.29.3    1.29.4',
            '2 upgrades available.')
        It 'reads rows and skips the summary sentence' {
            $r = @(ConvertFrom-WBWingetTable $lines)
            $r.Count | Should Be 2
            $r[0].Name | Should Be '7-Zip 26.03 (x64)'
            $r[1].Available | Should Be '1.29.4'
        }
    }
    Describe 'Anonymized data' {
        $names = @{ 'PC-01' = '<computer>'; 'olena' = '<user>' }
        It 'removes names, profile paths, SIDs and addresses' {
            $text = Hide-WBText 'PC-01\olena C:\Users\Someone\a.exe S-1-5-21-1-2-3-1001 10.1.2.3' $names
            $text | Should Be '<computer>\<user> C:\Users\<user>\a.exe <sid> <address>'
        }
        It 'keeps only the size of lists of names and leaves the original alone' {
            $audit = [pscustomobject]@{ Elevated = $true; Inventory = [ordered]@{ domain = 'corp' }; Software = @()
                Findings = @([pscustomobject]@{ Id = 'admins'; Status = 'Info'; Detail = @('PC-01\a', 'PC-01\b') }) }
            $safe = Protect-WBReportData -Result @() -Audit $audit -Name $names
            $safe.Audit.Findings[0].Detail[0] | Should Be 'Entries: 2'
            $audit.Findings[0].Detail.Count | Should Be 2
        }
    }
    Describe 'Report comparison' {
        $make = {
            param($status, $admins, $version, $path)
            $audit = [pscustomobject]@{ Elevated = $true; Inventory = [ordered]@{}; Software = @([pscustomobject]@{ Name = 'App<x>'; Version = $version; Publisher = '' })
                Findings = @([pscustomobject]@{ Id = 'admins'; Status = 'Info'; Detail = $admins }) }
            $row = [pscustomobject]@{ Status = $status; Kind = 'Account'; Scope = 'Computer'; Key = ''; Name = 'MinimumPasswordLength'; Expected = '14'; Current = '0'; Gpo = 'x' }
            Export-WBReport -Result $row -Path $path -Version '26H2' -Audit $audit
        }
        & $make 'Fail' @('a') '1.0' "$TestDrive\old.html"
        & $make 'Pass' @('a', 'b') '2.0' "$TestDrive\new.html"

        It 'finds changed settings, new list entries and new versions' {
            Export-WBComparison -OldPath "$TestDrive\old.html" -NewPath "$TestDrive\new.html" -Path "$TestDrive\diff.html" | Should Be 3
            (Get-Content "$TestDrive\diff.html" -Raw).Contains('App&lt;x&gt;') | Should Be $true
        }
        It 'finds nothing when comparing a report with itself' {
            Export-WBComparison -OldPath "$TestDrive\old.html" -NewPath "$TestDrive\old.html" -Path "$TestDrive\same.html" | Should Be 0
        }
        It 'refuses a file without data' {
            'x' | Set-Content "$TestDrive\x.html"
            { Read-WBSnapshot "$TestDrive\x.html" } | Should Throw
        }
    }
}

InModuleScope WinBaseline {
    Describe 'winget answer' {
        It 'passes only on a clear answer' {
            (Get-WBWingetFinding -Output @('No installed package found matching input criteria.') -ExitCode 0).Status | Should Be 'OK'
        }
        It 'throws on silence, a failure or a table it cannot read' {
            { Get-WBWingetFinding -Output @() -ExitCode 0 } | Should Throw
            { Get-WBWingetFinding -Output @('error') -ExitCode 1 } | Should Throw
            { Get-WBWingetFinding -Output @('A B', '------------', 'zzz') -ExitCode 0 } | Should Throw
        }
    }
}

InModuleScope WinBaseline {
    Describe 'Review fixes' {
        It 'reports Remote Desktop enabled by group policy' {
            Mock Get-WBRegistryData { if ($Name -eq 'fDenyTSConnections') { if ($Key -like '*Policies*') { 0 } else { 1 } } }
            (Get-WBSecurityFinding | Where-Object Id -eq 'rdp').Status | Should Be 'Problem'
        }
        It 'reports Unknown when Defender hides its exclusions' {
            Mock Test-WBAdmin { $true }
            Mock Get-BitLockerVolume { }
            Mock Get-MpPreference { [pscustomobject]@{ ExclusionPath = @('N/A: Administrator is not allowed to view exclusions') } }
            (Get-WBSecurityFinding | Where-Object Id -eq 'exclusions').Status | Should Be 'Unknown'
        }
        It 'does not call a passive Defender a problem' {
            Mock Get-MpComputerStatus { [pscustomobject]@{ AMRunningMode = 'Passive Mode'; RealTimeProtectionEnabled = $false; IsTamperProtected = $true; AntivirusSignatureAge = 0 } }
            (Get-WBSecurityFinding | Where-Object Id -eq 'defender').Status | Should Be 'Warning'
        }
        It 'matches activator names only at the start of a word' {
            'DataActivityService' -match (Get-WBActivatorPattern) | Should Be $false
            'C:\ProgramData\KMSAutoNet' -match (Get-WBActivatorPattern) | Should Be $true
            'task \AAct_x' -match (Get-WBActivatorPattern) | Should Be $true
        }
        It 'does not report an unrequested update check as a change' {
            $old = [pscustomobject]@{ settings = @(); software = @(); findings = @([pscustomobject]@{ id = 'outdated'; status = 'Warning'; detail = @('a') }) }
            $new = [pscustomobject]@{ settings = @(); software = @(); findings = @() }
            @(Compare-WBSnapshot -Old $old -New $new).Count | Should Be 0
        }
        It 'refuses to compare a report without names with a full one' {
            Mock Read-WBSnapshot { [pscustomobject]@{ computer = $(if ($Path -eq 'a') { '<computer>' } else { 'PC' }) } }
            { Export-WBComparison -OldPath a -NewPath b -Path "$TestDrive\d.html" } | Should Throw 'without names'
        }
    }
}

InModuleScope WinBaseline {
    Describe 'Scripts, updaters and ports' {
        It 'finds the script a script host runs' {
            Get-WBScriptArgument 'powershell.exe' '-NoProfile -File "C:\a b\x.ps1" -Quiet' | Should Be 'C:\a b\x.ps1'
            Get-WBScriptArgument '%SystemRoot%\system32\cscript.exe' '//B run.vbs' 'C:\w' | Should Be 'C:\w\run.vbs'
            Get-WBScriptArgument 'cmd.exe' '/c echo hi' | Should BeNullOrEmpty
            Get-WBScriptArgument 'C:\App\tool.exe' 'x.ps1' | Should BeNullOrEmpty
        }
        It 'treats a changeable script as a problem and a trusted updater as information' {
            Get-WBTaskStatus -ThirdParty $false -WritableScript $true | Should Be 'Problem'
            Get-WBTaskStatus -ThirdParty $true -Trusted $true -Writable $true -Signature 'Valid' | Should Be 'Info'
            Get-WBTaskStatus -ThirdParty $true -Trusted $true -OddArguments $true | Should Be 'Problem'
        }
        It 'does not trust a program outside the updater folders' {
            Test-WBMicrosoftUpdater "$env:SystemRoot\System32\notepad.exe" | Should Be $false
        }
        It 'knows that ordinary users cannot change a Windows file' {
            Test-WBWritableByUser "$env:SystemRoot\System32\notepad.exe" | Should Be $false
        }
        It 'groups ports by program and ignores loopback and dynamic numbers' {
            $c = @(
                [pscustomobject]@{ Program = 'a'; Port = 445; Address = '0.0.0.0' }
                [pscustomobject]@{ Program = 'a'; Port = 50111; Address = '::' }
                [pscustomobject]@{ Program = 'b'; Port = 80; Address = '127.0.0.1' })
            Group-WBListeningPort $c | Should Be 'a: TCP 445, dynamic'
        }
    }
}

Describe 'Launcher' {
    It 'starts the window through conhost, so that no Terminal window is left to be closed' {
        (Get-Content (Join-Path $PSScriptRoot '..\Run GUI.bat') -Raw) | Should Match '(?m)^start "" conhost\.exe powershell .*-WindowStyle Hidden'
    }
}

Describe 'AppLocker policy' {
    It 'switches off every collection the previous policy did not have' {
        InModuleScope WinBaseline {
            $xml = [xml](Get-WBAppLockerRestoreXml -PreviousXml '<AppLockerPolicy Version="1" />')
            ($xml.AppLockerPolicy.RuleCollection | ForEach-Object { "$($_.Type)=$($_.EnforcementMode)" }) -join ',' | Should Be 'Appx=NotConfigured,Dll=NotConfigured,Exe=NotConfigured,Msi=NotConfigured,Script=NotConfigured'
        }
    }
    It 'keeps the collections of the previous policy' {
        InModuleScope WinBaseline {
            $xml = [xml](Get-WBAppLockerRestoreXml -PreviousXml '<AppLockerPolicy Version="1"><RuleCollection Type="Exe" EnforcementMode="Enabled" /></AppLockerPolicy>')
            @($xml.AppLockerPolicy.RuleCollection).Count | Should Be 5
            ($xml.AppLockerPolicy.RuleCollection | Where-Object { $_.Type -eq 'Exe' }).EnforcementMode | Should Be 'Enabled'
        }
    }
    It 'lets the Defender platform folder run' {
        InModuleScope WinBaseline {
            $exe = ([xml](Get-WBAppLockerXml)).AppLockerPolicy.RuleCollection | Where-Object { $_.Type -eq 'Exe' }
            @($exe.FilePathRule | Where-Object { $_.Conditions.FilePathCondition.Path -like '*Windows Defender\Platform\*' }).Count | Should Be 1
        }
    }
}

Describe 'Collected AppLocker rules' {
    $env:WINBASELINE_RULETEST = Join-Path $TestDrive 'tool.ps1'
    'Get-Date' | Set-Content $env:WINBASELINE_RULETEST
    Copy-Item "$env:SystemRoot\System32\notepad.exe" (Join-Path $TestDrive 'copy.exe')
    $env:WINBASELINE_RULEEXE = Join-Path $TestDrive 'copy.exe'

    It 'allows an unsigned file by hash and Windows programs one by one' {
        InModuleScope WinBaseline {
            $script = Get-WBAppLockerCandidate -Path $env:WINBASELINE_RULETEST
            $script.Collection | Should Be 'Script'
            $script.Kind | Should Be 'Hash'
            $exe = Get-WBAppLockerCandidate -Path "$env:SystemRoot\explorer.exe"
            $exe.Kind | Should Be 'Publisher'
            $exe.Product | Should Match 'EXPLORER\.EXE$'
        }
    }
    It 'produces a policy that Windows accepts and that allows the file' {
        InModuleScope WinBaseline {
            $candidate = Get-WBAppLockerCandidate -Path $env:WINBASELINE_RULETEST
            $rules = @(ConvertTo-WBAppLockerRuleSet "<AppLockerPolicy Version=`"1`"><RuleCollection Type=`"Script`">$($candidate.Xml)</RuleCollection></AppLockerPolicy>")
            $policy = Join-Path $TestDrive 'with-rule.xml'
            Get-WBAppLockerXml -Mode Enforce -Rule $rules | Set-Content $policy -Encoding UTF8
            "$((Test-AppLockerPolicy -XmlPolicy $policy -Path $env:WINBASELINE_RULETEST -User Everyone).PolicyDecision)" | Should Be 'Allowed'
        }
    }
    It 'rejects rule files that allow too much' {
        InModuleScope WinBaseline {
            $wrap = { param($rule) "<AppLockerPolicy Version=`"1`"><RuleCollection Type=`"Exe`">$rule</RuleCollection></AppLockerPolicy>" }
            $path = '<FilePathRule Id="a" Name="p" UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions><FilePathCondition Path="*" /></Conditions></FilePathRule>'
            { ConvertTo-WBAppLockerRuleSet (& $wrap $path) } | Should Throw
            $any = New-WBAppLockerRuleXml -Name 'any' -Publisher @{ PublisherName = '*'; ProductName = '*'; BinaryName = '*' }
            { ConvertTo-WBAppLockerRuleSet (& $wrap $any) } | Should Throw
            $deny = (New-WBAppLockerRuleXml -Name 'd' -Publisher @{ PublisherName = 'O=A'; ProductName = 'B'; BinaryName = '*' }) -replace 'Action="Allow"', 'Action="Deny"'
            { ConvertTo-WBAppLockerRuleSet (& $wrap $deny) } | Should Throw
        }
    }
    It 'writes certificate publishers the way AppLocker does and reads every signature of a program' {
        InModuleScope WinBaseline {
            ConvertTo-WBAppLockerPublisher 'CN="Oracle America, Inc.", O="Oracle America, Inc.", L=Redwood City, S=California, C=US' | Should Be 'O=ORACLE AMERICA, INC., L=REDWOOD CITY, S=CALIFORNIA, C=US'
            $file = "$env:SystemRoot\explorer.exe"
            @(Get-WBFileSigner $file) -contains (Get-AppLockerFileInformation $file).Publisher.PublisherName | Should Be $true
            Get-WBFileSigner $env:WINBASELINE_RULETEST | Should BeNullOrEmpty
        }
    }
    It 'reads the file name from an AppLocker event and skips PowerShell probes' {
        InModuleScope WinBaseline {
            $event = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><UserData><RuleAndFileData xmlns="x"><FilePath>{0}</FilePath></RuleAndFileData></UserData></Event>'
            ConvertFrom-WBAppLockerEventXml ($event -f '%SYSTEM32%\notepad.exe') | Should Be "$env:SystemRoot\System32\notepad.exe"
            ConvertFrom-WBAppLockerEventXml ($event -f '%OSDRIVE%\TEMP\__PSSCRIPTPOLICYTEST_a.ps1') | Should BeNullOrEmpty
        }
    }
}

InModuleScope WinBaseline {
    Describe 'RDP local-account lockout detection' {
        $setup = {
            Mock Test-WBAdmin { $true }
            Mock Initialize-WBDataRoot { $TestDrive }
            Mock Invoke-WBNative { }
            Mock Read-WBInfFile { @{ 'Privilege Rights' = @{ 'SeDenyRemoteInteractiveLogonRight' = '*S-1-5-113' } } }
            Mock Get-WBRegistryData { if ($Name -eq 'fDenyTSConnections') { 0 } elseif ($Name -eq 'UserAuthentication') { 1 } }
            Mock Get-BitLockerVolume { }
        }
        It 'escalates to a problem on a workgroup computer' {
            & $setup
            Mock Get-CimInstance { [pscustomobject]@{ PartOfDomain = $false } }
            $f = Get-WBSecurityFinding | Where-Object Id -eq 'rdp'
            $f.Status | Should Be 'Problem'
            ($f.Detail -join '|') | Should Match 'denied Remote Desktop logon'
        }
        It 'does not escalate a domain member' {
            & $setup
            Mock Get-CimInstance { [pscustomobject]@{ PartOfDomain = $true } }
            (Get-WBSecurityFinding | Where-Object Id -eq 'rdp').Status | Should Be 'Warning'
        }
    }

    Describe 'Enable-WBLocalAccountRdp' {
        It 'reports the denied SIDs' {
            Mock Test-WBAdmin { $true }
            Mock Initialize-WBDataRoot { $TestDrive }
            Mock Invoke-WBNative { }
            Mock Read-WBInfFile { @{ 'Privilege Rights' = @{ 'SeDenyRemoteInteractiveLogonRight' = 'Guests,*S-1-5-113,*S-1-5-114' } } }
            (Get-WBLocalAccountRdpDenial) -join ',' | Should Be '*S-1-5-113,*S-1-5-114'
        }
        It 'strips only the local-account SIDs and keeps the rest of the right' {
            Mock Test-WBAdmin { $true }
            Mock Initialize-WBDataRoot { $TestDrive }
            Mock Read-WBInfFile { @{ 'Privilege Rights' = @{ 'SeDenyRemoteInteractiveLogonRight' = 'Guests,*S-1-5-113,*S-1-5-114' } } }
            Mock Get-Content { 'SeDenyRemoteInteractiveLogonRight = Guests,*S-1-5-113,*S-1-5-114' } -ParameterFilter { "$Path" -like '*secpol.inf' }
            $script:mergedContent = $null
            Mock Invoke-WBNative {
                if ($Arguments -contains '/configure') {
                    $cfg = $Arguments[$Arguments.IndexOf('/cfg') + 1]
                    $script:mergedContent = Get-Content $cfg -Raw
                }
            }
            Enable-WBLocalAccountRdp -Confirm:$false | Should Be $true
            Assert-MockCalled Invoke-WBNative -Times 1 -Scope It -ParameterFilter { $FilePath -eq 'secedit.exe' -and $Arguments -contains '/configure' }
            $script:mergedContent | Should Match 'SeDenyRemoteInteractiveLogonRight = Guests\s*$'
        }
        It 'makes no change when local accounts are not denied' {
            Mock Test-WBAdmin { $true }
            Mock Initialize-WBDataRoot { $TestDrive }
            Mock Invoke-WBNative { }
            Mock Read-WBInfFile { @{ 'Privilege Rights' = @{ 'SeDenyRemoteInteractiveLogonRight' = 'Guests' } } }
            Enable-WBLocalAccountRdp -Confirm:$false | Should Be $false
            Assert-MockCalled Invoke-WBNative -Times 1 -Scope It -ParameterFilter { $Arguments -contains '/export' }
        }
    }

    Describe 'Get-WBDefaultLanguage' {
        It 'picks ru and uk by culture, and falls back to en for anything else' {
            Get-WBDefaultLanguage -Culture 'ru' | Should Be 'ru'
            Get-WBDefaultLanguage -Culture 'uk' | Should Be 'uk'
            Get-WBDefaultLanguage -Culture 'en' | Should Be 'en'
            Get-WBDefaultLanguage -Culture 'de' | Should Be 'en'
        }
    }

    Describe 'Disable-WBLocalAccountRdp' {
        It 'adds the local-account SID back and keeps the rest of the right' {
            Mock Test-WBAdmin { $true }
            Mock Initialize-WBDataRoot { $TestDrive }
            Mock Read-WBInfFile { @{ 'Privilege Rights' = @{ 'SeDenyRemoteInteractiveLogonRight' = 'Guests' } } }
            Mock Get-Content { 'SeDenyRemoteInteractiveLogonRight = Guests' } -ParameterFilter { "$Path" -like '*secpol.inf' }
            $script:mergedContent = $null
            Mock Invoke-WBNative {
                if ($Arguments -contains '/configure') {
                    $cfg = $Arguments[$Arguments.IndexOf('/cfg') + 1]
                    $script:mergedContent = Get-Content $cfg -Raw
                }
            }
            Disable-WBLocalAccountRdp -Confirm:$false | Should Be $true
            Assert-MockCalled Invoke-WBNative -Times 1 -Scope It -ParameterFilter { $FilePath -eq 'secedit.exe' -and $Arguments -contains '/configure' }
            $script:mergedContent | Should Match 'SeDenyRemoteInteractiveLogonRight = Guests,\*S-1-5-113\s*$'
        }
        It 'inserts a new line when the right is not set at all' {
            Mock Test-WBAdmin { $true }
            Mock Initialize-WBDataRoot { $TestDrive }
            Mock Read-WBInfFile { @{ 'Privilege Rights' = @{} } }
            Mock Get-Content { '[Privilege Rights]', 'SeNetworkLogonRight = *S-1-1-0' } -ParameterFilter { "$Path" -like '*secpol.inf' }
            $script:mergedContent = $null
            Mock Invoke-WBNative {
                if ($Arguments -contains '/configure') {
                    $cfg = $Arguments[$Arguments.IndexOf('/cfg') + 1]
                    $script:mergedContent = Get-Content $cfg -Raw
                }
            }
            Disable-WBLocalAccountRdp -Confirm:$false | Should Be $true
            $script:mergedContent | Should Match 'SeDenyRemoteInteractiveLogonRight = \*S-1-5-113\s*'
        }
        It 'makes no change when local accounts are already denied' {
            Mock Test-WBAdmin { $true }
            Mock Initialize-WBDataRoot { $TestDrive }
            Mock Invoke-WBNative { }
            Mock Read-WBInfFile { @{ 'Privilege Rights' = @{ 'SeDenyRemoteInteractiveLogonRight' = 'Guests,*S-1-5-113' } } }
            Disable-WBLocalAccountRdp -Confirm:$false | Should Be $false
            Assert-MockCalled Invoke-WBNative -Times 1 -Scope It -ParameterFilter { $Arguments -contains '/export' }
        }
        It 'replaces an existing but empty-valued line instead of adding a second one' {
            Mock Test-WBAdmin { $true }
            Mock Initialize-WBDataRoot { $TestDrive }
            # secedit exported the right with nobody on it yet: present as a line, but with an empty value.
            Mock Read-WBInfFile { @{ 'Privilege Rights' = @{ 'SeDenyRemoteInteractiveLogonRight' = '' } } }
            Mock Get-Content { '[Privilege Rights]', 'SeDenyRemoteInteractiveLogonRight = ', 'SeNetworkLogonRight = *S-1-1-0' } -ParameterFilter { "$Path" -like '*secpol.inf' }
            $script:mergedContent = $null
            Mock Invoke-WBNative {
                if ($Arguments -contains '/configure') {
                    $cfg = $Arguments[$Arguments.IndexOf('/cfg') + 1]
                    $script:mergedContent = Get-Content $cfg -Raw
                }
            }
            Disable-WBLocalAccountRdp -Confirm:$false | Should Be $true
            $denyLines = @($script:mergedContent -split "`r?`n" | Where-Object { $_.Trim() -match '^SeDenyRemoteInteractiveLogonRight\s*=' })
            $denyLines.Count | Should Be 1
            $denyLines[0].Trim() | Should Be 'SeDenyRemoteInteractiveLogonRight = *S-1-5-113'
        }
    }

    Describe 'Get-WBWindowsUpdate' {
        It 'maps the COM search result into plain records' {
            $kb = New-Object System.Collections.ArrayList
            [void]$kb.Add('5040442')
            $update = [pscustomobject]@{
                Identity             = [pscustomobject]@{ UpdateID = 'guid-1'; RevisionNumber = 201 }
                Title                = '2026-12 Cumulative Update for Windows 11'
                KBArticleIDs         = $kb
                MaxDownloadSize      = 2097152
                InstallationBehavior = [pscustomobject]@{ RebootBehavior = 1 }
            }
            $searchResult = [pscustomobject]@{ Updates = @($update) }
            $searcher = New-Object PSObject
            Add-Member -InputObject $searcher -MemberType ScriptMethod -Name Search -Value { param($c) $searchResult }
            $session = New-Object PSObject
            Add-Member -InputObject $session -MemberType ScriptMethod -Name CreateUpdateSearcher -Value { $searcher }
            Mock New-WBComObject { $session } -ParameterFilter { $Name -eq 'Microsoft.Update.Session' }

            $result = @(Get-WBWindowsUpdate)
            $result.Count | Should Be 1
            $result[0].UpdateID | Should Be 'guid-1'
            $result[0].RevisionNumber | Should Be 201
            $result[0].Kb | Should Be 'KB5040442'
            $result[0].SizeMB | Should Be 2
            $result[0].RebootRequired | Should Be $true
        }
    }

    Describe 'Install-WBWindowsUpdate' {
        It 'requires administrator rights' {
            Mock Test-WBAdmin { $false }
            $one = @([pscustomobject]@{ UpdateID = 'x'; RevisionNumber = 1; Title = 'x' })
            { Install-WBWindowsUpdate -Update $one -Confirm:$false } | Should Throw 'Administrator'
        }
        It 'matches by UpdateID and revision, accepts the EULA, skips failed downloads, and reports each result' {
            Mock Test-WBAdmin { $true }
            $ok = [pscustomobject]@{
                Identity     = [pscustomobject]@{ UpdateID = 'id-ok'; RevisionNumber = 5 }
                Title        = 'Update that installs fine'
                EulaAccepted = $true
                IsDownloaded = $true
            }
            $failed = [pscustomobject]@{
                Identity     = [pscustomobject]@{ UpdateID = 'id-fail'; RevisionNumber = 1 }
                Title        = 'Update whose download fails'
                EulaAccepted = $false
                IsDownloaded = $false
            }
            Add-Member -InputObject $failed -MemberType ScriptMethod -Name AcceptEula -Value { $this.EulaAccepted = $true }
            $notWanted = [pscustomobject]@{
                Identity     = [pscustomobject]@{ UpdateID = 'id-other'; RevisionNumber = 1 }
                Title        = 'Not selected'
                EulaAccepted = $true
                IsDownloaded = $true
            }
            $searchResult = [pscustomobject]@{ Updates = @($ok, $failed, $notWanted) }
            $searcher = New-Object PSObject
            Add-Member -InputObject $searcher -MemberType ScriptMethod -Name Search -Value { param($c) $searchResult }

            $script:installedTitles = $null
            $installResult = New-Object PSObject
            Add-Member -InputObject $installResult -MemberType NoteProperty -Name RebootRequired -Value $true
            Add-Member -InputObject $installResult -MemberType ScriptMethod -Name GetUpdateResult -Value { param($i) [pscustomobject]@{ ResultCode = 2 } }

            $downloader = New-Object PSObject
            Add-Member -InputObject $downloader -MemberType NoteProperty -Name Updates -Value $null
            Add-Member -InputObject $downloader -MemberType ScriptMethod -Name Download -Value { }

            $installer = New-Object PSObject
            Add-Member -InputObject $installer -MemberType NoteProperty -Name Updates -Value $null
            Add-Member -InputObject $installer -MemberType ScriptMethod -Name Install -Value {
                $script:installedTitles = @($this.Updates | ForEach-Object { $_.Title })
                $installResult
            }

            $session = New-Object PSObject
            Add-Member -InputObject $session -MemberType ScriptMethod -Name CreateUpdateSearcher -Value { $searcher }
            Add-Member -InputObject $session -MemberType ScriptMethod -Name CreateUpdateDownloader -Value { $downloader }
            Add-Member -InputObject $session -MemberType ScriptMethod -Name CreateUpdateInstaller -Value { $installer }

            Mock New-WBComObject {
                if ($Name -eq 'Microsoft.Update.Session') { $session } else { New-Object System.Collections.ArrayList }
            }

            $selected = @(
                [pscustomobject]@{ UpdateID = 'id-ok'; RevisionNumber = 5; Title = 'Update that installs fine' }
                [pscustomobject]@{ UpdateID = 'id-fail'; RevisionNumber = 1; Title = 'Update whose download fails' }
            )
            $outcome = Install-WBWindowsUpdate -Update $selected -Confirm:$false

            $outcome.RebootRequired | Should Be $true
            $outcome.Result.Count | Should Be 2
            ($outcome.Result | Where-Object Title -eq 'Update that installs fine').ResultCode | Should Be 'Succeeded'
            ($outcome.Result | Where-Object Title -eq 'Update whose download fails').ResultCode | Should Be 'DownloadFailed'
            $failed.EulaAccepted | Should Be $true
            $script:installedTitles.Count | Should Be 1
            $script:installedTitles | Should Be 'Update that installs fine'
        }
        It 'does nothing when none of the selected updates are found again' {
            Mock Test-WBAdmin { $true }
            $searchResult = [pscustomobject]@{ Updates = @() }
            $searcher = New-Object PSObject
            Add-Member -InputObject $searcher -MemberType ScriptMethod -Name Search -Value { param($c) $searchResult }
            $session = New-Object PSObject
            Add-Member -InputObject $session -MemberType ScriptMethod -Name CreateUpdateSearcher -Value { $searcher }
            Mock New-WBComObject {
                if ($Name -eq 'Microsoft.Update.Session') { $session } else { New-Object System.Collections.ArrayList }
            }
            $outcome = Install-WBWindowsUpdate -Update @([pscustomobject]@{ UpdateID = 'missing'; RevisionNumber = 1; Title = 'x' }) -Confirm:$false
            $outcome.Result.Count | Should Be 0
            $outcome.RebootRequired | Should Be $false
        }
    }

    Describe 'ConvertFrom-WBUpdateResultCode' {
        It 'translates the known OperationResultCode values and falls back to NotStarted' {
            ConvertFrom-WBUpdateResultCode 2 | Should Be 'Succeeded'
            ConvertFrom-WBUpdateResultCode 3 | Should Be 'SucceededWithErrors'
            ConvertFrom-WBUpdateResultCode 4 | Should Be 'Failed'
            ConvertFrom-WBUpdateResultCode 5 | Should Be 'Aborted'
            ConvertFrom-WBUpdateResultCode 0 | Should Be 'NotStarted'
        }
    }
}

Describe 'Audit details in the report language' {
    It 'translates details and leaves unknown text as it is' {
        InModuleScope WinBaseline {
            $uk = (Get-Content (Join-Path $script:ModuleRoot 'data\audit.json') -Raw -Encoding UTF8 | ConvertFrom-Json).uk
            $t = { param($text) ConvertTo-WBLocalText $text @($uk.phrases) $uk.words }
            & $t 'Secure Boot: on' | Should Be 'Secure Boot: увімкнено'
            & $t 'C: protection: Off, volume: FullyEncrypted' | Should Be 'Диск C: захист вимкнено, том: повністю зашифровано'
            & $t 'Exe: 6 rule(s), Enabled' | Should Be 'Exe: правил 6, примусово'
            & $t 'something new' | Should Be 'something new'
        }
    }
    It 'has a detail for every passed check and a translation for each of them' {
        InModuleScope WinBaseline {
            $ru = (Get-Content (Join-Path $script:ModuleRoot 'data\audit.json') -Raw -Encoding UTF8 | ConvertFrom-Json).ru
            foreach ($line in 'Secure Boot: on', 'Windows UEFI CA 2023 in the Secure Boot database: yes', 'Enabled accounts: 2', 'No LAPS policy found',
                'No restart pending', 'UAC: on', 'No shared folders', 'No exclusions', 'No unusual tasks', 'No traces found') {
                ConvertTo-WBLocalText $line @($ru.phrases) $ru.words | Should Not Be $line
            }
        }
    }
    It 'rates the licence and names its status' {
        InModuleScope WinBaseline {
            Get-WBLicenseStatus 1, 1 | Should Be 'OK'
            Get-WBLicenseStatus 1, 5 | Should Be 'Warning'
            Get-WBLicenseStatus 2 | Should Be 'Warning'
            Get-WBLicenseStatus 1, 4 | Should Be 'Problem'
            $uk = (Get-Content (Join-Path $script:ModuleRoot 'data\audit.json') -Raw -Encoding UTF8 | ConvertFrom-Json).uk
            ConvertTo-WBLocalText "Windows(R), Professional edition: RETAIL channel, license: $(Get-WBLicenseName 5)" @($uk.phrases) $uk.words |
                Should Be 'Windows(R), Professional edition: RETAIL channel, ліцензія: не активовано'
        }
    }
    It 'keeps summary lines when names are removed' {
        InModuleScope WinBaseline {
            $audit = [pscustomobject]@{ Elevated = $true; Inventory = [ordered]@{}; Software = @()
                Findings = @([pscustomobject]@{ Id = 'accounts'; Status = 'Warning'; Detail = @('Enabled accounts: 2', 'bob: password never expires') }
                    [pscustomobject]@{ Id = 'shares'; Status = 'OK'; Detail = @('No shared folders') }) }
            $safe = Protect-WBReportData -Result @() -Audit $audit -Name @{}
            $safe.Audit.Findings[0].Detail -join '|' | Should Be 'Enabled accounts: 2|Entries: 1'
            $safe.Audit.Findings[1].Detail -join '|' | Should Be 'No shared folders'
        }
    }
}
