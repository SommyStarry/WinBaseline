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
            $ids = [regex]::Matches(((Get-Content "$script:ModuleRoot\src\Audit.ps1", "$script:ModuleRoot\src\Traces.ps1" -Raw) -join "`n"), "Invoke-WBAuditCheck '(\w+)'") | ForEach-Object { $_.Groups[1].Value }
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
