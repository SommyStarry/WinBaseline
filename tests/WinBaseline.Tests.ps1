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