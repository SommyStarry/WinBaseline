# Read-only security audit and inventory of this computer. Changes nothing and never reads a password.
# A check that cannot be answered reports Unknown: silence must not look like "all fine".

function New-WBFinding {
    param([string]$Id, [ValidateSet('Problem', 'Warning', 'OK', 'Info', 'Unknown')][string]$Status, [string[]]$Detail = @())
    [pscustomobject]@{ Id = $Id; Status = $Status; Detail = @($Detail) }
}

# Runs one check; an error becomes an Unknown finding with the reason.
function Invoke-WBAuditCheck {
    param([string]$Id, [scriptblock]$Check)
    try {
        $ErrorActionPreference = 'Stop'
        & $Check
    } catch { New-WBFinding $Id 'Unknown' $_.Exception.Message }
}

function Get-WBRegistryData {
    param([string]$Key, [string]$Name)
    (Get-WBRegistryValue 'Computer' $Key $Name).Value
}

# Exclusions that let ordinary users or common attack tools hide from the antivirus.
function Test-WBRiskyExclusion {
    param([ValidateSet('Path', 'Process', 'Extension', 'Address')][string]$Kind, [string]$Value)
    switch ($Kind) {
        'Path' { $Value -match '^[A-Za-z]:\\?\*?$|\\Users(\\|$)|\\Temp(\\|$)|\\AppData(\\|$)|\\ProgramData\\?$|\\Windows\\?$|%(TEMP|TMP|APPDATA|LOCALAPPDATA|USERPROFILE|PUBLIC)%' }
        'Process' { $Value -match '(^|\\)(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32)(\.exe)?$' }
        'Extension' { $Value.TrimStart('*', '.') -match '^(exe|dll|sys|ps1|psm1|bat|cmd|vbs|js|jse|wsf|hta|scr|msi)$' }
        'Address' { $false }
    }
}

# cmdkey output is localized, but every entry carries "target=". Only the number is used.
function Get-WBStoredCredentialCount {
    param([string[]]$CmdKeyOutput)
    @($CmdKeyOutput | Where-Object { $_ -match ':target=' }).Count
}

function Get-WBPatchStatus {
    param([int]$Days)
    if ($Days -gt 90) { 'Problem' } elseif ($Days -gt 45) { 'Warning' } else { 'OK' }
}

# One line per program. Dynamic ports change at every start, so only their presence is noted.
function Group-WBListeningPort {
    param([object[]]$Connection)
    foreach ($group in $Connection | Where-Object { $_.Address -notmatch '^(127\.|::1$)' } | Group-Object Program | Sort-Object Name) {
        $ports = @($group.Group | ForEach-Object { [int]$_.Port } | Sort-Object -Unique)
        $list = @($ports | Where-Object { $_ -lt 49152 })
        if (@($ports | Where-Object { $_ -ge 49152 }).Count) { $list += 'dynamic' }
        "$($group.Name): TCP $($list -join ', ')"
    }
}

function Get-WBSecurityFinding {
    $admin = Test-WBAdmin
    $needAdmin = { param($id) if (-not $admin) { throw 'Administrator rights are required.' } }

    Invoke-WBAuditCheck 'secureboot' {
        & $needAdmin
        if (Confirm-SecureBootUEFI) { New-WBFinding 'secureboot' 'OK' 'Secure Boot: on' } else { New-WBFinding 'secureboot' 'Problem' 'Secure Boot: off' }
    }
    Invoke-WBAuditCheck 'secureboot2023' {
        & $needAdmin
        $db = [Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI -Name db).Bytes)
        $present = $db.Contains('Windows UEFI CA 2023')
        New-WBFinding 'secureboot2023' $(if ($present) { 'OK' } else { 'Warning' }) "Windows UEFI CA 2023 in the Secure Boot database: $(if ($present) { 'yes' } else { 'no' })"
    }
    Invoke-WBAuditCheck 'tpm' {
        & $needAdmin
        $tpm = Get-Tpm
        New-WBFinding 'tpm' $(if ($tpm.TpmPresent -and $tpm.TpmReady) { 'OK' } else { 'Warning' }) "Present: $($tpm.TpmPresent), ready: $($tpm.TpmReady)"
    }
    Invoke-WBAuditCheck 'bitlocker' {
        & $needAdmin
        $volume = Get-BitLockerVolume -MountPoint $env:SystemDrive
        New-WBFinding 'bitlocker' $(if ("$($volume.ProtectionStatus)" -eq 'On') { 'OK' } else { 'Problem' }) "$($env:SystemDrive) protection: $($volume.ProtectionStatus), volume: $($volume.VolumeStatus)"
    }
    Invoke-WBAuditCheck 'firewall' {
        $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
        $off = @($profiles | Where-Object { "$($_.Enabled)" -ne 'True' })
        New-WBFinding 'firewall' $(if ($off.Count) { 'Problem' } else { 'OK' }) ($profiles | ForEach-Object { "$($_.Name): $($_.Enabled)" })
    }
    Invoke-WBAuditCheck 'defender' {
        $s = Get-MpComputerStatus
        $status = 'OK'
        if ($s.AntivirusSignatureAge -gt 7 -or -not $s.IsTamperProtected) { $status = 'Warning' }
        # Passive mode means another antivirus protects the computer; it has to be checked separately.
        if ("$($s.AMRunningMode)" -match 'Passive|EDR') { $status = 'Warning' }
        elseif (-not $s.RealTimeProtectionEnabled) { $status = 'Problem' }
        New-WBFinding 'defender' $status "Real-time protection: $($s.RealTimeProtectionEnabled)", "Tamper protection: $($s.IsTamperProtected)", "Signature age, days: $($s.AntivirusSignatureAge)", "Mode: $($s.AMRunningMode)"
    }
    Invoke-WBAuditCheck 'exclusions' {
        & $needAdmin
        $p = Get-MpPreference
        # When viewing is forbidden, Defender returns an explanation in place of the list.
        $hidden = @($p.ExclusionPath, $p.ExclusionProcess, $p.ExclusionExtension, $p.ExclusionIpAddress | ForEach-Object { $_ } | Where-Object { "$_" -like 'N/A:*' })
        if ($hidden.Count) { throw "$($hidden[0])" }
        $all = foreach ($pair in @(@('Path', $p.ExclusionPath), @('Process', $p.ExclusionProcess), @('Extension', $p.ExclusionExtension), @('Address', $p.ExclusionIpAddress))) {
            foreach ($value in @($pair[1]) | Where-Object { $_ }) {
                [pscustomobject]@{ Text = "$($pair[0]): $value"; Risky = Test-WBRiskyExclusion $pair[0] $value }
            }
        }
        $status = if (@($all | Where-Object Risky).Count) { 'Problem' } elseif (@($all).Count) { 'Warning' } else { 'OK' }
        New-WBFinding 'exclusions' $status $(if (@($all).Count) { $all | ForEach-Object Text } else { 'No exclusions' })
    }
    Invoke-WBAuditCheck 'admins' {
        $members = @(Get-LocalGroupMember -SID 'S-1-5-32-544')
        New-WBFinding 'admins' 'Info' ($members | ForEach-Object { "$($_.Name) ($($_.ObjectClass), $($_.PrincipalSource))" })
    }
    Invoke-WBAuditCheck 'builtin' {
        $users = @(Get-LocalUser | Where-Object { "$($_.SID)" -match '-50[01]$' })
        $on = @($users | Where-Object Enabled)
        New-WBFinding 'builtin' $(if ($on.Count) { 'Problem' } else { 'OK' }) ($users | ForEach-Object { "$($_.Name): enabled $($_.Enabled)" })
    }
    Invoke-WBAuditCheck 'accounts' {
        $limit = (Get-Date).AddDays(-90)
        $enabled = @(Get-LocalUser | Where-Object Enabled)
        $notes = foreach ($u in $enabled) {
            if (-not $u.PasswordRequired) { "$($u.Name): password not required" }
            if (-not $u.PasswordExpires) { "$($u.Name): password never expires" }
            if ($u.LastLogon -and $u.LastLogon -lt $limit) { "$($u.Name): last sign-in $($u.LastLogon.ToString('yyyy-MM-dd'))" }
        }
        New-WBFinding 'accounts' $(if (@($notes).Count) { 'Warning' } else { 'OK' }) (@("Enabled accounts: $($enabled.Count)") + @($notes))
    }
    Invoke-WBAuditCheck 'laps' {
        $where = @(
            'SOFTWARE\Microsoft\Policies\LAPS', 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS' |
                Where-Object { (Get-WBRegistryData $_ 'BackupDirectory') -in 1, 2 } | ForEach-Object { "Windows LAPS policy: $_" })
        if ((Get-WBRegistryData 'SOFTWARE\Policies\Microsoft Services\AdmPwd' 'AdmPwdEnabled') -eq 1) { $where += 'Legacy Microsoft LAPS' }
        New-WBFinding 'laps' $(if ($where.Count) { 'OK' } else { 'Warning' }) $(if ($where.Count) { $where } else { 'No LAPS policy found' })
    }
    Invoke-WBAuditCheck 'autologon' {
        $key = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        $on = "$(Get-WBRegistryData $key 'AutoAdminLogon')" -eq '1'
        # Only whether the value exists: its content is never read.
        $handle = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($key)
        try { $stored = $handle.GetValueNames() -contains 'DefaultPassword' } finally { $handle.Close() }
        New-WBFinding 'autologon' $(if ($on -or $stored) { 'Problem' } else { 'OK' }) "Automatic sign-in: $on", "Password value in the registry: $stored"
    }
    Invoke-WBAuditCheck 'credentials' {
        # Credential Manager is per account: under another account (Administrator protection) the answer would be wrong.
        if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne (Get-WBUserSid)) {
            throw 'Not readable from the elevated account. Run the report without elevation to check this.'
        }
        $number = Get-WBStoredCredentialCount (cmdkey.exe /list)
        New-WBFinding 'credentials' $(if ($number) { 'Warning' } else { 'OK' }) "Saved entries: $number"
    }
    Invoke-WBAuditCheck 'applocker' {
        $policy = [xml](Get-AppLockerPolicy -Effective -Xml)
        $sets = @($policy.AppLockerPolicy.RuleCollection | Where-Object { $_ -and $_.ChildNodes.Count })
        $service = (Get-Service AppIDSvc).Status
        $enforced = @($sets | Where-Object { $_.EnforcementMode -eq 'Enabled' }).Count
        $status = if ($enforced -and "$service" -eq 'Running') { 'OK' } else { 'Warning' }
        if (-not $sets.Count) { New-WBFinding 'applocker' 'Warning' 'Rules: none', "Application Identity service: $service"; return }
        New-WBFinding 'applocker' $status (@($sets | ForEach-Object { "$($_.Type): $($_.ChildNodes.Count) rule(s), $($_.EnforcementMode)" }) + "Application Identity service: $service")
    }
    Invoke-WBAuditCheck 'updates' {
        $last = Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn | Select-Object -Last 1
        if (-not $last) { throw 'No installation date is recorded for any update.' }
        $days = [int]((Get-Date) - $last.InstalledOn).TotalDays
        New-WBFinding 'updates' (Get-WBPatchStatus $days) "$($last.HotFixID): $($last.InstalledOn.ToString('yyyy-MM-dd')), days ago: $days"
    }
    Invoke-WBAuditCheck 'reboot' {
        $pending = @(@{ 'Component Based Servicing' = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
                'Windows Update' = 'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired' }.GetEnumerator() |
            Where-Object { Test-Path "HKLM:\$($_.Value)" } | ForEach-Object { "Restart requested by: $($_.Key)" })
        New-WBFinding 'reboot' $(if ($pending.Count) { 'Warning' } else { 'OK' }) $(if ($pending.Count) { $pending } else { 'No restart pending' })
    }
    Invoke-WBAuditCheck 'uac' {
        $on = (Get-WBRegistryData 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA') -ne 0
        New-WBFinding 'uac' $(if ($on) { 'OK' } else { 'Problem' }) "UAC: $(if ($on) { 'on' } else { 'off' })"
    }
    Invoke-WBAuditCheck 'rdp' {
        $key = 'SYSTEM\CurrentControlSet\Control\Terminal Server'
        $policy = 'SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
        # Group policy overrides the local setting in both directions.
        $deny = Get-WBRegistryData $policy 'fDenyTSConnections'
        if ($null -eq $deny) { $deny = Get-WBRegistryData $key 'fDenyTSConnections' }
        $notes = @()
        $status = if ($deny -ne 0) { $notes += 'Remote Desktop: off'; 'OK' } else {
            $nla = Get-WBRegistryData $policy 'UserAuthentication'
            if ($null -eq $nla) { $nla = Get-WBRegistryData "$key\WinStations\RDP-Tcp" 'UserAuthentication' }
            $notes += 'Remote Desktop: on', "Network Level Authentication: $($nla -eq 1)"
            if ($nla -eq 1) { 'Warning' } else { 'Problem' }
        }
        # The Microsoft baseline denies this right to "Local account" (and admins) on the Computer GPO; the
        # non-domain-joined delta does not undo it. On a workgroup computer that still needs RDP with local
        # accounts, Enable-WBLocalAccountRdp restores it (see README).
        if ($admin -and @(Get-WBLocalAccountRdpDenial).Count) {
            $notes += 'Local accounts are denied Remote Desktop logon by user rights policy'
            if (-not (Get-CimInstance Win32_ComputerSystem).PartOfDomain) { $status = 'Problem' }
        }
        New-WBFinding 'rdp' $status $notes
    }
    Invoke-WBAuditCheck 'smb1' {
        & $needAdmin
        $on = (Get-SmbServerConfiguration).EnableSMB1Protocol
        New-WBFinding 'smb1' $(if ($on) { 'Problem' } else { 'OK' }) "SMB1 server: $on"
    }
    Invoke-WBAuditCheck 'ports' {
        $processes = @{}
        foreach ($p in Get-Process) { $processes[[int]$p.Id] = $p }
        $suspicious = @{}
        $connections = foreach ($c in Get-NetTCPConnection -State Listen) {
            $process = $processes[[int]$c.OwningProcess]
            $name = if ($process) { $process.ProcessName } else { "process $($c.OwningProcess)" }
            if ($process -and $process.Path -and $c.LocalAddress -notmatch '^(127\.|::1$)') {
                $signature = Get-WBSignatureStatus $process.Path
                if ($signature -notin 'Valid', 'NotReadable' -and $process.Path -notlike "$env:ProgramFiles\WindowsApps\*") {
                    $suspicious["Not signed: $($process.Path)"] = $true
                }
            }
            [pscustomobject]@{ Program = $name; Port = $c.LocalPort; Address = $c.LocalAddress }
        }
        $notes = @($suspicious.Keys | Sort-Object) + @(Group-WBListeningPort $connections)
        New-WBFinding 'ports' $(if ($suspicious.Count) { 'Warning' } else { 'Info' }) $notes
    }
    Invoke-WBAuditCheck 'shares' {
        $shares = @(Get-SmbShare | Where-Object { -not $_.Special })
        New-WBFinding 'shares' $(if ($shares.Count) { 'Warning' } else { 'OK' }) $(if ($shares.Count) { $shares | ForEach-Object { "$($_.Name): $($_.Path)" } } else { 'No shared folders' })
    }
}

function Get-WBInstalledSoftware {
    $roots = @(
        'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
        'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
        "Registry::HKEY_USERS\$(Get-WBUserSid)\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )
    Get-ItemProperty $roots -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -and $_.SystemComponent -ne 1 -and -not $_.ParentKeyName } |
        ForEach-Object { [pscustomobject]@{ Name = "$($_.DisplayName)"; Version = "$($_.DisplayVersion)"; Publisher = "$($_.Publisher)" } } |
        Sort-Object Name, Version -Unique
}

function Get-WBAudit {
    <#
    .SYNOPSIS
    Inventory and security findings for this computer. Read-only. Run elevated for the complete result.
    .PARAMETER CheckUpdates
    Also look for outdated software with winget. This contacts the internet.
    #>
    param([switch]$CheckUpdates)
    $os = Get-CimInstance Win32_OperatingSystem
    $computer = Get-CimInstance Win32_ComputerSystem
    $ubr = Get-WBRegistryData 'SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'UBR'
    [pscustomobject]@{
        Elevated  = Test-WBAdmin
        Inventory = [ordered]@{
            os        = "$($os.Caption) ($($os.OSArchitecture))"
            osBuild   = "$($os.BuildNumber).$ubr"
            installed = $os.InstallDate.ToString('yyyy-MM-dd')
            lastBoot  = $os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm')
            hardware  = "$($computer.Manufacturer) $($computer.Model)"
            domain    = $(if ($computer.PartOfDomain) { $computer.Domain } else { "workgroup $($computer.Workgroup)" })
        }
        Software  = @(Get-WBInstalledSoftware)
        Findings  = @(Get-WBSecurityFinding) + @(Get-WBTraceFinding) + @(if ($CheckUpdates) { Get-WBOutdatedFinding })
    }
}
