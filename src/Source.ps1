# Download, verification and layout of the Microsoft packages.

function Test-WBAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# The window's language when -Language is not given: Russian and Ukrainian by the signed-in user's own
# language, English for everyone else (lang\<code>.json must exist for whatever this returns).
function Get-WBDefaultLanguage {
    param([string]$Culture = (Get-UICulture).TwoLetterISOLanguageName)
    switch ($Culture) { 'ru' { 'ru' }; 'uk' { 'uk' }; default { 'en' } }
}

# SID of the person signed in to this session. With Administrator protection (which the Microsoft baseline
# turns on) an elevated process runs as a separate system-managed account with its own HKCU and folders.
function Get-WBUserSid {
    if (-not $script:UserSid) {
        $session = (Get-Process -Id $PID).SessionId
        $shell = Get-CimInstance Win32_Process -Filter "Name='explorer.exe' AND SessionId=$session" | Select-Object -First 1
        $sid = if ($shell) { (Invoke-CimMethod -InputObject $shell -MethodName GetOwnerSid).Sid }
        # No shell in the session (a service or remote run): the current account is the only candidate.
        $script:UserSid = if ($sid) { $sid } else { [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
    }
    $script:UserSid
}

# Hive and path for a policy setting: user-scope values belong to the signed-in person.
function Resolve-WBRegistryKey {
    param([string]$Scope, [string]$Key)
    if ($Scope -eq 'User') { [pscustomobject]@{ Hive = [Microsoft.Win32.Registry]::Users; Path = "$(Get-WBUserSid)\$Key" } }
    else { [pscustomobject]@{ Hive = [Microsoft.Win32.Registry]::LocalMachine; Path = $Key } }
}

# Desktop of the signed-in person, which is not the elevated account's Desktop under Administrator protection.
function Get-WBUserDesktop {
    $sid = Get-WBUserSid
    $userProfile = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid" -ErrorAction SilentlyContinue).ProfileImagePath
    if (-not $userProfile) { return [Environment]::GetFolderPath('Desktop') }
    $folder = (Get-WBRegistryValue 'User' 'Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' 'Desktop').Value
    if (-not $folder) { return Join-Path $userProfile 'Desktop' }
    [Environment]::ExpandEnvironmentVariables(($folder -ireplace '%USERPROFILE%', $userProfile))
}

function Get-WBDataRoot {
    # The override exists for tests and read-only use; an elevated process always uses ProgramData.
    if ($env:WINBASELINE_DATA -and -not (Test-WBAdmin)) { return $env:WINBASELINE_DATA }
    Join-Path $env:ProgramData 'WinBaseline'
}

function Initialize-WBDataRoot {
    $root = Get-WBDataRoot
    if (-not (Test-Path $root)) { New-Item -ItemType Directory -Path $root -Force | Out-Null }
    if (Test-WBAdmin) {
        # Backups and tools are consumed by an elevated process: only admins and SYSTEM may write.
        Invoke-WBNative icacls.exe @($root, '/setowner', '*S-1-5-32-544', '/T', '/Q')
        # Drop explicit permissions someone may have planted before the first elevated run.
        Invoke-WBNative icacls.exe @($root, '/reset', '/T', '/Q')
        Invoke-WBNative icacls.exe @($root, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-32-545:(OI)(CI)RX', '/Q')
    }
    $root
}

# Runs an external program and throws on a non-zero exit code (try/catch alone does not see those).
function Invoke-WBNative {
    param([Parameter(Mandatory)][string]$FilePath, [string[]]$Arguments = @())
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { $output = & $FilePath @Arguments 2>&1; $code = $LASTEXITCODE }
    finally { $ErrorActionPreference = $previous }
    if ($code -ne 0) { throw "$FilePath $($Arguments -join ' ') failed with exit code ${code}: $($output -join ' ')" }
}

function Get-WBSource {
    Get-Content (Join-Path $script:ModuleRoot 'data\sources.json') -Raw -Encoding UTF8 | ConvertFrom-Json
}

# Baseline that matches the running Windows build, or $null when Microsoft's list has none.
function Get-WBMatchingVersion {
    param([int]$Build = [Environment]::OSVersion.Version.Build)
    (Get-WBSource).baselines | Where-Object { $_.build -eq $Build } | Select-Object -ExpandProperty version
}

function Get-WBVerifiedZip {
    param([string]$Url, [string]$Sha256, [string]$Name)
    $dir = Join-Path (Initialize-WBDataRoot) 'dl'
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $zip = Join-Path $dir "$Name.zip"
    if (-not (Test-Path $zip) -or (Get-FileHash $zip -Algorithm SHA256).Hash -ne $Sha256) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $ProgressPreference = 'SilentlyContinue'
        Invoke-WebRequest -Uri $Url -OutFile $zip -UseBasicParsing
    }
    $actual = (Get-FileHash $zip -Algorithm SHA256).Hash
    if ($actual -ne $Sha256) {
        Remove-Item $zip -Force
        throw "SHA-256 mismatch for $Name. Expected $Sha256, got $actual. Microsoft may have republished the package."
    }
    $zip
}

# Downloads (once) and re-extracts a baseline from the verified archive. Short paths: LGPO.exe fails on long ones.
function Install-WBBaseline {
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidateSet('24H2', '25H2', '26H2')][string]$Version)
    $source = Get-WBSource
    $item = $source.baselines | Where-Object { $_.version -eq $Version }
    $zip = Get-WBVerifiedZip -Url $item.url -Sha256 $item.sha256 -Name $Version
    $lgpoZip = Get-WBVerifiedZip -Url $source.lgpo.url -Sha256 $source.lgpo.sha256 -Name 'lgpo'

    $root = Get-WBDataRoot
    foreach ($pair in @(@($zip, (Join-Path $root "b\$Version")), @($lgpoZip, (Join-Path $root 'lgpo')))) {
        if (Test-Path $pair[1]) { Remove-Item $pair[1] -Recurse -Force }
        Expand-Archive -LiteralPath $pair[0] -DestinationPath $pair[1] -Force
    }
    Get-WBBaselinePath -Version $Version
}

function Get-WBBaselinePath {
    param([Parameter(Mandatory)][string]$Version)
    $dir = Join-Path (Get-WBDataRoot) "b\$Version"
    if (-not (Test-Path $dir)) { return $null }
    $gpos = Get-ChildItem $dir -Recurse -Directory -Filter 'GPOs' | Select-Object -First 1
    if ($gpos) { $gpos.Parent.FullName }
}

function Get-WBLgpoPath {
    $exe = Get-ChildItem (Join-Path (Get-WBDataRoot) 'lgpo') -Recurse -Filter 'LGPO.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $exe) { throw 'LGPO.exe is not downloaded yet. Run Install-WBBaseline first.' }
    $signature = Get-AuthenticodeSignature $exe.FullName
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
        throw "LGPO.exe does not carry a valid Microsoft signature: $($exe.FullName)"
    }
    $exe.FullName
}

# GPOs in the order Microsoft's Baseline-LocalInstall.ps1 applies them (sorted by display name).
function Get-WBGpoList {
    param([Parameter(Mandatory)][string]$BaselinePath)
    [xml]$manifest = Get-Content -LiteralPath (Join-Path $BaselinePath 'GPOs\manifest.xml') -Raw
    $manifest.Backups.BackupInst | ForEach-Object {
        [pscustomobject]@{
            Name = $_.GPODisplayName.InnerText
            Path = Join-Path $BaselinePath "GPOs\$($_.ID.InnerText)"
        }
    } | Sort-Object Name
}

# Elevated runs log into the protected data folder; others into the user profile.
function Get-WBLogPath {
    $root = if (Test-WBAdmin) { Initialize-WBDataRoot } else { Join-Path $env:LOCALAPPDATA 'WinBaseline' }
    Join-Path $root "logs\$(Get-Date -Format 'yyyy-MM').log"
}

function Write-WBLog {
    param([Parameter(Mandatory)][string]$Message, [Parameter(Mandatory)][string]$Path)
    # A log that cannot be written must never stop the operation being logged.
    try {
        New-Item -ItemType Directory -Path (Split-Path $Path) -Force -ErrorAction Stop | Out-Null
        Add-Content -LiteralPath $Path -Value "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  $Message" -Encoding UTF8 -ErrorAction Stop
    } catch { Write-Verbose "Log not written: $($_.Exception.Message)" }
}
