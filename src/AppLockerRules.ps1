# Rules collected for this computer on top of the policy in AppLocker.ps1: what audit mode reported (or a file
# the administrator picked), allowed by publisher when the file is signed and by hash when it is not.
# Folders in a user profile are never allowed by path: a user could put anything there.

$script:AppLockerLogs = 'Microsoft-Windows-AppLocker/EXE and DLL', 'Microsoft-Windows-AppLocker/MSI and Script'

function Get-WBAppLockerRulePath { Join-Path (Get-WBDataRoot) 'applocker-rules.xml' }

function Get-WBAppLockerCollectionType {
    param([Parameter(Mandatory)][string]$Path)
    switch ([IO.Path]::GetExtension($Path).ToLowerInvariant()) {
        { $_ -in '.exe', '.com' } { 'Exe'; break }
        { $_ -in '.msi', '.msp', '.mst' } { 'Msi'; break }
        { $_ -in '.ps1', '.bat', '.cmd', '.vbs', '.js' } { 'Script'; break }
    }
}

# Events name files with AppLocker's own variables.
function Resolve-WBAppLockerPath {
    param([Parameter(Mandatory)][string]$Path)
    $map = @{
        '%OSDRIVE%'      = @($env:SystemDrive)
        '%WINDIR%'       = @($env:SystemRoot)
        '%SYSTEM32%'     = @("$env:SystemRoot\System32", "$env:SystemRoot\SysWOW64")
        '%PROGRAMFILES%' = @($env:ProgramFiles, ${env:ProgramFiles(x86)})
    }
    foreach ($name in $map.Keys) {
        if (-not $Path.StartsWith($name, [StringComparison]::OrdinalIgnoreCase)) { continue }
        $candidates = @($map[$name] | Where-Object { $_ } | ForEach-Object { $_ + $Path.Substring($name.Length) })
        $found = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        if ($found) { return $found }
        return $candidates[0]
    }
    $Path
}

# The file named by one blocked / would-be-blocked event, or nothing.
function ConvertFrom-WBAppLockerEventXml {
    param([Parameter(Mandatory)][string]$Xml)
    $data = ([xml]$Xml).Event.UserData.RuleAndFileData
    if (-not $data) { return }
    $path = if ("$($data.FullFilePath)") { "$($data.FullFilePath)" } else { "$($data.FilePath)" }
    if (-not $path -or $path -match '__PSSCRIPTPOLICYTEST_') { return }
    Resolve-WBAppLockerPath $path
}

function Get-WBAppLockerEventFile {
    param([int]$Days = 30)
    $filter = @{ LogName = $script:AppLockerLogs; Id = 8003, 8004, 8006, 8007; StartTime = (Get-Date).AddDays(-$Days) }
    try { $events = Get-WinEvent -FilterHashtable $filter -ErrorAction Stop }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return }
        throw
    }
    foreach ($e in $events) { ConvertFrom-WBAppLockerEventXml $e.ToXml() }
}

# One <FilePublisherRule> or <FileHashRule> for Everyone.
function New-WBAppLockerRuleXml {
    param([Parameter(Mandatory)][string]$Name, $Publisher, $Hash)
    $escape = { param($text) [Security.SecurityElement]::Escape([string]$text) }
    if ($Publisher) {
        $tag = 'FilePublisherRule'
        $condition = "<FilePublisherCondition PublisherName=`"$(& $escape $Publisher.PublisherName)`" ProductName=`"$(& $escape $Publisher.ProductName)`" BinaryName=`"$(& $escape $Publisher.BinaryName)`"><BinaryVersionRange LowSection=`"*`" HighSection=`"*`" /></FilePublisherCondition>"
    } else {
        $tag = 'FileHashRule'
        $condition = "<FileHashCondition><FileHash Type=`"SHA256`" Data=`"$($Hash.HashDataString)`" SourceFileName=`"$(& $escape $Hash.SourceFileName)`" SourceFileLength=`"$([long]$Hash.SourceFileLength)`" /></FileHashCondition>"
    }
    "<$tag Id=`"$([guid]::NewGuid())`" Name=`"$(& $escape $Name)`" Description=`"`" UserOrGroupSid=`"S-1-1-0`" Action=`"Allow`"><Conditions>$condition</Conditions></$tag>"
}

# A certificate's publisher the way AppLocker writes it: "O=..., L=..., S=..., C=..." in capitals.
function ConvertTo-WBAppLockerPublisher {
    param([Parameter(Mandatory)][string]$Subject)
    $parts = @{}
    foreach ($m in [regex]::Matches($Subject, '(?:^|,)\s*(O|L|S|C)=("(?:[^"]|"")*"|[^,]*)')) {
        $value = $m.Groups[2].Value
        if ($value.StartsWith('"')) { $value = $value.Substring(1, $value.Length - 2).Replace('""', '"') }
        $parts[$m.Groups[1].Value] = $value.Trim().ToUpperInvariant()
    }
    if (-not $parts.O) { return }
    (@('O', 'L', 'S', 'C') | Where-Object { $parts[$_] } | ForEach-Object { "$_=$($parts[$_])" }) -join ', '
}

# Publishers of every signature in a program, the nested ones included. Windows may check a different one
# than Get-AppLockerFileInformation reports: VirtualBox programs carry two Oracle certificates.
function Get-WBFileSigner {
    param([Parameter(Mandatory)][string]$Path)
    Add-Type -AssemblyName System.Security
    $stream = [IO.File]::OpenRead($Path)
    try {
        $reader = New-Object IO.BinaryReader($stream)
        if ($stream.Length -lt 0x40 -or $reader.ReadUInt16() -ne 0x5A4D) { return }
        $stream.Position = 0x3C; $pe = $reader.ReadInt32()
        if ($pe -le 0 -or $pe + 0x100 -gt $stream.Length) { return }
        $stream.Position = $pe + 24
        $directory = if ($reader.ReadUInt16() -eq 0x20B) { $pe + 24 + 144 } else { $pe + 24 + 128 }
        $stream.Position = $directory
        $offset = $reader.ReadUInt32(); $size = $reader.ReadUInt32()
        if (-not $offset -or $size -le 8 -or $offset + $size -gt $stream.Length) { return }
        $stream.Position = $offset + 8
        $blob = $reader.ReadBytes([int]$size - 8)
    } finally { $stream.Dispose() }

    $pending = New-Object System.Collections.Queue
    $pending.Enqueue($blob)
    while ($pending.Count) {
        $cms = New-Object Security.Cryptography.Pkcs.SignedCms
        try { $cms.Decode([byte[]]$pending.Dequeue()) } catch { continue }
        foreach ($signer in $cms.SignerInfos) {
            if ($signer.Certificate) { ConvertTo-WBAppLockerPublisher $signer.Certificate.Subject }
            foreach ($attribute in $signer.UnsignedAttributes) {
                if ($attribute.Oid.Value -ne '1.3.6.1.4.1.311.2.4.1') { continue }
                foreach ($value in $attribute.Values) { $pending.Enqueue($value.RawData) }
            }
        }
    }
}

function Get-WBAppLockerFileCandidate {
    param([Parameter(Mandatory)][string]$Path, [int]$Count = 0)
    $candidate = [ordered]@{
        Name = Split-Path $Path -Leaf; Collection = Get-WBAppLockerCollectionType $Path; Kind = 'Unavailable'
        Publisher = ''; Product = ''; Path = $Path; Count = $Count; Xml = ''
    }
    if (-not $candidate.Collection -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return [pscustomobject]$candidate }
    try {
        $info = Get-AppLockerFileInformation -Path $Path -ErrorAction Stop
        $publisher = $info.Publisher
        if ($publisher -and $publisher.PublisherName -and $publisher.ProductName -and $publisher.BinaryName -and
            (Get-AuthenticodeSignature -LiteralPath $Path).Status -eq 'Valid') {
            # The whole product, so that updates and helper programs keep working. Windows itself is far too
            # broad a "product": there only the one program is allowed.
            $binary = if ($publisher.ProductName -like '*WINDOWS*OPERATING SYSTEM*') { $publisher.BinaryName } else { '*' }
            $title = if ($binary -eq '*') { $publisher.ProductName } else { "$($publisher.ProductName): $binary" }
            $signers = @(@($publisher.PublisherName) + @(Get-WBFileSigner $Path) | Where-Object { $_ } | Select-Object -Unique)
            $candidate.Xml = ($signers | ForEach-Object {
                    New-WBAppLockerRuleXml -Name $title -Publisher @{ PublisherName = $_; ProductName = $publisher.ProductName; BinaryName = $binary }
                }) -join ''
            $candidate.Kind = 'Publisher'
            $candidate.Publisher = $signers -join '; '
            $candidate.Product = $title
        } elseif ($info.Hash) {
            $hash = @($info.Hash)[0]
            $candidate.Xml = New-WBAppLockerRuleXml -Name $candidate.Name -Hash $hash
            $candidate.Kind = 'Hash'
        }
    } catch {
        Write-Warning "$Path : $($_.Exception.Message)"
    }
    [pscustomobject]$candidate
}

# What a rule allows, without its random Id and display name.
function Get-WBAppLockerRuleKey {
    param([Parameter(Mandatory)][System.Xml.XmlElement]$Rule)
    if ($Rule.LocalName -eq 'FileHashRule') { return "hash|$($Rule.Conditions.FileHashCondition.FileHash.Data)" }
    $c = $Rule.Conditions.FilePublisherCondition
    "publisher|$($c.PublisherName)|$($c.ProductName)|$($c.BinaryName)"
}

function Get-WBAppLockerCandidate {
    <#
    .SYNOPSIS
    Proposes allow rules for what AppLocker blocked (or would have blocked), or for one file.
    .DESCRIPTION
    Files that are signed get a publisher rule, others a hash rule. Files that no longer exist are listed as
    Unavailable. Nothing is changed: pass the chosen items to Add-WBAppLockerRule.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Events')]
    param(
        [Parameter(ParameterSetName = 'Events')][int]$Days = 30,
        [Parameter(ParameterSetName = 'File', Mandatory)][string]$Path
    )
    $files = if ($PSCmdlet.ParameterSetName -eq 'File') {
        if (-not (Get-WBAppLockerCollectionType $Path)) { throw "Not a program, installer or script: $Path" }
        Get-WBAppLockerFileCandidate -Path (Resolve-Path -LiteralPath $Path).ProviderPath
    } else {
        Get-WBAppLockerEventFile -Days $Days | Group-Object | ForEach-Object { Get-WBAppLockerFileCandidate -Path $_.Name -Count $_.Count }
    }
    $known = @(Get-WBAppLockerRule | ForEach-Object { "$($_.Collection)|$($_.Key)" })
    # A candidate may hold several rules (one per signature); it is known when all of them are.
    $keys = { param($c) @(([xml]"<r>$($c.Xml)</r>").DocumentElement.ChildNodes | ForEach-Object { "$($c.Collection)|$(Get-WBAppLockerRuleKey $_)" }) }
    # Several files of one product need only one rule.
    $files | Group-Object { if ($_.Xml) { (& $keys $_) -join '&' } else { "none|$($_.Path)" } } |
        Where-Object { $_.Name -like 'none|*' -or @(($_.Name -split '&') | Where-Object { $known -notcontains $_ }).Count } |
        ForEach-Object {
            $first = $_.Group[0]
            $first.Count = ($_.Group | Measure-Object Count -Sum).Sum
            $first
        } | Sort-Object Kind, Product, Name
}

# Throws unless the text holds nothing but narrow allow rules: a rule file may come from another computer.
function ConvertTo-WBAppLockerRuleSet {
    param([Parameter(Mandatory)][string]$Xml)
    $document = [xml]$Xml
    if ($document.DocumentElement.LocalName -ne 'AppLockerPolicy') { throw 'This is not an AppLocker rule file.' }
    foreach ($collection in @($document.DocumentElement.ChildNodes | Where-Object { $_.NodeType -eq 'Element' })) {
        $type = $collection.GetAttribute('Type')
        if ($collection.LocalName -ne 'RuleCollection' -or $type -cnotin 'Exe', 'Msi', 'Script') { throw "Unexpected rule collection: $type" }
        foreach ($rule in @($collection.ChildNodes | Where-Object { $_.NodeType -eq 'Element' })) {
            $name = $rule.GetAttribute('Name')
            $conditions = @($rule.SelectNodes('Conditions/*'))
            $expected = @{ FilePublisherRule = 'FilePublisherCondition'; FileHashRule = 'FileHashCondition' }[$rule.LocalName]
            if (-not $expected -or $rule.GetAttribute('Action') -cne 'Allow' -or $rule.GetAttribute('UserOrGroupSid') -ne 'S-1-1-0' -or
                $conditions.Count -ne 1 -or $conditions[0].LocalName -ne $expected) {
                throw "Only publisher and hash rules that allow Everyone are accepted: $name"
            }
            if ($expected -eq 'FilePublisherCondition' -and
                ($conditions[0].GetAttribute('PublisherName') -in '', '*' -or $conditions[0].GetAttribute('ProductName') -in '', '*')) {
                throw "The rule allows too much (any publisher or any product): $name"
            }
            [pscustomobject]@{ Collection = $type; Name = $name; Key = Get-WBAppLockerRuleKey $rule; Xml = $rule.OuterXml }
        }
    }
}

function Get-WBAppLockerRule {
    <#
    .SYNOPSIS
    Lists the collected rules of this computer.
    #>
    $path = Get-WBAppLockerRulePath
    if (Test-Path $path) { ConvertTo-WBAppLockerRuleSet (Get-Content $path -Raw -Encoding UTF8) }
}

function ConvertTo-WBAppLockerRuleXml {
    param([object[]]$Rule = @())
    $collections = foreach ($type in 'Exe', 'Msi', 'Script') {
        $rules = @($Rule | Where-Object { $_.Collection -eq $type })
        if ($rules.Count) { "<RuleCollection Type=`"$type`" EnforcementMode=`"NotConfigured`">$(($rules | ForEach-Object { $_.Xml }) -join '')</RuleCollection>" }
    }
    "<AppLockerPolicy Version=`"1`">$($collections -join '')</AppLockerPolicy>"
}

function Save-WBAppLockerRuleStore {
    param([object[]]$Rule = @())
    if (-not (Test-WBAdmin)) { throw 'Administrator rights are required.' }
    $null = Initialize-WBDataRoot
    ConvertTo-WBAppLockerRuleXml $Rule | Set-Content (Get-WBAppLockerRulePath) -Encoding UTF8
}

function Add-WBAppLockerRule {
    <#
    .SYNOPSIS
    Adds chosen candidates to the collected rules. They take effect at the next Enable-WBAppLocker.
    .OUTPUTS
    The number of rules that were new.
    #>
    param([Parameter(Mandatory)][object[]]$Candidate)
    $rules = @(Get-WBAppLockerRule)
    $added = 0
    foreach ($item in $Candidate | Where-Object { $_.Xml }) {
        $xml = "<AppLockerPolicy Version=`"1`"><RuleCollection Type=`"$($item.Collection)`">$($item.Xml)</RuleCollection></AppLockerPolicy>"
        foreach ($rule in @(ConvertTo-WBAppLockerRuleSet $xml)) {
            if ($rules | Where-Object { $_.Collection -eq $rule.Collection -and $_.Key -eq $rule.Key }) { continue }
            $rules += $rule
            $added++
        }
    }
    if ($added) { Save-WBAppLockerRuleStore $rules }
    $added
}

function Remove-WBAppLockerRule {
    <#
    .SYNOPSIS
    Removes collected rules (items returned by Get-WBAppLockerRule). Takes effect at the next Enable-WBAppLocker.
    #>
    param([Parameter(Mandatory)][object[]]$Rule)
    $drop = @($Rule | ForEach-Object { "$($_.Collection)|$($_.Key)" })
    Save-WBAppLockerRuleStore @(Get-WBAppLockerRule | Where-Object { $drop -notcontains "$($_.Collection)|$($_.Key)" })
}

function Export-WBAppLockerRule {
    <#
    .SYNOPSIS
    Saves the collected rules to a file for another computer.
    #>
    param([Parameter(Mandatory)][string]$Path)
    ConvertTo-WBAppLockerRuleXml @(Get-WBAppLockerRule) | Set-Content -LiteralPath $Path -Encoding UTF8
}

function Import-WBAppLockerRule {
    <#
    .SYNOPSIS
    Adds the rules from a file saved by Export-WBAppLockerRule.
    .OUTPUTS
    The number of rules that were new.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $rules = @(ConvertTo-WBAppLockerRuleSet (Get-Content -LiteralPath $Path -Raw -Encoding UTF8))
    if (-not $rules.Count) { return 0 }
    Add-WBAppLockerRule -Candidate $rules
}
