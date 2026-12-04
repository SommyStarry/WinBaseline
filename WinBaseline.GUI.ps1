param(
    [ValidateSet('uk', 'ru')][string]$Language,
    # Renders the window to a PNG and exits (used to check the layout).
    [string]$Screenshot
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
Import-Module (Join-Path $PSScriptRoot 'WinBaseline.psm1') -Force

if (-not $Language) { $Language = if ((Get-UICulture).TwoLetterISOLanguageName -eq 'ru') { 'ru' } else { 'uk' } }
$script:Results = @()

function Import-Strings([string]$code) {
    $script:ReportLanguage = $code
    $script:L = Get-Content (Join-Path $PSScriptRoot "lang\$code.json") -Raw -Encoding UTF8 | ConvertFrom-Json
}
Import-Strings $Language

$form = New-Object System.Windows.Forms.Form
$form.Size = New-Object System.Drawing.Size(1200, 750)
$form.MinimumSize = New-Object System.Drawing.Size(900, 550)
$form.StartPosition = 'CenterScreen'
$form.Font = New-Object System.Drawing.Font('Segoe UI', 9.5)

$top = New-Object System.Windows.Forms.FlowLayoutPanel
$top.Dock = 'Top'; $top.AutoSize = $true; $top.Padding = New-Object System.Windows.Forms.Padding(8)

function New-Control($type, [hashtable]$property = @{}) {
    $c = New-Object "System.Windows.Forms.$type"
    foreach ($k in $property.Keys) { $c.$k = $property[$k] }
    $top.Controls.Add($c)
    $c
}
$lblBaseline = New-Control Label @{ AutoSize = $true; Margin = '3,8,3,3' }
$cmbBaseline = New-Control ComboBox @{ DropDownStyle = 'DropDownList'; Width = 80 }
$btnDownload = New-Control Button @{ AutoSize = $true }
$btnCheck = New-Control Button @{ AutoSize = $true }
$btnApply = New-Control Button @{ AutoSize = $true }
$btnRestore = New-Control Button @{ AutoSize = $true }
$btnReport = New-Control Button @{ AutoSize = $true }
$btnCompare = New-Control Button @{ AutoSize = $true }
$btnAppLocker = New-Control Button @{ AutoSize = $true }
$btnElevate = New-Control Button @{ AutoSize = $true }
$chkFailed = New-Control CheckBox @{ AutoSize = $true; Margin = '12,6,3,3' }
$chkUpdates = New-Control CheckBox @{ AutoSize = $true; Margin = '12,6,3,3' }
$chkAnonymous = New-Control CheckBox @{ AutoSize = $true; Margin = '12,6,3,3' }
$lblLanguage = New-Control Label @{ AutoSize = $true; Margin = '12,8,3,3' }
$cmbLanguage = New-Control ComboBox @{ DropDownStyle = 'DropDownList'; Width = 60 }

foreach ($b in (Get-WBSource).baselines) { [void]$cmbBaseline.Items.Add($b.version) }
$match = Get-WBMatchingVersion
$cmbBaseline.SelectedItem = if ($match) { $match } else { '25H2' }
[void]$cmbLanguage.Items.AddRange(@('uk', 'ru'))
$cmbLanguage.SelectedItem = $Language

$grid = New-Object System.Windows.Forms.DataGridView
$grid.Dock = 'Fill'; $grid.ReadOnly = $true; $grid.AllowUserToAddRows = $false; $grid.RowHeadersVisible = $false
$grid.AutoSizeColumnsMode = 'Fill'; $grid.SelectionMode = 'FullRowSelect'; $grid.BackgroundColor = 'White'
$columns = 'Status', 'Kind', 'Name', 'Key', 'Expected', 'Current', 'Gpo'
foreach ($c in $columns) { [void]$grid.Columns.Add($c, $c) }
$grid.Columns['Name'].FillWeight = 160; $grid.Columns['Key'].FillWeight = 180

$log = New-Object System.Windows.Forms.TextBox
$log.Dock = 'Bottom'; $log.Multiline = $true; $log.ReadOnly = $true; $log.Height = 110; $log.ScrollBars = 'Vertical'

$summary = New-Object System.Windows.Forms.Label
$summary.Dock = 'Bottom'; $summary.Height = 28; $summary.TextAlign = 'MiddleLeft'
$summary.Font = New-Object System.Drawing.Font('Segoe UI Semibold', 10)

$bar = New-Object System.Windows.Forms.ProgressBar
$bar.Dock = 'Bottom'; $bar.Height = 6; $bar.Style = 'Marquee'; $bar.MarqueeAnimationSpeed = 30; $bar.Visible = $false

$form.Controls.AddRange(@($grid, $bar, $summary, $log, $top))
$script:Busy = $false
$script:LogPath = Get-WBLogPath

function Write-Log([string]$message) {
    $log.AppendText("$(Get-Date -Format 'HH:mm:ss')  $message`r`n")
    Write-WBLog -Message $message -Path $script:LogPath
}

# Runs a module function in a background runspace and keeps the window responsive meanwhile.
function Invoke-Background([string]$name, [hashtable]$parameter = @{}) {
    $queue = New-Object 'System.Collections.Concurrent.ConcurrentQueue[string]'
    $worker = [powershell]::Create()
    [void]$worker.AddCommand('Import-Module').AddParameter('Name', (Join-Path $PSScriptRoot 'WinBaseline.psm1'))
    # Imported in its own call: in a two-statement pipeline a thrown error would not reach EndInvoke.
    [void]$worker.Invoke()
    $worker.Commands.Clear()
    [void]$worker.AddCommand('Invoke-WBOperation').AddParameter('Name', $name).AddParameter('Parameter', $parameter).AddParameter('ProgressQueue', $queue)
    $line = $null
    try {
        $handle = $worker.BeginInvoke()
        do {
            $finished = $handle.IsCompleted
            while ($queue.TryDequeue([ref]$line)) { Write-Log $line }
            [System.Windows.Forms.Application]::DoEvents()
            if (-not $finished) { Start-Sleep -Milliseconds 50 }
        } until ($finished)
        try { $worker.EndInvoke($handle) }
        catch {
            # Report the module's own message, not the "Exception calling EndInvoke" wrapper.
            $inner = $_.Exception
            while ($inner.InnerException) { $inner = $inner.InnerException }
            throw $inner.Message
        } finally {
            foreach ($e in $worker.Streams.Error) { Write-WBLog -Message "Non-terminating: $e" -Path $script:LogPath }
        }
    } finally { $worker.Dispose() }
}

function Show-Message([string]$text, [string]$buttons = 'OK', [string]$icon = 'Information') {
    # In Yes/No questions the default is No: a stray Enter must not change the system.
    $default = if ($buttons -eq 'YesNo') { 'Button2' } else { 'Button1' }
    [System.Windows.Forms.MessageBox]::Show($form, $text, $form.Text, $buttons, $icon, $default)
}

function Update-Grid {
    $grid.Rows.Clear()
    foreach ($r in $script:Results) {
        if ($chkFailed.Checked -and $r.Status -eq 'Pass') { continue }
        $i = $grid.Rows.Add($L.($r.Status), $r.Kind, $r.Name, $r.Key, $r.Expected, $r.Current, $r.Gpo)
        $color = switch ($r.Status) { 'Pass' { '230,244,234' } 'Fail' { '253,231,233' } default { '255,244,206' } }
        $rgb = [int[]]($color -split ',')
        $grid.Rows[$i].DefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb($rgb[0], $rgb[1], $rgb[2])
    }
    if ($script:Results.Count) {
        $count = @{ Pass = 0; Fail = 0; Unknown = 0 }
        foreach ($r in $script:Results) { $count[$r.Status]++ }
        $summary.Text = $L.summary -f $count.Pass, $count.Fail, $count.Unknown
    }
    $btnReport.Enabled = [bool]$script:Results.Count
}

function Update-Texts {
    $form.Text = $L.title
    $lblBaseline.Text = $L.baseline; $lblLanguage.Text = $L.language
    $btnDownload.Text = $L.download; $btnCheck.Text = $L.check; $btnApply.Text = $L.apply
    $btnRestore.Text = $L.restore; $btnReport.Text = $L.report; $btnElevate.Text = $L.elevate
    $chkFailed.Text = $L.onlyFailed
    $btnCompare.Text = $L.compare; $chkUpdates.Text = $L.checkUpdates; $chkAnonymous.Text = $L.anonymous
    $btnAppLocker.Text = $L.appLocker
    $miAudit.Text = $L.appLockerAudit; $miEnforce.Text = $L.appLockerEnforce
    $miEvents.Text = $L.appLockerEvents; $miRemove.Text = $L.appLockerRemove
    foreach ($c in $columns) { $grid.Columns[$c].HeaderText = $L."col$c" }
    $admin = Test-WBAdmin
    $btnElevate.Visible = -not $admin
    $btnApply.Enabled = $admin; $btnRestore.Enabled = $admin
    $summary.Text = if ($admin) { $L.ready } else { $L.notAdmin }
    Update-Grid
}

# Runs an action with a busy cursor, all buttons disabled and errors shown to the user.
function Invoke-Guarded([scriptblock]$action) {
    $top.Enabled = $false; $form.UseWaitCursor = $true; $bar.Visible = $true; $script:Busy = $true
    Write-Log $L.working
    try { & $action; Write-Log $L.ready }
    catch { Write-Log "$($L.error): $($_.Exception.Message)"; Show-Message $_.Exception.Message 'OK' 'Error' | Out-Null }
    finally { $top.Enabled = $true; $form.UseWaitCursor = $false; $bar.Visible = $false; $script:Busy = $false }
}

function Invoke-Check {
    $version = [string]$cmbBaseline.SelectedItem
    $script:Results = @(Invoke-Background 'Invoke-WBCheck' @{ Version = $version })
    Update-Grid
}


$btnDownload.add_Click({ Invoke-Guarded { Invoke-Background 'Install-WBBaseline' @{ Version = [string]$cmbBaseline.SelectedItem } | ForEach-Object { Write-Log $_ } } })
$btnCheck.add_Click({ Invoke-Guarded { Invoke-Check } })
$btnApply.add_Click({
    $version = [string]$cmbBaseline.SelectedItem
    if ((Show-Message ($L.confirmApply -f $version) 'YesNo' 'Warning') -ne 'Yes') { return }
    $mismatch = (Get-WBMatchingVersion) -ne $version
    if ($mismatch -and (Show-Message ($L.mismatch -f $version) 'YesNo' 'Warning') -ne 'Yes') { return }
    Invoke-Guarded {
        Invoke-Background 'Invoke-WBBaseline' @{ Version = $version; AllowVersionMismatch = $mismatch; Confirm = $false } | Out-Null
        Invoke-Check
        Show-Message $L.reboot | Out-Null
    }
})
# Returns the chosen backup, or nothing. The original (state before the first Apply) is preselected.
function Select-Backup([object[]]$backups) {
    $dialog = New-Object System.Windows.Forms.Form
    $dialog.Text = $L.backupTitle; $dialog.Font = $form.Font; $dialog.StartPosition = 'CenterParent'
    $dialog.Size = New-Object System.Drawing.Size(620, 340); $dialog.MinimizeBox = $false; $dialog.MaximizeBox = $false

    $list = New-Object System.Windows.Forms.ListView
    $list.View = 'Details'; $list.Dock = 'Fill'; $list.FullRowSelect = $true; $list.MultiSelect = $false; $list.HideSelection = $false
    [void]$list.Columns.Add($L.colDate, 170); [void]$list.Columns.Add($L.colVersion, 90); [void]$list.Columns.Add($L.colNote, 300)
    foreach ($b in $backups) {
        $item = $list.Items.Add(([datetime]$b.Created).ToString('yyyy-MM-dd HH:mm:ss'))
        [void]$item.SubItems.Add([string]$b.Version)
        [void]$item.SubItems.Add($(if ($b.IsOriginal) { $L.original } elseif ($b.Restored) { $L.restoredMark } else { '' }))
        $item.Tag = $b
        if ($b.IsOriginal) { $item.Selected = $true }
    }
    if (-not $list.SelectedItems.Count) { $list.Items[0].Selected = $true }

    $buttons = New-Object System.Windows.Forms.FlowLayoutPanel
    $buttons.Dock = 'Bottom'; $buttons.AutoSize = $true; $buttons.FlowDirection = 'RightToLeft'; $buttons.Padding = New-Object System.Windows.Forms.Padding(6)
    $cancel = New-Object System.Windows.Forms.Button
    $cancel.Text = $L.cancel; $cancel.AutoSize = $true; $cancel.DialogResult = 'Cancel'
    $ok = New-Object System.Windows.Forms.Button
    $ok.Text = $L.restore; $ok.AutoSize = $true; $ok.DialogResult = 'OK'
    $buttons.Controls.AddRange(@($cancel, $ok))
    $dialog.Controls.AddRange(@($list, $buttons))
    $dialog.AcceptButton = $ok; $dialog.CancelButton = $cancel

    if ($dialog.ShowDialog($form) -eq 'OK' -and $list.SelectedItems.Count) { $list.SelectedItems[0].Tag }
    $dialog.Dispose()
}

$btnRestore.add_Click({
    $backups = @(Get-WBBackupInfo)
    if (-not $backups.Count) { Show-Message $L.noBackup | Out-Null; return }
    $chosen = Select-Backup $backups
    if (-not $chosen) { return }
    if ((Show-Message ($L.confirmRestore -f $chosen.Name) 'YesNo' 'Warning') -ne 'Yes') { return }
    Invoke-Guarded {
        Invoke-Background 'Restore-WBState' @{ BackupPath = $chosen.Path; Confirm = $false }
        Show-Message "$($L.restoreOk)`n`n$($L.reboot)" | Out-Null
        Invoke-Check
    }
})
$btnReport.add_Click({
    $dialog = New-Object System.Windows.Forms.SaveFileDialog
    $dialog.Filter = 'HTML (*.html)|*.html|CSV (*.csv)|*.csv'
    $name = if ($chkAnonymous.Checked) { 'anonymous' } else { $env:COMPUTERNAME }
    $dialog.FileName = "WinBaseline-$name-$(Get-Date -Format 'yyyyMMdd-HHmm')"
    $dialog.InitialDirectory = Get-WBUserDesktop
    if ($dialog.ShowDialog($form) -eq 'OK') {
        Invoke-Guarded {
            $audit = $null
            if ([IO.Path]::GetExtension($dialog.FileName) -ne '.csv') { $audit = Invoke-Background 'Get-WBAudit' @{ CheckUpdates = $chkUpdates.Checked } | Select-Object -First 1 }
            Export-WBReport -Result $script:Results -Path $dialog.FileName -Version ([string]$cmbBaseline.SelectedItem) -Language $script:ReportLanguage -Audit $audit -Anonymize:$chkAnonymous.Checked
            Write-Log ($L.saved -f $dialog.FileName)
        }
    }
})
$btnCompare.add_Click({
    $open = New-Object System.Windows.Forms.OpenFileDialog
    $open.Filter = 'HTML (*.html)|*.html'
    $open.InitialDirectory = Get-WBUserDesktop
    $open.Title = $L.compareOld
    if ($open.ShowDialog($form) -ne 'OK') { return }
    $old = $open.FileName
    $open.Title = $L.compareNew; $open.FileName = ''
    if ($open.ShowDialog($form) -ne 'OK') { return }
    $save = New-Object System.Windows.Forms.SaveFileDialog
    $save.Filter = 'HTML (*.html)|*.html'
    $save.InitialDirectory = Get-WBUserDesktop
    $save.FileName = "WinBaseline-changes-$(Get-Date -Format 'yyyyMMdd-HHmm')"
    if ($save.ShowDialog($form) -ne 'OK') { return }
    Invoke-Guarded {
        $number = Export-WBComparison -OldPath $old -NewPath $open.FileName -Path $save.FileName -Language $script:ReportLanguage
        Write-Log ($L.compared -f $number, $save.FileName)
    }
})
$btnElevate.add_Click({
    try {
        Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden',
            '-File', "`"$PSCommandPath`"", '-Language', ([string]$cmbLanguage.SelectedItem)
        $form.Close()
    } catch { Write-Log "$($L.error): $($_.Exception.Message)" }
})
# AppLocker is optional and separate from the baseline: nothing here runs unless chosen from this menu.
$menu = New-Object System.Windows.Forms.ContextMenuStrip
$miAudit = $menu.Items.Add('audit')
$miEnforce = $menu.Items.Add('enforce')
$miEvents = $menu.Items.Add('events')
$miRemove = $menu.Items.Add('remove')

function Enable-AppLockerFromMenu([string]$mode, [string]$question) {
    if ((Show-Message $question 'YesNo' 'Warning') -ne 'Yes') { return }
    Invoke-Guarded { Invoke-Background 'Enable-WBAppLocker' @{ Mode = $mode; Confirm = $false } }
}
$miAudit.add_Click({ Enable-AppLockerFromMenu 'Audit' $L.confirmAudit })
$miEnforce.add_Click({ Enable-AppLockerFromMenu 'Enforce' $L.confirmEnforce })
$miEvents.add_Click({
    Invoke-Guarded {
        $events = @(Invoke-Background 'Get-WBAppLockerEvent')
        if (-not $events.Count) { Write-Log $L.noEvents }
        foreach ($e in $events | Select-Object -First 200) { Write-Log "$($e.Time)  $($e.Result)  $($e.Message)" }
    }
})
$miRemove.add_Click({
    if ((Show-Message $L.confirmRemove 'YesNo' 'Question') -ne 'Yes') { return }
    Invoke-Guarded { Invoke-Background 'Disable-WBAppLocker' @{ Confirm = $false } }
})
$btnAppLocker.add_Click({
    $admin = Test-WBAdmin
    $miAudit.Enabled = $admin; $miEnforce.Enabled = $admin
    $miRemove.Enabled = $admin -and (Test-WBAppLockerBackup)
    $menu.Show($btnAppLocker, 0, $btnAppLocker.Height)
})

$chkFailed.add_CheckedChanged({ Update-Grid })
$cmbLanguage.add_SelectedIndexChanged({ Import-Strings ([string]$cmbLanguage.SelectedItem); Update-Texts })
$cmbBaseline.add_SelectedIndexChanged({ $script:Results = @(); Update-Grid })

# Closing the window in the middle of Apply or Restore would leave the system half changed.
$form.add_FormClosing({ if ($script:Busy) { $_.Cancel = $true; Write-Log $L.busyClose } })

Update-Texts
Write-Log ($L.logFile -f $script:LogPath)

if ($Screenshot) {
    if (Get-WBBaselinePath -Version ([string]$cmbBaseline.SelectedItem)) { Invoke-Check }
    $form.Show(); [System.Windows.Forms.Application]::DoEvents(); $grid.ClearSelection()
    Start-Sleep -Milliseconds 500; [System.Windows.Forms.Application]::DoEvents()
    $bitmap = New-Object System.Drawing.Bitmap($form.Width, $form.Height)
    $form.DrawToBitmap($bitmap, (New-Object System.Drawing.Rectangle(0, 0, $form.Width, $form.Height)))
    $bitmap.Save($Screenshot, [System.Drawing.Imaging.ImageFormat]::Png)
    $form.Close()
    return
}
[void]$form.ShowDialog()
