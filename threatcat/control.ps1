# Start, stop or restart ThreatCat. With no -Action it shows a window with buttons.
param([ValidateSet('ask', 'start', 'stop', 'restart', 'status')][string]$Action = 'ask')

$port    = 8765
$app     = Join-Path $PSScriptRoot 'app.py'
$python  = Join-Path (Split-Path $PSScriptRoot -Parent) '.venv\Scripts\pythonw.exe'

# Only ever returns ThreatCat's own process, never whatever else might use the port.
function Get-ThreatCatProcess {
    foreach ($c in @(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue)) {
        $p = Get-CimInstance Win32_Process -Filter "ProcessId = $($c.OwningProcess)"
        if ($p.CommandLine -match 'threatcat[\\/]app\.py') { $p }
    }
}

function Test-PortBusy {
    [bool](Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue)
}

function Start-ThreatCat {
    if (Get-ThreatCatProcess) { return 'ThreatCat is already running.' }
    if (Test-PortBusy) { return "Another program is using port $port, so ThreatCat cannot start." }
    if (-not (Test-Path $python)) { return "Python was not found at $python" }
    Start-Process -FilePath $python -ArgumentList "`"$app`"" -WorkingDirectory (Split-Path $PSScriptRoot -Parent) -WindowStyle Hidden
    foreach ($i in 1..40) {
        Start-Sleep -Milliseconds 500
        if (Get-ThreatCatProcess) { return 'ThreatCat started.' }
    }
    'ThreatCat did not start. Run app.py with python.exe to see the error.'
}

function Stop-ThreatCat {
    $running = @(Get-ThreatCatProcess)
    if (-not $running) { return 'ThreatCat is not running.' }
    $running | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -Confirm:$false }
    foreach ($i in 1..20) {
        if (-not (Get-ThreatCatProcess)) { return 'ThreatCat stopped.' }
        Start-Sleep -Milliseconds 250
    }
    'ThreatCat could not be stopped.'
}

function Invoke-ThreatCat([string]$what) {
    switch ($what) {
        'start'   { Start-ThreatCat }
        'stop'    { Stop-ThreatCat }
        'restart' { $null = Stop-ThreatCat; Start-ThreatCat }
        'status'  { if (Get-ThreatCatProcess) { 'ThreatCat is running.' } else { 'ThreatCat is not running.' } }
    }
}

if ($Action -ne 'ask') { Invoke-ThreatCat $Action; return }

Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
$form = New-Object System.Windows.Forms.Form -Property @{
    Text = 'ThreatCat'; ClientSize = '330,110'; StartPosition = 'CenterScreen'
    FormBorderStyle = 'FixedDialog'; MaximizeBox = $false; TopMost = $true
}
$icon = Join-Path $PSScriptRoot 'control.ico'
if (Test-Path $icon) { $form.Icon = New-Object System.Drawing.Icon $icon }
$label = New-Object System.Windows.Forms.Label -Property @{ Location = '15,15'; Size = '300,30' }
$label.Text = "$(Invoke-ThreatCat 'status') What would you like to do?"
$form.Controls.Add($label)
$x = 15
foreach ($name in 'Start', 'Stop', 'Restart') {
    $button = New-Object System.Windows.Forms.Button -Property @{ Text = $name; Location = "$x,60"; Size = '92,32' }
    $button.Add_Click({
        $form.UseWaitCursor = $true
        $label.Text = 'Working...'
        $label.Refresh()
        $label.Text = Invoke-ThreatCat $this.Text.ToLower()
        $form.UseWaitCursor = $false
    })
    $form.Controls.Add($button)
    $x += 104
}
[void]$form.ShowDialog()
