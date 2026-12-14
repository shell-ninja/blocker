param(
    [Parameter(Mandatory=$false)][ValidateSet("install","upgrade","status")]$Action = "install",
    [Parameter(Mandatory=$false)][string]$InstallDir = "$env:ProgramFiles\Blocker"
)

$ErrorActionPreference = "Stop"
$DaemonExe = Join-Path $InstallDir "blocker-daemon.exe"
$GuiExe = Join-Path $InstallDir "blocker-gui.exe"

if (-not (Test-Path $DaemonExe)) {
    throw "blocker-daemon.exe not found at $DaemonExe"
}

if ($Action -eq "status") {
    & $DaemonExe status
    exit $LASTEXITCODE
}

$argsList = @("install", "--yes")
if ($Action -eq "upgrade") {
    $argsList += "--upgrade"
}

& $DaemonExe @argsList

if (Test-Path $GuiExe) {
    $RunKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
    Set-ItemProperty -Path $RunKey -Name "BlockerGUI" -Value "`"$GuiExe`""
}
