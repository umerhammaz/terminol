param(
  [string]$DownloadBase = "https://releases.webterm.dev/latest",
  [string]$Relay = "",
  [string]$Origin = "http://localhost:8080"
)

$ErrorActionPreference = "Stop"
$Arch = if ([Environment]::Is64BitOperatingSystem) { "amd64" } else { "386" }
$Dir = Join-Path $env:LOCALAPPDATA "WebTermSpy"
$Bin = Join-Path $Dir "webterm-spy.exe"

New-Item -ItemType Directory -Force -Path $Dir | Out-Null
Invoke-WebRequest -Uri "$DownloadBase/webterm-spy-windows-$Arch.exe" -OutFile $Bin

$ArgsList = @("--origin", $Origin)
if ($Relay -ne "") { $ArgsList += @("--relay", $Relay) }
& $Bin @ArgsList
