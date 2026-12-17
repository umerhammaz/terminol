param(
  [int]$Port = 7681,
  [string]$Shell = "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
  [string]$Credential = "",
  [switch]$Tunnel
)

$ErrorActionPreference = "Stop"

$TtydBin = Join-Path $HOME "ttyd.exe"
if (-not (Test-Path $TtydBin)) {
  Invoke-WebRequest "https://github.com/tsl0922/ttyd/releases/download/1.7.3/ttyd.win32.exe" -OutFile $TtydBin
  Unblock-File $TtydBin
}

$TtydArgs = @("-W", "-i", "127.0.0.1", "-p", "$Port", "-w", "C:\")
if ($Credential -ne "") {
  $TtydArgs += @("-c", $Credential)
}
$TtydArgs += $Shell

if ($Tunnel) {
  $CfBin = Join-Path $HOME "cloudflared.exe"
  if (-not (Test-Path $CfBin)) {
    Invoke-WebRequest "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe" -OutFile $CfBin
  }
  Start-Process -NoNewWindow -FilePath $TtydBin -ArgumentList $TtydArgs
  & $CfBin tunnel --url "http://127.0.0.1:$Port"
} else {
  & $TtydBin @TtydArgs
}
