param(
  [int]$Port = 7681,
  [string]$Shell = "powershell.exe",
  [string]$Credential = "",
  [switch]$Tunnel
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command ttyd -ErrorAction SilentlyContinue)) {
  winget install -e --id tsl0922.ttyd --accept-source-agreements --accept-package-agreements
}

if ($Tunnel -and -not (Get-Command cloudflared -ErrorAction SilentlyContinue)) {
  winget install -e --id Cloudflare.cloudflared --accept-source-agreements --accept-package-agreements
}

$env:Path = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path", "User")

$TtydArgs = @("-W", "-i", "127.0.0.1", "-p", "$Port")
if ($Credential -ne "") {
  $TtydArgs += @("-c", $Credential)
}
$TtydArgs += $Shell

if ($Tunnel) {
  Start-Process -NoNewWindow -FilePath "ttyd" -ArgumentList $TtydArgs
  cloudflared tunnel --url "http://127.0.0.1:$Port"
} else {
  & ttyd @TtydArgs
}
