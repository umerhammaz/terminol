param(
  [int]$Port = 7681,
  [string]$Shell = "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
  [string]$Credential = "",
  [string]$AllowedOrigin = "",
  [int]$MaxClients = 16,
  [switch]$Tunnel
)

$ErrorActionPreference = "Stop"

$MinCredLen = 16
$TokenBytes = 16
$ReadyTimeoutMs = 5000
$ReadyPollMs = 100
$WatchPollMs = 200

if ([string]::IsNullOrWhiteSpace($Credential) -and -not [string]::IsNullOrWhiteSpace($env:WT_CREDENTIAL)) {
  $Credential = $env:WT_CREDENTIAL.Trim()
}
if ([string]::IsNullOrWhiteSpace($AllowedOrigin) -and -not [string]::IsNullOrWhiteSpace($env:WT_ORIGIN)) {
  $AllowedOrigin = $env:WT_ORIGIN.Trim()
}

if ([string]::IsNullOrWhiteSpace($Credential)) {
  $Rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  $RandBuf = New-Object byte[] $TokenBytes
  $Rng.GetBytes($RandBuf)
  $Rng.Dispose()
  $RawTok = [Convert]::ToBase64String($RandBuf).Replace("+", "-").Replace("/", "_").TrimEnd("=")
  $Credential = "wt:$RawTok"
  Write-Host "Generated bridge secret (memory only): $Credential"
} elseif ($Credential.Length -lt $MinCredLen) {
  throw "Credential must be at least $MinCredLen characters."
}

$TtydBin = Join-Path $HOME "ttyd.exe"
if (-not (Test-Path $TtydBin)) {
  Invoke-WebRequest "https://github.com/tsl0922/ttyd/releases/download/1.7.3/ttyd.win32.exe" -OutFile $TtydBin
  Unblock-File $TtydBin
}

$CfBin = ""
if ($Tunnel) {
  $CfBin = Join-Path $HOME "cloudflared.exe"
  if (-not (Test-Path $CfBin)) {
    Invoke-WebRequest "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe" -OutFile $CfBin
    Unblock-File $CfBin
  }
}

$PortProbe = New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Loopback, 0)
$PortProbe.Start()
$UpstreamPort = ([System.Net.IPEndPoint]$PortProbe.LocalEndpoint).Port
$PortProbe.Stop()

$TtydCred = if ($Credential.Contains(":")) { $Credential } else { "wt:$Credential" }
$UpstreamBasicB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($TtydCred))

$GateSource = @'
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

public sealed class WebTermAuthGate {
  private const string NoncePath = "/wt-nonce";
  private const string WsPath = "/ws";
  private const string AuthPrefix = "wt1";
  private const int NonceTtlSec = 30;
  private const int HandshakeTimeoutMs = 5000;
  private const int MaxHeaderBytes = 4096;
  private const int MaxSpentNonces = 4096;
  private const int MaxFailsBeforeBackoff = 5;
  private const int MaxBackoffSec = 60;
  private const int MaxFailBuckets = 1024;
  private const int SpliceBufSize = 16384;
  private const int BootKeyBytes = 32;
  private const int NonceIdBytes = 16;
  private const int NonceSigBytes = 16;
  private const int PreAuthMultiplier = 4;

  private static readonly DateTime UnixEpoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
  private static readonly Regex LoopbackOriginRe = new Regex(
    @"^https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d{1,5})?$",
    RegexOptions.IgnoreCase | RegexOptions.Compiled);
  private static readonly Regex LoopbackHostRe = new Regex(
    @"^(?:localhost|127\.0\.0\.1|\[::1\])(?::\d{1,5})?$",
    RegexOptions.IgnoreCase | RegexOptions.Compiled);
  private static readonly Regex NonceIdRe = new Regex(
    @"^[A-Za-z0-9_-]{16,64}$",
    RegexOptions.Compiled);

  private sealed class FailBucket {
    public int Fails;
    public long BlockedUntil;
    public long LastSeen;
  }

  private readonly int _listenPort;
  private readonly int _upstreamPort;
  private readonly byte[] _secretBytes;
  private readonly byte[] _bootKey;
  private readonly string _upstreamBasicB64;
  private readonly HashSet<string> _allowedOrigins;
  private readonly bool _allowTunnelHost;
  private readonly int _maxClients;
  private readonly SemaphoreSlim _preAuthSlots;
  private readonly Dictionary<string, long> _spentNonces = new Dictionary<string, long>();
  private readonly Dictionary<string, FailBucket> _failBuckets = new Dictionary<string, FailBucket>();
  private readonly object _spentLock = new object();
  private readonly object _failLock = new object();

  private TcpListener _listener;
  private Thread _acceptThread;
  private volatile bool _running;
  private int _activeClients;

  public WebTermAuthGate(
    int listenPort,
    int upstreamPort,
    string secret,
    string upstreamBasicB64,
    string allowedOriginsCsv,
    bool allowTunnelHost,
    int maxClients) {
    _listenPort = listenPort;
    _upstreamPort = upstreamPort;
    _secretBytes = Encoding.UTF8.GetBytes(secret);
    _upstreamBasicB64 = upstreamBasicB64;
    _allowTunnelHost = allowTunnelHost;
    _maxClients = maxClients > 0 ? maxClients : 16;
    _preAuthSlots = new SemaphoreSlim(_maxClients * PreAuthMultiplier, _maxClients * PreAuthMultiplier);
    _bootKey = RandomBytes(BootKeyBytes);
    _allowedOrigins = new HashSet<string>(StringComparer.Ordinal);
    if (!string.IsNullOrWhiteSpace(allowedOriginsCsv)) {
      foreach (string part in allowedOriginsCsv.Split(',')) {
        string clean = part.Trim().TrimEnd('/');
        if (clean.Length > 0) _allowedOrigins.Add(clean);
      }
    }
  }

  public void Start() {
    _running = true;
    _listener = new TcpListener(IPAddress.Loopback, _listenPort);
    _listener.Start(64);
    _acceptThread = new Thread(AcceptLoop);
    _acceptThread.IsBackground = true;
    _acceptThread.Start();
  }

  public void Stop() {
    _running = false;
    try {
      if (_listener != null) _listener.Stop();
    } catch { }
  }

  private void AcceptLoop() {
    while (_running) {
      TcpClient client = null;
      try {
        client = _listener.AcceptTcpClient();
      } catch {
        if (!_running) break;
        continue;
      }
      if (!_preAuthSlots.Wait(0)) {
        try { client.Close(); } catch { }
        continue;
      }
      ThreadPool.QueueUserWorkItem(HandleClient, client);
    }
  }

  private void HandleClient(object state) {
    TcpClient client = (TcpClient)state;
    bool slotReleased = false;
    try {
      client.NoDelay = true;
      client.ReceiveTimeout = HandshakeTimeoutMs;
      client.SendTimeout = HandshakeTimeoutMs;
      string remoteIp = "127.0.0.1";
      IPEndPoint ep = client.Client.RemoteEndPoint as IPEndPoint;
      if (ep != null) remoteIp = ep.Address.ToString();

      NetworkStream stream = client.GetStream();
      byte[] headerBytes;
      byte[] leftover;
      if (!ReadHttpHead(stream, out headerBytes, out leftover)) {
        return;
      }

      string method;
      string target;
      Dictionary<string, List<string>> headers;
      if (!ParseRequest(headerBytes, out method, out target, out headers)) {
        WriteResponse(stream, 400, "Bad Request", null, "{\"error\":\"bad_request\"}", 0);
        return;
      }

      string host = FirstHeader(headers, "host");
      if (!_allowTunnelHost && !LoopbackHostRe.IsMatch(host)) {
        WriteResponse(stream, 403, "Forbidden", null, "{\"error\":\"host_denied\"}", 0);
        return;
      }

      string origin = FirstHeader(headers, "origin");
      bool originOk = IsOriginAllowed(origin);

      if (target == NoncePath) {
        if (method != "GET") {
          WriteResponse(stream, 405, "Method Not Allowed", originOk ? origin : null, "{\"error\":\"method_not_allowed\"}", 0);
          return;
        }
        if (!originOk) {
          WriteResponse(stream, 403, "Forbidden", null, "{\"error\":\"origin_denied\"}", 0);
          return;
        }
        int retryAfter = CheckRateLimit(remoteIp);
        if (retryAfter > 0) {
          WriteResponse(stream, 429, "Too Many Requests", origin, "{\"error\":\"rate_limited\"}", retryAfter);
          return;
        }
        string nonce = MintNonce(origin);
        WriteResponse(stream, 200, "OK", origin, "{\"nonce\":\"" + nonce + "\",\"ttl\":" + NonceTtlSec + "}", 0);
        return;
      }

      if (target != WsPath) {
        WriteResponse(stream, 404, "Not Found", originOk ? origin : null, "{\"error\":\"not_found\"}", 0);
        return;
      }

      if (method != "GET") {
        WriteResponse(stream, 405, "Method Not Allowed", originOk ? origin : null, "{\"error\":\"method_not_allowed\"}", 0);
        return;
      }

      if (!originOk) {
        WriteResponse(stream, 403, "Forbidden", null, "{\"error\":\"origin_denied\"}", 0);
        return;
      }

      int wsRetry = CheckRateLimit(remoteIp);
      if (wsRetry > 0) {
        WriteResponse(stream, 429, "Too Many Requests", origin, "{\"error\":\"rate_limited\"}", wsRetry);
        return;
      }

      string upgrade = FirstHeader(headers, "upgrade");
      string connection = FirstHeader(headers, "connection");
      string wsKey = FirstHeader(headers, "sec-websocket-key");
      string wsVer = FirstHeader(headers, "sec-websocket-version");
      if (!string.Equals(upgrade, "websocket", StringComparison.OrdinalIgnoreCase)
          || connection.IndexOf("upgrade", StringComparison.OrdinalIgnoreCase) < 0
          || wsKey.Length == 0
          || wsKey.IndexOf('\r') >= 0 || wsKey.IndexOf('\n') >= 0) {
        WriteResponse(stream, 400, "Bad Request", origin, "{\"error\":\"invalid_upgrade\"}", 0);
        return;
      }
      if (wsVer.Length == 0 || wsVer.IndexOf('\r') >= 0 || wsVer.IndexOf('\n') >= 0) {
        wsVer = "13";
      }

      List<string> protoHeaders;
      headers.TryGetValue("sec-websocket-protocol", out protoHeaders);
      if (!VerifyWsAuth(origin, protoHeaders)) {
        RecordFailure(remoteIp);
        WriteResponse(stream, 401, "Unauthorized", origin, "{\"error\":\"auth_failed\"}", 0);
        return;
      }

      int count = Interlocked.Increment(ref _activeClients);
      if (count > _maxClients) {
        Interlocked.Decrement(ref _activeClients);
        WriteResponse(stream, 503, "Service Unavailable", origin, "{\"error\":\"max_clients\"}", 0);
        return;
      }

      RecordSuccess(remoteIp);
      _preAuthSlots.Release();
      slotReleased = true;

      try {
        SpliceUpstream(client, stream, wsKey, wsVer, leftover);
      } finally {
        Interlocked.Decrement(ref _activeClients);
      }
    } catch {
      // Drop malformed or timed-out pre-auth connections silently.
    } finally {
      if (!slotReleased) {
        try { _preAuthSlots.Release(); } catch { }
      }
      try { client.Close(); } catch { }
    }
  }

  private void SpliceUpstream(TcpClient client, NetworkStream clientStream, string wsKey, string wsVer, byte[] leftover) {
    using (TcpClient upstream = new TcpClient()) {
      upstream.NoDelay = true;
      upstream.ReceiveTimeout = HandshakeTimeoutMs;
      upstream.SendTimeout = HandshakeTimeoutMs;
      upstream.Connect(IPAddress.Loopback, _upstreamPort);

      NetworkStream upStream = upstream.GetStream();
      StringBuilder req = new StringBuilder();
      req.Append("GET /ws HTTP/1.1\r\n");
      req.Append("Host: 127.0.0.1\r\n");
      req.Append("Upgrade: websocket\r\n");
      req.Append("Connection: Upgrade\r\n");
      req.Append("Sec-WebSocket-Key: ").Append(wsKey).Append("\r\n");
      req.Append("Sec-WebSocket-Version: ").Append(wsVer).Append("\r\n");
      req.Append("Sec-WebSocket-Protocol: tty\r\n");
      if (!string.IsNullOrEmpty(_upstreamBasicB64)) {
        req.Append("Authorization: Basic ").Append(_upstreamBasicB64).Append("\r\n");
      }
      req.Append("\r\n");

      byte[] reqBytes = Encoding.ASCII.GetBytes(req.ToString());
      upStream.Write(reqBytes, 0, reqBytes.Length);
      if (leftover != null && leftover.Length > 0) {
        upStream.Write(leftover, 0, leftover.Length);
      }

      client.ReceiveTimeout = 0;
      client.SendTimeout = 0;
      upstream.ReceiveTimeout = 0;
      upstream.SendTimeout = 0;

      Thread pumpBack = new Thread(delegate() {
        CopyLoop(upStream, clientStream, client, upstream);
      });
      pumpBack.IsBackground = true;
      pumpBack.Start();

      CopyLoop(clientStream, upStream, upstream, client);
      pumpBack.Join();
    }
  }

  private static void CopyLoop(NetworkStream src, NetworkStream dst, TcpClient dstSock, TcpClient srcSock) {
    byte[] buf = new byte[SpliceBufSize];
    try {
      int n;
      while ((n = src.Read(buf, 0, buf.Length)) > 0) {
        dst.Write(buf, 0, n);
      }
    } catch { }
    try { dstSock.Client.Shutdown(SocketShutdown.Send); } catch { }
    try { srcSock.Client.Shutdown(SocketShutdown.Receive); } catch { }
  }

  private bool IsOriginAllowed(string origin) {
    if (string.IsNullOrEmpty(origin) || string.Equals(origin, "null", StringComparison.OrdinalIgnoreCase)) {
      return false;
    }
    if (_allowedOrigins.Count > 0) {
      return _allowedOrigins.Contains(origin);
    }
    return LoopbackOriginRe.IsMatch(origin);
  }

  private string MintNonce(string origin) {
    string tsHex = UnixNow().ToString("x", CultureInfo.InvariantCulture);
    string nonceId = ToBase64Url(RandomBytes(NonceIdBytes));
    byte[] mac = ComputeHmac(_bootKey, "wt1-nonce|" + origin + "|" + tsHex + "|" + nonceId);
    byte[] trunc = new byte[NonceSigBytes];
    Buffer.BlockCopy(mac, 0, trunc, 0, NonceSigBytes);
    return tsHex + "." + nonceId + "." + ToBase64Url(trunc);
  }

  private bool VerifyWsAuth(string origin, List<string> protoHeaders) {
    if (protoHeaders == null || protoHeaders.Count == 0) return false;
    bool hasTty = false;
    string authTok = null;
    foreach (string hdr in protoHeaders) {
      foreach (string raw in hdr.Split(',')) {
        string tok = raw.Trim();
        if (tok == "tty") {
          hasTty = true;
        } else if (tok.StartsWith(AuthPrefix + ".", StringComparison.Ordinal)) {
          if (authTok != null) return false;
          authTok = tok;
        }
      }
    }
    if (!hasTty || authTok == null) return false;

    string[] parts = authTok.Split('.');
    if (parts.Length != 5 || parts[0] != AuthPrefix) return false;
    string tsHex = parts[1];
    string nonceId = parts[2];
    string sig = parts[3];
    string proof = parts[4];
    if (!NonceIdRe.IsMatch(nonceId)) return false;

    long ts;
    if (!long.TryParse(tsHex, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out ts)) {
      return false;
    }
    long now = UnixNow();
    if (now - ts < 0 || now - ts > NonceTtlSec) return false;

    byte[] expectedSigMac = ComputeHmac(_bootKey, "wt1-nonce|" + origin + "|" + tsHex + "|" + nonceId);
    byte[] expectedSigTrunc = new byte[NonceSigBytes];
    Buffer.BlockCopy(expectedSigMac, 0, expectedSigTrunc, 0, NonceSigBytes);
    string expectedSig = ToBase64Url(expectedSigTrunc);
    if (!FixedTimeEquals(Encoding.ASCII.GetBytes(expectedSig), Encoding.ASCII.GetBytes(sig))) {
      return false;
    }

    string nonce = tsHex + "." + nonceId + "." + sig;
    string expectedProof = ToBase64Url(ComputeHmac(_secretBytes, AuthPrefix + "|" + origin + "|" + WsPath + "|" + nonce));
    if (!FixedTimeEquals(Encoding.ASCII.GetBytes(expectedProof), Encoding.ASCII.GetBytes(proof))) {
      return false;
    }

    lock (_spentLock) {
      List<string> expired = null;
      foreach (KeyValuePair<string, long> kv in _spentNonces) {
        if (kv.Value < now) {
          if (expired == null) expired = new List<string>();
          expired.Add(kv.Key);
        }
      }
      if (expired != null) {
        foreach (string k in expired) _spentNonces.Remove(k);
      }
      if (_spentNonces.ContainsKey(nonceId) || _spentNonces.Count >= MaxSpentNonces) {
        return false;
      }
      _spentNonces[nonceId] = ts + NonceTtlSec;
      return true;
    }
  }

  private int CheckRateLimit(string ip) {
    long now = UnixNow();
    lock (_failLock) {
      int wait = 0;
      FailBucket b;
      if (_failBuckets.TryGetValue(ip, out b) && b.BlockedUntil > now) {
        wait = (int)(b.BlockedUntil - now);
      }
      if (_failBuckets.TryGetValue("__global__", out b) && b.BlockedUntil > now) {
        int gw = (int)(b.BlockedUntil - now);
        if (gw > wait) wait = gw;
      }
      return wait;
    }
  }

  private void RecordFailure(string ip) {
    long now = UnixNow();
    lock (_failLock) {
      BumpBucket(ip, now);
      BumpBucket("__global__", now);
    }
  }

  private void BumpBucket(string key, long now) {
    FailBucket b;
    if (!_failBuckets.TryGetValue(key, out b)) {
      if (_failBuckets.Count >= MaxFailBuckets) {
        string oldestKey = null;
        long oldestTime = long.MaxValue;
        foreach (KeyValuePair<string, FailBucket> kv in _failBuckets) {
          if (kv.Key != "__global__" && kv.Value.LastSeen < oldestTime) {
            oldestTime = kv.Value.LastSeen;
            oldestKey = kv.Key;
          }
        }
        if (oldestKey != null) _failBuckets.Remove(oldestKey);
      }
      b = new FailBucket();
      _failBuckets[key] = b;
    }
    b.Fails++;
    b.LastSeen = now;
    if (b.Fails >= MaxFailsBeforeBackoff) {
      int exp = b.Fails - MaxFailsBeforeBackoff;
      int delay = exp >= 6 ? MaxBackoffSec : Math.Min(MaxBackoffSec, 1 << exp);
      b.BlockedUntil = now + delay;
    }
  }

  private void RecordSuccess(string ip) {
    lock (_failLock) {
      _failBuckets.Remove(ip);
      _failBuckets.Remove("__global__");
    }
  }

  private static bool ReadHttpHead(NetworkStream stream, out byte[] headerBytes, out byte[] leftover) {
    headerBytes = null;
    leftover = null;
    byte[] buf = new byte[MaxHeaderBytes + 1];
    int total = 0;
    while (total < MaxHeaderBytes) {
      int n = stream.Read(buf, total, MaxHeaderBytes - total);
      if (n <= 0) return false;
      total += n;
      int endIdx = FindHeaderEnd(buf, total);
      if (endIdx >= 0) {
        headerBytes = new byte[endIdx];
        Buffer.BlockCopy(buf, 0, headerBytes, 0, endIdx);
        int rem = total - (endIdx + 4);
        leftover = new byte[rem];
        if (rem > 0) Buffer.BlockCopy(buf, endIdx + 4, leftover, 0, rem);
        return true;
      }
    }
    return false;
  }

  private static int FindHeaderEnd(byte[] buf, int len) {
    for (int i = 0; i <= len - 4; i++) {
      if (buf[i] == 13 && buf[i + 1] == 10 && buf[i + 2] == 13 && buf[i + 3] == 10) {
        return i;
      }
    }
    return -1;
  }

  private static bool ParseRequest(byte[] raw, out string method, out string target, out Dictionary<string, List<string>> headers) {
    method = "";
    target = "";
    headers = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
    string text = Encoding.ASCII.GetString(raw);
    string[] lines = text.Split(new string[] { "\r\n" }, StringSplitOptions.None);
    if (lines.Length == 0) return false;
    string[] reqParts = lines[0].Split(' ');
    if (reqParts.Length != 3) return false;
    method = reqParts[0];
    target = reqParts[1];
    for (int i = 1; i < lines.Length; i++) {
      string line = lines[i];
      if (line.Length == 0) continue;
      int colon = line.IndexOf(':');
      if (colon <= 0) return false;
      string k = line.Substring(0, colon).Trim().ToLowerInvariant();
      string v = line.Substring(colon + 1).Trim();
      List<string> list;
      if (!headers.TryGetValue(k, out list)) {
        list = new List<string>();
        headers[k] = list;
      }
      list.Add(v);
    }
    return true;
  }

  private static string FirstHeader(Dictionary<string, List<string>> headers, string key) {
    List<string> list;
    return headers.TryGetValue(key, out list) && list.Count > 0 ? list[0] : "";
  }

  private static void WriteResponse(NetworkStream stream, int code, string reason, string corsOrigin, string bodyJson, int retryAfter) {
    byte[] bodyBytes = Encoding.UTF8.GetBytes(bodyJson);
    StringBuilder sb = new StringBuilder();
    sb.Append("HTTP/1.1 ").Append(code).Append(' ').Append(reason).Append("\r\n");
    sb.Append("Content-Type: application/json\r\n");
    sb.Append("Cache-Control: no-store\r\n");
    sb.Append("Content-Length: ").Append(bodyBytes.Length).Append("\r\n");
    sb.Append("Connection: close\r\n");
    if (!string.IsNullOrEmpty(corsOrigin)) {
      sb.Append("Access-Control-Allow-Origin: ").Append(corsOrigin).Append("\r\n");
      sb.Append("Vary: Origin\r\n");
    }
    if (retryAfter > 0) {
      sb.Append("Retry-After: ").Append(retryAfter).Append("\r\n");
    }
    sb.Append("\r\n");
    byte[] head = Encoding.ASCII.GetBytes(sb.ToString());
    stream.Write(head, 0, head.Length);
    stream.Write(bodyBytes, 0, bodyBytes.Length);
  }

  private static long UnixNow() {
    return (long)(DateTime.UtcNow - UnixEpoch).TotalSeconds;
  }

  private static byte[] RandomBytes(int count) {
    byte[] buf = new byte[count];
    using (RandomNumberGenerator rng = RandomNumberGenerator.Create()) {
      rng.GetBytes(buf);
    }
    return buf;
  }

  private static byte[] ComputeHmac(byte[] key, string text) {
    using (HMACSHA256 hmac = new HMACSHA256(key)) {
      return hmac.ComputeHash(Encoding.UTF8.GetBytes(text));
    }
  }

  private static string ToBase64Url(byte[] bytes) {
    return Convert.ToBase64String(bytes).Replace('+', '-').Replace('/', '_').TrimEnd('=');
  }

  private static bool FixedTimeEquals(byte[] a, byte[] b) {
    int diff = a.Length ^ b.Length;
    int max = a.Length > b.Length ? a.Length : b.Length;
    for (int i = 0; i < max; i++) {
      byte x = i < a.Length ? a[i] : (byte)0;
      byte y = i < b.Length ? b[i] : (byte)0;
      diff |= x ^ y;
    }
    return diff == 0;
  }
}
'@

if (-not ("WebTermAuthGate" -as [type])) {
  Add-Type -TypeDefinition $GateSource
}

$TtydArgs = @(
  "-W",
  "-i", "127.0.0.1",
  "-p", "$UpstreamPort",
  "-w", "C:\",
  "-m", "$MaxClients",
  "-c", $TtydCred,
  $Shell
)

$TtydProc = $null
$CfProc = $null
$Gate = $null

try {
  $TtydProc = Start-Process -FilePath $TtydBin -ArgumentList $TtydArgs -NoNewWindow -PassThru

  $Deadline = [DateTime]::UtcNow.AddMilliseconds($ReadyTimeoutMs)
  $Ready = $false
  while ([DateTime]::UtcNow -lt $Deadline) {
    if ($TtydProc.HasExited) {
      throw "ttyd exited unexpectedly (code $($TtydProc.ExitCode))."
    }
    try {
      $Probe = New-Object System.Net.Sockets.TcpClient
      $Probe.Connect([System.Net.IPAddress]::Loopback, $UpstreamPort)
      $Probe.Close()
      $Ready = $true
      break
    } catch {
      Start-Sleep -Milliseconds $ReadyPollMs
    }
  }
  if (-not $Ready) {
    throw "Timed out waiting for internal ttyd backend on port $UpstreamPort."
  }

  $Gate = New-Object WebTermAuthGate (
    $Port,
    $UpstreamPort,
    $Credential,
    $UpstreamBasicB64,
    $AllowedOrigin,
    [bool]$Tunnel,
    $MaxClients
  )
  $Gate.Start()

  $OriginInfo = if ([string]::IsNullOrWhiteSpace($AllowedOrigin)) {
    "loopback origins only (set WT_ORIGIN for hosted origins)"
  } else {
    $AllowedOrigin
  }
  Write-Host "WebTerm Auth Gate listening on ws://127.0.0.1:$Port/ws (origins: $OriginInfo)"

  if ($Tunnel) {
    $CfProc = Start-Process -FilePath $CfBin -ArgumentList @("tunnel", "--url", "http://127.0.0.1:$Port") -NoNewWindow -PassThru
  }

  while (-not $TtydProc.HasExited) {
    if ($CfProc -and $CfProc.HasExited) {
      break
    }
    Start-Sleep -Milliseconds $WatchPollMs
  }
} finally {
  if ($Gate) { $Gate.Stop() }
  if ($CfProc -and -not $CfProc.HasExited) { Stop-Process -Id $CfProc.Id -Force -ErrorAction SilentlyContinue }
  if ($TtydProc -and -not $TtydProc.HasExited) { Stop-Process -Id $TtydProc.Id -Force -ErrorAction SilentlyContinue }
}