#!/usr/bin/env sh
set -eu

PORT="${PORT:-7681}"
SHELL_CMD="${SHELL_CMD:-${SHELL:-/bin/sh}}"
WT_CREDENTIAL="${WT_CREDENTIAL:-${CREDENTIAL:-}}"
WT_ORIGIN="${WT_ORIGIN:-}"
MAX_CLIENTS="${MAX_CLIENTS:-16}"
TUNNEL="${TUNNEL:-0}"

if ! command -v ttyd >/dev/null 2>&1; then
  if command -v brew >/dev/null 2>&1; then
    brew install ttyd
  elif command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update && sudo apt-get install -y ttyd
  else
    echo "Install ttyd via your package manager first." >&2
    exit 1
  fi
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "Install python3 first (required for the WebTerm Auth Gate)." >&2
  exit 1
fi

if [ "$TUNNEL" = "1" ] && ! command -v cloudflared >/dev/null 2>&1; then
  if command -v brew >/dev/null 2>&1; then
    brew install cloudflared
  else
    echo "Install cloudflared to enable remote tunneling." >&2
    exit 1
  fi
fi

RUN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/webterm-XXXXXX")"
chmod 700 "$RUN_DIR"
SOCK_PATH="${RUN_DIR}/ttyd.sock"
TTYD_PID=""
CF_PID=""

cleanup() {
  if [ -n "$CF_PID" ]; then
    kill "$CF_PID" 2>/dev/null || true
  fi
  if [ -n "$TTYD_PID" ]; then
    kill "$TTYD_PID" 2>/dev/null || true
  fi
  rm -rf "$RUN_DIR"
}
trap cleanup EXIT INT TERM

# Create the UNIX socket with 0600 permissions from birth; no TCP port or CLI credential needed.
(
  umask 077
  exec ttyd -W -i "$SOCK_PATH" -m "$MAX_CLIENTS" "$SHELL_CMD" -l
) &
TTYD_PID=$!

WAIT_COUNT=0
while [ ! -S "$SOCK_PATH" ]; do
  if ! kill -0 "$TTYD_PID" 2>/dev/null; then
    echo "ttyd exited unexpectedly before binding socket." >&2
    exit 1
  fi
  WAIT_COUNT=$((WAIT_COUNT + 1))
  if [ "$WAIT_COUNT" -ge 50 ]; then
    echo "Timed out waiting for ttyd UNIX socket." >&2
    exit 1
  fi
  sleep 0.1
done
chmod 600 "$SOCK_PATH"

if [ "$TUNNEL" = "1" ]; then
  cloudflared tunnel --url "http://127.0.0.1:${PORT}" &
  CF_PID=$!
fi

WT_CREDENTIAL="$WT_CREDENTIAL" \
WT_ORIGIN="$WT_ORIGIN" \
WT_PORT="$PORT" \
WT_SOCK_PATH="$SOCK_PATH" \
WT_MAX_CLIENTS="$MAX_CLIENTS" \
WT_TUNNEL="$TUNNEL" \
python3 - <<'PY'
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import signal
import socket
import sys
import threading
import time

MIN_CRED_LEN = 16
NONCE_TTL_SEC = 30
HANDSHAKE_TIMEOUT_SEC = 5.0
MAX_HEADER_BYTES = 4096
MAX_SPENT_NONCES = 4096
MAX_FAILS_BEFORE_BACKOFF = 5
MAX_BACKOFF_SEC = 60
MAX_FAIL_BUCKETS = 1024
SPLICE_CHUNK = 16384
BOOT_KEY_BYTES = 32
NONCE_ID_BYTES = 16
NONCE_SIG_BYTES = 16
PRE_AUTH_MULTIPLIER = 4
WS_PATH = "/ws"
NONCE_PATH = "/wt-nonce"
AUTH_PREFIX = "wt1"

LOOPBACK_ORIGIN_RE = re.compile(r"^https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d{1,5})?$", re.I)
LOOPBACK_HOST_RE = re.compile(r"^(?:localhost|127\.0\.0\.1|\[::1\])(?::\d{1,5})?$", re.I)
NONCE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def hmac_sha256(key_bytes, text):
    return hmac.new(key_bytes, text.encode("utf-8"), hashlib.sha256).digest()


port = int(os.environ.get("WT_PORT", "7681"))
sock_path = os.environ["WT_SOCK_PATH"]
max_clients = max(1, int(os.environ.get("WT_MAX_CLIENTS", "16")))
allow_tunnel_host = os.environ.get("WT_TUNNEL", "0") == "1"
allowed_origins = {
    o.strip().rstrip("/")
    for o in os.environ.get("WT_ORIGIN", "").split(",")
    if o.strip()
}

credential = os.environ.get("WT_CREDENTIAL", "").strip()
if not credential:
    credential = "wt:" + b64url(secrets.token_bytes(NONCE_ID_BYTES))
    print(f"Generated bridge secret (memory only): {credential}", flush=True)
elif len(credential) < MIN_CRED_LEN:
    print(f"Credential must be at least {MIN_CRED_LEN} characters.", file=sys.stderr)
    sys.exit(1)

secret_bytes = credential.encode("utf-8")
boot_key = secrets.token_bytes(BOOT_KEY_BYTES)
pre_auth_slots = threading.BoundedSemaphore(max_clients * PRE_AUTH_MULTIPLIER)
active_lock = threading.Lock()
active_clients = 0
spent_lock = threading.Lock()
spent_nonces = {}
fail_lock = threading.Lock()
fail_buckets = {}


def is_origin_allowed(origin):
    if not origin or origin.lower() == "null":
        return False
    if allowed_origins:
        return origin in allowed_origins
    return bool(LOOPBACK_ORIGIN_RE.match(origin))


def check_rate_limit(ip):
    now = int(time.time())
    with fail_lock:
        wait = 0
        for key in (ip, "__global__"):
            entry = fail_buckets.get(key)
            if entry and entry[1] > now:
                wait = max(wait, entry[1] - now)
        return wait


def bump_bucket(key, now):
    entry = fail_buckets.get(key)
    if entry is None:
        if len(fail_buckets) >= MAX_FAIL_BUCKETS:
            oldest = min(
                ((k, v[2]) for k, v in fail_buckets.items() if k != "__global__"),
                key=lambda item: item[1],
                default=(None, 0),
            )[0]
            if oldest is not None:
                fail_buckets.pop(oldest, None)
        fails, blocked_until = 0, 0
    else:
        fails, blocked_until, _ = entry
    fails += 1
    if fails >= MAX_FAILS_BEFORE_BACKOFF:
        delay = min(MAX_BACKOFF_SEC, 1 << min(6, fails - MAX_FAILS_BEFORE_BACKOFF))
        blocked_until = now + delay
    fail_buckets[key] = (fails, blocked_until, now)


def record_failure(ip):
    now = int(time.time())
    with fail_lock:
        bump_bucket(ip, now)
        bump_bucket("__global__", now)


def record_success(ip):
    with fail_lock:
        fail_buckets.pop(ip, None)
        fail_buckets.pop("__global__", None)


def mint_nonce(origin):
    ts_hex = format(int(time.time()), "x")
    nonce_id = b64url(secrets.token_bytes(NONCE_ID_BYTES))
    sig = b64url(hmac_sha256(boot_key, f"wt1-nonce|{origin}|{ts_hex}|{nonce_id}")[:NONCE_SIG_BYTES])
    return f"{ts_hex}.{nonce_id}.{sig}"


def verify_ws_auth(origin, proto_headers):
    has_tty = False
    auth_tok = None
    for hdr in proto_headers:
        for raw in hdr.split(","):
            tok = raw.strip()
            if tok == "tty":
                has_tty = True
            elif tok.startswith(AUTH_PREFIX + "."):
                if auth_tok is not None:
                    return False
                auth_tok = tok
    if not has_tty or not auth_tok:
        return False

    parts = auth_tok.split(".")
    if len(parts) != 5 or parts[0] != AUTH_PREFIX:
        return False
    _, ts_hex, nonce_id, sig, proof = parts
    if not NONCE_ID_RE.match(nonce_id):
        return False
    try:
        ts = int(ts_hex, 16)
    except ValueError:
        return False
    now = int(time.time())
    if now - ts < 0 or now - ts > NONCE_TTL_SEC:
        return False

    expected_sig = b64url(hmac_sha256(boot_key, f"wt1-nonce|{origin}|{ts_hex}|{nonce_id}")[:NONCE_SIG_BYTES])
    if not hmac.compare_digest(expected_sig, sig):
        return False

    nonce = f"{ts_hex}.{nonce_id}.{sig}"
    expected_proof = b64url(hmac_sha256(secret_bytes, f"{AUTH_PREFIX}|{origin}|{WS_PATH}|{nonce}"))
    if not hmac.compare_digest(expected_proof, proof):
        return False

    with spent_lock:
        expired = [k for k, exp in spent_nonces.items() if exp < now]
        for k in expired:
            spent_nonces.pop(k, None)
        if nonce_id in spent_nonces or len(spent_nonces) >= MAX_SPENT_NONCES:
            return False
        spent_nonces[nonce_id] = ts + NONCE_TTL_SEC
        return True


def read_http_head(conn):
    buf = bytearray()
    while len(buf) < MAX_HEADER_BYTES:
        chunk = conn.recv(MAX_HEADER_BYTES - len(buf))
        if not chunk:
            return None, None
        buf.extend(chunk)
        idx = buf.find(b"\r\n\r\n")
        if idx != -1:
            return bytes(buf[:idx]), bytes(buf[idx + 4:])
    return None, None


def parse_request(raw):
    lines = raw.decode("ascii", errors="strict").split("\r\n")
    if not lines:
        return None
    req_parts = lines[0].split(" ")
    if len(req_parts) != 3:
        return None
    method, target, _ = req_parts
    headers = {}
    for line in lines[1:]:
        if not line:
            continue
        if ":" not in line:
            return None
        key, val = line.split(":", 1)
        headers.setdefault(key.strip().lower(), []).append(val.strip())
    return method, target, headers


def write_response(conn, code, reason, cors_origin, body_obj, retry_after=0):
    body = json.dumps(body_obj, separators=(",", ":")).encode("utf-8")
    lines = [
        f"HTTP/1.1 {code} {reason}",
        "Content-Type: application/json",
        "Cache-Control: no-store",
        f"Content-Length: {len(body)}",
        "Connection: close",
    ]
    if cors_origin:
        lines.append(f"Access-Control-Allow-Origin: {cors_origin}")
        lines.append("Vary: Origin")
    if retry_after > 0:
        lines.append(f"Retry-After: {retry_after}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
    conn.sendall(head + body)


def copy_loop(src, dst):
    try:
        while True:
            data = src.recv(SPLICE_CHUNK)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    for sock_obj, how in ((dst, socket.SHUT_WR), (src, socket.SHUT_RD)):
        try:
            sock_obj.shutdown(how)
        except OSError:
            pass


def splice_upstream(client_conn, ws_key, ws_ver, leftover):
    upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        upstream.settimeout(HANDSHAKE_TIMEOUT_SEC)
        upstream.connect(sock_path)
        req = (
            "GET /ws HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            f"Sec-WebSocket-Version: {ws_ver}\r\n"
            "Sec-WebSocket-Protocol: tty\r\n"
            "\r\n"
        ).encode("ascii")
        upstream.sendall(req)
        if leftover:
            upstream.sendall(leftover)
        client_conn.settimeout(None)
        upstream.settimeout(None)
        t_back = threading.Thread(target=copy_loop, args=(upstream, client_conn), daemon=True)
        t_back.start()
        copy_loop(client_conn, upstream)
        t_back.join()
    finally:
        try:
            upstream.close()
        except OSError:
            pass


def handle_client(conn, addr):
    global active_clients
    slot_released = False
    try:
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        conn.settimeout(HANDSHAKE_TIMEOUT_SEC)
        remote_ip = addr[0] if addr else "127.0.0.1"
        raw_head, leftover = read_http_head(conn)
        if raw_head is None:
            return
        try:
            parsed = parse_request(raw_head)
        except UnicodeDecodeError:
            parsed = None
        if parsed is None:
            write_response(conn, 400, "Bad Request", None, {"error": "bad_request"})
            return
        method, target, headers = parsed

        host = headers.get("host", [""])[0]
        if not allow_tunnel_host and not LOOPBACK_HOST_RE.match(host):
            write_response(conn, 403, "Forbidden", None, {"error": "host_denied"})
            return

        origin = headers.get("origin", [""])[0]
        origin_ok = is_origin_allowed(origin)

        if target == NONCE_PATH:
            if method != "GET":
                write_response(conn, 405, "Method Not Allowed", origin if origin_ok else None, {"error": "method_not_allowed"})
                return
            if not origin_ok:
                write_response(conn, 403, "Forbidden", None, {"error": "origin_denied"})
                return
            retry_after = check_rate_limit(remote_ip)
            if retry_after > 0:
                write_response(conn, 429, "Too Many Requests", origin, {"error": "rate_limited"}, retry_after)
                return
            write_response(conn, 200, "OK", origin, {"nonce": mint_nonce(origin), "ttl": NONCE_TTL_SEC})
            return

        if target != WS_PATH:
            write_response(conn, 404, "Not Found", origin if origin_ok else None, {"error": "not_found"})
            return
        if method != "GET":
            write_response(conn, 405, "Method Not Allowed", origin if origin_ok else None, {"error": "method_not_allowed"})
            return
        if not origin_ok:
            write_response(conn, 403, "Forbidden", None, {"error": "origin_denied"})
            return
        retry_after = check_rate_limit(remote_ip)
        if retry_after > 0:
            write_response(conn, 429, "Too Many Requests", origin, {"error": "rate_limited"}, retry_after)
            return

        upgrade = headers.get("upgrade", [""])[0]
        connection = headers.get("connection", [""])[0]
        ws_key = headers.get("sec-websocket-key", [""])[0]
        ws_ver = headers.get("sec-websocket-version", ["13"])[0] or "13"
        if (
            upgrade.lower() != "websocket"
            or "upgrade" not in connection.lower()
            or not ws_key
            or "\r" in ws_key
            or "\n" in ws_key
        ):
            write_response(conn, 400, "Bad Request", origin, {"error": "invalid_upgrade"})
            return
        if "\r" in ws_ver or "\n" in ws_ver:
            ws_ver = "13"

        if not verify_ws_auth(origin, headers.get("sec-websocket-protocol", [])):
            record_failure(remote_ip)
            write_response(conn, 401, "Unauthorized", origin, {"error": "auth_failed"})
            return

        with active_lock:
            if active_clients >= max_clients:
                write_response(conn, 503, "Service Unavailable", origin, {"error": "max_clients"})
                return
            active_clients += 1

        record_success(remote_ip)
        pre_auth_slots.release()
        slot_released = True
        try:
            splice_upstream(conn, ws_key, ws_ver, leftover)
        finally:
            with active_lock:
                active_clients -= 1
    except OSError:
        pass
    finally:
        if not slot_released:
            pre_auth_slots.release()
        try:
            conn.close()
        except OSError:
            pass


server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", port))
server.listen(64)

origin_info = ", ".join(sorted(allowed_origins)) if allowed_origins else "loopback origins only (set WT_ORIGIN for hosted origins)"
print(f"WebTerm Auth Gate listening on ws://127.0.0.1:{port}/ws (origins: {origin_info})", flush=True)


def stop_server(_signum, _frame):
    try:
        server.close()
    except OSError:
        pass


signal.signal(signal.SIGINT, stop_server)
signal.signal(signal.SIGTERM, stop_server)

try:
    while True:
        try:
            client_conn, client_addr = server.accept()
        except OSError:
            break
        if not pre_auth_slots.acquire(blocking=False):
            try:
                client_conn.close()
            except OSError:
                pass
            continue
        threading.Thread(target=handle_client, args=(client_conn, client_addr), daemon=True).start()
finally:
    try:
        server.close()
    except OSError:
        pass
PY