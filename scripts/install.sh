#!/usr/bin/env sh
set -eu

DOWNLOAD_BASE="${DOWNLOAD_BASE:-https://releases.webterm.dev/latest}"
RELAY="${RELAY:-}"
ORIGIN="${ORIGIN:-http://localhost:8080}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *) echo "Unsupported arch: $ARCH" >&2; exit 1 ;;
esac

DIR="${HOME}/.local/bin"
BIN="${DIR}/webterm-spy"
mkdir -p "$DIR"
curl -fsSL "${DOWNLOAD_BASE}/webterm-spy-${OS}-${ARCH}" -o "$BIN"
chmod +x "$BIN"

if [ -n "$RELAY" ]; then
  exec "$BIN" --origin "$ORIGIN" --relay "$RELAY"
else
  exec "$BIN" --origin "$ORIGIN"
fi
