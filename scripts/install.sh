#!/usr/bin/env sh
set -eu

PORT="${PORT:-7681}"
SHELL_CMD="${SHELL_CMD:-${SHELL:-/bin/sh}}"
CREDENTIAL="${CREDENTIAL:-}"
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

if [ "$TUNNEL" = "1" ] && ! command -v cloudflared >/dev/null 2>&1; then
  if command -v brew >/dev/null 2>&1; then
    brew install cloudflared
  else
    echo "Install cloudflared to enable remote tunneling." >&2
    exit 1
  fi
fi

set -- -W -i 127.0.0.1 -p "$PORT"
if [ -n "$CREDENTIAL" ]; then
  set -- "$@" -c "$CREDENTIAL"
fi

if [ "$TUNNEL" = "1" ]; then
  ttyd "$@" "$SHELL_CMD" -l &
  exec cloudflared tunnel --url "http://127.0.0.1:${PORT}"
else
  exec ttyd "$@" "$SHELL_CMD" -l
fi
