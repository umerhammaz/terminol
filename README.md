# WebTerm Cockpit (`terminol`)

Zero-build, browser-based terminal workspace built with M3X UI v1.0.0 and xterm.js over a local `ttyd` bridge.

## Capabilities
- **Multi-Pane Terminal:** Split panes, MultiExec broadcast with per-pane Sync, ANSI syntax highlighting, transcript log downloads, and OSC 133/7 exit & directory tracking.
- **Sessions & Universal SSH Keys:** SSH/AWS, WSL, RDP, VNC, Serial, and Local shells with VirtualBox/WSL discovery, 1-click Ed25519 VM pairing, SSH Doctor diagnostics, and automatic conversion/configuration for `.pem`, OpenSSH, PuTTY `.ppk` (v2/v3), `.key`, `.der`, `.p8`, `.p12`/`.pfx`, RFC 4716 `.ssh2`, `*-cert.pub` certificates, pasted keys, and existing `~/.ssh` keys.
- **Files, Tunnels & Preview:** Local & Remote SFTP file browser (with inline editor, upload, download, delete, and POSIX `sh` fallback), `-L`/`-R`/`-D` SSH tunnel manager, Localhost/VM web preview, noVNC viewer, Snippets/Macros, Self-Test/Net Tools, and an optional AES-256-GCM local vault.

## Quick Start
Run the helper script for your OS (`scripts/install.ps1` on Windows or `scripts/install.sh` on macOS/Linux) to start `ttyd` on `127.0.0.1:7681`, then open `index.html`.
