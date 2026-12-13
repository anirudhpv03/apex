#!/usr/bin/env bash
set -euo pipefail

echo "[*] APEX Linux Dependency Installer"

if ! command -v go >/dev/null 2>&1; then
  echo "[!] 'go' is required to install subfinder, httpx, katana, gowitness, and jsluice."
  echo "    Install Go 1.21+ first (e.g., sudo apt install golang-go or from https://go.dev/dl/)."
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "[!] 'python3' (3.10+) is required."
  exit 1
fi

GOPATH_BIN="$(go env GOPATH)/bin"
export PATH="$GOPATH_BIN:$HOME/.local/bin:$PATH"

echo "[*] Installing Go-based recon tools into $GOPATH_BIN ..."
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/sensepost/gowitness@latest
go install -v github.com/BishopFox/jsluice/cmd/jsluice@latest

echo "[*] Installing waymore..."
if command -v pipx >/dev/null 2>&1; then
  pipx install waymore || pipx upgrade waymore
else
  python3 -m pip install --user --upgrade waymore
fi

echo "[*] Installing apex CLI..."
if command -v pipx >/dev/null 2>&1; then
  pipx install --editable . --force
else
  python3 -m pip install --user -e .
fi

if ! command -v chromium >/dev/null 2>&1 && ! command -v google-chrome >/dev/null 2>&1 && ! command -v chromium-browser >/dev/null 2>&1; then
  echo "[!] Note: Chromium/Chrome was not detected. gowitness and katana -hl require Chrome/Chromium."
  echo "    On Debian/Ubuntu/Kali: sudo apt install -y chromium"
fi

echo ""
echo "[+] Installation complete. Ensure '$GOPATH_BIN' and '$HOME/.local/bin' are in your PATH."
echo "    Verify with: apex check"

