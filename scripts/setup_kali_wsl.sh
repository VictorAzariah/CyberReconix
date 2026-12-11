#!/usr/bin/env bash
set -euo pipefail

echo "=== CyberReconix Kali WSL / Linux Setup ==="
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "[1/4] Updating apt metadata and installing base packages..."
if [ "$(id -u)" -eq 0 ]; then
  SUDO=""
elif sudo -n true 2>/dev/null; then
  SUDO="sudo -n"
else
  SUDO="sudo"
fi
export DEBIAN_FRONTEND=noninteractive
$SUDO env DEBIAN_FRONTEND=noninteractive apt-get update
$SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" python3 python3-venv python3-pip nmap dnsutils curl git

echo "[2/4] Setting up Linux WSL Python virtual environment (.venv_wsl)..."
python3 -m venv .venv_wsl
.venv_wsl/bin/pip install --upgrade pip
.venv_wsl/bin/pip install -r requirements.txt

echo "[3/4] Optional security utilities (dirb/gobuster/nuclei/trivy) can be installed via apt or official releases."
echo "       To install dirb wordlists & gobuster on Kali: sudo apt-get install -y dirb gobuster"

echo "[4/4] Done. Launch natively in Kali WSL with:"
echo "  .venv_wsl/bin/python cyberreconix.py --host 127.0.0.1 --port 8742"
