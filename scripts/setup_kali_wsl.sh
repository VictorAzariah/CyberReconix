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
$SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" \
  python3 python3-venv python3-pip nmap dnsutils curl git \
  nuclei katana httpx-toolkit wapiti whatweb nikto testssl.sh sslscan ssh-audit \
  dnsx subfinder enum4linux-ng smbclient ldap-utils snmp nfs-common rpcbind \
  gobuster feroxbuster sqlmap netexec hydra medusa dirb

echo "[2/4] Setting up Linux WSL Python virtual environment (.venv_wsl)..."
python3 -m venv .venv_wsl
.venv_wsl/bin/pip install --upgrade pip
.venv_wsl/bin/pip install -r requirements.txt
.venv_wsl/bin/pip install offat wapiti3 ssh-audit arjun bloodhound

echo "[3/4] Installed Kali security packages & Python packages cleanly via non-interactive apt/pip."
echo "       Verify status with: .venv_wsl/bin/python cyberreconix.py --check-tool-status"

echo "[4/4] Done. Launch natively in Kali WSL with:"
echo "  .venv_wsl/bin/python cyberreconix.py --host 127.0.0.1 --port 8742"
