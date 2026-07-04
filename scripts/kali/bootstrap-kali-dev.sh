#!/usr/bin/env bash
set -euo pipefail

echo "[*] Updating package index..."
sudo apt update

echo "[*] Installing base development tools..."
sudo apt install -y \
  git curl wget ca-certificates gnupg lsb-release \
  jq ripgrep tmux make build-essential pkg-config \
  python3 python3-pip python3-venv python3-dev pipx \
  openssh-client openssh-server \
  unzip p7zip-full

echo "[*] Installing Kali security tooling where available..."
sudo apt install -y \
  nmap metasploit-framework sqlmap nikto whatweb \
  gobuster ffuf nuclei enum4linux-ng netexec \
  smbclient freerdp3-x11 winrm \
  seclists wordlists || true

echo "[*] Installing Docker from Kali/Debian repositories..."
sudo apt install -y docker.io docker-compose-plugin

echo "[*] Enabling Docker service..."
sudo systemctl enable --now docker

echo "[*] Adding current user to docker group..."
sudo usermod -aG docker "$USER" || true

echo "[*] Enabling SSH service for easier host-to-Kali development sync..."
sudo systemctl enable --now ssh

echo "[*] Tool versions:"
python3 --version || true
nmap --version | head -n 2 || true
msfconsole --version || true
docker --version || true
docker compose version || true
git --version || true

echo
echo "[+] Kali development bootstrap complete."
echo "[!] Log out/in or run 'newgrp docker' before using docker without sudo."
echo "[!] Keep Agent targets allowlisted. Do not scan broad NAT or public ranges."
