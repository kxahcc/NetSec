#!/usr/bin/env bash
set -uo pipefail

echo "[*] NetSec Agent Kali tooling check"
echo "[*] This script only checks local commands and versions. It does not scan any target."
echo

REQUIRED=(
  python3
  git
  curl
  jq
  rg
  nmap
  msfconsole
  searchsploit
)

RECOMMENDED=(
  docker
  nuclei
  ffuf
  gobuster
  whatweb
  nikto
  sqlmap
  enum4linux-ng
  netexec
  smbclient
  xfreerdp3
)

OPTIONAL=(
  rustscan
  masscan
  pd-httpx
  evil-winrm
  msfrpcd
)

missing_required=0
missing_recommended=0
warnings=0

check_cmd() {
  local level="$1"
  local cmd="$2"
  local status="OK"
  local path="-"
  local version="-"

  if command -v "$cmd" >/dev/null 2>&1; then
    path="$(command -v "$cmd")"
    case "$cmd" in
      python3) version="$(python3 --version 2>&1 | head -n 1)" ;;
      git) version="$(git --version 2>&1 | head -n 1)" ;;
      curl) version="$(curl --version 2>&1 | head -n 1)" ;;
      jq) version="$(jq --version 2>&1 | head -n 1)" ;;
      rg) version="$(rg --version 2>&1 | head -n 1)" ;;
      nmap) version="$(nmap --version 2>&1 | head -n 1)" ;;
      msfconsole) version="$(msfconsole --version 2>&1 | head -n 1)" ;;
      searchsploit) version="$(searchsploit 2>&1 | head -n 1)" ;;
      docker) version="$(docker --version 2>&1 | head -n 1)" ;;
      nuclei) version="$(nuclei -version 2>&1 | head -n 1)" ;;
      ffuf) version="$(ffuf -V 2>&1 | head -n 1)" ;;
      gobuster) version="$(gobuster version 2>&1 | head -n 1)" ;;
      whatweb) version="$(whatweb --version 2>&1 | head -n 1)" ;;
      nikto) version="$(nikto -Version 2>&1 | head -n 1)" ;;
      sqlmap) version="$(sqlmap --version 2>&1 | head -n 1)" ;;
      enum4linux-ng) version="$(enum4linux-ng --version 2>&1 | head -n 1)" ;;
      netexec) version="$(netexec --version 2>&1 | head -n 1)" ;;
      smbclient) version="$(smbclient --version 2>&1 | head -n 1)" ;;
      xfreerdp3) version="$(xfreerdp3 /version 2>&1 | head -n 1)" ;;
      rustscan) version="$(rustscan --version 2>&1 | head -n 1)" ;;
      masscan) version="$(masscan --version 2>&1 | head -n 1)" ;;
      pd-httpx)
        raw_version="$(pd-httpx -version 2>&1 | head -n 20 | tr '\n' ' ')"
        help_text="$(pd-httpx -h 2>&1 | head -n 80)"
        if printf "%s\n%s\n" "$raw_version" "$help_text" | grep -Eqi "projectdiscovery|status-code|tech-detect|follow-redirects|json"; then
          version="ProjectDiscovery httpx: $raw_version"
        else
          version="Present, but identity is unclear: $raw_version"
          warnings=$((warnings + 1))
        fi
        ;;
      evil-winrm) version="$(evil-winrm --version 2>&1 | head -n 1)" ;;
      msfrpcd) version="$(msfrpcd -h 2>&1 | head -n 1)" ;;
      *) version="$($cmd --version 2>&1 | head -n 1)" ;;
    esac
  else
    status="MISSING"
    if [[ "$level" == "required" ]]; then
      missing_required=$((missing_required + 1))
    elif [[ "$level" == "recommended" ]]; then
      missing_recommended=$((missing_recommended + 1))
    fi
  fi

  printf "%-12s %-18s %-8s %-34s %s\n" "$level" "$cmd" "$status" "$path" "$version"
}

printf "%-12s %-18s %-8s %-34s %s\n" "level" "command" "status" "path" "version"
printf "%-12s %-18s %-8s %-34s %s\n" "-----" "-------" "------" "----" "-------"

for cmd in "${REQUIRED[@]}"; do
  check_cmd "required" "$cmd"
done

for cmd in "${RECOMMENDED[@]}"; do
  check_cmd "recommended" "$cmd"
done

for cmd in "${OPTIONAL[@]}"; do
  check_cmd "optional" "$cmd"
done

echo
echo "[*] Python virtual environment check"
if [[ -n "${VIRTUAL_ENV:-}" ]]; then
  echo "[+] Active venv: $VIRTUAL_ENV"
else
  echo "[!] No active venv detected. Expected workflow:"
  echo "    python3 -m venv .venv"
  echo "    source .venv/bin/activate"
fi

echo
echo "[*] Docker permission check"
if command -v docker >/dev/null 2>&1; then
  if docker info >/dev/null 2>&1; then
    echo "[+] Docker is reachable by current user."
  else
    echo "[!] Docker exists but current user may need sudo, service start, or docker group refresh."
  fi
else
  echo "[!] Docker command not found."
fi

echo
if [[ "$missing_required" -gt 0 ]]; then
  echo "[!] Missing required tools: $missing_required"
  echo "[!] Install or fix required tools before Agent development."
  exit 1
fi

if [[ "$missing_recommended" -gt 0 ]]; then
  echo "[!] Missing recommended tools: $missing_recommended"
  echo "[!] Agent can start with reduced capability, but tool coverage will be weaker."
else
  echo "[+] Required and recommended tool checks passed."
fi

if [[ "$warnings" -gt 0 ]]; then
  echo "[!] Tool identity warnings: $warnings"
  echo "[!] Review same-name tools such as httpx/pd-httpx before exposing them to the Agent."
fi

echo "[+] Tooling check complete."
