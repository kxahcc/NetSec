#!/usr/bin/env bash
# Kali tool preflight & one-time repair for NetSec Agent.
# Run after syncing the repo to Kali:
#   bash scripts/kali-tool-preflight.sh
set -u
PATH="$HOME/.local/bin:$PATH"
export PATH

PASS=0
FAIL=0

check_bin() {
  local name="$1"
  if command -v "$name" >/dev/null 2>&1; then
    printf 'PASS  %-24s %s\n' "$name" "$(command -v "$name")"
    PASS=$((PASS+1))
  else
    printf 'FAIL  %-24s NOT FOUND (install with: %s)\n' "$name" "${2:-apt install $name}"
    FAIL=$((FAIL+1))
  fi
}

echo "== Native scanners / fuzzers / validators =="
check_bin sqlmap "apt install sqlmap"
check_bin nuclei "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
check_bin ffuf "apt install ffuf"
check_bin gobuster "apt install gobuster"
check_bin feroxbuster "cargo install feroxbuster || apt install feroxbuster"
check_bin arjun "pipx install arjun"
check_bin katana "go install github.com/projectdiscovery/katana/cmd/katana@latest"
check_bin nmap "apt install nmap"
check_bin masscan "apt install masscan"
check_bin fscan "download release from https://github.com/shadow1ng/fscan/releases"
check_bin hydra "apt install hydra"
check_bin whatweb "apt install whatweb"
# ProjectDiscovery's httpx is installed as `pd-httpx` on purpose: the name
# `httpx` belongs to the Python HTTP client (/usr/bin/httpx), so a bare `httpx`
# call from the model's shell runs the wrong program. The native adapter uses
# pd-httpx; check that name, not the shadowed one.
check_bin pd-httpx "go install github.com/projectdiscovery/httpx/cmd/httpx@latest && mv ~/go/bin/httpx ~/.local/bin/pd-httpx"
check_bin wafw00f "apt install wafw00f"
check_bin cdncheck "go install github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest"

echo
echo "== Metasploit =="
if command -v msfconsole >/dev/null 2>&1; then
  printf 'PASS  %-24s %s\n' msfconsole "$(command -v msfconsole)"
  PASS=$((PASS+1))
else
  printf 'FAIL  %-24s NOT FOUND (apt install metasploit-framework)\n' msfconsole
  FAIL=$((FAIL+1))
fi
if ss -ltn 2>/dev/null | grep -q ':55552'; then
  printf 'PASS  %-24s listening on 127.0.0.1:55552\n' msfrpcd
  PASS=$((PASS+1))
else
  printf 'INFO  %-24s not listening; agent will fall back to msfconsole (search/info/workspace) automatically\n' msfrpcd
fi

echo
echo "== Browser capability verification =="
PY_BIN=python3
if [ -x /home/kali/netsec/.venv/bin/python ]; then
  PY_BIN=/home/kali/netsec/.venv/bin/python
fi
if "$PY_BIN" -c 'import playwright' >/dev/null 2>&1; then
  printf 'PASS  %-24s %s playwright module found\n' playwright "$PY_BIN"
  PASS=$((PASS+1))
  if "$PY_BIN" -c 'from playwright.sync_api import sync_playwright; p=sync_playwright().start(); b=p.chromium.launch(headless=True); page=b.new_page(); page.goto("data:text/html,<title>ok</title><body>ok</body>"); assert page.title()=="ok"; b.close(); p.stop()' >/dev/null 2>&1; then
    printf 'PASS  %-24s playwright driver/chromium usable\n' browser-driver
    PASS=$((PASS+1))
  else
    echo "FAIL  browser-driver  playwright node driver/chromium missing"
    echo "      Repair: $PY_BIN -m playwright install chromium"
    FAIL=$((FAIL+1))
  fi
else
  printf 'FAIL  %-24s playwright missing in %s\n' playwright "$PY_BIN"
  echo "      Repair: $PY_BIN -m pip install playwright && $PY_BIN -m playwright install chromium"
  FAIL=$((FAIL+1))
fi

echo
echo "== ZAP =="
if command -v zaproxy >/dev/null 2>&1 || [ -x /opt/zaproxy/zap.sh ] || ls /usr/share/zaproxy >/dev/null 2>&1 || ss -ltn 2>/dev/null | grep -q ':8080'; then
  printf 'PASS  %-24s zap daemon/API available (port 8080)\n' zaproxy
  PASS=$((PASS+1))
else
  printf 'FAIL  %-24s NOT FOUND (apt install zaproxy or start ZAP daemon on 8080)\n' zaproxy
  FAIL=$((FAIL+1))
fi

echo
echo "== One canonical copy per tool (duplicates waste disk and invite a version mismatch) =="
dup_info() {
  local name="$1"
  local copies
  copies=$(type -a "$name" 2>/dev/null | awk '{print $NF}' | sort -u)
  local count
  count=$(printf '%s\n' "$copies" | grep -c . || true)
  if [ "${count:-0}" -le 1 ]; then
    return 0
  fi
  printf 'INFO  %-24s %s copies: %s\n' "$name" "$count" "$(printf '%s' "$copies" | tr '\n' ' ')"
  printf '      canonical wins: %s  (remove the others, or keep them and expect a future PATH change to switch versions)\n' "$(command -v "$name")"
}
for tool in nuclei naabu subfinder katana tlsx cdncheck dnsx alterx asnmap shuffledns pd-httpx; do
  dup_info "$tool"
done
if command -v httpx >/dev/null 2>&1; then
  target=$(readlink -f "$(command -v httpx)" 2>/dev/null || command -v httpx)
  if printf '%s' "$target" | grep -qi python; then
    printf 'INFO  %-24s bare `httpx` resolves to %s\n' httpx-shadow "$target"
    echo "      The ProjectDiscovery binary is exposed as pd-httpx; native adapters use that name."
  fi
fi
echo "      Disk: $(df -h / | awk 'NR==2 {print $3" used of "$2" ("$5")"}')"

echo
echo "== Result =="
printf 'PASS=%d FAIL=%d\n' "$PASS" "$FAIL"
if [ "$FAIL" -gt 0 ]; then
  echo "Run the listed repair commands, then re-run this script until FAIL=0."
  exit 1
fi
echo "Kali tool preflight OK."
