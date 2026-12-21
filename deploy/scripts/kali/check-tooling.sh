#!/usr/bin/env bash
set -uo pipefail

FORMAT="text"
STRICT=0

usage() {
  cat <<'EOF'
Usage: bash deploy/scripts/kali/check-tooling.sh [--json] [--strict]

Read-only NetSec Agent Runtime V3 Kali tooling check.

The script checks local command availability, versions, coarse identity, Python
virtualenv status and Docker reachability. It does not scan targets, start
services, call models, update templates, or change system packages.

Options:
  --json    Emit a machine-readable netsec.kali_tooling_check/1 payload.
  --strict  Return non-zero when recommended tools or identity warnings exist.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --json)
      FORMAT="json"
      shift
      ;;
    --strict)
      STRICT=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if ! command -v python3 >/dev/null 2>&1; then
  if [[ "$FORMAT" == "json" ]]; then
    cat <<'EOF'
{
  "schema_version": "netsec.kali_tooling_check/1",
  "status": "blocked",
  "summary": {
    "required_missing": 1,
    "recommended_missing": 0,
    "identity_warnings": 0,
    "tools_checked": 1
  },
  "tools": [
    {
      "name": "python3",
      "level": "required",
      "stage": "runtime",
      "present": false,
      "install_hint": "Install python3, python3-venv and python3-pip through Kali apt."
    }
  ],
  "operator_notes": [
    "This shell fallback is read-only and target-agnostic."
  ]
}
EOF
  else
    echo "[!] python3 is missing. Install python3, python3-venv and python3-pip through Kali apt." >&2
  fi
  exit 1
fi

python3 - "$FORMAT" "$STRICT" <<'PY'
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from typing import Any


fmt = sys.argv[1]
strict = sys.argv[2] == "1"


TOOLS: list[dict[str, Any]] = [
    {
        "name": "python3",
        "level": "required",
        "stage": "runtime",
        "verify": ["python3", "--version"],
        "install_hint": "Install python3, python3-venv and python3-pip through Kali apt.",
    },
    {
        "name": "git",
        "level": "required",
        "stage": "runtime",
        "verify": ["git", "--version"],
        "install_hint": "Install git through Kali apt.",
    },
    {
        "name": "curl",
        "level": "required",
        "stage": "runtime",
        "verify": ["curl", "--version"],
        "install_hint": "Install curl through Kali apt.",
    },
    {
        "name": "jq",
        "level": "required",
        "stage": "runtime",
        "verify": ["jq", "--version"],
        "install_hint": "Install jq through Kali apt for API/debug workflows.",
    },
    {
        "name": "rg",
        "level": "required",
        "stage": "runtime",
        "verify": ["rg", "--version"],
        "install_hint": "Install ripgrep through Kali apt.",
    },
    {
        "name": "checksec",
        "level": "required",
        "stage": "binary_analysis",
        "verify": ["checksec", "--version"],
        "install_hint": "Install the checksec package through Kali apt or expose it under ~/.local/bin.",
    },
    {
        "name": "qjs",
        "level": "required",
        "stage": "compute",
        "verify": ["qjs", "--help"],
        "install_hint": "Install the quickjs package through Kali apt or expose qjs under ~/.local/bin.",
    },
    {
        "name": "aws",
        "level": "required",
        "stage": "cloud_cli",
        "verify": ["aws", "--version"],
        "install_hint": "Install AWS CLI v1 through the staged project environment or Kali apt.",
    },
    {
        "name": "az",
        "level": "required",
        "stage": "cloud_cli",
        "verify": ["az", "version"],
        "install_hint": "Install Azure CLI in an isolated user environment and expose az under ~/.local/bin.",
    },
    {
        "name": "gcloud",
        "level": "required",
        "stage": "cloud_cli",
        "verify": ["gcloud", "--version"],
        "install_hint": "Install Google Cloud CLI from the official archive and expose gcloud under ~/.local/bin.",
    },
    {
        "name": "kubectl",
        "level": "required",
        "stage": "cloud_cli",
        "verify": ["kubectl", "version", "--client"],
        "install_hint": "Install kubectl from a pinned Kubernetes release and expose it under ~/.local/bin.",
    },
    {
        "name": "subfinder",
        "level": "recommended",
        "stage": "passive_discovery",
        "verify": ["subfinder", "-version"],
        "install_hint": "Install ProjectDiscovery subfinder from a pinned release or go install.",
    },
    {
        "name": "amass",
        "level": "recommended",
        "stage": "passive_discovery",
        "verify": ["amass", "-version"],
        "sudo_probe": ["amass", "enum", "-passive", "-d", "localhost", "-json", "/dev/stdout"],
        "sudo_hint": "amass asks for a sudo password. Passive enum does not need root: install amass into your user PATH (e.g. go install github.com/owasp-amass/amass/v5/cmd/amass@latest under ~/go/bin) and remove any sudo wrapper, or add a NOPASSWD sudoers entry for /usr/bin/amass (sudo visudo: kali ALL=(ALL) NOPASSWD: /usr/bin/amass).",
        "install_hint": "Install OWASP Amass through Kali apt or a pinned upstream release under your user PATH.",
    },
    {
        "name": "pd-httpx",
        "level": "recommended",
        "stage": "web_surface",
        "verify": ["pd-httpx", "-version"],
        "identity": "projectdiscovery_httpx",
        "install_hint": "Install ProjectDiscovery httpx as pd-httpx into ~/.local/bin (e.g. download the pinned linux_amd64 release archive); do not replace the same-name Python HTTPX CLI.",
    },
    {
        "name": "tlsx",
        "level": "recommended",
        "stage": "web_surface",
        "verify": ["tlsx", "-version"],
        "install_hint": "Install ProjectDiscovery tlsx into ~/.local/bin from a pinned linux_amd64 release archive (or go install); this check also looks in ~/go/bin.",
    },
    {
        "name": "wafw00f",
        "level": "recommended",
        "stage": "boundary_detection",
        "verify": ["wafw00f", "--version"],
        "install_hint": "Install wafw00f through Kali apt or pipx.",
    },
    {
        "name": "cdncheck",
        "level": "recommended",
        "stage": "boundary_detection",
        "verify": ["cdncheck", "-version"],
        "install_hint": "Install ProjectDiscovery cdncheck into ~/.local/bin from a pinned linux_amd64 release archive (or go install); this check also looks in ~/go/bin.",
    },
    {
        "name": "katana",
        "level": "recommended",
        "stage": "web_surface",
        "verify": ["katana", "-version"],
        "install_hint": "Install ProjectDiscovery katana into ~/.local/bin from a pinned linux_amd64 release archive (or go install); this check also looks in ~/go/bin.",
    },
    {
        "name": "nuclei",
        "level": "recommended",
        "stage": "safe_validation",
        "verify": ["nuclei", "-version"],
        "install_hint": "Install ProjectDiscovery nuclei and keep safe templates pinned/updated.",
    },
    {
        "name": "naabu",
        "level": "recommended",
        "stage": "web_surface_host_bridge",
        "verify": ["naabu", "-version"],
        "install_hint": "Install ProjectDiscovery naabu for bounded approved-asset port discovery.",
    },
    {
        "name": "nmap",
        "level": "required",
        "stage": "web_surface_host_bridge",
        "verify": ["nmap", "--version"],
        "capability_probe": "cap_net_raw",
        "capability_hint": "nmap SYN scans need root or raw-socket capability. Grant it once without sudo: sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip $(command -v nmap).",
        "install_hint": "Install nmap through Kali apt.",
    },
    {
        "name": "rustscan",
        "level": "recommended",
        "stage": "host_discovery",
        "verify": ["rustscan", "--version"],
        "install_hint": "Install rustscan through Kali apt, Cargo, or a pinned upstream release for fast approved-target port discovery.",
    },
    {
        "name": "fscan",
        "level": "recommended",
        "stage": "host_discovery",
        "verify": ["fscan", "-h"],
        "install_hint": "Install fscan from a reviewed upstream release or local Kali tools directory; keep it on PATH for authorized Host-stage enumeration.",
    },
    {
        "name": "masscan",
        "level": "optional",
        "stage": "host_discovery",
        "verify": ["masscan", "--version"],
        "install_hint": "Install masscan through Kali apt only if you need policy-bounded high-speed discovery.",
    },
    {
        "name": "whatweb",
        "level": "recommended",
        "stage": "host_fingerprinting",
        "verify": ["whatweb", "--version"],
        "install_hint": "Install whatweb through Kali apt.",
    },
    {
        "name": "msfconsole",
        "level": "required",
        "stage": "host_validation",
        "verify": ["msfconsole", "--version"],
        "install_hint": "Install metasploit-framework through Kali apt.",
    },
    {
        "name": "msfrpcd",
        "level": "recommended",
        "stage": "host_validation",
        "verify": ["msfrpcd", "-h"],
        "install_hint": "Install metasploit-framework and confirm msfrpcd is on PATH.",
    },
    {
        "name": "searchsploit",
        "level": "recommended",
        "stage": "host_validation",
        "verify": ["searchsploit"],
        "install_hint": "Install exploitdb/searchsploit through Kali apt.",
    },
    {
        "name": "docker",
        "level": "optional",
        "stage": "sandbox",
        "verify": ["docker", "--version"],
        "install_hint": "Install Docker only if sandboxed browser/tool workers are enabled.",
    },
    {
        "name": "ffuf",
        "level": "optional",
        "stage": "web_surface",
        "verify": ["ffuf", "-V"],
        "install_hint": "Install ffuf for optional content discovery workers.",
    },
    {
        "name": "gobuster",
        "level": "optional",
        "stage": "web_surface",
        "verify": ["gobuster", "version"],
        "install_hint": "Install gobuster for optional content discovery workers.",
    },
    {
        "name": "sqlmap",
        "level": "optional",
        "stage": "web_candidate_followup",
        "verify": ["sqlmap", "--version"],
        "install_hint": "Install sqlmap only for explicitly approved follow-up validation.",
    },
    {
        "name": "enum4linux-ng",
        "level": "optional",
        "stage": "host_aux",
        "verify": ["enum4linux-ng", "--version"],
        "install_hint": "Install enum4linux-ng for optional SMB enumeration.",
    },
    {
        "name": "netexec",
        "level": "optional",
        "stage": "host_aux",
        "verify": ["netexec", "--version"],
        "install_hint": "Install NetExec for optional authenticated service checks.",
    },
    {
        "name": "smbclient",
        "level": "optional",
        "stage": "host_aux",
        "verify": ["smbclient", "--version"],
        "install_hint": "Install smbclient through Kali apt.",
    },
    {
        "name": "xfreerdp3",
        "level": "optional",
        "stage": "host_aux",
        "verify": ["xfreerdp3", "/version"],
        "install_hint": "Install FreeRDP if RDP validation is in scope.",
    },
]


def run_version(argv: list[str], timeout: float = 5.0) -> tuple[str, str]:
    try:
        completed = subprocess.run(
            argv,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            check=False,
        )
    except Exception as exc:  # noqa: BLE001 - verifier reports operator-facing failure.
        return "", f"{type(exc).__name__}: {exc}"
    output = " ".join(line.strip() for line in completed.stdout.splitlines() if line.strip())
    return output[:500], ""


def resolve_binary(name: str) -> tuple[str | None, str]:
    """Find a binary on PATH first, then in common user install locations.

    ``go install`` and manually extracted release archives commonly land in
    ``~/go/bin`` or ``~/.local/bin`` even when the shell PATH does not include
    them.  Returning those locations keeps the check honest ("installed but
    not on PATH") instead of reporting MISSING and confusing the operator.
    """

    path = shutil.which(name)
    if path is not None:
        return path, "PATH"
    home = os.path.expanduser("~")
    common_dirs = (
        os.path.join(home, ".local", "bin"),
        os.path.join(home, "go", "bin"),
        "/usr/local/bin",
        "/usr/bin",
        "/usr/sbin",
        "/opt/homebrew/bin",
        "/snap/bin",
    )
    for directory in common_dirs:
        candidate = os.path.join(directory, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate, "common_location"
    return None, ""


def identity_check(tool: dict[str, Any], version: str, path: str) -> tuple[str, str]:
    identity = str(tool.get("identity") or "")
    if identity != "projectdiscovery_httpx":
        return "ok", ""
    help_text, help_error = run_version([path, "-h"], timeout=5.0)
    combined = f"{version}\n{help_text}".lower()
    markers = ("projectdiscovery", "status-code", "tech-detect", "follow-redirects", "json")
    if any(marker in combined for marker in markers) and not help_error:
        return "ok", ""
    return (
        "warn",
        "pd-httpx exists but does not look like ProjectDiscovery httpx; install/pin the correct binary before exposing it to the Agent.",
    )


def check_tool(tool: dict[str, Any]) -> dict[str, Any]:
    name = str(tool["name"])
    path, path_source = resolve_binary(name)
    present = path is not None
    version = ""
    warning = (
        f"Found at {path} but it is not on PATH; add its directory to PATH or symlink it into ~/.local/bin."
        if path_source == "common_location"
        else ""
    )
    error = ""
    identity_status = "not_checked"
    sudo_status = "not_checked"
    capability_status = "not_checked"
    if present:
        verify_argv = list(tool.get("verify") or [name, "--version"])
        verify_argv[0] = path
        version, error = run_version(verify_argv, timeout=5.0)
        if tool.get("identity"):
            identity_status, warning = identity_check(tool, version, path)
        if tool.get("sudo_probe"):
            probe_argv = list(tool["sudo_probe"])
            probe_argv[0] = path
            probe_output, probe_error = run_version(probe_argv, timeout=8.0)
            combined = f"{probe_output} {probe_error}".lower()
            if "sudo: a terminal is required" in combined or "sudo: a password is required" in combined or "password is required" in combined:
                sudo_status = "password_required"
                warning = str(tool.get("sudo_hint") or "")
            else:
                sudo_status = "ok"
        if tool.get("capability_probe"):
            cap_name = str(tool["capability_probe"])
            cap_output, _cap_error = run_version(["getcap", path or ""], timeout=5.0)
            if cap_name in cap_output:
                capability_status = "present"
            else:
                capability_status = "missing"
                warning = str(tool.get("capability_hint") or "")
    return {
        "name": name,
        "level": tool["level"],
        "stage": tool["stage"],
        "present": present,
        "path": path or "",
        "path_source": path_source,
        "version": version,
        "verify_command": " ".join(tool.get("verify") or [name, "--version"]),
        "identity_status": identity_status,
        "sudo_status": sudo_status,
        "capability_status": capability_status,
        "warning": warning,
        "error": error,
        "install_hint": tool["install_hint"],
    }


rows = [check_tool(tool) for tool in TOOLS]
missing_required = [row for row in rows if row["level"] == "required" and not row["present"]]
missing_recommended = [row for row in rows if row["level"] == "recommended" and not row["present"]]
identity_warnings = [row for row in rows if row["warning"]]
sudo_warnings = [row for row in rows if row["sudo_status"] == "password_required"]

docker_status = {
    "present": shutil.which("docker") is not None,
    "reachable": False,
    "warning": "",
}
if docker_status["present"]:
    try:
        subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, check=True)
        docker_status["reachable"] = True
    except Exception:
        docker_status["warning"] = "Docker exists but is not reachable by the current user; start service or refresh group/sudo settings if sandbox workers are enabled."
else:
    docker_status["warning"] = "Docker is optional unless sandbox/browser workers are enabled."

venv_status = {
    "active": bool(os.environ.get("VIRTUAL_ENV")),
    "path": os.environ.get("VIRTUAL_ENV", ""),
    "expected_workflow": "Create .venv, activate it, then install repository requirements during bootstrap.",
}

status = "ok"
if missing_required:
    status = "blocked"
elif strict and (missing_recommended or identity_warnings or sudo_warnings):
    status = "blocked"
elif missing_recommended or identity_warnings or sudo_warnings or docker_status["warning"]:
    status = "warn"

payload = {
    "schema_version": "netsec.kali_tooling_check/1",
    "generated_at": datetime.now(timezone.utc).isoformat(),
    "status": status,
    "strict": strict,
    "reference_commands": [
        "nmap --version",
        "rustscan --version",
        "fscan -h",
        "msfconsole --version",
        "nuclei -version",
        "subfinder -version",
    ],
    "summary": {
        "required_missing": len(missing_required),
        "recommended_missing": len(missing_recommended),
        "identity_warnings": len(identity_warnings),
        "sudo_password_required": len(sudo_warnings),
        "tools_checked": len(rows),
    },
    "tools": rows,
    "venv": venv_status,
    "docker": docker_status,
    "operator_notes": [
        "This check is read-only and target-agnostic.",
        "Install missing Kali packages with apt install, upstream pinned releases, or project-specific package managers according to the stage hint.",
        "Local Kali scanners and shell/file/search capabilities are native Tool Runtime adapters, not internal MCP servers.",
        "External MCP connectors are optional and should be configured/reviewed separately in the Web UI.",
    ],
}

if fmt == "json":
    print(json.dumps(payload, indent=2, ensure_ascii=False))
else:
    print("[*] NetSec Agent Runtime V3 Kali tooling check")
    print("[*] Read-only: no scans, no package installs, no model calls, no service starts.")
    print()
    print(f"{'level':<12} {'stage':<26} {'command':<18} {'status':<10} {'path':<36} version")
    print(f"{'-----':<12} {'-----':<26} {'-------':<18} {'------':<10} {'----':<36} -------")
    for row in rows:
        row_status = "OK" if row["present"] and not row["warning"] else ("WARN" if row["present"] else "MISSING")
        print(
            f"{row['level']:<12} {row['stage']:<26} {row['name']:<18} {row_status:<10} "
            f"{(row['path'] or '-'):<36} {row['version'] or row['warning'] or row['install_hint']}"
        )
    print()
    if venv_status["active"]:
        print(f"[+] Active venv: {venv_status['path']}")
    else:
        print(f"[!] No active venv detected. Expected: {venv_status['expected_workflow']}")
    if docker_status["warning"]:
        print(f"[!] Docker: {docker_status['warning']}")
    else:
        print("[+] Docker is reachable by current user.")
    print()
    print(
        "[*] Summary: "
        f"required_missing={len(missing_required)}, "
        f"recommended_missing={len(missing_recommended)}, "
        f"identity_warnings={len(identity_warnings)}, "
        f"sudo_password_required={len(sudo_warnings)}, "
        f"status={status}"
    )
    if missing_required:
        print("[!] Required tools missing:")
        for row in missing_required:
            print(f"    - {row['name']} ({row['stage']}): {row['install_hint']}")
    if missing_recommended:
        print("[!] Recommended tools missing; Agent can start, but capability will be reduced:")
        for row in missing_recommended:
            print(f"    - {row['name']} ({row['stage']}): {row['install_hint']}")
    if identity_warnings:
        print("[!] Tool identity warnings:")
        for row in identity_warnings:
            print(f"    - {row['name']}: {row['warning']}")
    if sudo_warnings:
        print("[!] Tools that will block the Agent with an interactive sudo prompt:")
        for row in sudo_warnings:
            print(f"    - {row['name']}: {row['warning']}")

raise SystemExit(1 if status == "blocked" else 0)
PY
