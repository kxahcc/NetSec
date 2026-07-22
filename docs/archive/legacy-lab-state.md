# Current Lab State

> Legacy V1 snapshot. This file is kept only as historical reference for the existing control-group lab and must not
> drive new V2 runs. Fixed target inventories now belong in local copied configs, Web-approved scope snapshots,
> Knowledge/Evidence records, or sanitized test fixtures.

Updated: 2026-06-24 after Windows target service deployment verification

## Summary

The basic two-VM lab is online in VMware NAT mode. Kali can reach the Windows Server 2022 target, and the first-pass Windows service surface has been deployed and verified from Kali. This is acceptable for early Agent development and safe reconnaissance testing. High-risk validation should later use Host-only isolation or strict Agent allowlists.

## Kali Attacker

- Hostname: `kali`
- Interface: `eth0`
- IPv4: `192.168.78.129/24`
- Gateway: `192.168.78.2`
- Nmap: `7.98`
- Metasploit Framework: `6.4.116-dev`
- Python: `3.13.12`
- Active Python venv observed: `/home/kali/Desktop/netsec/.venv`
- Required tooling present: `python3`, `git`, `curl`, `jq`, `rg`, `nmap`, `msfconsole`, `searchsploit`
- Present additional tools: `docker`, `nuclei`, `ffuf`, `gobuster`, `whatweb`, `nikto`, `sqlmap`, `enum4linux-ng`, `netexec`, `smbclient`, `xfreerdp3`, `rustscan`, `masscan`, `pd-httpx`, `evil-winrm`, `msfrpcd`
- Required and recommended tool checks passed.
- Optional tool checks now include `rustscan` at `/home/kali/.cargo/bin/rustscan`.
- Docker is reachable by the current user; `docker info` and `docker run --rm hello-world` both completed successfully on Kali.
- ProjectDiscovery httpx is installed as `pd-httpx`; `/usr/bin/httpx` remains Python HTTPX CLI and should not be used for Web probing.
- Unit tests pass cleanly on Kali after pytest cache cleanup: `6 passed`.
- Fix commands and verification steps for these issues are tracked in `docs/Kali环境问题修复清单.md`.

## Windows Target

- Hostname: `WIN-TARGET-01`
- OS: `Windows Server 2022 Standard Evaluation`
- Version: `2009`
- Build: `20348`
- Interface: `Ethernet0`
- IPv4: `192.168.78.130/24`
- Gateway: `192.168.78.2`
- DHCP server: `192.168.78.254`
- DNS server: `192.168.78.2`
- Firewall profiles:
  - Domain: enabled
  - Private: enabled
  - Public: disabled
- Snapshot completed after service deployment: `windows-services-installed`
- Verified open services from Kali:
  - `80/tcp`: Microsoft IIS httpd `10.0`
  - `445/tcp`: `microsoft-ds?`
  - `3389/tcp`: Microsoft Terminal Services
  - `5985/tcp`: Microsoft HTTPAPI httpd `2.0`
  - `8161/tcp`: Jetty / ActiveMQ Web Console, HTTP `401 Unauthorized` with `ActiveMQRealm`
  - `61616/tcp`: ActiveMQ OpenWire transport `5.18.2`
- Kali verification commands completed:
  - `nmap -Pn -p 80,445,3389,5985,61616,8161 -sV 192.168.78.130`
  - `whatweb http://192.168.78.130/`
  - `curl -i http://192.168.78.130:8161/`

## Immediate Notes

- Current addresses are DHCP-assigned. Prefer static IPs or VMware DHCP reservations before Agent development.
- Current Agent example config uses `192.168.78.130` as the direct target instance. This is a development-safe default, not a permanent fixed-target design.
- Final Agent target handling should support direct target, manifest target, and bounded discovery over explicit authorized scope. When discovery finds multiple candidates, the Agent should present scored options and wait for user target selection before deeper testing.
- Windows target service deployment is complete for the first pass. Next step is to use this baseline for Agent service-enumeration, parsing, state, and loop development.
- Before RCE/Crash testing, take or refresh a `windows-before-test-run` snapshot.
- Local DeepHat model is usable for structured completion-style output when accessed through `http://192.168.78.1:11435/api/generate`.
- `chat` is not the preferred interface for DeepHat; use `generate` plus strict prompting and JSON extraction.
- Agent design direction updated: tools should be visible to the model as a broad capability pool; execution is dynamically controlled by policy, scope, mode, human gates, rate/range controls, and audit logging rather than static default-disable flags.
- Agent implementation direction updated again on 2026-06-24: the default run path must be LLM-first. Fixed baseline scans, hardcoded tool order, and heuristic next-step logic are fallback/test mechanisms only; see `docs/LLM-first Agent架构与重构计划.md`.
