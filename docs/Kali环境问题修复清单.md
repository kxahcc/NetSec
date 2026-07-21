# Kali 环境问题修复清单

## 2026-07-21：Windows 主机无法本地执行 `bash -n`

影响：

- 在 Windows 主机上执行 `bash -n scripts/kali/bootstrap-v2-control-plane.sh` 时，当前 WSL/Unix shell 不可用，报错 `execvpe(/bin/bash) failed: No such file or directory`。
- 这不影响 Kali VM 中运行该脚本；但 Windows 本机无法作为 Kali shell 脚本语法验证环境。

修复：

- 在 Kali VM 上执行脚本验证：

```bash
bash -n scripts/kali/bootstrap-v2-control-plane.sh
bash scripts/kali/bootstrap-v2-control-plane.sh
```

- 若需要在 Windows 主机提前验证 bash 脚本，可安装/修复 WSL、Git Bash 或 MSYS2，并确保 `bash` 在 PATH 中。

验证命令：

```powershell
where.exe bash
```

