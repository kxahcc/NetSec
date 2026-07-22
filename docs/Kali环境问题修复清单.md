# Kali 环境问题修复清单

## 2026-07-21：Windows 主机无法本地执行 `bash -n`

影响：

- 在 Windows 主机上执行 `bash -n deploy/scripts/kali/bootstrap-v2-control-plane.sh` 时，当前 WSL/Unix shell 不可用，报错 `execvpe(/bin/bash) failed: No such file or directory`。
- 这不影响 Kali VM 中运行该脚本；但 Windows 本机无法作为 Kali shell 脚本语法验证环境。

修复：

- 在 Kali VM 上执行脚本验证：

```bash
bash -n deploy/scripts/kali/bootstrap-v2-control-plane.sh
bash deploy/scripts/kali/bootstrap-v2-control-plane.sh
```

- 若需要在 Windows 主机提前验证 bash 脚本，可安装/修复 WSL、Git Bash 或 MSYS2，并确保 `bash` 在 PATH 中。

验证命令：

```powershell
where.exe bash
```

## 2026-07-21：Windows 默认 pytest 临时目录权限异常

影响：

- 在 Windows 主机运行新增 V2 聚焦测试时，pytest 默认使用 `C:\Users\kxahc\AppData\Local\Temp\pytest-of-kxahc`。
- 当前该目录出现 `PermissionError: [WinError 5] 拒绝访问`，导致依赖 `tmp_path` 的测试在 setup 阶段失败。
- 该问题不是业务逻辑失败；使用仓库内 ignored 临时目录后测试通过。

修复：

- 在 Windows 主机运行 V2 聚焦测试时显式指定 basetemp：

```powershell
python -m pytest --basetemp artifacts\pytest-tmp <test files>
```

- 新增 V2 model/scheduler 测试已尽量使用 `artifacts/test-temp/` 下的临时目录，避免依赖系统 Temp。

验证命令：

```powershell
python -m pytest --basetemp artifacts\pytest-tmp tests\unit\test_model_config.py tests\unit\test_host_run_scheduler.py
```
