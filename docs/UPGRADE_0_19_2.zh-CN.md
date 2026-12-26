# 从 0.19.1 升级到 0.19.2

[English](UPGRADE_0_19_2.md)

[发布附件](https://github.com/GreenLv/codex-context-guard/releases/tag/v0.19.2) · [验收报告](https://github.com/GreenLv/codex-context-guard/releases/download/v0.19.2/context-guard-0.19.2-acceptance.json)

已有会话无需迁移。下面介绍如何在独立终端准备，等工具显示 Ready 后正常退出一次。macOS 可以沿用终端的语言设置。Windows 会在退出前识别当前运行的启动入口。如果需要手动重开，可给下方命令加上 `--no-reopen`。如有写入中断的会话，先用原版本完成恢复。

**希望保持 Desktop 打开？** 请先看[回合间切换条件](https://github.com/GreenLv/codex-context-guard/blob/v0.19.2/tools/validation/DAILY_UPGRADE.md#choose-an-upgrade-route)。只有旧安装与已验证的旧发行包完全一致、新旧运行时通过严格兼容检查，才能另建 v2 计划。等当前回合结束，暂停新操作，直至切换完成。下方的 v1 计划用于正常退出升级。

## 核对当前安装

本指南适用于 macOS 和 Windows 上当前账户默认的 Codex 目录 `~/.codex`。请在准备使用的终端里检查环境变量。macOS 运行 `printenv CODEX_HOME`，Windows PowerShell 运行 `$env:CODEX_HOME`。没有输出是正常情况。若显示其他目录，或客户端实际使用自定义目录，请到此为止。此工具始终使用默认目录。

运行 `codex plugin list --json`。只有列表中恰好有一条已启用、版本为 0.19.1 的 `context-guard@codex-context-guard` 时，才继续执行下文。

- 如果已经装了 0.19.2，只需按[安装说明](../README.zh-CN.md#用-codex-安装)第 3、4 步核对，不要重复安装。安装目录可从原安装响应的 `installedPath` 或相符的升级报告的 `installed_after.cache_path` 获取。两者都没有时，在新 CLI 任务中输入 `/hooks`。确认九项来源一致后，取 `hooks/hooks.json` 上方的目录。若路径或版本不明确，请停止核对，先不要信任这些 Hook。
- 如果入口已禁用或有重复条目，请先查明任务数据属于哪个安装，保留原有禁用状态。
- 如果还在使用更早的版本，请查看 [0.19.1 指南](UPGRADE_0_19_1.zh-CN.md)及其中的旧版链接。第一次安装请看[快速开始](../README.zh-CN.md#用-codex-安装)。

## 准备升级材料

1. 保留核验过的 0.19.1 ZIP 和已登记的市场来源目录。通过 Codex 切换时可能清除旧版安装缓存。下文的升级工具会保存并核验一份私有插件数据备份。备份不要放进 Git，也不要包含 Codex 登录文件。
2. 下载正式发布的 `context-guard-0.19.2.zip`。将命令中的 `FILE` 换成 ZIP 路径，在 macOS 运行 `shasum -a 256 FILE`，在 Windows PowerShell 运行 `Get-FileHash FILE -Algorithm SHA256`。与发布附件的摘要一致后，解压到新目录。把该目录保留为市场来源，不要向里面添加其他文件。
3. 在另外的目录运行 `git clone --branch v0.19.2 --single-branch --depth 1 https://github.com/GreenLv/codex-context-guard.git guard-0192-source`。进入检出的源码目录，运行 `git rev-parse HEAD`。提交号与发布验收报告中的 `source_commit` 一致后，再运行升级工具。
4. 保持 Desktop 打开，在 macOS 的活动监视器或 Windows 的任务管理器找到主进程。把 `ps -ww -p PID -o comm=` 或 `(Get-Process -Id PID).Path` 中的 `PID` 换成该进程编号。确认得到的是 Desktop 主程序的路径。命令行客户端和后台进程的路径均不能用于此处。用 `command -v codex` 或 `Get-Command codex -CommandType Application` 找到 Codex 命令行客户端。Python 需为 3.10 或更新版本。

在检出的源码、解压后的 ZIP 和 Codex 目录之外新建私有计划文件。下面的路径都要换成实际的绝对路径。Windows 路径在 JSON 里也可以使用正斜线。若省略 `cli`，工具会从 PATH 查找命令行客户端。

```json
{
  "schema": "cg-daily-upgrade-plan/v1",
  "entry": "context-guard@codex-context-guard",
  "marketplace": "codex-context-guard",
  "target_version": "0.19.2",
  "artifact_dir": "/absolute/path/to/extracted-release",
  "cwd": "/absolute/path/to/existing-directory",
  "desktop_executable": "/absolute/path/to/Desktop-executable",
  "cli": "/absolute/path/to/codex",
  "sandbox_markers": []
}
```

## 正常退出一次后切换

使用一个退出 Codex Desktop 后仍会保持打开的终端。在检出的源码目录运行对应平台的命令。输出位置选在源码、Codex 和两个市场来源目录之外。这里的 `new-batch` 是已有私有结果目录下尚不存在的子目录。也可以加上 `--open-terminal`，由工具请求打开独立终端，然后在新窗口继续。

```sh
tools/validation/run_daily_upgrade.sh daily --plan "/absolute/path/to/plan.json" --output "/absolute/private/new-batch" --one-exit
```

```powershell
& .\tools\validation\run_daily_upgrade.ps1 -Target daily -Arguments @('--plan', 'C:\Private\plan.json', '--output', 'C:\Private\new-batch', '--one-exit')
```

1. 在独立终端看到 **Ready** 再退出。如果准备阶段报错，保持 Desktop 打开，先处理报错。
2. 完成或交接手头工作，正常退出 Desktop，并结束使用旧版安装的 Codex 命令行会话。保持独立终端打开。工具确认旧客户端和 Hook 都已停止后，会核验插件数据备份，通过 Codex 官方市场命令切换，并核对数据和安装文件，再请求重新打开 Desktop。
3. 报告显示 `hook_trust_pending` 时，打开 Desktop 的 **Settings → Hooks** 或在 CLI 输入 `/hooks`。确认九项 Hook 都来自报告中 `installed_after.cache_path` 下的 `hooks/hooks.json`。来源有出入时先排查。来源相符后通过官方界面审核，等待中的终端会继续核验同一批次。

如果等待超时或终端关闭，先查看同一批次的最新报告。处理报告指出的问题后，在独立终端用同一计划和批次重跑原命令。已切换的批次只做核验。请保留过程中的回执。需要分开执行准备、切换与核验时，可参考[分步操作](https://github.com/GreenLv/codex-context-guard/blob/v0.19.2/tools/validation/DAILY_UPGRADE.md#stopped-host-v1-phases)。

核验通过表示目标入口已启用，所有安装文件一致，新的客户端列出了九项已启用且受信任的 Hook。若要检查日常使用的客户端，请在那里[新开任务试用](../README.zh-CN.md#试用)。仅凭 Hook 列表无法确认某项 Hook 已执行，也无法确认旧任务已成功续接。

## 保留恢复材料

保留旧 ZIP、旧市场来源目录和已核验的插件数据备份。如果切换出错，先看最新回执，再决定是否重开客户端或继续原批次。不要手动修改安装缓存。如需回退，请先停止会写入数据的进程，另存新版数据，再用与旧版本匹配的升级前数据通过官方市场命令恢复。未完成的写入应由原运行时接续。
