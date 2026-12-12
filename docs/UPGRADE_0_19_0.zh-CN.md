# 从 0.18.0 升级到 0.19.0

[English](UPGRADE_0_19_0.md) · [发布附件](https://github.com/GreenLv/codex-context-guard/releases/tag/v0.19.0)

先确认 Codex 使用当前系统账户的默认目录 `~/.codex`。在准备升级的终端里，macOS 运行 `printf '%s\n' "${CODEX_HOME-}"`，PowerShell 输入 `$env:CODEX_HOME`。没有设置该变量是正常情况。如果它指向其他目录，或客户端使用自定义目录，请停在这里。升级工具会忽略该变量，始终操作默认目录。

在同一终端运行 `codex plugin list --json`，核对已安装的版本、入口数量和启用状态。

- **只有一个已启用的 0.18.0 入口。** 如果入口为 `context-guard@codex-context-guard`，且能确认 Desktop 的实际可执行文件，可按本文升级。即使日常只用 CLI，升级工具也需要该文件。
- **已安装 0.19.0。** 按[安装说明](../README.zh-CN.md#用-codex-安装)核对入口和安装文件，跳过 `plugin add`。若没有保留 `installedPath`，可查看同一安装的验证报告中的 `installed_after.cache_path`，也可以在全新 CLI 任务中用 `/hooks` 查看来源。九项来源一致时，去掉路径末尾的 `hooks/hooks.json` 即为安装目录。来源或版本不明确时请先停止。
- **入口被禁用或重复。** 保持已禁用的入口原状。存在多个入口时，请先解决重复安装问题。
- **更早版本或首次安装。** 旧版请查阅 [0.18.0 指南](UPGRADE_0_18_0.zh-CN.md)中的升级路线。首次安装请看[快速入门](../README.zh-CN.md#用-codex-安装)。

下文介绍 macOS 和 Windows 上的 Desktop 升级。本次更新修改了运行时代码，不能在回合之间切换。准备时可以保持 Desktop 打开。切换前须完成或交接依赖旧版 Hook 的任务，退出 Desktop，并结束使用旧安装的 CLI 操作。

## 准备

1. 保留核验过的旧版 ZIP 和原市场目录。插件数据通常在 `~/.codex/plugins/data/context-guard-codex-context-guard`。确认没有程序写入后，把该目录单独备份到源码和安装目录之外、仅本人可访问的位置。只备份插件数据，不要包含 Codex 登录文件。若目录不存在或无法确定来源，请先按[会话存储说明](SESSION_STORAGE.md)核对。官方安装可能移除旧缓存。
2. 从发布附件下载 `context-guard-0.19.0.zip`，计算 SHA-256 并与发布附件的摘要比较。将 `FILE` 换成 ZIP 路径，在 macOS 运行 `shasum -a 256 FILE`，Linux 运行 `sha256sum FILE`，PowerShell 运行 `Get-FileHash FILE -Algorithm SHA256`。一致后解压到新的长期保留目录，作为市场来源。
3. 从发布标签对应的源码获取[升级工具](https://github.com/GreenLv/codex-context-guard/blob/v0.19.0/tools/validation/DAILY_UPGRADE.md)。请另选目录逐条执行以下命令，任一步出错就停止。最后输出的提交编号须与[发布验收附件](https://github.com/GreenLv/codex-context-guard/releases/download/v0.19.0/context-guard-0.19.0-acceptance.json)中的 `source_commit` 一致。不要在 ZIP 解压目录内添加文件。

```shell
git clone --branch v0.19.0 --single-branch --depth 1 https://github.com/GreenLv/codex-context-guard.git guard-019-source
cd guard-019-source
git rev-parse HEAD
```

### 确认程序路径并填写计划

保持 Desktop 打开。在 macOS 活动监视器或 Windows 任务管理器里找到 Desktop 主进程，把下列命令中的 `PID` 换成它的数字进程号。macOS 运行 `ps -ww -p PID -o comm=`，PowerShell 运行 `(Get-Process -Id PID).Path`。请确认输出是 Desktop 主程序的绝对路径。不要填辅助进程、CLI 或应用目录。如果无法确认，请先停止。

工具默认从 PATH 查找 `codex`。可用 `command -v codex` 或 `Get-Command codex -CommandType Application` 核对。若需指定 CLI，可在计划中增加 `cli` 字段，填入已核实的 CLI 绝对路径。在源码目录、Codex 目录和解压目录之外创建仅本人能访问的 JSON 计划。将示例替换成本机绝对路径，Windows 可用正斜杠。没有确认辅助程序时，`sandbox_markers` 保持空列表。

```json
{
  "schema": "cg-daily-upgrade-plan/v1",
  "entry": "context-guard@codex-context-guard",
  "marketplace": "codex-context-guard",
  "target_version": "0.19.0",
  "artifact_dir": "/absolute/path/to/extracted-release",
  "cwd": "/absolute/path/to/existing-directory",
  "desktop_executable": "/absolute/path/to/actual/Desktop-binary",
  "sandbox_markers": []
}
```

在源码目录、Codex 目录和解压目录之外，选一个已存在且仅本人可访问的结果目录。下例批次路径是其中尚不存在的子目录，由工具创建。在源码目录运行启动脚本，首次预检会另建一个名称以 `-preflight` 结尾的目录。后续步骤使用同一份计划和批次。前一步成功后再继续。

macOS 或 POSIX shell 请替换示例路径后运行以下命令。

```sh
plan="/absolute/path/to/private-plan.json"
batch="/absolute/path/to/private-results/batch-0190"
tools/validation/run_daily_upgrade.sh daily --plan "$plan" --output "$batch-preflight" --preflight &&
tools/validation/run_daily_upgrade.sh daily --plan "$plan" --output "$batch" --preflight-commands &&
tools/validation/run_daily_upgrade.sh daily --plan "$plan" --output "$batch" --prepare
```

Windows PowerShell 请替换示例路径后运行以下命令。

```powershell
$plan = 'C:\Path\To\PrivatePlan.json'
$batch = 'C:\Path\To\PrivateResults\batch-0190'
$entry = '.\tools\validation\run_daily_upgrade.ps1'
& $entry -Target daily -Arguments @('--plan', $plan, '--output', ($batch + '-preflight'), '--preflight')
if ($LASTEXITCODE -ne 0) { throw 'Readiness check did not succeed' }
& $entry -Target daily -Arguments @('--plan', $plan, '--output', $batch, '--preflight-commands')
if ($LASTEXITCODE -ne 0) { throw 'Command preflight did not succeed' }
& $entry -Target daily -Arguments @('--plan', $plan, '--output', $batch, '--prepare')
if ($LASTEXITCODE -ne 0) { throw 'Preparation did not succeed' }
```

若准备结果为 `already_current`，跳过切换，直接验证同一批次。若无法确认入口、文件或客户端状态，请先解决报告中的问题。

## 切换并验证

退出 Desktop，结束使用旧安装的 CLI 操作。在独立终端执行已准备的批次。若打开了新终端，请回到同一份源码目录，只重新设置上文的路径变量。

```sh
tools/validation/run_daily_upgrade.sh daily --plan "$plan" --output "$batch" --apply
```

```powershell
& $entry -Target daily -Arguments @('--plan', $plan, '--output', $batch, '--apply')
```

若中途中断，先核对已记录的阶段，再按工具提示使用同一批次的 `--resume` 继续。不要重复安装，也不要手工修改已使用的缓存。非零退出码不能证明所有安装阶段均未发生。

验证同一批次。按输出中 `receipt` 指明的路径，在本机打开验证报告。

```sh
tools/validation/run_daily_upgrade.sh daily --plan "$plan" --output "$batch" --verify
```

```powershell
& $entry -Target daily -Arguments @('--plan', $plan, '--output', $batch, '--verify')
```

结果为 `passed` 表示目标入口已启用、安装文件一致，且新客户端列出了九项已信任并启用的 Hook。如果状态为 `hook_trust_pending`，在报告里找到 `installed_after.cache_path`。打开 CLI 的 `/hooks` 或 Desktop 的 **Review hooks**，核对九项 Hook 都来自该目录下的 `hooks/hooks.json`。来源不符请先停止。完成审核后用同一批次再次运行 `--verify`。退出码 1 表示待处理，2 表示拒绝或错误。继续前请查看原因。

该验证不运行模型回合，只检查 Hook 清单，不能证明某个任务实际执行了 Hook、Desktop 已加载插件或旧任务可以续接。你可以在日常客户端尝试[恢复示例](../README.zh-CN.md#试用)，但这个现象本身不能确定执行的是哪个 Hook。需要绑定来源的实际执行证据时，须另外观察与任务和安装来源对应的 Hook 启动及完成事件。发行版的证据及其边界见[本地验收记录](LOCAL_ACCEPTANCE.md)。

## 出现问题时如何恢复

如果 0.19.0 在保存请求时中断，请保留会话和对应运行时，先让该版本完成恢复。0.18.0 无法完成这次写入，也可能拒绝新版记录。请勿让旧版直接接管正在使用的 0.19.0 数据。确需回退时，先停止写入，另存新版数据，再通过官方安装路径恢复核验过的旧版及与之匹配的升级前数据。
