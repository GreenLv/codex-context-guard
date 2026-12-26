# Context Guard

[![CI](https://github.com/GreenLv/codex-context-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/GreenLv/codex-context-guard/actions/workflows/ci.yml)
[![HOL Plugin Scanner](https://github.com/GreenLv/codex-context-guard/actions/workflows/hol-plugin-scanner.yml/badge.svg)](https://github.com/GreenLv/codex-context-guard/actions/workflows/hol-plugin-scanner.yml)
[![HOL Guard](https://img.shields.io/endpoint?url=https%3A%2F%2Fhol.org%2Fapi%2Fregistry%2Fbadges%2Fplugin%3Fslug%3Dgerui-lv%252Fcontext-guard%26metric%3Dtrust&label=HOL%20trust)](https://hol.org/registry/plugins/gerui-lv%2Fcontext-guard)
[![Release](https://img.shields.io/badge/release-latest-blue)](https://github.com/GreenLv/codex-context-guard/releases/latest)
[![License](https://img.shields.io/github/license/GreenLv/codex-context-guard)](LICENSE)

[English](README.md) | [介绍文章](https://blog.csdn.net/LvGreat/article/details/163534498) | [更新日志](CHANGELOG.zh-CN.md)

Context Guard 是一个本地 Codex 插件，能在对话压缩或任务恢复后找回未完成的要求。Codex 准备报告整个任务完成时，它会逐项核对证据。

![长对话压缩后，两项要求都保留在清单上。代码改动已核验，测试仍待运行。](https://raw.githubusercontent.com/GreenLv/codex-context-guard/251b61bb8eb5fe04485cdda7c634ccaf28462011/docs/images/task-continuity.svg)

例如，你让 Codex 修改 `checkout.py`，再运行 `test_checkout.py`。如果刚核对完代码改动就压缩了对话，恢复后**还要运行测试**。文件修改成功，只能证明第一项已经完成。

**[安装](#用-codex-安装)** · **[试用](#试用)** · [升级](docs/UPGRADE_0_19_1.zh-CN.md) · 0.19.1 [发布说明](docs/releases/v0.19.1.md)

## 用 Codex 安装

**从 0.19.0 升级？** 请先在独立终端按[升级指南](docs/UPGRADE_0_19_1.zh-CN.md)准备。显示 Ready 后，完成或交接手头的任务，再正常退出 Codex Desktop。

需要 Python 3.10 或更新版本，以及能加载插件和自动脚本（Hook）的 Codex 客户端。先运行 `codex plugin list --json`。如果列表里已有 Context Guard 入口，请按[升级指南](docs/UPGRADE_0_19_1.zh-CN.md)核对版本和启用状态。下面是首次安装的步骤。

1. 从[发布附件](https://github.com/GreenLv/codex-context-guard/releases/tag/v0.19.1)下载 `context-guard-0.19.1.zip`。将 `FILE` 换成 ZIP 路径，在 macOS 用 `shasum -a 256 FILE`、Linux 用 `sha256sum FILE`、PowerShell 用 `Get-FileHash FILE -Algorithm SHA256` 核对 SHA-256。与发布附件摘要一致后，解压到自己管理的目录，并保留该目录作为市场来源。发行 ZIP 带有核验用的文件清单。
2. 在解压目录逐条运行以下命令。每条成功后再运行下一条。

   ```shell
   codex plugin marketplace add .
   codex plugin add context-guard@codex-context-guard --json
   codex plugin list --json
   ```

3. 核对列表里只有一条 `context-guard@codex-context-guard` 记录，版本是 `0.19.1`，已安装且已启用，市场来源指向刚才的解压目录。保存安装命令返回的 `installedPath`。核对已安装文件时，将下例双引号里的路径替换成该值。Windows 上用 `py -3` 代替 `python3`。

   ```shell
   python3 scripts/artifact_identity.py --compare-to "/path/from/installedPath"
   ```

4. 用同一份 Codex 配置新开一个 CLI 任务，输入 `/hooks`。确认九项 Context Guard Hook 都来自 `<installedPath>/hooks/hooks.json`，再信任它们。条目缺失或来源不符时先检查安装。然后回到自己日常使用的客户端试用，Desktop 可能需要重启后才加载新入口。

如果新任务找不到 Python，或仍加载旧版，请查[兼容性](docs/COMPATIBILITY.md)和[升级指南](docs/UPGRADE_0_19_1.zh-CN.md)。复查安装时，重新看列表和比较文件即可。重复运行 `plugin add` 可能重建缓存。

## 试用

在全新 Codex 任务的输入框发送 `$context-guard`，启用 Context Guard。

要查看受保护状态，请在同一对话中逐条发送以下请求，无需打开终端。

```text
context-guard status
context-guard diagnose
```

想看看压缩后还能找回哪些要求，可以在已启用 Context Guard 的新任务里试试这句话，整个过程无需修改文件。

> 读一下 README，列出安装前需要准备的东西。等我确认后，再写一份安装清单。

等 Codex 列出准备事项，执行 `/compact`，然后问“还有什么事需要我确认？”这时安装清单应该仍是待办，Codex 应等你确认后再写。

更完整的示例见 [HOL 上的 Context Guard 实践教程（英文）](https://hol.org/blog/context-guard-codex-compaction-evidence-workflow)。

## 它保护什么

| 你的要求 | Context Guard 如何核对 |
| --- | --- |
| 保留已确认的决策，遵守限制 | 需求、验收条件、禁止项和后续修正都有任务内编号。压缩对话或恢复任务后，未完成的事项仍在清单上。 |
| 修改文件、编辑图片或检查网页 | 证据要对应指定的结果。例如，修改图片后，可以通过重新查看修改后的图片来核验。 |
| 回答一个问题 | 纯问答在答复确实送达后标为 `answered`。送达情况不明时继续保留。如果你还要求执行操作，那部分仍需单独核验。 |
| 等待下载或确认 | 0.19.1 修复了中文等待条件引起的误报。比如“下载完成后我会复测”允许本轮结束，复测仍是待办。 |

结果含糊时，状态保留为 `unknown`（未知）。如果一项请求没有专门的自动核验方法，Context Guard 会标明 `legacy_fallback`，改用通用的完成检查。私有记录损坏或无法核实时，完成核验不会通过。

对于图片等附件，私有清单只保存哈希和必要的元数据。图片原始内容、凭据和会话正文不会写入清单。只有你明确要求时才会导出，导出内容会经过脱敏。

<details>
<summary>展开查看开头示例的核验状态</summary>

```mermaid
flowchart TB
    accTitle: 压缩后仍保留未完成的测试
    accDescr: 已核对 checkout.py 的改动。结账测试还没运行，恢复任务后仍需运行。
    resume(["/compact 后 · 还剩一项"])
    edit("<b>✓　文件改动已核验</b><br/>checkout.py")
    test("<b>○　测试仍待运行</b><br/>test_checkout.py")
    resume --> edit
    resume -.-> test

    classDef summary fill:#18355B,stroke:#3F6DA8,stroke-width:1.5px,color:#FFFFFF,font-weight:600
    classDef complete fill:#E3F6EF,stroke:#43967F,stroke-width:1.5px,color:#105647
    classDef pending fill:#FFF3D9,stroke:#CB8A2B,stroke-width:1.5px,color:#7B470B
    class resume summary
    class edit complete
    class test pending
    linkStyle 0 stroke:#43967F,stroke-width:2px
    linkStyle 1 stroke:#CB8A2B,stroke-width:2px
```

</details>

## 谁决定什么

- **你**决定目标和允许的变更。Codex 根据对话、仓库规则和宿主权限判断能执行哪些操作。仓库说明和已选择的 Skill 可以约定流程，不能增加权限。
- **Codex** 管理执行过程和 Codex Plan。你明确采用项目流程后，Context Guard 可以恢复尚未完成的阶段和计划的只读引用。
- **Context Guard** 核对完成情况。工具结果、文件和图片检查、界面观察以及公开页面的实际内容都能提供证据，但不能授予权限。没有接入 Hook 的工具不在它的检查范围内。

## 保护级别

只有你能选择更严格的检查。Skill、仓库说明或插件可以建议使用哪一级。

| 级别 | 适合什么时候用 | 具体作用 |
| --- | --- | --- |
| **standard**（默认） | 日常任务 | 恢复待办、核对证据、跟踪答复是否送达。编辑、提交、推送和查询状态无需经过 Context Guard 额外审批。 |
| **strict** | 希望逐项核验当前交付物，例如一组图片 | 对当前工作强制要求提供证据。Git 和发布权限保持不变。 |
| **release** | 你明确采用发布合同，或声明 `context-guard release` | 合同覆盖的打标签、发布或撤回软件包、创建 GitHub Release 等操作，需要核验候选版本、确认发布准备就绪，并提供对应操作的一次性票据。发布仍需你单独授权。 |
| **observe** | 评估检查效果 | 记录哪些操作本会被拦下，实际执行不受影响。 |

`context-guard off` 会停用拦截，但继续记录提示变更。完整性检查或发布票据未通过时，Codex 会收到简短的原因说明。

## 日常示例：撰写技术方案，但不能漏掉已确认决策

假设任务是：

```text
编写 docs/design/checkout-v2.md。

- 保持已确认的 API 和数据流决策不变。
- 不修改上线日期，不新增基础设施承诺。
- 使用 RFC 模板。
- 每条建议都提供来源链接，或标注“待确认”。
```

执行 `/compact` 后，Codex 能同时找回文件名和这些要求。Markdown 检查通过只能说明格式符合要求。核对上线日期，要跟已确认的日期比对。核对建议，要逐条查看有没有来源链接或“待确认”标记。

Context Guard 可以保留这些待办。技术方案本身是否合理，仍需要你判断。

## 在受保护任务中可能看到什么

| ID | 含义 |
| --- | --- |
| `R001` | 当前任务捕获的一条需求。 |
| `A003` | 需要独立检查的一条验收项。 |
| `E####` | 可以关闭兼容条目的成功证据记录。 |

这些都是任务内 ID，不是 GitHub issue 或全局任务编号。它们可能出现在进度说明中，但私有记录不会原样打印在最终回复里。

## 看到“任务尚未安全完成”时

当仍有要求缺少匹配证据、而回复声称整个任务已完成时，Context Guard 可能用下面这条标准脱敏提示要求 Codex 继续：

```text
[Context Guard continuation] The task is not yet safely complete.
```

确实还有工作未完成时，这条提示是正常的。如果你觉得意外，先问 Codex 还有什么没做完。发送 `context-guard status` 查看数量，或发送 `context-guard diagnose` 排查原因。

默认提示只列出当前工作还有几项待核验、一个原因和下一步。每轮最多提醒纠正一次，未解决的事项会保留。等待用户、外部结果或明确延期时，本轮可以静默结束，待办不会消失。找到唯一匹配的成功记录时，Context Guard 会自动关联，无需额外操作。

原地升级后，旧任务不保证继续使用原 Hook。切换版本前请遵循[会话存储与升级](docs/SESSION_STORAGE.md)；如果旧 Hook 路径缺失，请按[版本策略](docs/VERSIONING.md)中的说明恢复。

## 用户控制

| 命令 | 用途 |
| --- | --- |
| `$context-guard` 或 `context-guard on` | 启用恢复和完成门禁。 |
| `context-guard off` | 关闭门禁，但继续记录提示变更。 |
| `context-guard standard\|strict\|release\|observe` | 显式选择保护级别；`release` 不会授权任何发布操作。 |
| `context-guard adopt <project-relative-json>` | 显式采用一份已经验证的项目执行合同。 |
| `context-guard status` | 查看保护状态计数，不暴露原始提示。 |
| `context-guard diagnose` | 查看有界诊断，不暴露原始提示或回复。 |
| `context-guard export <path>` | 在当前项目中显式写出脱敏交接文件。 |
| `context-guard rollover <directory>` | 验证准备好的后续任务输入，写出不可覆盖的交接文件与哈希清单。 |

使用 `rollover` 前请阅读[后续任务输入说明](skills/context-guard/references/successor-pack.md)。它不会创建或授权另一个任务。

## 私有数据与保留期

Context Guard 把任务记录保存在本机的插件数据目录。只有你要求导出时，它才生成脱敏交接文件，并保留目标位置已有的文件。具体遮盖哪些信息见[隐私说明](docs/PRIVACY.md)。命令行未指定插件数据目录时，使用当前 `CODEX_HOME` 下的数据。

从 0.17.2 起，结束会话时可自动清理 Context Guard 自己保存的会话记录，不会清理 Codex 自身的聊天或会话历史。结束超过 30 天且符合条件的会话可以进入可恢复的隔离区，隔离至少 7 天后，后续维护可以永久删除。已禁用的策略、自定义保留期、仅隔离模式和持久关闭记录仍然优先。损坏的策略不会授权删除。在发行包解压目录运行 `python3 scripts/context_guard.py cleanup --data-dir "/path/to/plugin-data"` 可以预览维护内容。加上 `--policy show` 可以查看生效策略与最近一次自动维护记录。定时维护仍可另行开启。

还在使用、尚未完成、可以续接或采用旧格式的会话会保留。清理工具也会保留无法确认身份的目录。[会话存储与清理](docs/SESSION_STORAGE.md)说明如何操作、怎么恢复，以及哪些情况下扫描会报告尚未完成。

## 更新与卸载

请保留旧版解压目录，不要在里面运行 `git pull`，也不要覆盖或修补已使用的缓存。将新版发行包解压到独立目录，按升级指南核对兼容性并暂停相关操作，再通过官方市场命令切换到新目录。

移除插件会删除所选插件的缓存。先结束依赖它的任务，再用下面的命令移除稳定入口：

```shell
codex plugin remove context-guard@codex-context-guard
codex plugin marketplace remove codex-context-guard
```

0.16.x 留下的实验性 `codex-context-guard-v016` 条目有自己的缓存和卸载命令。只要还有任务依赖该入口或缓存，就请保留它。

私有运行数据单独保存，卸载后，任务记录仍在原目录。

## 文档

- [升级到 0.19.1](docs/UPGRADE_0_19_1.zh-CN.md)
- [会话存储与清理](docs/SESSION_STORAGE.md)
- [文档索引](docs/README.md)
- [更新日志](CHANGELOG.zh-CN.md)

## 验证

开发检查命令见[贡献指南](CONTRIBUTING.md)，实际测过的平台和版本见[本地验收](docs/LOCAL_ACCEPTANCE.md)。CI 覆盖 Ubuntu、macOS、Windows 及 Python 3.10–3.14。安装后 Hook 的实际表现另有验收记录。

## 明确不做

- Context Guard 只核对能够确定性验证的结果，不能证明任意文字或图片的内容正确，也不能替代测试和人工审查。
- 它不提供安全沙箱、会话备份、云同步或 Agent 调度。Plan、Goal 和执行仍由 Codex 管理。
- 它不授予权限。发布仍需就绪检查、用户与宿主授权，以及公开读回。

恢复和完成契约不依赖模型或 Agent 宿主自带上下文保护能力。协议与 Codex 适配层的说明见[架构文档](docs/ARCHITECTURE.md)。

只有发起根任务的用户才能通过 `context-guard adopt <project-relative-json>` 采用项目流程和计划引用。采用不会修改 Codex Plan，也不会增加权限。安装 Skill 或在文字中提到计划不构成采用；发布控制仍需按上文显式选择。

## 贡献与安全

开发说明见 [CONTRIBUTING.md](CONTRIBUTING.md)。敏感问题请按 [SECURITY.md](SECURITY.md)通过 GitHub Private Vulnerability Reporting 报告。

项目采用 [Apache License 2.0](LICENSE)。
