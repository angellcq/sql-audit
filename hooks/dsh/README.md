# sql-audit 的 DeepSeek Harness（DSH）钩子

这是一个 DSH 适配层：源码新增在 `hooks/dsh/`，没有修改仓库中已有的技能文件。
它监听 DSH 的 `tools/pre-execute` 异步瀑布，把 `pwsh` / `bash` 工具调用的
`command` 与工作目录交给仓库里现有的 `scripts/sql_guard_hook.py`，
再把 `generic-json` 结果翻译成 DSH 的前置决策。

适配器里没有任何 SQL 审计规则；规则、分级和豁免只在原有技能里维护。

## 安装

在 DSH 的 **Plugins（插件）→ Add plugin（添加插件）** 里选择本地目录：

```text
D:\GitHub.com\sql-audit\hooks\dsh
```

由 DSH 的插件管理器安装本地插件即可（本机是通过它的插件管理工具
`install_bundle` 安装的，缓存目录由 DSH 管理，不需要手工改 profile 文件）。
包名是 `@local/sql-audit-dsh`，bundle patch 是 `cordis.patch.yml`，
只在 Node host 侧运行，没有前端代码。

安装时 DSH 插件管理器会按自己的机制更新 desktop profile 的
`package.json` 和锁文件（本次安装走了这个受管流程）；这不是适配器对
现有技能文件的修改。不想挂载时，可以在 Plugins 里停用或移除插件。

安装后，当前对话就能生效（本机是热加载应用的）；如果插件没有出现在列表，
在 Plugins 里启用它或重启 DSH。

依赖：DSH 宿主进程的 PATH 上有 Python 3（或设置 `SQL_AUDIT_PYTHON`）。
默认使用**已部署的全局技能副本**
`%LOCALAPPDATA%\hermes\skills\sql-audit\scripts\sql_guard_hook.py`，让 DSH 与
Hermes 用同一份规则、同一份脚本；只有该副本不存在时才回退到本仓库的
`scripts/sql_guard_hook.py`，也可用 `SQL_AUDIT_HOOK` 直接指定。

## 可选配置

这些是 **DSH 宿主进程的环境变量**（不是某一轮工具调用的环境变量）。

| 环境变量 | 作用 |
| --- | --- |
| `SQL_AUDIT_PYTHON` | Python 可执行文件，默认 Windows 依次尝试 `python` / `python3` / `py`，其他平台尝试 `python3` / `python`。 |
| `SQL_AUDIT_HOOK` | 覆盖 `sql_guard_hook.py` 路径。 |
| `SQL_AUDIT_DSH_TIMEOUT_MS` | 单次审计超时，默认 `15000` 毫秒；超时按“未完成审计”处理。 |
| `SQL_AUDIT_ALLOW_UNPARSED=1` | 沿用原 SQL 审计技能的开关：静态提取不出 SQL 时允许继续。 |
| `SQL_AUDIT_EXEC_PATTERNS` | 沿用原 SQL 审计技能的执行特征追加规则（`:` 分隔的正则）。 |

`SQL_AUDIT_HOOK` 的查找顺序是：显式设置 →
`%LOCALAPPDATA%\hermes\skills\sql-audit\scripts\sql_guard_hook.py`（全局部署
副本，DSH 与 Hermes 共用）→ 本仓库的 `scripts/sql_guard_hook.py` →
`~/.hermes`、`~/.claude`、`~/.dsh` 下的同名技能位置。<br>
代价：仓库里改 `scripts/*.py` **不会**再自动被 DSH 采用，升级技能时要同步
到全局副本（复制 `scripts/` 下的三个 `.py`）；两处不一致时以先命中的全局
副本为准。插件本身仍是 `link:` 到本目录，改本文件即时生效，改脚本不是。

## 决策语义

| 现有 guard（`--format generic-json`） | DSH `tools/pre-execute` 决策 |
| --- | --- |
| 空输出（PASS / 非 SQL） | 交回 `next()` 的决策；如后面的策略要求 `ask`，保持 `ask` |
| `decision: "ask"`（WARN） | `{ kind: "ask", reason, displayReason }`，由 DSH 的审批服务请人确认 |
| `decision: "deny"`（BLOCKED） | `{ kind: "deny", reason, info }`，命令不会执行 |
| 下游策略已经 `deny` / `cancel` | 原样返回，不被审计放行所覆盖 |
| Python 缺失、钩子丢失、超时、异常退出、非 JSON / 未知决策 | **仍为 `ask`（失败关闭）**，明确提示“本次没有完成 SQL 审计”，不会假装已审计而静默放行 |

DSH 的 `ask` 需要审批服务；没有审批能力时按 DSH 合同会转成拒绝，而不是自动放行。
适配器不修改工具参数（`tools/pre-execute` 本身也不能重写参数）。

## 覆盖范围与边界

- 只处理 DSH 内建 shell 工具的注册名 **`pwsh`** 和 **`bash`**，要求参数里有
  非空字符串 `command`。普通版与 persistent 版同名，因此同样会经过本钩子。
- 工作目录取 DSH `workingDirectory` 服务的当前会话目录；如果调用带
  `workdir`，则相对会话目录解析为实际审计 cwd。这样 `psql -f a.sql`、
  `sqlcmd -i a.sql` 等相对路径能按真实工作目录读取。<br>
  注意：persistent shell 的进程 cwd 可能在 shell 内 `cd` 后漂移，而调用
  本身没有 `workdir` 字段；适配器传的是 DSH 会话工作目录，未必等于该常驻
  shell 的实时 cwd。文件级审计请用标准 shell 工具、显式 `workdir` 或绝对路径。
- **不覆盖**其他工具，例如终端 `terminal_*` 工具、直接调数据库的 MCP 工具、
  桌面 SQL 客户端、未经过 DSH `tools/pre-execute` 的脚本/HTTP 请求等。
  `run_code` 的代码正文本身不是 shell `command`；只有它通过 DSH 工具管道实际
  调用注册名为 `pwsh` / `bash` 的工具时，才会经过这个前置审计。
- 非本地的 execution host：适配器会优先用它报告的 `cwd`，但现有 guard 在
  **本机**读文件、执行审计；远程主机上的路径/文件无法保证被这样验证。本适配
  不应当被当作远程主机文件级 SQL 审计的保证。
- 这是 DSH 工具调用前的策略闸门，**不是数据库权限或网络隔离**。L0 只读账号、
  L1 安全执行器等纵深防线仍应保留。

## 测试

测试用真实 Python 进程调用仓库现有 guard，不模拟审计规则：

```powershell
cd hooks\dsh
node --test test\dsh-hook.test.mjs
```

覆盖：事件注册、非 shell 透传、普通命令放行、`SELECT *` 和无 WHERE DELETE
阻断、WARN→ask、上游/下游决策组合、相对 `workdir`、Python 缺失时失败关闭、
取消信号。需要 Node.js 18+ 和 Python 3。

本机在 2026-12-24 还做了真实 DSH `pwsh` 工具调用验证（desktop profile，
`@local/sql-audit-dsh@0.1.0` 已由 DSH 插件管理器应用）：

- `psql -c "SELECT * FROM users"`：工具结果直接是 `Error: sql-audit 审计结论：
  BLOCKED…[BLOCKED] SELECT-STAR…已拦截执行…`。
- `psql -c "DELETE FROM t"`：工具结果直接是 `Error: sql-audit 审计结论：
  BLOCKED…[BLOCKED] EXEC-UNBOUNDED-WRITE…已拦截执行…`。
- `Write-Output 'sql-audit-dsh-pass-check'`：正常返回了输出，未误伤普通
  shell 命令。

`WARN → ask` 的映射由上面的适配器集成测试（真实 guard 进程）验证；真实 DSH
中未代替使用者去点击审批。
