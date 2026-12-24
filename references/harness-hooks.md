# 各家 Agent harness 的「执行前拦截」能力对照

用途：把 `scripts/sql_guard_hook.py` 挂到某个 harness 之前，先查这张表确认能不能挂、用哪个方言、哪一处会静默失效；挂不上就按末尾的降级阶梯交付，不要声称已拦截。

## 能力表

| harness | 载体与位置 | 事件 / 匹配 | 阻塞语义 | 静默失效点 |
|---|---|---|---|---|
| Claude Code | `.claude/settings.json` 的 `hooks` | `PreToolUse`，`matcher:"Bash"` | `hookSpecificOutput.permissionDecision: deny/ask/allow`，或 exit 2 | matcher 只写 `Bash` 时覆盖不到 `mcp__*` 工具；MCP 数据库工具要另加 matcher，钩子还得读懂它的参数形状 |
| Codex CLI | `$CODEX_HOME/hooks.json`、`<项目>/.codex/hooks.json`、`config.toml [hooks]`、插件自带 `hooks/hooks.json` | `PreToolUse`，覆盖 `Bash`/`exec_command`/`apply_patch`/`mcp__server__tool`/其他本地函数工具 | `permissionDecision:"deny"`+`permissionDecisionReason`，或旧式 `decision:"block"`，或 exit 2 + stderr；`allow`+`updatedInput` 可改写 | ①非 managed 钩子必须先 `/hooks` 审阅+信任（按命令哈希记账），未信任直接跳过；自动化用 `--dangerously-bypass-hook-trust`。②官方自述部分专用工具路径可退出默认钩子路径，hosted 工具与 MCP Apps 直连不触发 → 钩子是护栏，不是完整执行边界 |
| OpenCode | **没有 hooks.json**，只有插件：`~/.config/opencode/plugins/*.ts`（全局）、项目 `.opencode/plugins/`，或在 `opencode.json(c)` 里显式配目录 | 插件钩子 `tool.execute.before`（1.x 对象形式）/ `ctx.tool.hook("execute.before")`（2.x） | **只能抛 `Error` 阻塞**，没有 deny/ask 返回值概念；人工确认另用其 `permission` 配置 | 插件里的「改写」若改变原 permission 判定，等于悄悄解除 deny/静默 ask；只做阻断、不做改写最稳 |
| Hermes Agent | `config.yaml` 的 `hooks:`（shell 钩子，首次运行需过一次 allowlist 授权）或插件 `pre_tool_call` | `pre_tool_call`，matcher 是**正则 fullmatch** 打 `tool_name`（如 `"terminal|execute_code"`） | `{"action":"block"}` / `"approve"`（转人工）/ `"modify"`（改写）；exit 2 = block；`pre_tool_call` 超时 **fail-closed** | exit 1 只是「warn 后继续」→ WARN 绝不能靠退出码；只覆盖模型调到的工具，子代理是否触发未实测 |

已验证的先例：`~/.config/opencode/plugins/rtk.ts` 是 OpenCode 插件的薄壳写法（`execFile` 调外部命令，逻辑全在外面）——`hooks/opencode/sql-audit.ts` 照这个形状实现，本机实测：BLOCKED/WARN 抛错、PASS 放行、非 SQL 命令被廉价前置过滤跳过。四家的方言都已落进 `sql_guard_hook.py --format`（`claude-code` / `codex` / `hermes` / `generic-json` / `exit-code`），适配层只需选对名字。

## 方言映射：WARN 不能统一按 ask 处理

| harness | BLOCKED | WARN | PASS |
|---|---|---|---|
| Claude Code | `deny` | `ask`（真的会弹确认） | 空输出 exit 0 |
| Hermes | `action:"block"` | `action:"approve"` | 空输出 exit 0 |
| Codex | `deny` | **也只能 `deny`**，理由里写「WARN，需人工走 execute 审计」 | 空输出 exit 0 |
| OpenCode | 抛 `Error` | 同样抛 `Error`（无 ask） | 正常返回 |

Codex 的关键坑：`permissionDecision:"ask"`、`continue:false`、`stopReason`、`suppressOutput` 这些字段是「解析但不支持 → 标记该次钩子运行失败 → 报错 → **继续执行工具调用**」。在 Codex 上把 WARN 映射成 ask，等于净放行。

## 部署顺序

1. 先本机自检，确认审计逻辑本身正常：`python scripts/sql_guard_hook.py --command "psql -c 'DELETE FROM t'"` → 期望 `2`。
2. 按上表写配置；`--format` 选与 harness 匹配的方言（见 SKILL.md「自动识别是否为执行 SQL 的操作」）。
3. 装完立刻做一次**真拦截验证**：造一条无 WHERE 的 `DELETE`，走 harness 自己的执行路径，确认被挡（Codex 还要确认 `/hooks` 里已信任）。没验证过不得声称已拦截——「配置文件写了」不等于「拦得住」。
4. 把覆盖范围和逃逸路径一起写进交付说明。

## 部署与验收：可复现步骤

### Hermes Agent（shell hook，本机实测）

1. 解释器用**稳定路径**：`<HERMES_HOME>/tools/python-*/python.exe` 或系统 python；**不要用 `installs/<hash>/.../venv/Scripts/python.exe`** —— hash 随 `hermes update` 变，配置会静默失效。
2. 写 `config.yaml` 的 `hooks:` 段：改前备份，改后用 `yaml.safe_load` 对比顶层键，确认只新增 `hooks`。`matcher` 是**整串正则**，`"terminal|execute_code"` 才能同时覆盖两条工具；只写 `terminal` 会漏掉 `execute_code`。
3. 授权：未授权时 `hermes hooks doctor` 报 `not allowlisted — hook will NOT fire at runtime`。免 TTY 授权直接调它的 API（写出的条目与 TTY 授权同形，含 `script_mtime_at_approval`）：

   ```python
   import sys; sys.path.insert(0, "<HERMES_HOME>/hermes-agent")
   from agent.shell_hooks.consent import record_approval
   record_approval("pre_tool_call", cfg["hooks"]["pre_tool_call"][0]["command"])  # 字符串必须与 config 完全一致
   ```

   `hermes hooks` 子命令没有 `--accept-hooks`；那个 flag 属于 agent 运行/会话解析器（等价 `HERMES_ACCEPT_HOOKS=1` 或 `hooks_auto_accept: true`）。
4. **授权后不用重启**：网关约每 30 秒同步一次 allowlist，日志出现 `agent.shell_hooks.registry: shell hook registered` 即生效；`hermes hooks revoke` 同样约 30 秒内失效。
5. 验收必须走真命令（`doctor` 的空 stdin 快速验证只报 `observer-only`，证明不了拦截）：
   - `psql -c "SELECT * FROM t"` → 工具调用被拦，工具结果就是审计结论；
   - `psql -c "SELECT id FROM t"`（WARN）→ 走 `approval.gate`，日志 `Approval prompt handed to gateway notifier`，桌面弹审批；
   - `ls` / `git log` → 正常放行。
6. 成本与语义：整次钩子约 0.3–0.4 s。`action:"approve"` 在**无人值守上下文（cron 等）失败关闭**——返回 `BLOCKED: … no interactive user or gateway is present to approve it`，既不静默放行也不干等；`rule_key` 为空时按「工具名 + 审计结论 sha256[:12]」记账，用户点「always」只覆盖那条结论文本（含行号，基本等效一次），不会把 `terminal` 全部免审。

### OpenCode（插件，本机实测）

1. 拷 `hooks/opencode/sql-audit.ts` 到 `~/.config/opencode/plugins/`。
2. **别用 `opencode plugin list` 验收**：它只列 `opencode.json(c)` 里的包插件；目录里的 `.ts` 插件照样加载，但该命令显示 `No plugins found`。
3. 真正的验收两点：
   - 加载：`grep "loading plugin" <log>/opencode.log`（log 目录用 `opencode debug paths` 查），应出现该插件文件路径；插件目录有 file watcher，改文件会重载，不必重启服务。
   - 行为：把插件复制成 `.mjs`，用假 ctx 捕获 `execute.before` 处理器后逐例调用，无需模型、不烧 token：

     ```js
     const hooks = []
     await mod.default.setup({ tool: { hook: async (n, fn) => hooks.push([n, fn]) } })
     const h = hooks.find(([n]) => n === "execute.before")[1]
     await h({ tool: "bash", input: { command: 'psql -c "SELECT * FROM t"' } })  // 期望 throw
     ```

     断言：BLOCKED/WARN 抛错、带 `WHERE` 的查询通过、`ls` 通过。**不设 `SQL_AUDIT_HOOK` 跑**，顺带验证插件自己找到了 hook 脚本（sidecar → `HERMES_HOME/skills/sql-audit/scripts/` → `~/.claude/…` → `~/.config/opencode/skills/…`）。
4. 回滚：删掉该 `.ts` 即恢复。

### Codex CLI

写完 `~/.codex/hooks.json` 钩子仍**不生效**，直到在 codex 里 `/hooks` 手动信任（按命令哈希记账，改命令即重新待审）。这是交互动作，交给使用者做；文件写完只能算「待审」。

### 通用坑

- 纯 heredoc/`echo` 写含 SQL 的文件**不会**触发门禁（`cat > x.py`/`x.sql`/`x.txt` 实测放行）；触发的是命令文本或目标脚本中出现「解释器 + 驱动特征（如 `sqlite3`）+ 执行调用（如 `.execute(`）」，heredoc 内某一行自带这种组合也会中。写这类探针用 `write_file` 落盘后再执行脚本，别把探针正文塞进 `terminal` 内联命令。
- 不要直接用内联 `python -c` 调审计器函数做探针——探针代码里的驱动调用字符串本身就会先被门禁拦下。
- 审计器自扫误报：`python <绝对路径>/audit_sql.py --sql ...` 会让解释器分支读取审计器源码并命中驱动+`execute` 特征。手动跑 `audit_sql.py` 若报「解释器通过数据库驱动执行 SQL」，先看 `reasons` 里的来源路径是不是审计器自己。

### 门禁误判/绕过自查探针

排查「该拦没拦 / 不该拦拦了」时，用 `write_file` 在 scratch 目录写一个探针脚本（文件名不要带 `.sql`），再执行 `python <探针绝对路径>`，直接看判定标志、原因与提取到的片段，比只看退出码更快定位分支：

```python
import sys
sys.path.insert(0, r"<SKILL_DIR>/scripts")
import sql_guard_hook as h

cwd = r"<要模拟的工作目录>"
for cmd in sys.argv[1:] or [
    'psql -c "SELECT * FROM t"',
    'rtk psql -c "SELECT * FROM t"',
    'sh -c "psql -c \'SELECT * FROM t\'"',
]:
    is_exec, reasons, frags = h.detect_sql_execution(cmd, cwd)
    print("is_exec=", is_exec, "|", cmd)
    if is_exec:
        print("  reasons:", reasons)
        print("  frags:", [f[:60] for f in frags])
```

也可以对 CLI 用 `python <SKILL_DIR>/scripts/sql_guard_hook.py --command "<命令>" --format exit-code` 核对退出码；注意探针 cwd 会影响脚本相对路径与 `.sql` 文件是否被读盘，测脚本参数时显式传 `--cwd` 或固定 cwd。

## 逃逸路径（交付说明里必须写明）

- MCP 数据库工具：matcher 不含它就不触发；各家工具名形状不同（`mcp__server__tool`）。
- 包装器/壳包装改写：`rtk psql ...` 及 `sh -c "psql ..."`、`bash -c "psql ..."` 在修复前会漏过程序名/客户端边界识别。
- OpenCode 上与改写类插件共存：`rtk.ts` 与 `sql-audit.ts` 都挂 `execute.before` 并原地改 `command`，日志中 `rtk.ts` 先加载则 `psql` 先被改成 `rtk psql` 再进入审计，门禁形同虚设。验收 OpenCode 钩子不能只用 `.mjs` 假 ctx 单测 `sql-audit.ts`，必须在真实 OpenCode 会话里跑一条 `psql -c "SELECT * FROM t"` 验证端到端拦截（Hermes 无此顺序问题，shell hook 先于插件改写执行）。
- GUI SQL 客户端（DBeaver/Navicat/SSMS/PL/SQL Developer）、cron、别的机器、库内定时任务：没有任何 agent 事件。
- 子代理/子会话：Hermes 未实测；Codex 的子代理用父 session id，钩子仍生效。

## 挂不上钩子时的降级阶梯

| 层 | 做法 | 能保证 | 不能保证 |
|---|---|---|---|
| L0 数据库侧只读身份 | 单独账号仅 SELECT + `SET TRANSACTION READ ONLY` + 语句超时；写操作走 agent 拿不到的另一个凭据 | 最坏是慢查询，不是数据损坏 | 拦不住 `SELECT *`、笛卡尔积、全表扫描（那是审计的活） |
| L1 安全执行器 | 提供唯一入口（先审计后执行的 wrapper），不给旁路参数 | 走这个入口就绕不过审计 | 直连客户端仍可绕过，必须明说 |
| L2 交付闸门 | 审计作为交付前置条件：脚本带 `--emit-header` 头 + 交付时贴审计输出与退出码 | 与 harness 无关，谁执行都带着结论 | 依赖流程纪律，不是运行时拦截 |
| L3 仓库扫描 | pre-commit / CI 扫被跟踪的 `*.sql`，跑 `--intent execute` | 提交进库的脚本一定被审过 | 管不了临时粘贴执行的 SQL |
| L4 声明层 | AGENTS.md / SKILL.md / memory | 提高「先审计」的概率 | 一律不得声称已拦截 |

数据库侧还可以加事后检测（登录触发器记语句、审计日志），但那是发现不是阻止。

## sql-audit 侧的实现成本

- Claude Code：0 改动（`--format claude-code` 即用）。
- Hermes：加 `--format hermes`（BLOCKED→`action:block`，WARN→`action:approve`）+ 测试 + 一条 `hooks:` 配置。
- Codex：输出形状与 claude-code 兼容，但 WARN 必须改 deny —— 单独加 `--format codex`，别让 ask 漏出去。
- OpenCode：一个薄壳 TS 插件（`execFile` 调 `--format exit-code`，exit 1/2 都 `throw new Error(reason)`）。
