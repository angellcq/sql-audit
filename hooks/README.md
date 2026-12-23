# 钩子适配层（per-harness）

`schema` 无关的审计逻辑只有一份：`scripts/sql_guard_hook.py`。
本目录只放「把某个 harness 的钩子协议接到这份逻辑上」的适配文件，**不重复任何审计规则**。

## 契约

无论哪个 harness，适配层只做三件事：

1. 从 harness 的钩子事件里取出 **即将执行的命令文本** 和 **工作目录**；
2. 调用 `sql_guard_hook.py`（stdin JSON 或 `--command`）；
3. 把 `allow / ask / deny` 三个结论翻译成该 harness 认识的形状。

结论只允许三种：放行（无命中）、需确认（WARN）、拒绝（BLOCKED / 提不出 SQL）。

## 已内置

| harness | 文件 | 覆盖范围 |
| --- | --- | --- |
| Claude Code | `claude_code_hooks.json` | `PreToolUse` 且 `matcher: "Bash"`，即只覆盖 Bash 工具里的命令 |
| Hermes Agent | `hooks:` 配置片段（见下） | `pre_tool_call` 且 `matcher: "terminal\|execute_code"`（matcher 是整串正则） |
| Codex CLI | `hooks.json` 片段（见下） | `PreToolUse`，`Bash`/`exec_command`/`apply_patch` 等；非 managed 钩子须先 `/hooks` 信任 |
| OpenCode | `opencode/sql-audit.ts` | `tool.execute.before`（1.x）与 `execute.before`（2.x），只拦 bash 类工具 |

每个 harness 的局限都要说清，否则「接上了」只是自我安慰：

- **Claude Code**：`matcher: "Bash"` 只匹配 Bash 工具。若执行发生在别的工具里（MCP 数据库服务器、子代理自带的执行工具等），本钩子不会触发；`deny` 直接拦下、`ask` 弹确认。
- **Hermes Agent**：只有 `action:"block"` 或退出码 2 会拦；**其他非零退出只是「报告后继续」**，所以 WARN 必须映射成 `action:"approve"`（升级人工审批），绝不能靠退出码 1。`pre_tool_call` 的钩子超时是失败关闭（fail-closed），默认超时要给足。
- **Codex CLI**：`permissionDecision:"ask"` 会被解析后判为「钩子运行失败并继续工具调用」——等于放行，所以 WARN 只能 `deny`。另外非 managed 的钩子要先 `/hooks` 审阅并信任，**改了钩子命令就要重新信任**；没信任的钩子直接跳过。Codex 自己的文档也写明部分工具路径可绕过钩子，别把钩子当完整边界。
- **OpenCode**：只有「抛异常阻断」一种语义，没有 ask 档，所以 WARN 也抛（否则 WARN 就成了静默放行）。插件是薄壳，判断全在 `sql_guard_hook.py`。

## 其他 harness 怎么接

`sql_guard_hook.py` 提供五种输出方言，审计逻辑完全相同：

| `--format` | stdout | stderr | 退出码 | WARN 映射 |
| --- | --- | --- | --- | --- |
| `claude-code`（默认） | `hookSpecificOutput` JSON | — | 恒 0 | `ask` |
| `codex` | 同上（`hookSpecificOutput`） | — | 恒 0 | **`deny`**（ask 不被支持，会被判为钩子失败并放行） |
| `hermes` | `{"action": "block\|approve", "message": "..."}` | — | 恒 0 | `approve`（升级人工审批） |
| `generic-json` | `{"decision": "allow\|ask\|deny", "reason": "..."}` | — | 恒 0 | `ask` |
| `exit-code` | 空 | 结论与原因 | 0 放行 / 1 需确认 / 2 拒绝 | 退出码 1 |

三种接法，按 harness 能力选：

```bash
# A. harness 能把命令字符串当参数传进来
python scripts/sql_guard_hook.py --command "<命令文本>" --cwd "<工作目录>"
# 退出码 0 PASS / 1 WARN / 2 BLOCKED，可直接当门禁用（OpenCode 插件就走这条）

# B. harness 是「stdin 喂 JSON + 看退出码」
python scripts/sql_guard_hook.py --format exit-code

# C. harness 是「stdin 喂 JSON + 解析 stdout JSON」
python scripts/sql_guard_hook.py --format generic-json   # 或 hermes / codex / claude-code
```

`exit-code`、`generic-json`、`hermes`、`codex` 的 stdin JSON 只要含 `command`（顶层或 `tool_input.command` / `tool_input.cmd`）和可选的 `cwd` 即可，不要求 Claude Code 的字段名。Hermes 的 `execute_code` 工具把程序放在 `code` 字段里，钩子会把它按 `python -c <code>` 处理，走同一条「解释器 + 驱动 execute」检测规则——只写 `.sql` 文本、不连库的程序不会被误拦。

### Hermes Agent

Hermes 有内建 shell hooks（`config.yaml` 的 `hooks:`），首次运行会弹一次授权并记进 `shell-hooks-allowlist.json`：

```yaml
hooks:
  pre_tool_call:
    - matcher: "terminal|execute_code"     # 整串正则匹配，不是 glob
      command: '"C:/Users/<user>/AppData/Local/hermes/venv/Scripts/python.exe" "C:/Users/<user>/AppData/Local/hermes/skills/sql-audit/scripts/sql_guard_hook.py" --format hermes'
      timeout: 15
```

自检：`hermes hooks test pre_tool_call`（用合成载荷跑一遍），然后**真跑一条 DML 命令**看是否被拦——只测 `hermes hooks list` 不算验证。`hermes hooks doctor` 可查配置是否被读到、是否已授权。

本机实测（Hermes 0.22.x 网关，2026-12-23）：

- `action:"block"` → 工具调用被拦，工具结果直接就是审计结论；`action:"approve"` → 走 `approval.gate`（日志 `Approval prompt handed to gateway notifier`，桌面弹出待批准），批准后命令照常执行；PASS → 静默放行。整次钩子调用约 0.3–0.4 s。
- **授权后不用重启**：网关约每 30 秒同步一次 allowlist（`agent/shell_hooks/consent.py` 的 `revoke()` 注释写明），本次是会话中途写 allowlist 的，约 7 秒后日志出现 `shell hook registered`，当场生效。反过来 `hermes hooks revoke` 也是约 30 秒内生效。
- **WARN 在无人值守场景是失败关闭，不是卡住**：cron 等没有交互用户/网关的上下文里，`approve` 直接以 `BLOCKED: ... no interactive user or gateway is present to approve it` 拒绝（`approval/gate.py`），不会静默放行，也不会无限等。
- **WARN 上点「always」不会放行整个工具**：`rule_key` 为空时按 `工具名 + 审计结论哈希` 记账（`approval/gate.py:1455`），所以 always 只覆盖那条结论文本本身（含行号，基本等效一次），不会顺手把 `terminal` 全部免审。
- **别用 heredoc 写含 SQL 文本的文件**：钩子审的是整条命令，`cat > x.mjs <<'JS' ... SELECT * FROM t ... JS` 会被当执行审计并 `[BLOCKED] SELECT-STAR`。生成这类文件用 `write_file`（不在 `matcher` 覆盖范围内），或者先写成 `.sql` 再用 `--file --intent execute` 单独审。

### Codex CLI

写入 `%USERPROFILE%\.codex\hooks.json`（或可信项目的 `.codex/hooks.json`，也可 `config.toml` 的 `[hooks]`）：

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|exec_command|apply_patch",
        "hooks": [
          { "type": "command", "command": "\"C:/.../python.exe\" \"C:/.../sql-audit/scripts/sql_guard_hook.py\" --format codex", "timeout": 15 }
        ]
      }
    ]
  }
}
```

装完必须做两件事：① 在 Codex 里执行 `/hooks` 审阅并信任该钩子（**改了命令就得重新信任**，未信任会被静默跳过）；② 真跑一条 `SELECT *` 看是否被 deny。注意 Codex 的多个来源钩子会**并发**运行，一个钩子拦不住另一个钩子的启动。

### OpenCode

把 `opencode/sql-audit.ts` 复制到 `~/.config/opencode/plugins/sql-audit.ts`，并让插件找到钩子脚本，三选一：

1. 把 `scripts/sql_guard_hook.py` 一起复制到插件同目录（sidecar，最省事）；
2. 设 `SQL_AUDIT_HOOK=/abs/path/to/sql_guard_hook.py`；
3. 走默认探测路径（`$HERMES_HOME/skills/sql-audit/scripts/`、`~/.claude/skills/sql-audit/scripts/`）。

```bash
# 自检：期望前两条抛错，后两条放行
node --input-type=module -e '
const {default: p} = await import("file:///D:/GitHub.com/sql-audit/hooks/opencode/sql-audit.ts");
const h = await p.server(); const before = h["tool.execute.before"];
for (const cmd of ["psql -c \"DELETE FROM t\"", "psql -c \"UPDATE t SET a=1 WHERE id=1\"", "ls -la"]) {
  try { await before({tool:"bash"}, {args:{command:cmd}}); console.log("ALLOW", cmd); }
  catch (e) { console.log("THROW", cmd, "->", String(e.message).split("\n")[0]); }
}'
```

插件带一个「严格超集」的廉价前置过滤（无 SQL 关键字、无客户端/解释器名、无 `.sql` 引用就不启动 Python），只是省下每次 ~0.3s 的解释器启动开销，判断仍然只在钩子里做；设了 `SQL_AUDIT_EXEC_PATTERNS` 就跳过前置过滤、每条命令都交给审计器。

具体到某个 harness 的配置文件字段名、事件名、超时单位，以该 harness 当前版本的文档为准——钩子协议在变，本仓库只预置**已核对过**的写法（Hermes 读源码、Codex 读官方文档、OpenCode 照本机 `rtk.ts` 的既有写法并实测通过），其余不猜。

## 没有钩子的环境：明确降级

harness 不支持外部命令钩子（纯聊天界面、远程 shell、受限工作台）时，**不允许声称“已拦截”**：

- 没有自动拦截，也没有任何告警，控制点回到人；
- 降级动作是 **逐条手动审计**：每次执行前跑 `python scripts/audit_sql.py --file <sql> --intent execute`，把审计输出一并贴出再执行；
- 交付脚本时用 `--emit-header` 把结论写进脚本头，让下一位使用者在打开文件时就看到「是否放行、是否需要重审」。

## 自检

```bash
# 手动模拟一次钩子事件（Bash 里执行 SELECT *）
echo '{"tool_name":"Bash","tool_input":{"command":"sqlcmd -S s -Q \"SELECT * FROM t\""},"cwd":"."}' \
  | python scripts/sql_guard_hook.py --format exit-code
echo "exit=$?"   # 期望 2
```
