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

Claude Code 的局限要说清：

- `matcher: "Bash"` 只匹配 Bash 工具。若执行发生在别的工具里（MCP 数据库服务器、子代理自带的执行工具等），本钩子不会触发；
- 钩子返回 `permissionDecision` 由 Claude Code 解释，`ask` 会弹确认，`deny` 直接拦下；
- 钩子只在 **Claude Code 这个 harness** 内生效，换个客户端（IDE 插件里的另一套 Agent、命令行 `codex`、自研工作台）配置不通用。

## 其他 harness 怎么接

`sql_guard_hook.py` 提供了三种输出方言，审计逻辑完全相同（`scripts/sql_guard_hook.py:471-489`）：

| `--format` | stdout | stderr | 退出码 |
| --- | --- | --- | --- |
| `claude-code`（默认） | `hookSpecificOutput` JSON | — | 恒 0 |
| `generic-json` | `{"decision": "allow\|ask\|deny", "reason": "..."}` | — | 恒 0 |
| `exit-code` | 空 | 结论与原因 | 0 放行 / 1 需确认 / 2 拒绝 |

三种接法，按 harness 能力选：

```bash
# A. harness 能把命令字符串当参数传进来
python scripts/sql_guard_hook.py --command "<命令文本>" --cwd "<工作目录>"
# 退出码 0 PASS / 1 WARN / 2 BLOCKED，可直接当门禁用

# B. harness 是「stdin 喂 JSON + 看退出码」
python scripts/sql_guard_hook.py --format exit-code

# C. harness 是「stdin 喂 JSON + 解析 stdout JSON」
python scripts/sql_guard_hook.py --format generic-json
```

`exit-code` 与 `generic-json` 的 stdin JSON 只要含 `command`（顶层或 `tool_input.command` / `tool_input.cmd`）和可选的 `cwd` 即可，不要求 Claude Code 的字段名。

具体到某个 harness 的配置文件怎么写（字段名、事件名、超时单位），以该 harness 当前版本的文档为准——钩子协议在变，本仓库不预置未经验证的第三方配置模板，避免看起来接上了、其实静默失效。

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
