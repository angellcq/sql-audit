# sql-audit

通用 SQL 执行前审计技能，不绑定数据库类型。适用于 MySQL、Oracle、达梦、SQL Server、PostgreSQL、SQLite、DuckDB 等。

目标：在 SQL 被 **执行** 或 **输出** 之前，先识别意图，再审计所有语句类型（查询、写入、DDL、DCL、过程调用、多语句脚本）。

## 安装

把本仓库作为一个技能目录使用，例如：

```text
<skills-dir>/sql-audit/
├── SKILL.md
├── README.md
├── scripts/
├── hooks/
├── references/
├── templates/
└── tests/
```

Claude Code 用户可以把 `hooks/claude_code_hooks.json` 合并到项目的 `.claude/settings.json`，并把命令里的 `C:/path/to/sql-audit` 替换为本仓库的实际路径。该配置的 `matcher` 是 `"Bash"`，只覆盖 Bash 工具里的命令；执行若发生在别的工具（MCP 数据库服务器等）不会触发。

Hermes Agent 用户把本仓库复制到 `%LOCALAPPDATA%\hermes\skills\sql-audit\`（或 `$HERMES_HOME/skills/sql-audit/`）即可被技能系统加载；要变成**真拦截**还得在 `config.yaml` 里挂上钩子（首次运行会弹一次授权，记进 `shell-hooks-allowlist.json`）：

```yaml
hooks:
  pre_tool_call:
    - matcher: "terminal|execute_code"     # 整串正则匹配，不是 glob
      command: '"C:/Users/<user>/AppData/Local/hermes/venv/Scripts/python.exe" "C:/Users/<user>/AppData/Local/hermes/skills/sql-audit/scripts/sql_guard_hook.py" --format hermes'
      timeout: 15
```

装完先用 `hermes hooks test pre_tool_call` 自检，再**真跑一条 DML 命令**看是否被拦——只跑 `hermes hooks list` 不算验证。

其他 harness 按其能力选一种接法（审计逻辑同一份，只是输出方言不同，详见 `hooks/README.md`）：

| `--format` | stdout | 退出码 | 用于 |
|---|---|---|---|
| `claude-code`（默认） | `hookSpecificOutput` JSON | 恒 0 | Claude Code（WARN → `ask`） |
| `codex` | 同上 | 恒 0 | Codex CLI（WARN → `deny`：它不支持 `ask`，会判钩子失败后继续执行） |
| `hermes` | `{"action": "block\|approve", "message": ...}` | 恒 0 | Hermes Agent（WARN → `approve`，转人工审批） |
| `generic-json` | `{"decision": "allow\|ask\|deny", "reason": ...}` | 恒 0 | 自研工作台 |
| `exit-code` | 空（原因走 stderr） | 0 放行 / 1 需确认 / 2 拒绝 | 只能看退出码的适配层 |

OpenCode 没有 `hooks.json`，用插件 `hooks/opencode/sql-audit.ts`（薄壳，调用 `--command` 模式，BLOCKED/WARN 都抛错阻断）。

没有钩子的 Agent 只能手动兜底，并且必须明确「降级 = 无自动拦截、无告警」：

```bash
python scripts/sql_guard_hook.py --command "<即将执行的命令>" --cwd <工作目录>   # 0/1/2 即结论
```

完整拦截强度分级（L0 只读账号 / L1 安全执行器 / L2 交付声明 / L3 CI 扫描 / L4 声明层）见 `SKILL.md` 同名章节与 `references/harness-hooks.md`。

## 提示词模板

不安装技能、也不挂钩子时，把 [`PROMPT.md`](PROMPT.md) 里的模板贴给任意 AI（极简版 / 标准版 / 带脚本版 / 英文版），即可按同一套纪律审计 SQL。模板属于声明层（L4），提高"AI 会先审计"的概率，不构成拦截。

## 两种路径

| 意图 | 判定 | 处理 |
|---|---|---|
| `execute` | 要连库跑 SQL、取数、导出、对账 | 小批量多次执行，数据拉回本机后用代码做等价关联/比较/聚合 |
| `output` | 只输出 SQL 脚本，AI 不执行 | 允许 `WITH ... AS` 分步写法，但同一原表引用 ≥2 次仍判 WARN；禁止笛卡尔积；`0` 打印为 `OUTPUT_PASS` |

判定不明确时按 `execute` 保守处理。

## 使用

```bash
# 从 SQL 文件审计，自动识别意图
python scripts/audit_sql.py --file query.sql --intent auto

# 根据用户请求识别意图
python scripts/audit_sql.py --file query.sql --intent auto --context "把这个脚本跑一下把结果导出"

# 只输出脚本
python scripts/audit_sql.py --file report.sql --intent output --json

# 直接审计 SQL 文本
python scripts/audit_sql.py --sql "DELETE FROM t" --intent execute

# 从命令中提取 SQL 并审计
python scripts/audit_sql.py --command "python run_sql.py query.sql"

# 交付脚本时带上执行前置声明（只打印，不改原文件）
python scripts/audit_sql.py --file report.sql --intent output --emit-header

# 或生成一份带声明的副本（原文件不动）
python scripts/audit_sql.py --file report.sql --intent output --header-out report.audited.sql

# 存量 WARN 白名单（每行 RULE 或 RULE:table1,table2；不指定时自动读 cwd 的 .sql-audit-whitelist）
python scripts/audit_sql.py --file report.sql --intent output --whitelist .sql-audit-whitelist

# 校验交付脚本顶部声明的正文 sha256（一致 0 / 不一致或缺失 2）
python scripts/audit_sql.py --file report.audited.sql --verify-header

# 审计结果追加留档为 JSONL（一行一次，含时间、退出码、正文 sha256）
python scripts/audit_sql.py --file report.sql --intent output --write-evidence audit-evidence.jsonl

# 派生/改写脚本比对基线：输出列名被删改判 WARN COLUMN-NAME-DRIFT（追加列/调序只记 notes）
python scripts/audit_sql.py --file derived.sql --intent output --baseline original.sql
```

退出码：`0` PASS，`1` WARN（需人工确认），`2` BLOCKED（不得执行），`3` 用法/读取错误。

output 路径的 `0` 打印为 `OUTPUT_PASS`：只代表脚本输出规则通过，**不代表可执行**；脚本要执行必须先改走 `--intent execute` 重新审计。`--json` 额外给出 `verdict_label`、`execution_approved`、`requires_execute_audit`、`approval_scope`（恒为 `static-redlines-only`，不含行数/锁/权限/时长），以及 `auditor_version`、`body_sha256`、`suppressed`（白名单豁免的存量 WARN）；传入 `--baseline` 时还给出 `column_check`（基线列、派生列、`missing`、`added`、`reordered` 与两侧是否可解析）。

**列名与别名保真（v0.5.0）**：改写使用人员给出的 SQL 或对已生成的 SQL 继续派生/修改时，输出列名与别名保持原样，没有明确要求不得改名、去别名、合并或调序已有列；新增列只追加在末尾。`--baseline <原脚本>` 比对基线输出列名：基线列缺失/改名判 WARN `COLUMN-NAME-DRIFT`，任一侧无法静态提取（`SELECT *`、`别名.*`、多语句、非 SELECT）判 WARN `COLUMN-NAME-UNPARSED`（不静默通过）。只比对单条 SELECT 的最外层输出列名，列名比较忽略大小写与引号写法。

白名单只豁免 WARN，BLOCKED 红线不可豁免；`RULE:table` 需该条 WARN 涉及的表全部在列表内。声明里的正文 sha256 只覆盖正文（不含声明头），改动 SQL 后 `--verify-header` 返回 `MISMATCH`（退出码 2）。

## 审计范围

- 查询：`SELECT`、`WITH`、子查询、`UNION`
- 写入：`INSERT`、`UPDATE`、`DELETE`、`MERGE`、`REPLACE`
- DDL：`CREATE`、`ALTER`、`DROP`、`TRUNCATE`、`RENAME`
- DCL：`GRANT`、`REVOKE`
- 过程/控制：`CALL`、`EXEC`、过程块
- 多语句脚本逐条审计，任一条 BLOCKED 则整体 BLOCKED

执行路径重点拦截：无 `WHERE` 的 `UPDATE`/`DELETE`、DDL/DCL、`SELECT *`、同一张原表多次引用、笛卡尔积。输出路径允许 `WITH ... AS` 分步写法，但同一张原表引用 ≥2 次（自连接、多日 CTE、多日 UNION 分支都算）判 WARN，笛卡尔积仍 BLOCKED。

## 工作区规则文件（可选，声明层）

```bash
python scripts/ensure_agents_rule.py --workspace .                   # 只读检查：PRESENT / NEEDS_UPDATE / NEEDS_ADD / NO_FILE
python scripts/ensure_agents_rule.py --workspace . --ensure          # 缺则追加、旧版原地替换，写前自动备份
python scripts/ensure_agents_rule.py --workspace . --ensure --create # 目标文件不存在时才新建
```

默认不修改任何文件；`--apply` 是 `--ensure` 的兼容别名。规则块带 `SQL-AUDIT-RULE:VERSION N`，技能升级后旧块会被判为 `NEEDS_UPDATE` 并原地刷新；只替换 BEGIN..END 之间，保留原编码/BOM/换行风格，备份为 `<原文件>.bak-YYYYmmdd-HHMMSS`。

写进 AGENTS.md 的规则是**声明层**，不会拦截任何命令；真正的自动拦截只有 `sql_guard_hook.py` 挂成 PreToolUse 钩子，没挂 hook 的环境必须逐条手动审计。

## 测试

```bash
python -m unittest discover -s tests -v
```

## 边界

`audit_sql.py` 只做静态词法/结构审计，不连接数据库，不依赖特定数据库方言。动态拼接 SQL、存储过程/函数内部、视图定义、触发器内部逻辑，需要显式提供定义或由使用人员确认，不能默认为安全。

## 变更记录

**v0.5.0**（当前）

- 新增输出列名/别名保真：改写使用人员给出的 SQL 或派生已生成的 SQL，没有明确要求不得改输出列名与别名、不得合并或调序已有列，新增列只能追加在末尾；确需改名须给出「原名 → 新名」对照并获确认。
- `audit_sql.py` 新增静态输出列提取 `extract_output_columns()` 与比对 `compare_output_columns()`，CLI 新增 `--baseline <原脚本>`：基线列缺失/改名判 WARN `COLUMN-NAME-DRIFT`；任一侧无法静态解析（`SELECT *`、`别名.*`、多语句、非 SELECT）判 WARN `COLUMN-NAME-UNPARSED`，不静默通过；追加列与列序变化只记入 `notes`。`--json` 传入基线时增带 `column_check`。
- 比对范围：单条 SELECT 的最外层输出列（`WITH ... SELECT` 取主 SELECT，`UNION` 取第一分支）；支持显式 `AS` 别名、隐式别名、裸列/限定列（取最后一段）、未取别名表达式（用归一化表达式文本作列名）、中文标识符与引号/方括号标识符；比对忽略大小写与引号形式。命中可用白名单整条 `COLUMN-NAME-DRIFT` 豁免（只豁免 WARN）。
- `ensure_agents_rule.py` 规则块升 `RULE_VERSION 3`，追加列名保真条目；`SKILL.md`、`PROMPT.md`、`README.md` 同步；测试从 111 条增至 141 条（列提取、比对、`--baseline` 集成与 CLI）。

**v0.4.0**

- 声明头新增正文指纹与自校验：`--emit-header` / `--header-out` 输出 `-- 审计器：sql-audit 0.4.0`、`-- 正文 sha256: <hex>`（按去掉声明头后的正文计算；BOM/换行/首尾空行归一）和 `-- 声明校验：… --verify-header`；新增 `--verify-header`（`--file` 专用）：一致返回 0，正文被改或声明缺失/无 sha256 返回 2（视为未审）。哈希只能发现改动，声明仍可被删除或伪造，不改变 L2 定位。
- 新增存量 WARN 白名单：`--whitelist <文件>`，未指定时自动读取当前目录 `.sql-audit-whitelist`；每行 `RULE`（整条规则）或 `RULE:table1,table2`（该条 WARN 涉及的表全部命中才豁免，按表名最后一段、不区分大小写）。只豁免 WARN，BLOCKED 永不豁免（列出即忽略并提示）；被豁免项在文本「白名单已豁免」和 JSON `suppressed` 中可见，`verdict`/退出码按豁免后计算。带表名的规则现在会记 `tables` 字段（`SAME-TABLE-MULTI-REF(-OUTPUT)`、`MULTI-TABLE-JOIN(-OUTPUT)`、`MIXED-RAW-TABLE-JOIN`、`MULTI-DAY-*`、`NO-FILTER-SCAN`）。
- 新增 `--write-evidence <jsonl>`：每次审计追加一行 JSON（`schema: sql-audit-evidence/1`、`timestamp`、`exit_code`、`body_sha256`、`file`/`input_mode`/`context`、`whitelist`、`auditor_version`、`verdict`、`findings`、`suppressed`）；写失败返回退出码 3。
- `--json` 增加 `auditor_version`、`body_sha256`、`suppressed`；测试从 92 条增至 111 条，`SKILL.md` / `README.md` 同步。

**v0.3.0**

- 新增 `templates/execution-plan.md`：`execute` 路径的**结构化拆解计划**模板——每批 SQL 的 `audit`（verdict/退出码/规则号）、`precheck`、`coverage`/`row_cap`、`rows_fetched`、合并节（`merge_key`/`additivity`/`reconcile`）。
- `SKILL.md` 新增「执行计划与预检（execute 路径前置）」：先出计划、每批单独审计后才逐批执行；预检拆成 **a 静检（`audit_sql.py`，不连库，必做）** 与 **b 只读连库预检（`EXPLAIN` + `COUNT(*)`，需授权、可省，三态 `not_run`/`ok`/`needs_split`）**，`not_run` 不等于通过。
- 无代码改动：`audit_sql.py` / `sql_guard_hook.py` / 测试未动。
- 新增 `PROMPT.md`（发布用提示词模板：极简版 / 标准版 / 带脚本版 / 英文版），`README.md` 增「提示词模板」节并链接该文件。
- 文档补实测条款：`--header-out` 写 UTF-8 副本会改编码、heredoc/驱动名误拦与 `rtk` 包装盲区（`SKILL.md`），以及 Hermes/OpenCode/Codex 的部署与验收步骤（`references/harness-hooks.md` 新增「部署与验收」节）。

**v0.2.0**

- 钩子方言从 3 种扩到 5 种：新增 `hermes`（WARN → `approve` 转人工审批）与 `codex`（WARN → `deny`，因为 Codex 不支持 `ask`）；Hermes 的 `execute_code` 载荷（程序在 `code` 字段）现在也会被审计。
- 新增 OpenCode 插件 `hooks/opencode/sql-audit.ts`：薄壳调用 `--command` 模式，BLOCKED/WARN 一律抛错（OpenCode 没有确认档）。
- `SKILL.md` 新增「拦截强度分级 L0–L4」，明确 L2 交付声明与 L4 声明层**都不能拦截**，禁止据此声称「已拦截」。
- 新增 `references/harness-hooks.md`（四家 harness 的钩子能力、静默失效点、方言映射）。

**v0.1.0**

- 首次发布：意图判定（execute / output）、全类语句审计、`sql_guard_hook.py`（claude-code / generic-json / exit-code 三方言）、`ensure_agents_rule.py` 版本化规则块、`--emit-header` / `--header-out` 交付声明。
