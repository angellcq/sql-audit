---
name: sql-audit
description: Use when 执行/输出/审查/优化 SQL 前：先识别意图再全类语句审计。
---

# SQL 执行前审计（sql-audit）

通用、与数据库类型无关的 SQL 审计技能：MySQL / Oracle / 达梦 / SQL Server / PostgreSQL / SQLite / DuckDB 等都适用。
目标不是堆性能技巧，而是在 SQL 被**执行**或**输出**之前，先识别操作意图，再审计所有语句类型（查询、写入、DDL、DCL、过程调用、多语句脚本）。

## 第一步：判定意图（执行 vs 输出）

必须先判断当前是哪种操作，再套用对应规则；两者的红线不同，禁止互相借用：

| 意图 | 判定信号 | 处理路径 |
|---|---|---|
| `execute` 执行取结果 | 要连库跑 SQL / 取数 / 查结果 / 导出数据 / 对账验证；命令里出现数据库客户端或驱动 `.execute(...)` | 审计通过后，**小批量多次执行**，把数据下到本机，用代码做等价关联/比较/聚合 |
| `output` 只输出 SQL 脚本 | 只要求写/生成/发 SQL 文件或脚本，AI 不连库执行（含“不要执行/别跑/仅输出脚本”） | 审计通过后正常输出脚本；多表/多日比较用 `WITH ... AS` 分步，禁止笛卡尔积 |

- 判定不明确或两者都可能时，**按 `execute` 保守处理**。
- `scripts/audit_sql.py --intent auto --context "<用户请求原文或即将执行的命令>"` 可自动打分识别并给出判定依据；`--command "<命令>"` 会按命令文本识别（数据库客户端、驱动 execute、带 `.sql` 参数的脚本 → 执行）。
- 不得把“执行取结果”的请求包装成 `output` 来绕过执行红线。

## 两种路径的目标写法

**execute（要结果）：**

1. 只做单表、显式列、带明确过滤条件（日期/主键/分区键）的小批量查询；先 `COUNT` 或 `LIMIT`/分页/游标流式取一小批验证。
2. 数据拉回本机（CSV / SQLite / DuckDB / Python 内存），关联、比较、聚合、对账全部在本机代码中完成。
3. 同一张原表在多日/多批次间比较时，**按日/按批分次查询**，禁止在库内把同一张表写多次（自连接、多日 CTE 等都不行）。
4. 写操作、DDL、DCL 一律交给使用人员决定；有 WHERE 的写入也必须说明影响行数预估、事务与回滚方案。

**output（生成脚本，AI 不执行）：**

1. 可以正常输出完整脚本；多表、多日、多批次比较用 `WITH ... AS` 分步：每一步先过滤/聚合、显式列字段，再在后续步骤按连接键关联，避免原表被反复扫描、避免同一原表直接用多个别名自连接。
2. **禁止笛卡尔积**：所有 JOIN 必须有 `ON`/`USING`，禁止 `CROSS JOIN`、无连接条件的逗号 FROM。
3. 不要照抄特定数据库专属 hint（如 Oracle `/*+ materialize */`）；如目标库方言有 CTE 物化/内联差异，用注释写明，并说明小批量分次执行也能达到同样效果。
4. 写操作脚本（UPDATE/DELETE/INSERT/DDL/DCL）必须注明：预计影响行数、事务边界（BEGIN/COMMIT/ROLLBACK）、备份与回滚方案；无 WHERE 的 UPDATE/DELETE 属于高风险，必须显式提示。

## 审计脚本

```bash
# 审计 SQL 文件（默认执行路径）；--intent auto 自动识别
python scripts/audit_sql.py --file query.sql --intent auto
python scripts/audit_sql.py --sql "DELETE FROM t" --intent execute
python scripts/audit_sql.py --file report.sql --intent output --json
# 从用户请求/命令文本自动识别意图并审计
python scripts/audit_sql.py --file query.sql --intent auto --context "把这个脚本跑一下把结果导出"
python scripts/audit_sql.py --command "python run_sql.py query.sql"
```

退出码：`0` = PASS，`1` = WARN（需人工确认），`2` = BLOCKED（不得执行），`3` = 用法/读取错误。
脚本只做静态词法/结构审计（不限数据库类型，不需要数据库连接）；无法解析的动态拼接、存储过程内部逻辑仍需人工补充审计。

## 判定分级（所有语句类型都审）

| 级别 | 含义 | execute 路径 | output 路径 |
|---|---|---|---|
| BLOCKED | 禁止执行 / 禁止输出 | 命中即停，不得改写后偷偷执行 | 禁止产出这类脚本，先改写法 |
| WARN | 需使用人员确认后才能继续 | 说明命中项、原因、风险、优化方案并获确认 | 输出时附风险提示与前置要求 |
| PASS | 可继续 | 允许执行（仍建议小批量分次） | 允许输出 |

### 两种模式共同 BLOCKED

- 笛卡尔积：`CROSS JOIN`；`JOIN` 缺少 `ON`/`USING`；逗号 `FROM a, b` 且没有任何连接条件。
- 多语句脚本逐条审计，任何一条 BLOCKED 则整体 BLOCKED。
- 未经过本技能审计就要执行的 SQL。

### execute 路径专属

- BLOCKED：`SELECT *` / `别名.*`（必须先转显式列）；同一张原表被引用多次（自连接、多日别名、`WITH` 包多日再 JOIN 等，整体禁止，改为分次查询 + 本机关联）；无 WHERE 的 `UPDATE`/`DELETE`；`TRUNCATE`/`DROP`/`ALTER`/`RENAME`/`CREATE` 等 DDL；`GRANT`/`REVOKE`。
- WARN：多表 `JOIN`（不同表、ON 完整）；单表单日但 WHERE 中用 `IN ('d1','d2')`/多个 OR 日期；无任何过滤条件的扫描；带 WHERE 的写入（UPDATE/DELETE/MERGE/INSERT/REPLACE）；`CALL`/`EXEC`/过程块；无法识别或含未知子句的语句；带条件的旧式逗号连接。
- 如果准确的行数/索引无法静态确认，用 WARN 让使用人员判断，但 WARN 也要先给出风险与拆分方案。

### output 路径专属

- BLOCKED：只有笛卡尔积类写法（见上）。
- WARN：`SELECT *`；同一原表多次直接引用（自连接/多日别名）但没有用 `WITH ... AS` 分步；多表直接 JOIN 未用 `WITH`；多日 `IN`/OR；无过滤扫描；任何写操作（有 WHERE 也必须注明事务/回滚/影响行数预估，无 WHERE 标注高风险）；DDL/DCL/过程调用/未知语句。
- 合规写法示例（output 路径）：

```sql
WITH d1 AS (
    SELECT def2, dfmc FROM yfkxsb_b WHERE dayidx = '2026-12-22'
), d2 AS (
    SELECT def2, dfmc FROM yfkxsb_b WHERE dayidx = '2026-12-23'
)
SELECT d1.def2, d1.dfmc AS dfmc_22, d2.dfmc AS dfmc_23
FROM d1 JOIN d2 ON d2.def2 = d1.def2
WHERE COALESCE(d1.dfmc, '#') <> COALESCE(d2.dfmc, '#');
```

如果目标库会内联 CTE 导致重复扫描，改用单次扫描条件聚合，或按日分两次小批量执行后在本机比较。

## 自动识别“是否为执行 SQL 的操作”

`scripts/sql_guard_hook.py` 是执行前门禁，可挂到 Agent 的 PreToolUse 钩子（`hooks/claude_code_hooks.json` 为 Claude Code 示例）：

- 从即将执行的命令中自动识别数据库客户端（`sqlcmd`/`psql`/`mysql`/`sqlite3`/`duckdb`/`sqlplus`/`disql` 等）、脚本内驱动+执行调用（`dmPython`/`pyodbc`/`psycopg2`/`pymysql`/`oracledb`/`sqlite3.connect`/`duckdb.connect`/JDBC/`.execute(` 等）、以及带 `.sql` 参数的脚本/解释器（`python run_sql.py q.sql` 等）。
- 不是执行 SQL 的命令（编辑、`cat`、写文件、git 等）直接放行。
- 识别为执行 SQL 时提取 SQL（命令中的 SQL 字面量、heredoc、`.sql` 文件、脚本内 `.execute("...")` 字面量）并按 execute 路径审计：BLOCKED 拦截（`deny`）；WARN 不直接执行、要求确认（`ask`）；PASS 静默放行；无法提取 SQL 默认拦截（需先审计；显式设 `SQL_AUDIT_ALLOW_UNPARSED=1` 才放行）。
- 可通过环境变量 `SQL_AUDIT_EXEC_PATTERNS`（`:` 分隔正则）追加项目自定义的执行入口。
- 手动自检：`python scripts/sql_guard_hook.py --command "<命令>" [--cwd <目录>]`（非 Hook 环境用此方式，或先提取 SQL 再跑 `audit_sql.py`）。
- `hooks/claude_code_hooks.json` 为 Claude Code 示例，把其中 `C:/path/to/sql-audit` 替换为本技能实际目录后合并到项目的 `.claude/settings.json`；其他 Agent 若没有同类命令 Hook，就用上面的手动自检方式兜底。

无法挂钩子时，任何将要执行的 SQL 都必须先跑一次 `scripts/audit_sql.py --intent execute`。

## 工作区规则文件（可选）

```bash
python scripts/ensure_agents_rule.py --workspace .                      # 默认只读检查：PRESENT / NEEDS_ADD / NO_FILE
python scripts/ensure_agents_rule.py --workspace . --apply              # 对已有 AGENTS.md 追加规则并自动备份
python scripts/ensure_agents_rule.py --workspace . --apply --create     # 文件不存在时新建
```

默认不改任何文件（退出码 0=已存在，1=需要处理，2=错误，如磁盘根目录/二进制/UTF-16 文件）；`--apply` 写入前备份为 `<原文件>.bak-YYYYmmdd-HHMMSS`，保留原文件编码（UTF-8/GBK 均可），目标文件不存在时必须显式 `--apply --create`。规则声明引用技能名 `sql-audit`，写成后仍需 AI 实际加载技能才生效。

## 执行纪律

- 审计是执行/输出前的强制前置步骤，不是出问题后的解释。
- 用户催促“先跑一下看看”不能跳过审计；BLOCKED 时只能说明命中项、原因、风险与可选优化，交使用人员决定。
- 使用人员确认修改方案后，对**新** SQL 重新审计；不得在未重新审计的情况下执行改写后的 SQL。
- 审计只覆盖文本可见的 SQL；动态拼接、存储过程/函数内部、视图定义、触发器内部逻辑需要显式提供定义或由使用人员确认，不能默认为安全。

## 打包发布

ZIP 只打包技能目录本身，禁止把任何工作区的 `AGENTS.md` / `CLAUDE.md` 打进技能包：

```text
sql-audit/
├── SKILL.md
├── scripts/
│   ├── audit_sql.py
│   ├── sql_guard_hook.py
│   └── ensure_agents_rule.py
├── hooks/
│   └── claude_code_hooks.json
└── tests/
    └── test_audit.py
```
