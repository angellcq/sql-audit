---
name: sql-audit
description: Use when 在 SQL/数据库操作被执行或交付之前（查询取数、写操作、DDL/DCL、存储过程与脚本调用、或仅输出脚本）：先识别意图再全类语句审计。
version: 0.5.0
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

1. 可以正常输出完整脚本，但同表引用次数是硬约束：**同一张原表在一份脚本里被引用 ≥2 次即判 WARN**（`SAME-TABLE-MULTI-REF-OUTPUT`），自连接、多日 CTE、多日 UNION 分支一律算——`WITH` 只是 CTE，不保证物化，目标库可以内联后把原表扫两遍。合规写法是**单次扫描 + 条件聚合**（`CASE WHEN` 分列），或按日/按批分次查询后在本机关联。
2. **禁止笛卡尔积**：所有 JOIN 必须有 `ON`/`USING`，禁止 `CROSS JOIN`、无连接条件的逗号 FROM。
3. 不要照抄特定数据库专属 hint（如 Oracle `/*+ materialize */`）；如目标库方言有 CTE 物化/内联差异，用注释写明，并说明小批量分次执行也能达到同样效果。
4. 写操作脚本（UPDATE/DELETE/INSERT/DDL/DCL）必须注明：预计影响行数、事务边界（BEGIN/COMMIT/ROLLBACK）、备份与回滚方案；无 WHERE 的 UPDATE/DELETE 属于高风险，必须显式提示。

## 执行计划与预检（execute 路径前置）

`execute` 路径在动手取数前先产出**结构化拆解计划**（模板：`templates/execution-plan.md`），按计划逐批执行、取回本机合并；`output` 意图不需要计划。

- 计划里每批 SQL 一个条目：`batch_id` / `sql_file` / `out_file` / `table` / `select_cols` / `filter` / `batch_key` / `coverage`（写清开闭区间，批次间不重叠、合并后覆盖整个需求区间）/ `row_cap` / `audit` / `precheck` / `rows_fetched`。每批 SQL 必须先落盘为 `.sql` 文件，不能内联进命令。
- **每批 SQL 单独跑 `audit_sql.py --intent execute --json`，把 `verdict`、退出码、命中规则号写进该批 `audit` 字段**；任一批缺 `audit` 或 `exit_code = 2` → 计划整体不得执行。改过 SQL 的批次 `audit` 作废，重审后再执行。
- 写操作、DDL、DCL 不进入计划（仍交使用人员决定）。

**预检分两层，别混成“已预检”**：

| 层 | 做什么 | 方式 | 授权 |
|---|---|---|---|
| a 静检（必做） | 现在这套静态审计，结果写进 `audit` | `audit_sql.py`，不连库 | 无需 |
| b 只读连库预检（可选） | 每批先 `EXPLAIN` 看索引/分区是否命中，再同条件 `COUNT(*)` 与 `row_cap` 比较；结果三态 `not_run` / `ok` / `needs_split` | 不新增脚本，由执行者用只读账号跑 `EXPLAIN` + `COUNT(*)`（不出数、不写） | 需使用人员明确授权 |

- `precheck.db_readonly = not_run` **不等于通过**（与 `approval_scope=static-redlines-only` 一致）：使用者要求「完全不联库」时留 `not_run` 并如实记录，不得口头当已预检；`needs_split`（全表扫或超过 `row_cap`）则缩小范围/提高拆批粒度后重出该批 SQL 并重新审计。
- 执行后回填每批 `rows_fetched`，按计划 `merge` 节在本机合并核对：`merge_key`；`additivity`（`COUNT(DISTINCT)`/中位数/比率等不可加指标必须回明细层重算，禁止跨批相加）；`reconcile`（各批 `rows_fetched` 之和 = 同条件全量 `COUNT(*)`，不一致先查覆盖缺口/重叠与查询截断）。

## 审计脚本

脚本位于**技能目录**下的 `scripts/`，不是当前工作目录。按项目 cwd 直接写相对路径会找不到文件；用绝对路径，或先 `cd` 到技能目录：

```bash
# 通用写法：SKILL_DIR = 本技能所在目录（skill_view 返回的 skill_dir）
python "$SKILL_DIR/scripts/audit_sql.py" --file query.sql --intent auto
# Windows 本机安装后的实际路径（示例）
python "C:/Users/<user>/AppData/Local/hermes/skills/sql-audit/scripts/audit_sql.py" --file query.sql --intent auto
```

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
output 路径的 `0` 在文本里打印为 `OUTPUT_PASS`：只代表**脚本输出规则**通过，不代表可执行；脚本要被执行，必须先改走 `--intent execute` 重新审计。
`--json` 另带四个机器可读字段：`verdict_label`（`OUTPUT_PASS` 或原 verdict）、`execution_approved`（仅 execute 路径无命中时为 true）、`requires_execute_audit`（其取反）、`approval_scope`（恒为 `static-redlines-only`）；v0.4.0 起还带 `auditor_version`、`body_sha256`（正文哈希）与 `suppressed`（被白名单豁免的存量 WARN）；v0.5.0 起传入 `--baseline` 时还带 `column_check`（输出列名比对结果，见下）。
脚本只做静态词法/结构审计（不限数据库类型，不需要数据库连接）；无法解析的动态拼接、存储过程内部逻辑仍需人工补充审计。

### 存量 WARN 白名单 / 声明校验 / 证据留档（v0.4.0）

```bash
# 存量 WARN 白名单：每行 `RULE` 或 `RULE:table1,table2`，# 起注释；不指定时自动读 cwd 的 .sql-audit-whitelist
python scripts/audit_sql.py --file report.sql --intent output --whitelist .sql-audit-whitelist
# 校验交付脚本顶部的声明与正文是否一致（一致 0 / 不一致或缺失 2；只查完整性，不重新判定）
python scripts/audit_sql.py --file report.audited.sql --verify-header
# 把本次审计追加留档为 JSONL 的一行
python scripts/audit_sql.py --file report.sql --intent output --write-evidence audit-evidence.jsonl
```

- **白名单只豁免 WARN，永远不豁免 BLOCKED**（列出 BLOCKED 规则会被忽略并在提示里说明）。`RULE` 一行 = 整条规则豁免；`RULE:table` = 仅当该条 WARN 涉及的表**全部**在列表内才豁免（表名按 SQL 中的标识符最后一段、不区分大小写；新增表仍会重新 WARN）。被豁免的条目仍打印在文本「白名单已豁免」与 JSON `suppressed` 里，`verdict`/退出码按豁免后的命中计算。
- **白名单是存量债务台账**，不是放行新问题的捷径：新写的 SQL 不靠加白名单过关；execute 路径的 BLOCKED 红线没有白名单通道。表级豁免只对带表名的规则（`SAME-TABLE-MULTI-REF-OUTPUT`、`MULTI-TABLE-JOIN*`、`MIXED-RAW-TABLE-JOIN`、`MULTI-DAY-*`、`NO-FILTER-SCAN`）生效，其余规则只能用整条 `RULE` 形式。
- **正文 sha256**：声明里带 `-- 正文 sha256: <64 位 hex>`（按**去掉声明头后的正文**计算；BOM、行尾换行风格、首尾空行归一，其余逐字比对），并附 `--verify-header` 校验命令。正文任何改动即 MISMATCH（退出码 2，视为未审，需重新审计）。声明仍可被整体删除或伪造，所以它仍是 L2 留痕而不是门禁。
- **证据留档**：`--write-evidence <jsonl>` 追加一行 JSON（`schema: sql-audit-evidence/1`、`timestamp`、`exit_code`、`body_sha256`、`file`、`input_mode`、`context`、`whitelist`、`auditor_version`、`verdict`、`findings`、`suppressed`）；写入失败返回退出码 3，不静默丢证据。

### 列名与别名保真（v0.5.0）

**改写使用人员给出的 SQL，或对已生成的 SQL 继续派生/修改（换口径、拆批、加条件、改写法、加减列等），输出列名与别名一律保持原样；没有使用人员明确要求改名，不得改名。** 这是保真约束（命中 WARN，不是安全红线）：

- 不得擅自做的事：把 `a AS x` 改成 `a AS y` 或删掉别名变成 `a`；给裸列凭空加别名；把别名改成更“规范”的拼写；合并或拆分已有输出列；调换已有列的相对顺序（下游按位置取数会错位）。
- 允许做的事：**在末尾追加新列**（对照列、标记列等），原有列名与顺序不动；表达式内部写法可以改（如化简 `CASE`），但输出列名/别名必须与基线逐字一致。
- 确需改名：先说明原因，并给出**「原名 → 新名」逐列对照**，取得使用人员明确确认后再改，并把改名原因写进脚本注释。
- 两条来源同等适用：使用人员给的 SQL 以**原脚本**为基线；助手自己生成的 SQL 以**上一版**为基线（派生前先把上一版落盘保存，之后每次派生都拿它比）。

**静态比对（可选但推荐）**：

```bash
python scripts/audit_sql.py --file derived.sql --intent output --baseline original.sql
```

- 基线列在派生脚本里缺失或改名 → WARN `COLUMN-NAME-DRIFT`（报出基线列、派生列与新增列）；末尾追加列、列序变化只记入 `notes`，不算命中。基线或派生脚本里带 `-- SQL-AUDIT:` 声明头会先自动剥离再比对。
- 任一侧无法静态提取输出列名（`SELECT *`、`别名.*`、多语句、非 SELECT）→ WARN `COLUMN-NAME-UNPARSED`，**不得当作“没改动”静默通过**，必须人工逐列核对。
- 只比**单条 SELECT 的最外层输出列名**（`WITH ... SELECT` 取主 SELECT；`UNION` 取第一个分支的列名）；列名比对不区分大小写与引号形式；没取别名的表达式用归一化后的表达式文本当列名（改写表达式写法会被视为列名变化）。
- `--json` 增带 `column_check`（仅传 `--baseline` 时出现）：`baseline_columns`、`candidate_columns`、`missing`、`added`、`reordered`、`baseline_ok`、`candidate_ok`、两侧原因与 `candidate_line`。
- 使用人员确认过的特殊改名：在白名单写整条 `COLUMN-NAME-DRIFT`（只豁免 WARN，不改判定，被豁免项仍出现在 `suppressed`）。

## 判定分级（所有语句类型都审）

| 级别 | 含义 | execute 路径 | output 路径 |
|---|---|---|---|
| BLOCKED | 禁止执行 / 禁止输出 | 命中即停，不得改写后偷偷执行 | 禁止产出这类脚本，先改写法 |
| WARN | 需使用人员确认后才能继续 | 说明命中项、原因、风险、优化方案并获确认 | 输出时附风险提示与前置要求 |
| PASS / OUTPUT_PASS | 可继续 | 允许执行（仅静态红线；仍建议小批量分次） | `OUTPUT_PASS`：允许输出，但**执行安全未认证** |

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
- WARN：`SELECT *`；**同一张原表被引用 ≥2 次（不论是否用 `WITH` 包住；自连接、多日 CTE、多日 UNION 分支都算，规则号 `SAME-TABLE-MULTI-REF-OUTPUT`）**；多表直接 JOIN 未用 `WITH`；多日 `IN`/OR；无过滤扫描；任何写操作（有 WHERE 也必须注明事务/回滚/影响行数预估，无 WHERE 标注高风险）；DDL/DCL/过程调用/未知语句。
- 反例（判 WARN，不再是 PASS——`WITH` 不保证物化，目标库可内联后把原表扫两遍）：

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

- 合规写法（单次扫描 + 条件聚合，原表只碰一次）：

```sql
SELECT def2,
       MAX(CASE WHEN dayidx = '2026-12-22' THEN dfmc END) AS dfmc_22,
       MAX(CASE WHEN dayidx = '2026-12-23' THEN dfmc END) AS dfmc_23
FROM yfkxsb_b
WHERE dayidx IN ('2026-12-22', '2026-12-23')
GROUP BY def2
HAVING COALESCE(MAX(CASE WHEN dayidx = '2026-12-22' THEN dfmc END), '#')
    <> COALESCE(MAX(CASE WHEN dayidx = '2026-12-23' THEN dfmc END), '#');
```

多日 `IN` 本身仍会命中 `MULTI-DAY-OUTPUT` 的 WARN，这是可接受的：一次扫描远优于两次扫描再 JOIN。若表极大且分区键就是日期，改为按日分两次小批量查询、取回本机后比较。

## 交付脚本：执行前置声明

交付给使用人员的 `.sql` 要带脚本头声明（WARN、BLOCKED、`OUTPUT_PASS` 都必须带）：

```bash
python scripts/audit_sql.py --file report.sql --intent output --emit-header                    # 只打印声明
python scripts/audit_sql.py --file report.sql --intent output --header-out report.audited.sql  # 写出带声明副本
```

声明形如：

```sql
-- SQL-AUDIT: WARN [SAME-TABLE-MULTI-REF-OUTPUT] 意图=output
-- 审计器：sql-audit 0.5.0
-- 执行安全：未认证（output 只审脚本写法）；WARN 与 OUTPUT_PASS 都不等于可执行
-- 执行前必须：python scripts/audit_sql.py --file report.sql --intent execute
-- 正文 sha256: 1f6270377605eeaa39240f7556165f481767629ff50f10740d2dff0025199522
-- 声明校验：python scripts/audit_sql.py --file report.sql --verify-header
-- 本声明由 sql-audit 生成，改动 SQL 后需重新审计
```

审计器本身只读，**不修改被审计的原文件**；`--header-out` 指向输入文件会被拒绝（退出码 3）。声明里不放行号（行号随编辑漂移），只放规则号与重审命令，拿到脚本的人可原样复现审计；`--json` 时声明以 `header` 数组返回，便于交付流程自动拼接。`-- 正文 sha256` 行给出正文指纹（不含声明头），接收方可用 `--verify-header` 核对脚本审计后有没有被改过；这个校验只证明「与审计时一致」，不证明审得对，声明本身也可被伪造或删除。

**`--header-out` 会改编码，交付前先想清楚**：副本统一按 UTF-8（无 BOM）写出，换行跟随运行平台默认（Windows 为 CRLF，Linux/macOS 为 LF）。源文件是 GBK/GB18030 且含中文字面量（`WHERE name = '张三'`）时，接收方按本地编码打开会乱码，部分客户端把坏字节替换成 `?` 继续执行——查不到数据却不报错。面向本地编码环境交付时，优先只用 `--emit-header` 把声明打印出来（原文件不动、编码不变）；确实要给带声明的文件，先确认接收方按 UTF-8 读取。

## 自动识别“是否为执行 SQL 的操作”

`scripts/sql_guard_hook.py` 是执行前门禁，可挂到 Agent 的 PreToolUse 钩子（`hooks/claude_code_hooks.json` 为 Claude Code 示例）：

- 从即将执行的命令中自动识别数据库客户端（`sqlcmd`/`psql`/`mysql`/`sqlite3`/`duckdb`/`sqlplus`/`disql` 等）、脚本内驱动+执行调用（`dmPython`/`pyodbc`/`psycopg2`/`pymysql`/`oracledb`/`sqlite3.connect`/`duckdb.connect`/JDBC/`.execute(` 等）、以及带 `.sql` 参数的脚本/解释器（`python run_sql.py q.sql` 等）。
- 不是执行 SQL 的命令（编辑、`cat`、写文件、git 等）直接放行。
- 识别为执行 SQL 时提取 SQL（命令中的 SQL 字面量、heredoc、`.sql` 文件、脚本内 `.execute("...")` 字面量）并按 execute 路径审计：BLOCKED 拦截；WARN 按该 harness 的方言升级为「确认/人工审批」，**没有确认档的 harness（Codex、OpenCode）一律按拒绝处理**——WARN 不是执行许可；PASS 静默放行；无法提取 SQL 默认拦截（需先审计；显式设 `SQL_AUDIT_ALLOW_UNPARSED=1` 才放行）。
- 可通过环境变量 `SQL_AUDIT_EXEC_PATTERNS`（`:` 分隔正则）追加项目自定义的执行入口。
- 手动自检：`python scripts/sql_guard_hook.py --command "<命令>" [--cwd <目录>]`（非 Hook 环境用此方式，或先提取 SQL 再跑 `audit_sql.py`）。手动模式的退出码就是结论：`0` PASS / `1` WARN / `2` BLOCKED。
- **适配层只翻译协议，不重复审计逻辑。** 同一份 stdin 输入可用 `--format` 切换输出方言，**每个 harness 必须选对，选错等于静默放行**：

  | `--format` | 输出形状 | WARN 映射 | 用于 |
  | --- | --- | --- | --- |
  | `claude-code`（默认） | `hookSpecificOutput` JSON | `ask`（弹确认） | Claude Code |
  | `codex` | 同上 | **`deny`**（Codex 不支持 `ask`，会被判为钩子失败并继续执行） | Codex CLI |
  | `hermes` | `{"action": "block\|approve", "message": ...}` | `approve`（升级人工审批；Hermes 只认 action=block 或退出码 2） | Hermes Agent |
  | `generic-json` | `{"decision": "allow\|ask\|deny", "reason": ...}` | `ask` | 自研工作台 |
  | `exit-code` | stdout 空、原因走 stderr | 退出码 1 | 只能看退出码的适配层（如 OpenCode 插件） |

- `hooks/claude_code_hooks.json` 是 Claude Code 的就绪配置：替换 `C:/path/to/sql-audit` 为技能实际目录后合并进项目的 `.claude/settings.json`。注意它的 `matcher` 是 `"Bash"`，**只覆盖 Bash 工具里的命令**；执行若发生在别的工具（MCP 数据库服务器、其他 Agent 的执行工具）不会触发。Hermes / Codex / OpenCode 的就绪写法、装完必须做的验证（Codex 的 `/hooks` 信任、Hermes 的 `hooks test` + 真命令实测）见 `hooks/README.md`；OpenCode 插件在 `hooks/opencode/sql-audit.ts`。
- **门禁对 heredoc/echo 写文件本身不拦截，真正触发拦截的是命令文本或目标脚本里出现「解释器 + 数据库驱动特征 + 执行调用」**：实测 `cat > x.py <<'EOF' … SELECT * FROM t … EOF`、`cat > x.sql …` 均放行；但命令里（含 heredoc 内部按行切分后的某一行）出现 `python -c "…sqlite3…execute('SELECT * FROM t')…"` 这类文本就会被当执行审计并 BLOCKED；**驱动名单独出现就足够**——命令里带 `import dmPython`（没有任何 `.execute(`）也会被拦成「识别到 SQL 执行但无法静态提取 SQL 文本」。同理，运行 `python scripts/audit_sql.py --sql ...` 时钩子会读取审计器源码，因源码自身含驱动与 `execute` 字样而误拦（相对路径找不到该文件时反而不触发）。写含驱动执行示例的探针脚本改用 `write_file` 工具（不在钩子 `matcher` 覆盖内），再用 `python <探针绝对路径>` 运行——不要把探针正文直接塞进 `terminal` 的 heredoc/`-c`。
- **测试审计器自身也会被这道钩子拦**：`python scripts/audit_sql.py --file x.sql` 命中「解释器 + `.sql` 参数」被判为要执行 SQL，报「识别到 SQL 执行操作但无法静态提取 SQL 文本」；heredoc/命令里含两表引用的 SQL 文本则会被按 execute 审计并 BLOCKED（`SAME-TABLE-MULTI-REF`）。`--file` 不校验扩展名——探针用 `write_file` 落成 `.txt`、命令文本里不出现 `.sql` 就能正常跑；在 shell 里 `export SQL_AUDIT_ALLOW_UNPARSED=1` 无效，钩子读的是 Hermes 进程自己的环境变量而非子 shell 的。
- **命令包装盲区（未修复前按未拦截对待）**：`parse_segment_program` 只剥 `sudo`/`env` 等前缀，不识别 `rtk` 包装——`rtk psql -c "SELECT * FROM t"` 会放行（RTK 会把 `psql` 改写为 `rtk psql`）；`sh -c "psql ..."`/`bash -c "psql ..."` 中紧贴引号的 `psql` 也匹配不到 `SQL_CLIENT_RE` 的边界字符集。与改写类钩子共存时先确认命令到达门禁前是否已被改写：Hermes shell hook 作为 first-party observer 先于插件钩子看到原始命令；OpenCode 目录插件同在 `execute.before` 上按加载顺序原地改 `command`，`rtk.ts` 先加载就会把 `psql` 改掉再交给 `sql-audit.ts`。
- 具体某家 harness 的配置文件字段以该产品当前文档为准；本技能只预置已核对过的写法，其余不猜——**未验证的钩子等于没有钩子**，只是看起来接上了。Hermes / OpenCode / Codex 的可复现部署与验收步骤（含免 TTY 授权、免重启生效、`opencode plugin list` 不列目录插件这类验收陷阱）见 `references/harness-hooks.md` 的「部署与验收」节。
- **接非 Claude Code 的 harness 前先读 `references/harness-hooks.md`**：四家（Claude Code / Codex / OpenCode / Hermes）的载体、阻塞语义、静默失效点，以及「WARN 不能统一按 ask 处理」的方言映射——Codex 不支持 `ask`，会标记钩子失败后继续执行，等于净放行；它的非 managed 钩子还必须先 `/hooks` 信任，否则被跳过。挂不上时的 L0–L4 降级阶梯也在该文件。

**没有钩子的环境必须明确降级，不能假装已拦截。** harness 不支持外部命令钩子时，既没有自动拦截也没有告警：每次执行前手动跑 `scripts/audit_sql.py --file <sql> --intent execute` 并把输出贴出来，交付时用 `--emit-header` 把结论写进脚本头。没有 hook 就等于控制点在人，不能声称“已拦截”。

## 拦截强度分级：哪些是真拦截，哪些只是留痕

| 级别 | 手段 | 能不能真的挡住 | 边界 |
| --- | --- | --- | --- |
| L0 | 数据库只读身份/只读账号 | **能**（唯一与 SQL 内容无关的兜底） | 所有写操作都会失败，与客户端、harness、是否绕过 AI 无关 |
| L1 | 统一安全执行器（wrapper + 参数白名单） | **能** | 只覆盖走该入口的执行，绕过入口即失效 |
| L2 | 交付闸门：`--emit-header` + 交付时贴审计输出与退出码 | **不能** | 留痕，不是门禁；没有执行者去检查 |
| L3 | 仓库 pre-commit / CI 扫描入库的 `.sql` | 部分 | 只覆盖提交进仓库的脚本，不覆盖临时执行 |
| L4 | 声明层：AGENTS.md / 技能纪律 / 对话强调 | **不能** | 仍是提示词，模型可以选择不照做 |
| — | PreToolUse 钩子（`sql_guard_hook.py`） | **能**（在该 harness、该工具范围内） | 只覆盖钩子挂到的工具与命令形状；MCP 数据库工具、GUI 客户端、别人机器上的执行都不在其内 |

**L2 条款（交付闸门）**：

1. 交付 `.sql` 必须带 `--emit-header` 生成的声明，`OUTPUT_PASS` / `WARN` / `BLOCKED` 一律要带；不带声明的脚本视为未审。
2. 交付时把审计输出与退出码一起贴出（`0` PASS 或 OUTPUT_PASS / `1` WARN / `2` BLOCKED）。只贴结论不贴退出码、或只口头说“已审”，都算没审。
3. 声明记录“当时是什么结论”与正文 sha256（`--verify-header` 可查出审后改动）；改动 SQL 后必须重新审计；声明里刻意不放行号（行号会漂移）。哈希只能发现改动、不阻止改动，声明本身也可被整份伪造或删除。
4. 贴出的 `OUTPUT_PASS` 只证明脚本写法过审，**不证明可以执行**；执行前必须再走一次 `--intent execute`。

**L4 条款（声明层）**：

1. AGENTS.md、记忆、对话里的强调都只是提示词，**不得据此声称“已拦截”**；它们只提高“模型会先审计”的概率。
2. 声明层只沿「git 根 → 当前目录」的 AGENTS.md 链加载，换项目、换工作目录即失效；文件过长会被上下文预算截断，注入扫描命中时整份文件会被替换成 `[BLOCKED: ...]` 而不加载。
3. 声明层能约束“愿不愿意先审计”，不能约束“命令是否真的被执行”。要真的挡住，必须有 L0/L1，或该 harness 上的钩子。
4. 既没有钩子、也没有 L0/L1 时，按 L2 逐条手动审计，并**明确告知使用者当前是「无自动拦截」状态**——把 L4 当门禁是最常见也最危险的误报。

## 工作区规则文件（声明层，可选）

```bash
python scripts/ensure_agents_rule.py --workspace .                   # 默认只读：PRESENT / NEEDS_UPDATE / NEEDS_ADD / NO_FILE
python scripts/ensure_agents_rule.py --workspace . --ensure          # 补齐：缺则追加、旧版则原地替换，写前备份
python scripts/ensure_agents_rule.py --workspace . --ensure --create # 文件不存在时才新建
```

状态与退出码：`PRESENT`=0（已是最新，或检测到手写规则无法判版本、未改动）、`NEEDS_UPDATE`=1（规则块版本落后，`--ensure` 原地替换）、`NEEDS_ADD`=1（缺规则块）、`NO_FILE`=1（不存在，新建必须显式 `--ensure --create`）、`2`=错误（磁盘根目录、二进制/UTF-16、标记写了 BEGIN 缺 END 等）。`--apply` 是 `--ensure` 的兼容别名。

规则块带 `<!-- SQL-AUDIT-RULE:VERSION N -->` 版本号，所以技能升级后旧块会被识别为 `NEEDS_UPDATE` 并刷新，而不是被当成“已存在”跳过；替换只动 BEGIN..END 之间，文件其余内容和原编码（UTF-8/GBK）、BOM、换行风格都保留，备份为 `<原文件>.bak-YYYYmmdd-HHMMSS`。手写规则（不含标记）只报 `PRESENT` 不改写。

**这是声明层，不是门禁**：写进 AGENTS.md 的规则不会拦截任何命令，能不能生效取决于 AI 是否加载了本技能并照做；真正的自动拦截只有 `scripts/sql_guard_hook.py` 挂成的 PreToolUse 钩子。没挂 hook 的环境必须逐条手动审计，不能声称“已拦截”。

## 执行纪律

- 审计是执行/输出前的强制前置步骤，不是出问题后的解释。
- **任何 WARN 都不等于执行安全，`OUTPUT_PASS` 也不等于。** 脚本要被执行，必须重新跑一次 `--intent execute`；`execution_approved` / `requires_execute_audit` / `approval_scope` 是这个判定的机器可读版本，`approval_scope` 恒为 `static-redlines-only`——行数、锁、账号权限、运行时长都不在覆盖范围。
- 用户催促“先跑一下看看”不能跳过审计；BLOCKED 时只能说明命中项、原因、风险与可选优化，交使用人员决定。
- 使用人员确认修改方案后，对**新** SQL 重新审计；不得在未重新审计的情况下执行改写后的 SQL。
- **列名与别名保真**：改写用户给的 SQL 或派生已生成的 SQL，没有明确要求不得改输出列名/别名；交付派生脚本前用 `--baseline <原脚本>` 重审，命中 `COLUMN-NAME-DRIFT` / `COLUMN-NAME-UNPARSED` 属于 WARN，必须向使用人员说明（含「原名 → 新名」对照）并获确认。
- 审计只覆盖文本可见的 SQL；动态拼接、存储过程/函数内部、视图定义、触发器内部逻辑需要显式提供定义或由使用人员确认，不能默认为安全。

## 打包发布

ZIP 只打包技能目录本身，禁止把任何工作区的 `AGENTS.md` / `CLAUDE.md` 打进技能包：

```text
sql-audit/
├── SKILL.md
├── README.md
├── PROMPT.md                    # 发布用提示词模板（仓库根；技能运行时不需要）
├── scripts/
│   ├── audit_sql.py
│   ├── sql_guard_hook.py
│   └── ensure_agents_rule.py
├── hooks/
│   ├── README.md
│   ├── claude_code_hooks.json
│   ├── dsh/                     # DeepSeek Harness 插件（index.js + cordis.patch.yml + locale/ + icon.svg）
│   │   └── test/                # DSH 钩子自测（dsh-hook.test.mjs）
│   └── opencode/
│       └── sql-audit.ts
├── templates/
│   └── execution-plan.md        # execute 路径拆解计划模板（批次审计字段 + 预检两层 + 合并节）
├── references/
│   └── harness-hooks.md
└── tests/
    └── test_audit.py
```

**这份技能有两个副本**：git 仓库（源码，本机 `D:\GitHub.com\sql-audit`）与 `%LOCALAPPDATA%\hermes\skills\sql-audit\`（Hermes 真正加载的部署副本）。只改部署副本会被下一次同步覆盖，只改仓库则 Hermes 里跑的仍是旧版：**改仓库 → 拷到部署副本（含 `references/`、`hooks/opencode/` 等子目录）→ 逐个 `cmp -s` 比对 → 在部署副本里跑 `python -m unittest discover -s tests`**，再用 `skill_view` 确认 `readiness_status: available`。新增文件必须同时补进上面的目录树——树里漏一项，照它打包就会少文件。**给声明头新增摘要/校验字段时，哈希必须按「去掉声明头之后的正文」计算**（声明头以首行 `-- SQL-AUDIT:` 开头、末行 `-- 本声明由 sql-audit 生成` 收尾，末行必须永远留在最后），否则 `--header-out` 一写入声明就改变哈希、自指失配；比对前先归一化 BOM 与 CRLF/LF（Windows 写文件默认产 CRLF），不然同一份文件会被判成不一致。

## 发布物料

`PROMPT.md`（仓库根，技能运行时不读取）是给**没装技能、没挂钩子**的使用者复制粘贴的提示词，分四版：极简（一段话，贴对话开局）、标准（意图判定 + 红线清单 + 两条路径做法 + 交付格式 + 纪律，可放进系统提示词/AGENTS.md）、带脚本（让 AI 实跑 `audit_sql.py` 并贴退出码）、English。写模板的硬约束：

1. 引用的规则号必须从 `scripts/audit_sql.py` grep 核对（`SAME-TABLE-MULTI-REF-OUTPUT`、`EXEC-UNBOUNDED-WRITE`、`CARTESIAN`、`SELECT-STAR` 等），不要凭记忆写——错误的规则号接收方无法复现，等于把模板写成谣言。
2. 命令示例必须先实跑，把真实退出码和真实声明头写进模板：output 路径的通过是 `OUTPUT_PASS [无命中]`，不是 `PASS`；`DELETE FROM t --intent execute` 是 BLOCKED/退出码 2。
3. 模板开头必须写明它属于 L4 声明层、不构成拦截，并给出 L0/L1/钩子的替代路径——否则收到模板的人会以为已经受保护。

市场填表：`description` 一行 ≤60 字符、以 `Use when …` 起头；GitHub About ≤350 字符；topics 覆盖 harness 名（claude-code / codex-cli / opencode / hermes-agent / dsh）与 data-safety；发布前确认仓库有 LICENSE，且 `SKILL.md` frontmatter 的 `version` 与 README 变更记录同步。
