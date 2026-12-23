# sql-audit

通用 SQL 执行前审计技能，不绑定数据库类型。适用于 MySQL、Oracle、达梦、SQL Server、PostgreSQL、SQLite、DuckDB 等。

目标：在 SQL 被 **执行** 或 **输出** 之前，先识别意图，再审计所有语句类型（查询、写入、DDL、DCL、过程调用、多语句脚本）。

## 安装

把本仓库作为一个技能目录使用，例如：

```text
<skills-dir>/sql-audit/
├── SKILL.md
├── scripts/
├── hooks/
└── tests/
```

Claude Code 用户可以把 `hooks/claude_code_hooks.json` 合并到项目的 `.claude/settings.json`，并把命令里的 `C:/path/to/sql-audit` 替换为本仓库的实际路径。

其他 Agent 没有同类命令 Hook 时，使用手动自检：

```bash
python scripts/sql_guard_hook.py --command "<即将执行的命令>" --cwd <工作目录>
```

## 两种路径

| 意图 | 判定 | 处理 |
|---|---|---|
| `execute` | 要连库跑 SQL、取数、导出、对账 | 小批量多次执行，数据拉回本机后用代码做等价关联/比较/聚合 |
| `output` | 只输出 SQL 脚本，AI 不执行 | 允许 `WITH ... AS` 分步写法，禁止笛卡尔积 |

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
```

退出码：`0` PASS，`1` WARN（需人工确认），`2` BLOCKED（不得执行），`3` 用法/读取错误。

## 审计范围

- 查询：`SELECT`、`WITH`、子查询、`UNION`
- 写入：`INSERT`、`UPDATE`、`DELETE`、`MERGE`、`REPLACE`
- DDL：`CREATE`、`ALTER`、`DROP`、`TRUNCATE`、`RENAME`
- DCL：`GRANT`、`REVOKE`
- 过程/控制：`CALL`、`EXEC`、过程块
- 多语句脚本逐条审计，任一条 BLOCKED 则整体 BLOCKED

执行路径重点拦截：无 `WHERE` 的 `UPDATE`/`DELETE`、DDL/DCL、`SELECT *`、同一张原表多次引用、笛卡尔积。输出路径允许 `WITH ... AS` 分步写法，但仍禁止笛卡尔积。

## 工作区规则文件（可选）

```bash
python scripts/ensure_agents_rule.py --workspace .                  # 只读检查：PRESENT / NEEDS_ADD / NO_FILE
python scripts/ensure_agents_rule.py --workspace . --apply          # 追加规则并自动备份
python scripts/ensure_agents_rule.py --workspace . --apply --create # 目标文件不存在时新建
```

默认不修改任何文件。`--apply` 会保留原文件编码，并备份为 `<原文件>.bak-YYYYmmdd-HHMMSS`。

## 测试

```bash
python -m unittest discover -s tests -v
```

## 边界

`audit_sql.py` 只做静态词法/结构审计，不连接数据库，不依赖特定数据库方言。动态拼接 SQL、存储过程/函数内部、视图定义、触发器内部逻辑，需要显式提供定义或由使用人员确认，不能默认为安全。
