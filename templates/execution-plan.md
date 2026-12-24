# 执行计划模板（execute 路径）

`sql-audit` 技能 execute 路径的交付物模板：**先出计划 → 每批单独审计 → 逐批取数 → 本机合并核对**。
`output` 意图不要求本模板。计划本身只是留痕（L2），不代表执行已获批准；每批 SQL 仍须以 `audit_sql.py --intent execute` 的结论为准。

## 一、计划头

| 字段 | 说明 |
|---|---|
| `intent` | 固定 `execute` |
| `request` | 使用人员原始请求（一句话） |
| `split_reason` | 为什么这样拆批（按日 / 按主键区间 / 按分区） |
| `source_table` | 涉及的原表（每批只碰一张原表） |

## 二、批次表（每批一行，必须各自过审计）

| 字段 | 说明 | 必填 |
|---|---|---|
| `batch_id` | b1、b2… | 是 |
| `sql_file` | 该批 SQL 的落盘 `.sql` 路径（不能把 SQL 内联进命令） | 是 |
| `out_file` | 取回本机的落盘文件（CSV / SQLite / DuckDB / JSON） | 是 |
| `table` / `select_cols` | 原表、显式列（禁止 `*`） | 是 |
| `filter` | 顶层 WHERE 条件（日期 / 主键 / 分区键） | 是 |
| `batch_key` | 切分键（如 `dayidx`、主键列） | 是 |
| `coverage` | 本批覆盖区间，写清开闭（如 `dayidx = '2026-12-22'`、`id >= 100 AND id < 200`） | 是 |
| `row_cap` | 单批返回上限（LIMIT / FETCH / ROWNUM / 游标批大小） | 是 |
| `audit` | 该批 `audit_sql.py --intent execute --json` 的 `verdict` / 退出码 / 命中规则号 | 是 |
| `precheck` | 预检两层结果：`static`（静检） + `db_readonly`（`not_run` / `ok` / `needs_split`） | 是 |
| `rows_fetched` | 实际取回行数；执行后回填，未执行为 `null` | 执行后 |

硬约束：

1. 任一批缺 `audit` 字段，或 `audit.exit_code = 2`（BLOCKED）→ **整份计划不得执行**。
2. 某批 SQL 改动后，该批 `audit` 与 `precheck` 作废，须重跑并更新计划后再执行。
3. `precheck.db_readonly = not_run` **不等于通过**：它只表示未获授权做只读连库预检，不得口头当作已预检。
4. 批次间 `coverage` 不得重叠，合并后要覆盖需求的全区间；有缺口或重叠必须在计划里写明理由。
5. 每批只碰一张原表、显式列、单日或单区间；写操作、DDL、DCL 不进入本计划（交使用人员决定）。

## 三、预检两层

| 层 | 做什么 | 方式 | 授权 |
|---|---|---|---|
| a 静检（必做） | 词法/结构审计：危险写法、同表多引用、多日扫描、无过滤扫描等 | `python <技能目录>/scripts/audit_sql.py --file <batch.sql> --intent execute --json`，不连库 | 无需 |
| b 只读连库预检（可选） | 对每批先看 `EXPLAIN`（索引/分区裁剪是否命中），再跑同条件 `COUNT(*)` 与 `row_cap` 比较 | 不新增脚本；只用只读账号跑 `EXPLAIN` 与 `COUNT(*)`，不出数、不写；须使用人员明确授权 | 需授权，可省 |

b 层结果三态：

- `not_run`：未授权或使用者要求彻底不联库；**不等于通过**，计划里如实记录。
- `ok`：执行计划走索引或分区裁剪，且同条件 `COUNT(*)` ≤ `row_cap`。
- `needs_split`：全表扫或行数超过 `row_cap` → 缩小范围 / 加分区键 / 提高拆批粒度，重出该批 SQL 并重新审计。

静态审计的覆盖范围以 `--json` 里的 `approval_scope`（恒为 `static-redlines-only`）为准；行数、锁、账号权限、运行时长只有 b 层能提供依据。

## 四、示例

```yaml
intent: execute
request: "对账 2026-12-22 与 2026-12-23 的 yfkxsb_b.def2/dfmc 差异，取回本机比较"
split_reason: "同一原表按 dayidx 拆两批，库内每次只扫单日"
source_table: yfkxsb_b
batches:
  - batch_id: b1
    sql_file: sql/q_20261222.sql
    out_file: out/b1_20261222.csv
    table: yfkxsb_b
    select_cols: [def2, dfmc]
    filter: "dayidx = '2026-12-22'"
    batch_key: dayidx
    coverage: "dayidx = '2026-12-22'"
    row_cap: 5000
    audit: {verdict: PASS, exit_code: 0, rules: []}
    precheck: {static: done, db_readonly: not_run}
    rows_fetched: null
  - batch_id: b2
    sql_file: sql/q_20261223.sql
    out_file: out/b2_20261223.csv
    table: yfkxsb_b
    select_cols: [def2, dfmc]
    filter: "dayidx = '2026-12-23'"
    batch_key: dayidx
    coverage: "dayidx = '2026-12-23'"
    row_cap: 5000
    audit: {verdict: PASS, exit_code: 0, rules: []}
    precheck: {static: done, db_readonly: not_run}
    rows_fetched: null
merge:
  merge_key: [def2]
  additivity: additive          # 含不可加指标时在此列出列名并写明「回明细层重算」
  reconcile: "sum(rows_fetched) = 同条件全量 COUNT(*)"
```

（示例中的 SQL 仅示意，实际每批 SQL 需自己落盘并单独审计；`audit` 字段必须来自真实运行结果，不得照抄示例里的 PASS。）

## 五、合并节（执行后）

| 字段 | 说明 |
|---|---|
| `merge_key` | 本机合并用的键（一个或多个列） |
| `additivity` | 可加性声明：默认 `additive`；含 `COUNT(DISTINCT)`、中位数、比率等不可加指标时列出列名并写明「回明细层重算」，禁止跨批结果直接相加 |
| `reconcile` | 核对口径：各批 `rows_fetched` 之和 = 同条件全量 `COUNT(*)`（或按批次覆盖的分区/主键区间合计）；不一致时先查覆盖缺口/重叠与查询是否被截断 |
