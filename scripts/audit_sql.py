#!/usr/bin/env python3
"""sql-audit: dialect-agnostic static audit for SQL before execution or output.

Stdlib only. Exit codes: 0 PASS, 1 WARN, 2 BLOCKED, 3 usage/read error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Optional

AUDITOR_VERSION = "0.5.0"


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    level: str          # BLOCKED / WARN
    rule: str           # short rule id + label
    line: int
    snippet: str
    reason: str
    risk: str
    suggestions: list[str] = field(default_factory=list)
    tables: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "level": self.level,
            "rule": self.rule,
            "line": self.line,
            "snippet": self.snippet,
            "reason": self.reason,
            "risk": self.risk,
            "suggestions": self.suggestions,
            "tables": self.tables,
        }


@dataclass
class AuditResult:
    intent: str
    intent_reason: str
    intent_signals: list[str]
    statement_types: list[dict[str, Any]]
    findings: list[Finding]
    notes: list[str]
    suppressed: list[Finding] = field(default_factory=list)
    column_check: Optional[dict[str, Any]] = None

    @property
    def verdict(self) -> str:
        if any(f.level == "BLOCKED" for f in self.findings):
            return "BLOCKED"
        if any(f.level == "WARN" for f in self.findings):
            return "WARN"
        return "PASS"

    @property
    def verdict_label(self) -> str:
        """Display label.

        An output-path PASS is labelled OUTPUT_PASS: it means only that the
        script obeys script-output rules, never that it is safe to execute.
        """
        if self.intent == "output" and self.verdict == "PASS":
            return "OUTPUT_PASS"
        return self.verdict

    @property
    def execution_approved(self) -> bool:
        """True only when an execute-path audit found no findings.

        Scope is static red lines only (no SELECT *, no repeated physical
        table, no WHERE-less write, no DDL/DCL, no cartesian product).
        Row counts, locks, account privileges and runtime cost are NOT covered.
        """
        return self.intent == "execute" and self.verdict == "PASS"

    @property
    def requires_execute_audit(self) -> bool:
        return not self.execution_approved

    def to_dict(self) -> dict[str, Any]:
        data = {
            "auditor_version": AUDITOR_VERSION,
            "verdict": self.verdict,
            "verdict_label": self.verdict_label,
            "intent": self.intent,
            "intent_reason": self.intent_reason,
            "intent_signals": self.intent_signals,
            "execution_approved": self.execution_approved,
            "requires_execute_audit": self.requires_execute_audit,
            "approval_scope": "static-redlines-only",
            "statement_types": self.statement_types,
            "findings": [f.to_dict() for f in self.findings],
            "suppressed": [f.to_dict() for f in self.suppressed],
            "notes": self.notes,
        }
        if self.column_check is not None:
            data["column_check"] = self.column_check
        return data


# ---------------------------------------------------------------------------
# SQL masking / splitting
# ---------------------------------------------------------------------------

def mask_sql(sql: str) -> str:
    """Replace comments and single-quoted strings with spaces, preserving
    length and newlines so offsets/line numbers stay aligned with the source."""
    out = list(sql)
    n = len(sql)
    i = 0
    while i < n:
        c = sql[i]
        if c == "'":
            j = i + 1
            while j < n:
                if sql[j] == "'":
                    if j + 1 < n and sql[j + 1] == "'":
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            j = min(j, n)
            for k in range(i, j):
                if out[k] not in "\r\n":
                    out[k] = " "
            i = j
        elif c == "-" and i + 1 < n and sql[i + 1] == "-":
            j = sql.find("\n", i)
            if j == -1:
                j = n
            for k in range(i, j):
                if out[k] not in "\r\n":
                    out[k] = " "
            i = j
        elif c == "/" and i + 1 < n and sql[i + 1] == "*":
            j = sql.find("*/", i + 2)
            j = n if j == -1 else j + 2
            for k in range(i, j):
                if out[k] not in "\r\n":
                    out[k] = " "
            i = j
        elif c == "$" and re.match(r"\$[A-Za-z_]*\$", sql[i:]):
            m = re.match(r"\$[A-Za-z_]*\$", sql[i:])
            tag = m.group(0)
            j = sql.find(tag, i + len(tag))
            j = n if j == -1 else j + len(tag)
            for k in range(i, j):
                if out[k] not in "\r\n":
                    out[k] = " "
            i = j
        else:
            i += 1
    return "".join(out)


def compute_depths(masked: str) -> list[int]:
    """Depth before each character."""
    depths: list[int] = []
    level = 0
    for ch in masked:
        if ch == "(":
            depths.append(level)
            level += 1
        elif ch == ")":
            level = max(0, level - 1)
            depths.append(level)
        else:
            depths.append(level)
    return depths


def split_statements(masked: str) -> list[tuple[int, int]]:
    """Split on semicolons at paren depth 0. Returns (start, end) spans."""
    spans: list[tuple[int, int]] = []
    level = 0
    start = 0
    for i, ch in enumerate(masked):
        if ch == "(":
            level += 1
        elif ch == ")":
            level = max(0, level - 1)
        elif ch == ";" and level == 0:
            spans.append((start, i))
            start = i + 1
    if start < len(masked):
        spans.append((start, len(masked)))
    # drop whitespace-only spans
    result: list[tuple[int, int]] = []
    for a, b in spans:
        seg = masked[a:b]
        if seg.strip():
            lead = len(seg) - len(seg.lstrip())
            trail = len(seg) - len(seg.rstrip())
            result.append((a + lead, b - trail))
    return result


def line_at(sql: str, offset: int) -> int:
    return sql.count("\n", 0, max(0, offset)) + 1


def snippet_at(sql: str, offset: int, limit: int = 140) -> str:
    line_start = sql.rfind("\n", 0, offset) + 1
    line_end = sql.find("\n", offset)
    if line_end == -1:
        line_end = len(sql)
    text = sql[line_start:line_end].strip()
    if not text:
        text = sql.strip().splitlines()[0] if sql.strip() else ""
    return text[:limit] + ("…" if len(text) > limit else "")


# ---------------------------------------------------------------------------
# Intent classification
# ---------------------------------------------------------------------------

_DATE_LITERAL = re.compile(
    r"'(?:19|20)\d{2}(?:[-/]?\d{2}[-/]?\d{2}|\d{4})'|\b(?:19|20)\d{6}\b|\b(?:19|20)\d{2}-\d{2}-\d{2}\b"
)

_DB_EXEC_RE = re.compile(
    r"(?i)\b("
    r"dmpython|dmPython|pyodbc|psycopg2?|pymysql|mysql\.connector|mariadb|"
    r"cx_Oracle|oracledb|sqlite3|duckdb|sqlalchemy|jaydebeapi|"
    r"jdbc|drivermanager|getconnection|sqlconnection|dmconnection|"
    r"cursor\s*\(|\.execute\s*\(|\.executemany\s*\(|executenonquery|executereader|"
    r"sqlcmd|psql|mysql|mariadb|sqlite3|duckdb|sqlplus|disql|dmsql|isql|bsql|osql|gsql|"
    r"db2|clickhouse-client|obclient|cqlsh|bteq"
    r")\b"
)

_SQL_FILE_RE = re.compile(r"(?i)[\w./\\-]+\.sql\b")

_EXEC_VERBS = re.compile(
    r"(执行|运行|实跑|跑一下|跑一下看|跑数|跑这个|跑该|跑脚本|跑\s*sql|跑SQL|"
    r"查一下|查询|取数|拉取|导出结果|导出数据|导出|对账|比对|验证数据|验证结果|"
    r"\brun\b|\bexecute\b|\bquery\b|\bexport\b)", re.I
)
_OUTPUT_VERBS = re.compile(
    r"(不要执行|不执行|别执行|勿执行|仅输出|只输出|仅生成|只生成|只写|仅写|"
    r"(输出|生成|写|编写|发|给我).{0,12}(sql|SQL|脚本)|"
    r"script\s+only|only\s+output|do\s+not\s+(?:run|execute)|don'?t\s+(?:run|execute))", re.I
)


def classify_intent(text: str | None, default: str = "execute") -> tuple[str, str, list[str]]:
    """Return (intent, reason, signals) for a free-form request/command text."""
    if not text or not text.strip():
        return default, "无上下文信息，按执行路径保守处理", []
    output_hits = sorted({m.group(0) for m in _OUTPUT_VERBS.finditer(text)})
    exec_hits = sorted({m.group(0) for m in _EXEC_VERBS.finditer(text)})
    db_hits = sorted({m.group(0) for m in _DB_EXEC_RE.finditer(text)})
    sql_files = sorted({m.group(0) for m in _SQL_FILE_RE.finditer(text)})

    output_score = 3 * len(output_hits)
    exec_score = 2 * len(exec_hits) + 2 * len(db_hits)
    if sql_files and re.search(r"(?i)\b(cat|echo|edit|vim|vi|nano|tee|写入|写文件|生成文件)\b", text):
        output_score += 1

    explicit_negative = bool(re.search(
        r"(不要执行|不执行|别执行|勿执行|do\s+not\s+(?:run|execute)|don'?t\s+(?:run|execute))", text, re.I))
    output_only = bool(re.search(r"(仅输出|只输出|仅生成|只生成|只要脚本|script\s+only|only\s+output)", text, re.I))

    signals = []
    if output_hits:
        signals.append("输出意图词:" + ",".join(output_hits[:4]))
    if exec_hits:
        signals.append("执行意图词:" + ",".join(exec_hits[:4]))
    if db_hits:
        signals.append("数据库执行标记:" + ",".join(db_hits[:4]))
    if sql_files:
        signals.append("SQL 文件:" + ",".join(sql_files[:3]))

    if explicit_negative or output_only:
        detail = "; ".join(signals) if signals else "显式声明不执行/只输出"
        return "output", "显式只输出/不执行声明（" + detail + "）", signals
    if exec_score > 0:
        return "execute", "命中执行/取数意图（" + "; ".join(signals) + "）", signals
    if output_score > 0:
        return "output", "命中只输出脚本意图（" + "; ".join(signals) + "）", signals
    return default, "无明确执行/输出信号，默认按执行路径保守处理", signals


# ---------------------------------------------------------------------------
# SQL structure helpers
# ---------------------------------------------------------------------------

def _skip_ws(text: str, i: int) -> int:
    n = len(text)
    while i < n and text[i] in " \t\r\n":
        i += 1
    return i


def _find_matching_paren(text: str, open_pos: int) -> int:
    """open_pos points at '('. Return index of matching ')' or -1."""
    level = 0
    for i in range(open_pos, len(text)):
        if text[i] == "(":
            level += 1
        elif text[i] == ")":
            level -= 1
            if level == 0:
                return i
    return -1


_IDENT = r'(?:"[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z_][\w$#]*)'
_FULL_IDENT = rf"{_IDENT}(?:\s*\.\s*{_IDENT})*"


def _unquote_ident(name: str) -> str:
    parts = re.findall(_IDENT, name)
    cleaned = []
    for p in parts:
        v = p.strip()
        if (v.startswith('"') and v.endswith('"')) or (v.startswith("`") and v.endswith("`")):
            v = v[1:-1]
        elif v.startswith("[") and v.endswith("]"):
            v = v[1:-1]
        cleaned.append(v.lower())
    return cleaned[-1] if cleaned else ""


def parse_ctes(masked: str) -> tuple[list[str], list[dict[str, Any]], int]:
    """Parse leading WITH [RECURSIVE] clause.

    Returns (cte_names, ctes, main_start) where each cte has
    {name, start, end} (body span inside the parentheses). If the statement
    does not start with WITH, cte_names=[], ctes=[], main_start=0.
    """
    ctes: list[dict[str, Any]] = []
    names: list[str] = []
    i = _skip_ws(masked, 0)
    if not re.match(r"WITH\b", masked[i:], re.I):
        return names, ctes, 0
    i += 4
    j = _skip_ws(masked, i)
    if re.match(r"RECURSIVE\b", masked[j:], re.I):
        i = j + 9
    else:
        i = j
    while True:
        i = _skip_ws(masked, i)
        m = re.match(_IDENT, masked[i:])
        if not m:
            break
        name = _unquote_ident(m.group(0))
        i += m.end()
        i = _skip_ws(masked, i)
        # optional column list
        if i < len(masked) and masked[i] == "(":
            close = _find_matching_paren(masked, i)
            if close == -1:
                break
            i = _skip_ws(masked, close + 1)
        # optional AS / NOT / MATERIALIZED / /*+ */ already masked out
        while True:
            i2 = _skip_ws(masked, i)
            wm = re.match(r"(AS|NOT|MATERIALIZED|SEARCH|CYCLE)\b", masked[i2:], re.I)
            if wm:
                i = i2 + wm.end()
            else:
                break
        i = _skip_ws(masked, i)
        if i >= len(masked) or masked[i] != "(":
            break
        close = _find_matching_paren(masked, i)
        if close == -1:
            break
        names.append(name)
        ctes.append({"name": name, "start": i + 1, "end": close})
        i = close + 1
        i = _skip_ws(masked, i)
        if i < len(masked) and masked[i] == ",":
            i += 1
            continue
        break
    return names, ctes, i


def _is_subquery_paren(masked: str, open_pos: int) -> bool:
    j = _skip_ws(masked, open_pos + 1)
    while j < len(masked) and masked[j] == "(":
        j = _skip_ws(masked, j + 1)
    return bool(re.match(r"(SELECT|WITH|VALUES)\b", masked[j:j + 12], re.I))


def _enclosing_paren(masked: str, pos: int) -> int:
    level = 0
    for i in range(pos - 1, -1, -1):
        ch = masked[i]
        if ch == ")":
            level += 1
        elif ch == "(":
            if level == 0:
                return i
            level -= 1
    return -1


_PSEUDO_TABLES = {"dual", "sysibm.sysdummy1"}
_TABLE_KEYWORDS = re.compile(r"\b(FROM|JOIN)\b", re.I)


def extract_table_refs(masked: str, cte_names: Iterable[str]) -> list[dict[str, Any]]:
    """Extract physical table references from FROM/JOIN clauses."""
    cte_set = {c.lower() for c in cte_names}
    refs: list[dict[str, Any]] = []
    for m in _TABLE_KEYWORDS.finditer(masked):
        kw = m.group(1).upper()
        open_paren = _enclosing_paren(masked, m.start())
        if open_paren != -1 and not _is_subquery_paren(masked, open_paren):
            # FROM inside EXTRACT(... FROM x) / TRIM(... FROM x) etc.
            continue
        i = _skip_ws(masked, m.end())
        if i >= len(masked) or masked[i] == "(":
            continue
        tm = re.match(_FULL_IDENT, masked[i:])
        if not tm:
            continue
        raw = tm.group(0).strip()
        name = _unquote_ident(raw)
        if not name or name in _PSEUDO_TABLES:
            continue
        if name in {"select", "values", "table", "lateral", "only", "unnest", "json_table", "generate_series"}:
            continue
        if name in cte_set:
            continue
        refs.append({"name": name, "raw": raw, "start": m.start(), "end": m.end() + tm.end(), "keyword": kw})
    return refs


def _top_keyword_at(masked: str, depths: list[int], word: str) -> list[int]:
    positions = []
    for m in re.finditer(rf"\b{re.escape(word)}\b", masked, re.I):
        if depths[m.start()] == 0:
            positions.append(m.start())
    return positions


def _first_main_keyword(masked: str, start: int) -> tuple[str, int]:
    """Find first top-level statement keyword from start."""
    depths = compute_depths(masked)
    kw_re = re.compile(
        r"\b(SELECT|INSERT|UPDATE|DELETE|MERGE|REPLACE|CREATE|ALTER|DROP|TRUNCATE|RENAME|"
        r"GRANT|REVOKE|CALL|EXEC|EXECUTE|DO|WITH|VALUES|EXPLAIN|BEGIN|START|COMMIT|ROLLBACK|"
        r"SAVEPOINT|RELEASE|SET|USE|LOCK|UNLOCK|PRAGMA|ANALYZE|VACUUM|COMMENT|FETCH|DECLARE|OPEN|CLOSE|"
        r"REFRESH|ATTACH|DETACH|COPY|LOAD|IMPORT|EXPORT)\b",
        re.I,
    )
    for m in kw_re.finditer(masked, start):
        if depths[m.start()] == 0:
            return m.group(1).upper(), m.start()
    # fallback: first word
    bm = re.match(r"\s*([A-Za-z_]+)", masked[start:])
    return (bm.group(1).upper() if bm else "UNKNOWN"), start


def has_top_level_kw(masked: str, word: str) -> bool:
    depths = compute_depths(masked)
    for m in re.finditer(rf"\b{re.escape(word)}\b", masked, re.I):
        if depths[m.start()] == 0:
            return True
    return False


def top_level_where(masked: str) -> bool:
    return has_top_level_kw(masked, "WHERE")


# ---------------------------------------------------------------------------
# Specific detectors
# ---------------------------------------------------------------------------

def find_select_stars(masked: str) -> list[int]:
    """Return offsets of SELECT * / alias.* / comma * occurrences.
    COUNT(*) and other func(*) are excluded."""
    work = re.sub(
        r"\b[A-Za-z_][\w$#]*\s*\(\s*(?:DISTINCT\s+|ALL\s+|UNIQUE\s+)?\*\s*\)",
        lambda mm: " " * len(mm.group(0)),
        masked,
    )
    positions: set[int] = set()
    for pat in (
        r"\bSELECT\s+(?:DISTINCT\s+|ALL\s+|UNIQUE\s+)?\*\s*(?=FROM\b|,|\)|;|$)",
        r"[,]\s*\*\s*(?=FROM\b|,|\)|;|$)",
        r"\b[A-Za-z_][\w$#]*\s*\.\s*\*",
    ):
        for m in re.finditer(pat, work, re.I):
            star = work.find("*", m.start(), m.end())
            positions.add(star if star != -1 else m.start())
    return sorted(positions)


def find_cartesian_joins(masked: str) -> list[tuple[int, str, bool]]:
    """Detect CROSS JOIN, JOIN without ON/USING, comma FROM without conditions.

    Returns (pos, message, blocking). Blocking=True means a true cartesian
    product (blocked in both execute and output intent); blocking=False means
    an old-style comma join that does carry a join predicate (WARN only).
    Natural joins are handled separately as WARN (implicit join condition).
    """
    issues: list[tuple[int, str, bool]] = []
    depths = compute_depths(masked)

    # explicit CROSS JOIN
    for m in re.finditer(r"\bCROSS\s+JOIN\b", masked, re.I):
        issues.append((m.start(), "CROSS JOIN 显式笛卡尔积", True))

    # every JOIN must have ON/USING in its clause
    join_re = re.compile(r"\bJOIN\b", re.I)
    clause_terms = re.compile(
        r"\b(JOIN|WHERE|GROUP\s+BY|ORDER\s+BY|HAVING|LIMIT|OFFSET|FETCH|UNION|INTERSECT|EXCEPT|"
        r"WINDOW|FOR\s+UPDATE|RETURNING|ON|USING|WHEN|THEN|ELSE|END)\b",
        re.I,
    )
    for m in join_re.finditer(masked):
        # skip CROSS JOIN (already reported)
        before = masked[max(0, m.start() - 30):m.start()]
        if re.search(r"\bCROSS\s*$", before, re.I):
            continue
        if re.search(r"\bNATURAL\s+(?:(?:LEFT|RIGHT|FULL|INNER|OUTER)\s+)*$", before, re.I):
            continue  # NATURAL JOIN handled as WARN elsewhere
        depth = depths[m.start()]
        i = m.end()
        n = len(masked)
        while i < n:
            tm = clause_terms.search(masked, i)
            if not tm:
                issues.append((m.start(), "JOIN 缺少 ON/USING 连接条件", True))
                break
            if depths[tm.start()] == depth:
                kw = re.sub(r"\s+", " ", tm.group(1).upper())
                if kw in {"ON", "USING"}:
                    break
                if kw in {"JOIN", "WHERE", "GROUP BY", "ORDER BY", "HAVING", "LIMIT",
                          "OFFSET", "FETCH", "UNION", "INTERSECT", "EXCEPT", "WINDOW", "FOR UPDATE",
                          "RETURNING", "WHEN", "THEN", "ELSE", "END"}:
                    # clause ended without ON/USING
                    issues.append((m.start(), "JOIN 缺少 ON/USING 连接条件", True))
                    break
            i = tm.end() if tm.end() > i else i + 1
        else:
            issues.append((m.start(), "JOIN 缺少 ON/USING 连接条件", True))

    # old-style comma FROM at top level
    depth_zero_from = None
    for m in re.finditer(r"\bFROM\b", masked, re.I):
        if depths[m.start()] == 0:
            depth_zero_from = m
            break
    if depth_zero_from is not None:
        clause_end = len(masked)
        end_re = re.compile(
            r"\b(WHERE|GROUP\s+BY|ORDER\s+BY|HAVING|LIMIT|OFFSET|FETCH|UNION|INTERSECT|EXCEPT|"
            r"WINDOW|FOR\s+UPDATE|RETURNING)\b", re.I
        )
        for em in end_re.finditer(masked, depth_zero_from.end()):
            if depths[em.start()] == 0:
                clause_end = em.start()
                break
        clause = masked[depth_zero_from.end():clause_end]
        level = 0
        has_top_comma = False
        for idx, ch in enumerate(clause):
            if ch == "(":
                level += 1
            elif ch == ")":
                level = max(0, level - 1)
            elif ch == "," and level == 0:
                has_top_comma = True
                break
        if has_top_comma:
            # ON/USING may only count inside this FROM clause, not anywhere else in the statement.
            clause_txt = masked[depth_zero_from.end():clause_end]
            has_condition = bool(re.search(r"\b(?:ON|USING)\b", clause_txt, re.I))
            if not has_condition and clause_end < len(masked):
                tail = masked[clause_end:]
                if re.match(r"\s*WHERE\b", tail, re.I):
                    # Only an explicit column-to-column predicate counts as a join condition;
                    # a plain date filter like WHERE a.dayidx='...' does NOT join the tables.
                    where_part = re.sub(r"^\s*WHERE\b", "", tail, count=1, flags=re.I)
                    where_part = where_part.split(";", 1)[0]
                    has_condition = bool(re.search(
                        r"\b\w+\.\w+\s*(?:=|<>|!=|<=|>=|<|>)\s*\w+\.\w+\b", where_part))
            if has_condition:
                issues.append((depth_zero_from.start(),
                               "旧式逗号连接 FROM a, b（有连接条件但建议改显式 JOIN）", False))
            else:
                issues.append((depth_zero_from.start(),
                               "逗号连接 FROM a, b 且无连接条件（笛卡尔积）", True))

    # dedupe by (pos, msg, blocking)
    seen = set()
    unique: list[tuple[int, str, bool]] = []
    for pos, msg, blocking in issues:
        key = (pos, msg, blocking)
        if key not in seen:
            seen.add(key)
            unique.append((pos, msg, blocking))
    return sorted(unique)


_MULTI_DAY_IN = re.compile(r"(?i)\b\w*(?:dayidx|date|rq|dt)\w*\s+IN\s*\(")


def find_multiday_patterns(orig_stmt: str, masked_stmt: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    for m in _MULTI_DAY_IN.finditer(masked_stmt):
        open_pos = m.end() - 1
        close = _find_matching_paren(masked_stmt, open_pos)
        if close == -1:
            continue
        seg = orig_stmt[open_pos:close + 1]
        dates = {d.strip("'") for d in re.findall(_DATE_LITERAL, seg)}
        if len(dates) >= 2:
            out.append((m.start(), f"多日 IN 列表（{len(dates)} 个日期）"))
    # OR chains on a date-like column with >=2 distinct date literals
    or_hits: dict[str, list[str]] = {}
    for m in re.finditer(
        r"(?i)\b\w*(?:dayidx|date|rq|dt)\w*\s*(?:=|>=|<=|>|<)\s*((?:19|20)\d{2}(?:[-/]?\d{2}[-/]?\d{2}|\d{4})|'(?:19|20)\d{2}(?:[-/]?\d{2}[-/]?\d{2}|\d{4})')",
        orig_stmt,
    ):
        col = re.match(r"[\w]+", m.group(0)).group(0).lower()
        val = m.group(1).strip("'")
        or_hits.setdefault(col, []).append(val)
    if re.search(r"\bOR\b", masked_stmt, re.I):
        for col, vals in or_hits.items():
            if len(set(vals)) >= 2:
                out.append((0, f"多日 OR 条件（{col} 命中 {len(set(vals))} 个日期）"))
                break
    return out


def split_ref_scopes(masked: str, ctes: list[dict[str, Any]]) -> dict[str, Any]:
    """Return refs in main region and per-CTE body."""
    names = [c["name"] for c in ctes]
    all_refs = extract_table_refs(masked, names)
    main_refs = []
    cte_refs: list[list[dict[str, Any]]] = [[] for _ in ctes]
    for ref in all_refs:
        placed = False
        for idx, cte in enumerate(ctes):
            if cte["start"] <= ref["start"] < cte["end"]:
                cte_refs[idx].append(ref)
                placed = True
                break
        if not placed:
            main_refs.append(ref)
    return {"all": all_refs, "main": main_refs, "ctes": cte_refs, "names": names}


# ---------------------------------------------------------------------------
# Output column names: baseline fidelity check (v0.5.0)
# ---------------------------------------------------------------------------
# 列名/别名保真：改写用户给的 SQL 或派生已生成的 SQL 时，输出列名（含别名）
# 必须与基线一致。这里只做静态提取（单条 SELECT 的最外层选择列表），
# 提取不了就报 COLUMN-NAME-UNPARSED，不能当"没改动"。

_COL_IDENT = r'(?:"[^"]+"|`[^`]+`|\[[^\]]+\]|[^\W\d][\w$#]*)'
_COL_FULL_IDENT = rf"{_COL_IDENT}(?:\s*\.\s*{_COL_IDENT})*"

_ITEM_TOKEN_RE = re.compile(
    r"""
    --[^\n]*                       |
    /\*.*?\*/                      |
    '(?:[^']|'')*'                 |
    "(?:[^"]|"")*"                 |
    `[^`]*`                        |
    \[[^\]]*\]                     |
    [^\W\d][\w$#]*                 |
    \d+(?:\.\d+)?                  |
    \|\||<=|>=|<>|!=|->>|->|::     |
    [-+*/%=<>!~&|^?:@]             |
    [(),.\[\]]
    """,
    re.X | re.S,
)

_ALIAS_STOPWORDS = {
    "END", "NULL", "TRUE", "FALSE", "ASC", "DESC", "AND", "OR", "NOT", "IS", "IN",
    "BETWEEN", "LIKE", "ESCAPE", "THEN", "ELSE", "WHEN", "CASE", "DISTINCT", "ALL",
    "UNIQUE", "OVER", "PARTITION", "BY", "ORDER", "ROWS", "RANGE", "CURRENT", "ROW",
    "UNBOUNDED", "PRECEDING", "FOLLOWING", "COLLATE", "DEFAULT",
    "DAY", "DAYS", "MONTH", "MONTHS", "YEAR", "YEARS", "HOUR", "HOURS",
    "MINUTE", "MINUTES", "SECOND", "SECONDS", "WEEK", "WEEKS", "QUARTER", "QUARTERS",
}

_SELECT_LIST_END_RE = re.compile(
    r"\b(FROM|WHERE|GROUP\s+BY|HAVING|ORDER\s+BY|LIMIT|OFFSET|FETCH|UNION|"
    r"INTERSECT|EXCEPT|WINDOW|INTO|FOR)\b",
    re.I,
)


def _strip_sql_comments(raw: str) -> str:
    parts: list[str] = []
    pos = 0
    for m in _ITEM_TOKEN_RE.finditer(raw):
        if m.group(0).startswith("--") or m.group(0).startswith("/*"):
            parts.append(raw[pos:m.start()])
            pos = m.end()
    parts.append(raw[pos:])
    return "".join(parts)


def _item_tokens(raw: str) -> list[str]:
    return [t for t in _ITEM_TOKEN_RE.findall(raw)
            if not t.startswith("--") and not t.startswith("/*")]


def _tok_kind(tok: str) -> str:
    if tok.startswith("'"):
        return "string"
    if tok[:1] in ('"', "`", "["):
        return "ident"
    if tok[:1].isdigit():
        return "number"
    if tok[:1].isalpha() or tok[:1] == "_":
        return "word"
    return "op"


def _display_ident(tok: str) -> str:
    v = tok.strip()
    if ((v.startswith('"') and v.endswith('"')) or (v.startswith("`") and v.endswith("`"))
            or (v.startswith("[") and v.endswith("]"))):
        v = v[1:-1]
    return v


def _locate_select_list(masked_stmt: str, start_from: int = 0) -> Optional[tuple[int, int, int]]:
    """Locate the top-level SELECT list: returns (select_pos, list_start, list_end)."""
    depths = compute_depths(masked_stmt)
    sel = None
    for m in re.finditer(r"\bSELECT\b", masked_stmt, re.I):
        if m.start() >= start_from and depths[m.start()] == 0:
            sel = m
            break
    if sel is None:
        return None
    end = len(masked_stmt)
    for m in _SELECT_LIST_END_RE.finditer(masked_stmt, sel.end()):
        if depths[m.start()] == 0:
            end = m.start()
            break
    i = sel.end()
    while True:
        mm = re.match(r"\s*(?:DISTINCT|ALL|UNIQUE)\b(?!\s*,)", masked_stmt[i:end], re.I)
        if mm:
            i += mm.end()
            continue
        mm = re.match(r"\s*TOP\s*(?:\(\s*\d+\s*\)|\d+)\s*(?:PERCENT\b)?", masked_stmt[i:end], re.I)
        if mm:
            i += mm.end()
            continue
        break
    return sel.start(), i, end


def _split_list_items(masked_stmt: str, start: int, end: int) -> list[tuple[int, int]]:
    items: list[tuple[int, int]] = []
    level = 0
    a = start
    for i in range(start, end):
        ch = masked_stmt[i]
        if ch == "(":
            level += 1
        elif ch == ")":
            level = max(0, level - 1)
        elif ch == "," and level == 0:
            items.append((a, i))
            a = i + 1
    items.append((a, end))
    return items


def _parse_select_item(raw_item: str, masked_item: str) -> Optional[dict[str, Any]]:
    """Return {"name","key","kind"} for one select-list item, or None for *."""
    raw = raw_item.strip()
    if not raw:
        return None
    if raw == "*" or re.fullmatch(rf"{_COL_IDENT}\s*\.\s*\*", raw):
        return None
    tokens = _item_tokens(raw_item)
    if not tokens:
        return None
    last = tokens[-1]
    last_kind = _tok_kind(last)
    if last_kind in ("word", "ident") and len(tokens) >= 2:
        if not (last_kind == "word" and last.upper() in _ALIAS_STOPWORDS):
            prev = tokens[-2]
            prev_kind = _tok_kind(prev)
            prev_word = prev.upper() if prev_kind == "word" else ""
            if prev_word == "AS":
                name = _display_ident(last)
                return {"name": name, "key": name.lower(), "kind": "alias"}
            if (prev_kind in ("word", "ident", "string", "number") or prev == ")") \
                    and prev_word != "COLLATE":
                # 隐式别名：expr alias
                name = _display_ident(last)
                return {"name": name, "key": name.lower(), "kind": "alias"}
    if re.fullmatch(rf"\s*{_COL_FULL_IDENT}\s*", masked_item):
        idents = re.findall(_COL_IDENT, masked_item)
        name = _display_ident(idents[-1])
        return {"name": name, "key": name.lower(), "kind": "column"}
    display = " ".join(_strip_sql_comments(raw_item).split())
    return {"name": display, "key": " ".join(tokens).lower(), "kind": "expression"}


def extract_output_columns(sql: str) -> dict[str, Any]:
    """Extract the output column names of a single-statement SELECT.

    Returns {"ok", "reason", "columns": [{"name","key","kind","line"}], "line"}.
    Only the outermost SELECT list counts (UNION branches share the first
    branch's names). Anything else — multi-statement, non-SELECT, SELECT * —
    is reported as not ok: callers must not treat "unparsed" as "no change".
    """
    masked = mask_sql(sql)
    spans = split_statements(masked)
    if len(spans) != 1:
        return {"ok": False, "columns": [], "line": 1,
                "reason": f"脚本含 {len(spans)} 条语句，列名比对只支持单条 SELECT"}
    start, end = spans[0]
    stmt_m = masked[start:end]
    cte_names, _ctes, main_start = parse_ctes(stmt_m)
    first_kw, _ = _first_main_keyword(stmt_m, main_start if cte_names else 0)
    if first_kw != "SELECT":
        return {"ok": False, "columns": [], "line": line_at(sql, start),
                "reason": f"主语句是 {first_kw}，列名比对只支持 SELECT"}
    located = _locate_select_list(stmt_m, main_start if cte_names else 0)
    if located is None:
        return {"ok": False, "columns": [], "line": line_at(sql, start),
                "reason": "未能定位顶层 SELECT 列表"}
    sel_pos, list_start, list_end = located
    sel_line = line_at(sql, start + sel_pos)
    columns: list[dict[str, Any]] = []
    for a, b in _split_list_items(stmt_m, list_start, list_end):
        raw_item = sql[start + a:start + b]
        masked_item = stmt_m[a:b]
        info = _parse_select_item(raw_item, masked_item)
        if info is None:
            snippet = " ".join(_strip_sql_comments(raw_item).split())[:40]
            return {"ok": False, "columns": [], "line": sel_line,
                    "reason": f"选择列「{snippet}」无法静态确定输出列名（* / 别名.*）"}
        lead = len(raw_item) - len(raw_item.lstrip())
        info["line"] = line_at(sql, start + a + lead)
        columns.append(info)
    if not columns:
        return {"ok": False, "columns": [], "line": sel_line, "reason": "SELECT 列表为空"}
    return {"ok": True, "columns": columns, "line": sel_line, "reason": None}


def compare_output_columns(baseline_sql: str, candidate_sql: str) -> dict[str, Any]:
    """Compare output column names: baseline (user original / previous
    version) vs candidate (rewritten / derived SQL).

    missing:   baseline names absent from the candidate (renamed or dropped)
    added:     names only in the candidate (appending columns is allowed)
    reordered: matched columns changed relative position
    """
    base = extract_output_columns(baseline_sql)
    cand = extract_output_columns(candidate_sql)
    result: dict[str, Any] = {
        "baseline_ok": base["ok"],
        "candidate_ok": cand["ok"],
        "baseline_reason": base["reason"],
        "candidate_reason": cand["reason"],
        "baseline_columns": [c["name"] for c in base["columns"]],
        "candidate_columns": [c["name"] for c in cand["columns"]],
        "missing": [],
        "added": [],
        "reordered": False,
        "candidate_line": cand["line"],
    }
    if not (base["ok"] and cand["ok"]):
        return result
    remaining = list(range(len(cand["columns"])))
    pairs: list[tuple[int, int]] = []
    for bi, bc in enumerate(base["columns"]):
        hit = next((j for j in remaining if cand["columns"][j]["key"] == bc["key"]), None)
        if hit is None:
            result["missing"].append(bc["name"])
        else:
            remaining.remove(hit)
            pairs.append((bi, hit))
    result["added"] = [cand["columns"][j]["name"] for j in remaining]
    result["reordered"] = any(bi != ci for bi, ci in pairs)
    return result


# ---------------------------------------------------------------------------
# Main audit engine
# ---------------------------------------------------------------------------

WRITE_TYPES = {"INSERT", "UPDATE", "DELETE", "MERGE", "REPLACE"}
DDL_TYPES = {
    "CREATE", "ALTER", "DROP", "TRUNCATE", "RENAME", "REFRESH", "COMMENT",
    "ANALYZE", "VACUUM", "ATTACH", "DETACH", "COPY", "LOAD", "IMPORT", "EXPORT",
}
DCL_TYPES = {"GRANT", "REVOKE"}
ROUTINE_TYPES = {"CALL", "EXEC", "EXECUTE", "DO", "DECLARE", "OPEN", "FETCH", "CLOSE", "PERFORM"}
CONTROL_TYPES = {"BEGIN", "START", "COMMIT", "ROLLBACK", "SAVEPOINT", "RELEASE", "SET", "USE", "LOCK", "UNLOCK"}


def _audit_single_statement(
    stmt_orig: str,
    stmt_masked: str,
    abs_offset: int,
    whole_sql: str,
    intent: str,
) -> tuple[str, list[Finding], list[str]]:
    findings: list[Finding] = []
    notes: list[str] = []
    masked = stmt_masked
    depths = compute_depths(masked)

    def add(level: str, rule: str, pos: int, reason: str, risk: str,
            suggestions: list[str], tables: Optional[Iterable[str]] = None) -> None:
        findings.append(Finding(
            level=level,
            rule=rule,
            line=line_at(whole_sql, abs_offset + max(0, min(pos, len(stmt_orig) - 1))),
            snippet=snippet_at(whole_sql, abs_offset + max(0, min(pos, len(stmt_orig) - 1))),
            reason=reason,
            risk=risk,
            suggestions=suggestions,
            tables=sorted({t for t in tables}) if tables else [],
        ))

    cte_names, ctes, main_start = parse_ctes(masked)
    first_kw, _ = _first_main_keyword(masked, main_start if cte_names else 0)
    stmt_type = first_kw

    # EXPLAIN wrapper: audit the wrapped statement type
    if stmt_type == "EXPLAIN":
        m = re.search(r"\bEXPLAIN\b", masked, re.I)
        rest = masked[m.end():] if m else masked
        rm = re.match(r"\s*(?:ANALYZE\b|ANALYSE\b|VERBOSE\b|PLAN\b|FOR\b|QUERY\b|EXTENDED\b|\([^)]*\))*\s*", rest, re.I)
        inner_kw, _ = _first_main_keyword(rest, rm.end() if rm else 0)
        stmt_type = inner_kw if inner_kw != "UNKNOWN" else "SELECT"
        notes.append("EXPLAIN 语句按只读审计内部语句")
        if stmt_type in CONTROL_TYPES:
            return "EXPLAIN", [], notes

    is_execute = intent == "execute"

    # --- control statements -------------------------------------------------
    if stmt_type in CONTROL_TYPES and stmt_type != "SET":
        return stmt_type, findings, notes
    if stmt_type == "SET":
        # MySQL/SQL Server variable assignment is harmless; treat as control
        return stmt_type, findings, notes

    # --- unknown ------------------------------------------------------------
    if stmt_type == "UNKNOWN":
        add("WARN", "UNKNOWN-STATEMENT", 0,
            "无法识别该语句或脚本块类型（可能是过程块、动态 SQL 或方言扩展）",
            "未知语句可能包含写操作或全表扫描，无法静态确认",
            ["人工确认语句用途与影响范围后再执行/输出",
             "过程块、动态 SQL 需提供实际展开内容或内部步骤后再审计"])
        return stmt_type, findings, notes

    # --- DDL / DCL / routine ------------------------------------------------
    if stmt_type in DDL_TYPES:
        if is_execute:
            add("BLOCKED", "EXEC-DDL", 0,
                f"执行路径禁止直接运行 {stmt_type} 等 DDL/管理语句（会修改数据库对象或数据状态）",
                "对象结构/数据被修改，可能不可回滚或影响其他使用者",
                ["交由使用人员确认并自行执行", "先备份/记录对象定义与回滚 SQL，在事务允许的数据库内执行"])
        else:
            add("WARN", "OUTPUT-DDL", 0,
                f"输出脚本包含 {stmt_type} 等 DDL/管理语句",
                "执行脚本者若未备份或未在事务内执行，可能造成对象/数据不可逆变更",
                ["在脚本头部注明备份、影响范围与回滚 SQL",
                 "建议拆成独立脚本并显式提示高风险"])
        return stmt_type, findings, notes

    if stmt_type in DCL_TYPES:
        if is_execute:
            add("BLOCKED", "EXEC-DCL", 0,
                f"执行路径禁止直接运行 {stmt_type} 权限语句",
                "权限变更影响面大且通常不可回滚",
                ["交由 DBA/使用人员确认并单独执行"])
        else:
            add("WARN", "OUTPUT-DCL", 0,
                f"输出脚本包含 {stmt_type} 权限语句",
                "权限变更影响面大，执行者需确认授权对象与回收方案",
                ["注明授权/回收对象、原因与撤销语句"])
        return stmt_type, findings, notes

    if stmt_type in ROUTINE_TYPES:
        add("WARN", "ROUTINE-CALL", 0,
            f"语句 {stmt_type} 调用存储过程/动态/过程化块，内部逻辑对静态审计不可见",
            "过程内部可能包含全表更新、长事务、DDL 或大量写操作，风险无法由文本判断",
            ["提供过程定义/内部 SQL 并单独审计",
             "确认调用账号权限为只读或测试库，并先评估影响行数与耗时"])
        return stmt_type, findings, notes

    # Cross-cutting checks (apply to reads and writes) ------------------------
    cartesian = find_cartesian_joins(masked)
    for pos, msg, blocking in cartesian:
        if blocking:
            add("BLOCKED", "CARTESIAN", pos,
                f"检测到笛卡尔积/缺少连接条件：{msg}",
                "结果集按行数相乘爆炸，执行时间与返回数据量不可控",
                ["为每个 JOIN 补全 ON/USING 等值连接条件",
                 "去掉 CROSS JOIN；逗号 FROM 改写为显式 JOIN ... ON",
                 "若确需笛卡尔积，先确认两张表都为极小表并明确限制输出行数"])
        else:
            add("WARN", "OLD-STYLE-COMMA-JOIN", pos,
                f"旧式逗号连接带条件：{msg}",
                "WHERE 中的连接条件容易被后续过滤条件掩盖，漏改时退化为笛卡尔积",
                ["改写为显式 FROM a JOIN b ON ...", "执行前核对连接键是否唯一、是否命中索引"])

    # Natural join: implicit keys; not blocked but needs explicit ON
    for nm in re.finditer(r"\bNATURAL\s+(?:(?:LEFT|RIGHT|FULL|INNER|OUTER)\s+)*JOIN\b", masked, re.I):
        add("WARN", "NATURAL-JOIN", nm.start(),
            "NATURAL JOIN 使用隐式同名列连接，连接键不可见",
            "隐式连接键可能随表结构变化，导致结果错误或非预期大结果集",
            ["改写为显式 JOIN ... ON 等值条件，并核对参与连接的列"])

    # SELECT *
    stars = find_select_stars(masked)
    if stars:
        for pos in stars:
            if is_execute:
                add("BLOCKED", "SELECT-STAR", pos,
                    "执行路径禁止 SELECT * / 别名.*，必须显式列出需要的列",
                    "取回全部列放大网络/内存开销，且表结构变更会静默改变结果集",
                    ["逐个列出所需字段", "只取用于关联/比较/输出的最小列集合"])
            else:
                add("WARN", "SELECT-STAR-OUTPUT", pos,
                    "输出脚本使用了 SELECT * / 别名.*",
                    "下游执行者可能取回不必要的大字段，结果依赖表结构",
                    ["改为显式列名；确实需要全列时在注释中说明原因"])

    # Multi-table / self-join / CTE scope checks ------------------------------
    scopes = split_ref_scopes(masked, ctes)
    all_refs = scopes["all"]
    main_refs = scopes["main"]
    name_counts: dict[str, int] = {}
    for ref in all_refs:
        name_counts[ref["name"]] = name_counts.get(ref["name"], 0) + 1
    dup_names = {n: c for n, c in name_counts.items() if c >= 2}
    distinct_all = set(name_counts)

    if dup_names:
        if is_execute:
            pos = next(r["start"] for r in all_refs if r["name"] in dup_names)
            names = ", ".join(sorted(dup_names))
            add("BLOCKED", "SAME-TABLE-MULTI-REF", pos,
                f"同一张原表在同一语句中被引用多次（{names}）：自连接/多日直连/多日 CTE 均属此类",
                "数据库会对原表反复扫描并在库内做连接放大，执行时间与资源不可控",
                ["拆成按日/按批的单表单次查询，小批量取回本机后用代码关联比较",
                 "只做单日单表聚合后本机合并；不要改写为不同 CTE 继续在库内 JOIN"],
                tables=dup_names)
        else:
            # output path: a repeated physical table is a script-level WARN no
            # matter how it is wrapped. WITH is a CTE, not a materialization
            # guarantee: the target engine may inline it and scan the base table
            # once per reference (self-join, multi-day CTEs, UNION branches).
            pos = next(r["start"] for r in all_refs if r["name"] in dup_names)
            names = ", ".join(sorted(dup_names))
            add("WARN", "SAME-TABLE-MULTI-REF-OUTPUT", pos,
                f"同一张原表在同一脚本中被引用多次（{names}）：自连接、多日 CTE、多日 UNION 分支均属此类",
                "WITH 只是 CTE，不保证物化；目标库内联后可能对原表反复扫描并放大中间结果",
                ["改为单次扫描 + 条件聚合（CASE WHEN 分列），库内只碰原表一次",
                 "或按日/按批分次查询，取回本机后用代码关联比较",
                 "脚本级 WARN 不代表可执行；执行前必须按 execute 路径重新审计"],
                tables=dup_names)

    if len(distinct_all) >= 2 and not ctes:
        join_m = re.search(r"\bJOIN\b", masked, re.I)
        if join_m:
            level = "WARN"
            if is_execute:
                add(level, "MULTI-TABLE-JOIN", join_m.start(),
                    "单语句内直接 JOIN 多个物理表",
                    "多表连接可能触发大结果集与大扫描；若结果仅用于比对，库内连接风险更高",
                    ["确认连接键有索引且两侧都有过滤条件",
                     "若仅是结果集关联，改为分表小批量取回本机代码关联"],
                    tables=distinct_all)
            else:
                add(level, "MULTI-TABLE-JOIN-OUTPUT", join_m.start(),
                    "输出脚本直接 JOIN 多个原表，未用 WITH ... AS 先过滤/聚合",
                    "原表可能被反复扫描或产生大中间结果",
                    ["先用 WITH ... AS 分别过滤/聚合，再按连接键 JOIN",
                     "显式列名并确保每个 JOIN 带 ON"],
                    tables=distinct_all)

    if len(distinct_all) >= 2 and ctes and main_refs:
        join_m = re.search(r"\bJOIN\b", masked, re.I)
        if join_m and len(set(r["name"] for r in main_refs)) >= 1:
            add("WARN", "MIXED-RAW-TABLE-JOIN", join_m.start(),
                "WITH 之后的主查询仍直接连接原表",
                "主查询直接扫描原表会绕开 WITH 分步过滤，造成重复扫描",
                ["把主查询直连的原表也放进 WITH 中先过滤/聚合再使用"],
                tables={r["name"] for r in main_refs})

    # Multi-day IN/OR
    multiday = find_multiday_patterns(stmt_orig, masked)
    for pos, msg in multiday:
        if is_execute:
            add("WARN", "MULTI-DAY-SCAN", pos,
                f"单条查询内包含多日过滤：{msg}",
                "多日一次查询会扩大单次扫描/结果集，失败重试成本高，且无法隔离单日问题",
                ["按日拆成多次小批量查询，取回本机后用代码比较/合并",
                 "或先单日聚合，再逐日校验"],
                tables=distinct_all)
        else:
            add("WARN", "MULTI-DAY-OUTPUT", pos,
                f"输出脚本单条语句处理多日：{msg}",
                "若数据库无法有效分区裁剪，可能重复扫描或产生较大中间结果",
                ["改为单次扫描 + CASE 条件聚合，库内只碰原表一次",
                 "或按日分次查询、取回本机后比较（用 WITH 按日拆分再 JOIN 仍会命中同表多引用 WARN）"],
                tables=distinct_all)

    # No filter scan (only for statements that read a physical table)
    if stmt_type == "SELECT" and all_refs:
        if not re.search(r"\bWHERE\b", masked, re.I):
            add("WARN", "NO-FILTER-SCAN", 0,
                "查询未发现任何 WHERE 过滤条件，可能扫描全表",
                "大表全表扫描耗时、占资源，且返回行数不可控",
                ["补充日期/分区键/主键或选择性高的过滤条件",
                 "先执行 COUNT/抽样确认行数，再小批量取数"],
                tables=distinct_all)

    # Estimated row limit advisory note (not a finding)
    if is_execute and stmt_type == "SELECT":
        has_limit = bool(re.search(
            r"(?i)\b(LIMIT|FETCH\s+(?:FIRST|NEXT)|ROWNUM|TOP\s*\(?\s*\d+|SAMPLE)\b", masked))
        if not has_limit:
            notes.append("建议：执行取数时使用分页/分批（LIMIT/FETCH/ROWNUM/TOP 或游标）限制单次返回行数")

    # --- write statements ---------------------------------------------------
    if stmt_type in {"UPDATE", "DELETE", "MERGE"}:
        where_top = top_level_where(masked)
        has_on_top = has_top_level_kw(masked, "ON")
        if stmt_type == "MERGE" and not has_on_top:
            add("BLOCKED", "MERGE-NO-ON", 0,
                "MERGE 缺少 ON 连接条件",
                "可能产生非预期匹配/笛卡尔积并误更新大量数据",
                ["补充 MERGE ON 匹配条件，并先 SELECT 确认匹配行数"])
        if not where_top and stmt_type in {"UPDATE", "DELETE"}:
            if is_execute:
                add("BLOCKED", "EXEC-UNBOUNDED-WRITE", 0,
                    f"执行路径禁止无 WHERE 的 {stmt_type}（全表写操作）",
                    "将修改/删除整表数据，几乎必然造成事故且难以恢复",
                    ["先在 SELECT 上确认目标行与条件，再补 WHERE 与主键/日期限制",
                     "由使用人员确认影响行数、备份与事务/回滚方案后单独执行"])
            else:
                add("WARN", "OUTPUT-UNBOUNDED-WRITE", 0,
                    f"输出脚本包含无 WHERE 的 {stmt_type}（全表写操作，高风险）",
                    "执行者若直接运行将修改/删除整表数据，回滚成本极高",
                    ["在脚本中以醒目标注高风险，并写明影响行数预估、备份、事务与回滚 SQL",
                     "若脚本当下不打算全表操作，先补 WHERE 条件"])
        else:
            if is_execute:
                add("WARN", "WRITE-DML", 0,
                    f"执行路径包含 {stmt_type} 写操作",
                    "写操作会改变库内数据；条件错误或锁等待会造成数据异常",
                    ["先跑同条件 SELECT COUNT(*) 确认影响行数",
                     "确认在事务内执行、可回滚并已备份",
                     "确认账号/库实例正确，避免误写生产"])
            else:
                add("WARN", "OUTPUT-WRITE-DML", 0,
                    f"输出脚本包含 {stmt_type} 写操作",
                    "执行脚本者若未确认影响行数或未在事务内执行，可能误改数据",
                    ["脚本头部注明影响行数预估、备份、BEGIN/COMMIT/ROLLBACK 方案",
                     "使用前先在同条件 SELECT 下核对目标行"])
        return stmt_type, findings, notes

    if stmt_type in {"INSERT", "REPLACE"}:
        if is_execute:
            add("WARN", "EXEC-INSERT", 0,
                f"执行路径包含 {stmt_type} 写入语句",
                "会写入/替换数据，重复执行可能产生重复或覆盖",
                ["确认目标表、列清单与值；批量写入使用小批次与事务",
                 "确认幂等/去重策略与回滚方案"])
        else:
            add("WARN", "OUTPUT-INSERT", 0,
                f"输出脚本包含 {stmt_type} 写入语句",
                "执行者可能需要校验幂等、冲突处理与事务边界",
                ["显式列出列名，不使用依赖表结构顺序的裸 INSERT",
                 "注明批次、事务和重复执行时的幂等处理"])
        return stmt_type, findings, notes

    if stmt_type == "SELECT":
        return stmt_type, findings, notes

    # Values / anything else recognized
    return stmt_type, findings, notes


def audit_sql(
    sql: str,
    intent: str = "execute",
    context: str | None = None,
    whitelist: Optional[dict[str, Optional[set[str]]]] = None,
    baseline: str | None = None,
) -> AuditResult:
    """Audit SQL text.

    intent: 'execute' | 'output' | 'auto'. With 'auto', context text (user
    request or command) is classified; without context default is execute.
    whitelist: parsed whitelist entries (see load_whitelist). Matching WARN
    findings are moved to AuditResult.suppressed and do not affect the verdict;
    BLOCKED findings are never whitelisted.
    baseline: optional baseline SQL (user's original script or the previous
    generated version). Output column names/aliases are compared with it:
    a missing/renamed baseline column is WARN COLUMN-NAME-DRIFT, and an
    unparsable side is WARN COLUMN-NAME-UNPARSED (never a silent pass).
    """
    signals: list[str] = []
    if intent == "auto":
        intent, reason, signals = classify_intent(context, default="execute")
    else:
        intent = intent.lower()
        reason = "显式指定为执行路径" if intent == "execute" else "显式指定为输出脚本路径（AI 不执行）"
        if context:
            _, _, signals = classify_intent(context)

    masked = mask_sql(sql)
    spans = split_statements(masked)
    findings: list[Finding] = []
    stmt_infos: list[dict[str, Any]] = []
    notes: list[str] = []

    if not spans:
        notes.append("未发现可审计的 SQL 语句（空文件或只有注释）")

    for start, end in spans:
        stmt_masked = masked[start:end]
        stmt_orig = sql[start:end]
        stmt_type, stmt_findings, stmt_notes = _audit_single_statement(
            stmt_orig, stmt_masked, start, sql, intent)
        stmt_infos.append({
            "type": stmt_type,
            "line": line_at(sql, start),
            "snippet": snippet_at(sql, start, 80),
        })
        findings.extend(stmt_findings)
        for n in stmt_notes:
            if n not in notes:
                notes.append(n)

    column_check: Optional[dict[str, Any]] = None
    if baseline is not None:
        column_check = compare_output_columns(baseline, sql)
        base_ok = column_check["baseline_ok"]
        cand_ok = column_check["candidate_ok"]
        if not (base_ok and cand_ok):
            detail = []
            if not base_ok:
                detail.append("基线：" + str(column_check["baseline_reason"]))
            if not cand_ok:
                detail.append("派生脚本：" + str(column_check["candidate_reason"]))
            findings.append(Finding(
                level="WARN", rule="COLUMN-NAME-UNPARSED",
                line=column_check.get("candidate_line", 1),
                snippet=snippet_at(sql, 0, 140),
                reason="无法提取输出列名做基线比对：" + "；".join(detail),
                risk="列名比对没做成，无法确认改写/派生后的输出列名、别名是否与基线一致",
                suggestions=["人工核对派生脚本的输出列名/别名与基线逐字一致（含大小写与列顺序）",
                             "把基线与派生脚本都写成单条 SELECT（不用 SELECT *）后重新审计"]))
        else:
            if column_check["missing"]:
                cand_cols = ", ".join(column_check["candidate_columns"][:10]) or "（无）"
                added = column_check["added"]
                reason = ("输出列名/别名与基线不一致：基线列 "
                          + ", ".join(column_check["missing"][:10])
                          + f" 在派生脚本中不存在（派生输出列：{cand_cols}"
                          + (f"；新增列：{', '.join(added[:10])}" if added else "") + "）")
                findings.append(Finding(
                    level="WARN", rule="COLUMN-NAME-DRIFT",
                    line=column_check.get("candidate_line", 1),
                    snippet=snippet_at(sql, 0, 140),
                    reason=reason,
                    risk="列名/别名被改动：按旧列名取数的下游查询、导出、INSERT ... SELECT 或对账脚本会报错或对不上；"
                         "用户未明确要求改写列名时属于擅自改名",
                    suggestions=["恢复基线的列名/别名（含原大小写、别名与列顺序），新增列只追加在末尾后重新审计",
                                 "确需改名：先给出「原名 → 新名」对照与原因，取得使用人员确认并写进注释",
                                 "已确认的一次性改名：在白名单写整条 COLUMN-NAME-DRIFT 豁免"]))
            if column_check["added"]:
                notes.append("列名比对：派生脚本在基线列之外新增了列："
                             + ", ".join(column_check["added"][:10]))
            if column_check["reordered"]:
                notes.append("列名比对：同名输出列的相对顺序与基线不同，请确认下游是否按位置取数")
            if not column_check["missing"]:
                notes.append("列名比对：基线输出列全部保留（"
                             + ", ".join(column_check["baseline_columns"][:10]) + "）")

    # stable sort by line then level (BLOCKED first)
    level_order = {"BLOCKED": 0, "WARN": 1}
    findings.sort(key=lambda f: (f.line, level_order.get(f.level, 2), f.rule))

    suppressed: list[Finding] = []
    if whitelist:
        blocked_listed = sorted({f.rule for f in findings if f.level == "BLOCKED"} & set(whitelist))
        for rule in blocked_listed:
            notes.append(f"白名单不能豁免 BLOCKED 规则（已忽略）：{rule}")
        kept: list[Finding] = []
        for f in findings:
            if is_whitelisted(f, whitelist):
                suppressed.append(f)
            else:
                kept.append(f)
        findings = kept
        if suppressed:
            notes.append(f"白名单已豁免 {len(suppressed)} 条存量 WARN（不计入判定）")

    if len(spans) > 1:
        notes.append(f"多语句脚本共 {len(spans)} 条，已逐条审计；任一 BLOCKED 则整体 BLOCKED")

    return AuditResult(
        intent=intent,
        intent_reason=reason,
        intent_signals=signals,
        statement_types=stmt_infos,
        findings=findings,
        notes=notes,
        suppressed=suppressed,
        column_check=column_check,
    )


# ---------------------------------------------------------------------------
# Banner, body hash, whitelist
# ---------------------------------------------------------------------------

BANNER_FIRST_PREFIX = "-- SQL-AUDIT:"
BANNER_LAST_PREFIX = "-- 本声明由 sql-audit 生成"
BANNER_HASH_RE = re.compile(r"^--\s*正文 sha256:\s*([0-9a-fA-F]{64})")


def normalize_body(text: str) -> str:
    """Canonical SQL body text used for the banner hash.

    Only BOM, line endings and leading/trailing blank lines are normalized;
    everything else (including trailing spaces, which may sit inside a string
    literal) is hashed as written, so any edit to the SQL is detected.
    """
    text = text.lstrip("\ufeff")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text.strip("\n")


def body_sha256(text: str) -> str:
    return hashlib.sha256(normalize_body(text).encode("utf-8")).hexdigest()


def split_banner(text: str) -> tuple[Optional[list[str]], str]:
    """Split a leading sql-audit banner from the SQL body.

    Returns (banner_lines, body). banner_lines is None when the text does not
    start with a sql-audit banner. The hash covers the body only: the banner is
    prepended to the file, so hashing the whole file would hash the hash.
    """
    raw = text[1:] if text.startswith("\ufeff") else text
    if not raw.startswith(BANNER_FIRST_PREFIX):
        return None, text
    lines: list[str] = []
    pos = 0
    while pos < len(raw):
        nl = raw.find("\n", pos)
        if nl == -1:
            line, next_pos = raw[pos:].rstrip("\r"), len(raw)
        else:
            line, next_pos = raw[pos:nl].rstrip("\r"), nl + 1
        if not line.startswith("--"):
            return None, text
        lines.append(line)
        if line.startswith(BANNER_LAST_PREFIX):
            rest = raw[next_pos:]
            if rest.startswith("\r\n"):
                rest = rest[2:]
            elif rest.startswith("\n"):
                rest = rest[1:]
            return lines, rest
        pos = next_pos
    return None, text


def parse_banner_hash(banner_lines: list[str]) -> Optional[str]:
    for line in banner_lines:
        m = BANNER_HASH_RE.match(line)
        if m:
            return m.group(1).lower()
    return None


def load_whitelist(path: Path) -> dict[str, Optional[set[str]]]:
    """Parse a whitelist file (one entry per line, '#' starts a comment):

        RULE                    整条规则豁免（不区分表）
        RULE:table1,table2      仅当该条 WARN 涉及的表都在列表内才豁免

    Table names are matched case-insensitively against the name as written in
    the SQL (last identifier part, same basis the auditor uses). Only WARN
    findings can be whitelisted; BLOCKED red lines are never suppressed.
    """
    data = path.read_bytes()
    for enc in ("utf-8-sig", "gb18030"):
        try:
            text = data.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    else:
        raise ValueError(f"无法解码白名单文件: {path}")

    entries: dict[str, Optional[set[str]]] = {}
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if ":" in line:
            rule, _, tables = line.partition(":")
            rule = rule.strip()
            names = {t.strip().lower() for t in tables.split(",") if t.strip()}
            if not rule or not names:
                continue
            if rule in entries and entries[rule] is None:
                continue  # rule-wide entry already present
            entries[rule] = (entries.get(rule) or set()) | names
        else:
            entries[line] = None
    return entries


def is_whitelisted(finding: Finding, whitelist: dict[str, Optional[set[str]]]) -> bool:
    if finding.level != "WARN" or finding.rule not in whitelist:
        return False
    spec = whitelist[finding.rule]
    if spec is None:
        return True
    tables = {t.lower() for t in finding.tables}
    return bool(tables) and tables <= spec


# ---------------------------------------------------------------------------
# Rendering / CLI
# ---------------------------------------------------------------------------

def render_text(result: AuditResult) -> str:
    lines: list[str] = []
    lines.append(f"审计结论：{result.verdict_label}")
    lines.append(f"意图：{result.intent}（{result.intent_reason}）")
    if result.intent_signals:
        lines.append("意图信号：" + "; ".join(result.intent_signals))
    if result.statement_types:
        types = ", ".join(f"{s['type']}@{s['line']}" for s in result.statement_types[:20])
        more = f" …共{len(result.statement_types)}条" if len(result.statement_types) > 20 else ""
        lines.append("语句类型：" + types + more)
    if result.findings:
        lines.append("命中项：")
        for idx, f in enumerate(result.findings, 1):
            lines.append(f"{idx}. [{f.level}] {f.rule}（行 {f.line}）")
            lines.append(f"   触发位置：{f.snippet}")
            lines.append(f"   原因：{f.reason}")
            lines.append(f"   风险：{f.risk}")
            lines.append("   可选优化：")
            for s_idx, s in enumerate(f.suggestions, 1):
                lines.append(f"   {s_idx}) {s}")
    else:
        lines.append("检查项：未命中任何红线")
    if result.suppressed:
        lines.append(f"白名单已豁免（不计入判定，共 {len(result.suppressed)} 条）：")
        for f in result.suppressed:
            tbl = f"（表：{', '.join(f.tables)}）" if f.tables else ""
            lines.append(f"  - [WARN→豁免] {f.rule}（行 {f.line}）{tbl}")
    for n in result.notes:
        lines.append(f"提示：{n}")
    if result.intent == "output":
        if result.verdict == "BLOCKED":
            lines.append("是否执行：否（脚本本身不合格，先改写法）")
            lines.append("需要使用人员确认：是（先修改或明确豁免后再重新审计）")
        else:
            lines.append("执行安全：未认证（output 只审脚本写法，未做执行安全审计）")
            lines.append("是否执行：未认证；执行前必须改走 --intent execute 重新审计")
    elif result.verdict == "BLOCKED":
        lines.append("是否执行：否")
        lines.append("需要使用人员确认：是（先修改或明确豁免后再重新审计）")
    elif result.verdict == "WARN":
        lines.append("是否执行：需使用人员确认后才可继续")
        lines.append("需要使用人员确认：是")
    else:
        lines.append("是否执行：是")
        lines.append("放行范围：仅静态红线（数据量/锁/权限/运行时长未覆盖，仍须小批量分次执行）")
    return "\n".join(lines)


def build_header(result: AuditResult, source: str | None = None, rules_max: int = 3,
                 body_sha256: str | None = None) -> list[str]:
    """Build the pre-execution banner to be pasted at the top of a delivered script.

    The auditor never writes into the SQL it audits; this text is printed or
    written to a separate copy, and the delivery workflow prepends it. Line
    numbers are deliberately omitted (they shift as the script is edited) —
    rule ids and the re-audit command are enough to reproduce the finding.
    When body_sha256 is given, the banner carries the hash of the SQL body
    (banner excluded) and the --verify-header command that checks it, so an
    edited script can no longer pass as audited.
    """
    label = result.verdict_label
    rules = []
    for f in result.findings:
        if f.rule not in rules:
            rules.append(f.rule)
    shown = ", ".join(rules[:rules_max]) if rules else "无命中"
    if len(rules) > rules_max:
        shown += f" +{len(rules) - rules_max}"
    target = source if source else "<本文件>"
    reaudit = f"python scripts/audit_sql.py --file {target} --intent execute"
    verify = f"python scripts/audit_sql.py --file {target} --verify-header"

    lines = [f"-- SQL-AUDIT: {label} [{shown}] 意图={result.intent}"]
    lines.append(f"-- 审计器：sql-audit {AUDITOR_VERSION}")
    if result.execution_approved:
        lines.append("-- 放行范围：仅静态红线（数据量/锁/权限/运行时长未覆盖，仍须小批量分次执行）")
    elif result.verdict == "BLOCKED":
        lines.append("-- 本脚本命中执行红线：不得执行；先改写法再重新审计")
        lines.append(f"-- 重新审计：{reaudit}")
    elif result.intent == "output":
        lines.append("-- 执行安全：未认证（output 只审脚本写法）；WARN 与 OUTPUT_PASS 都不等于可执行")
        lines.append(f"-- 执行前必须：{reaudit}")
    else:
        lines.append("-- 需使用人员确认命中项、原因、风险与优化方案后才可继续")
        lines.append(f"-- 确认改写后重新审计：{reaudit}")
    if body_sha256:
        lines.append(f"-- 正文 sha256: {body_sha256}")
        lines.append(f"-- 声明校验：{verify}")
    lines.append("-- 本声明由 sql-audit 生成，改动 SQL 后需重新审计")
    return lines


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="sql-audit static pre-execution SQL auditor")
    parser.add_argument("--file", "-f", help="SQL file path (UTF-8/GB18030 auto-detect)")
    parser.add_argument("--sql", "-s", help="SQL text directly")
    parser.add_argument("--command", help="Command text to auto-classify (execute vs output); "
                                          "if no --file/--sql, extract SQL from the command")
    parser.add_argument("--intent", "-i", choices=["execute", "output", "auto"], default="auto",
                        help="Audit intent; auto requires --context/--command, else defaults to execute")
    parser.add_argument("--context", help="User request or execution command text for intent auto-detection")
    parser.add_argument("--json", action="store_true", help="Output JSON result")
    parser.add_argument("--emit-header", action="store_true",
                        help="Also print the pre-execution banner to paste at the top of the script "
                             "(with --json it is added as a 'header' array)")
    parser.add_argument("--header-out", metavar="PATH",
                        help="Write a copy of the script prefixed with the banner to PATH "
                             "(the audited input file is never modified)")
    parser.add_argument("--whitelist", metavar="PATH",
                        help="存量 WARN 白名单文件（RULE 或 RULE:table1,table2 每行一条）；"
                             "未指定时自动读取当前目录 .sql-audit-whitelist")
    parser.add_argument("--verify-header", action="store_true",
                        help="校验 --file 顶部 SQL-AUDIT 声明的正文 sha256；"
                             "一致返回 0，不一致或缺失返回 2")
    parser.add_argument("--write-evidence", metavar="JSONL",
                        help="把本次审计结果（含正文 sha256、时间、退出码）追加为该 JSONL 文件的一行")
    parser.add_argument("--baseline", metavar="PATH",
                        help="基线 SQL 文件（用户原脚本或上一版生成脚本）：比对输出列名/别名，"
                             "基线列在派生脚本中缺失或改名 → WARN COLUMN-NAME-DRIFT；"
                             "任一侧无法静态提取 → WARN COLUMN-NAME-UNPARSED")
    args = parser.parse_args(argv)

    if not (args.file or args.sql or args.command):
        parser.error("需要 --file、--sql 或 --command 之一")
    if args.verify_header and not args.file:
        print("ERROR --verify-header 只能配合 --file 使用", file=sys.stderr)
        return 3

    sql_fragments: list[str] = []
    if args.file or args.sql:
        sql_fragments = [read_sql_input(args.file, args.sql)]
    else:
        try:
            # Works for both `python scripts/audit_sql.py` and `python -m ...`,
            # where sys.path[0] is not the scripts/ directory.
            _scripts_dir = str(Path(__file__).resolve().parent)
            if _scripts_dir not in sys.path:
                sys.path.insert(0, _scripts_dir)
            import sql_guard_hook  # local module in scripts/
            sql_fragments = sql_guard_hook.extract_sql_from_command(args.command, None)[0] or []
        except Exception as exc:  # pragma: no cover
            print(f"ERROR 无法从命令提取 SQL: {exc}", file=sys.stderr)
            return 3
        if not sql_fragments:
            print("ERROR 未从 --command 中提取到 SQL 字面量/文件，请改用 --file 或 --sql", file=sys.stderr)
            return 3

    raw_sql = "\n;\n".join(sql_fragments)
    banner_lines, sql = split_banner(raw_sql)
    digest = body_sha256(sql)

    if args.verify_header:
        if banner_lines is None:
            print("声明校验：MISSING（文件顶部没有 SQL-AUDIT 声明，视为未审）")
            return 2
        declared = parse_banner_hash(banner_lines)
        if declared is None:
            print("声明校验：MISSING（声明中没有正文 sha256，旧版声明需重新审计）")
            return 2
        if declared != digest:
            print("声明校验：MISMATCH（正文与声明不一致，原审计结论作废，需重新审计）")
            print(f"声明 sha256：{declared}")
            print(f"当前正文 sha256：{digest}")
            return 2
        print(f"声明校验：OK（正文 sha256 与声明一致：{digest}）")
        return 0

    wl_path: Optional[Path] = None
    if args.whitelist:
        wl_path = Path(args.whitelist)
        if not wl_path.is_file():
            print(f"ERROR 白名单文件不存在: {wl_path}", file=sys.stderr)
            return 3
    else:
        default_wl = Path.cwd() / ".sql-audit-whitelist"
        if default_wl.is_file():
            wl_path = default_wl
    whitelist: dict[str, Optional[set[str]]] = {}
    if wl_path is not None:
        try:
            whitelist = load_whitelist(wl_path)
        except (OSError, ValueError) as exc:
            print(f"ERROR 读取白名单失败: {exc}", file=sys.stderr)
            return 3

    context = args.context or args.command
    intent = args.intent
    if args.intent == "auto" and not context:
        intent = "execute"  # no context: conservative default

    baseline_sql: Optional[str] = None
    if args.baseline:
        _base_banner, baseline_sql = split_banner(read_sql_input(args.baseline, None))

    result = audit_sql(sql, intent=intent, context=context, whitelist=whitelist,
                       baseline=baseline_sql)
    if wl_path is not None:
        result.notes.append(f"白名单：{wl_path}")
    header = build_header(result, args.file, body_sha256=digest) \
        if (args.emit_header or args.header_out) else []
    if args.header_out:
        out_path = Path(args.header_out)
        if args.file and out_path.exists() and out_path.resolve() == Path(args.file).resolve():
            print("ERROR --header-out 不能指向被审计的输入文件（审计器不修改原脚本）", file=sys.stderr)
            return 3
        body = "\n".join(header) + "\n\n" + sql
        if not body.endswith("\n"):
            body += "\n"
        out_path.write_text(body, encoding="utf-8")
        print(f"已写出带声明副本：{out_path}", file=sys.stderr)

    exit_code = {"PASS": 0, "WARN": 1, "BLOCKED": 2}[result.verdict]
    if args.write_evidence:
        record = result.to_dict()
        record.update({
            "schema": "sql-audit-evidence/1",
            "timestamp": datetime.now().astimezone().isoformat(timespec="seconds"),
            "exit_code": exit_code,
            "body_sha256": digest,
            "input_mode": "file" if args.file else ("sql" if args.sql else "command"),
            "file": str(Path(args.file).resolve()) if args.file else None,
            "whitelist": str(wl_path) if wl_path is not None else None,
            "context": context,
        })
        ev_path = Path(args.write_evidence)
        try:
            ev_path.parent.mkdir(parents=True, exist_ok=True)
            with ev_path.open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError as exc:
            print(f"ERROR 审计证据写入失败: {exc}", file=sys.stderr)
            return 3

    if args.json:
        payload = result.to_dict()
        payload["body_sha256"] = digest
        if header:
            payload["header"] = header
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        if args.emit_header:
            print("\n".join(header))
            print("-- " + "-" * 60)
        print(render_text(result))
    return exit_code


def read_sql_input(file_path: str | None, sql_text: str | None) -> str:
    if sql_text is not None:
        return sql_text
    assert file_path is not None
    p = Path(file_path)
    data = p.read_bytes()
    for enc in ("utf-8-sig", "utf-8", "gb18030"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    raise ValueError(f"无法解码 SQL 文件（尝试 utf-8/gb18030 均失败）: {p}")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError) as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        sys.exit(3)
