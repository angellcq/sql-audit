#!/usr/bin/env python3
"""sql-audit execution gate.

Detects whether a shell command is about to execute SQL (DB client CLI, driver
.execute(...) inside interpreter/script, or a runner given a .sql file), then
audits the extracted SQL in "execute" intent.

Modes:
  * stdin JSON (Claude Code PreToolUse hook by default): same payload in,
    different dialect out via --format:
      claude-code  : hookSpecificOutput JSON, exit code always 0; WARN -> ask.
      codex        : same hookSpecificOutput shape, but WARN -> deny. Codex
                     parses permissionDecision "ask" and then treats the hook
                     run as FAILED and continues the tool call, so mapping WARN
                     to ask there is a silent allow.
      hermes       : {"action": "block|approve", "message": "..."} on stdout,
                     exit 0. Hermes only blocks on action=block / exit 2; any
                     other non-zero exit is reported and the call continues, so
                     WARN must be action=approve (escalate to a human gate).
      generic-json : {"decision": "allow|ask|deny", "reason": "..."}, exit 0.
      exit-code    : stdout empty, reason on stderr, exit 0 allow / 1 ask / 2 deny.
    Payloads that carry the code in a `code` field (Hermes execute_code) are
    audited the same way as `command` — otherwise a matcher that covers that
    tool would pass SQL through silently.
  * --command "<cmd>" [--cwd DIR]: manual check, prints audit result and returns
    0 PASS / 1 WARN / 2 BLOCKED — usable directly as a generic adapter.

The audit rules live only here; harness adapters must not re-implement them.

Environment:
  SQL_AUDIT_ALLOW_UNPARSED=1   allow when execution is detected but SQL text
                               cannot be extracted statically.
  SQL_AUDIT_EXEC_PATTERNS      ':'-separated regexes added to execution detection.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import sys
from pathlib import Path
from typing import Any, Optional

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

import audit_sql  # noqa: E402

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

CLIENT_NAMES = {
    "sqlcmd", "isql", "bsql", "psql", "mysql", "mariadb", "mysqlsh", "sqlite3",
    "duckdb", "sqlplus", "sqlcl", "disql", "dmsql", "db2", "gsql", "usql",
    "osql", "clickhouse-client", "obclient", "cqlsh", "bteq", "tsql",
}

INTERPRETERS = {
    "python", "python2", "python3", "py", "pypy", "pypy3",
    "node", "nodejs", "deno", "bun", "tsx", "ts-node",
    "perl", "ruby", "php", "pwsh", "powershell", "bash", "sh", "zsh", "ksh",
    "fish", "dash", "cmd", "rscript", "julia",
}

# Utilities that read/edit files but never execute SQL against a database.
NON_EXEC_UTILS = {
    "cat", "type", "more", "less", "head", "tail", "grep", "egrep", "fgrep", "rg",
    "sed", "awk", "gawk", "jq", "yq", "xmllint", "wc", "ls", "dir", "tree", "stat",
    "file", "diff", "cmp", "md5sum", "sha1sum", "sha256sum", "sha512sum", "base64",
    "cp", "copy", "mv", "move", "rm", "del", "erase", "touch", "mkdir", "rmdir",
    "chmod", "chown", "ln", "du", "df", "tree", "find", "locate", "sort", "uniq",
    "cut", "tr", "tee", "nl", "tac", "rev", "columns", "iconv", "tar", "zip",
    "unzip", "gzip", "gunzip", "7z", "git", "curl", "wget", "scp", "rsync", "ssh",
    "notepad", "notepad++", "code", "vim", "vi", "nano", "emacs", "subl", "bat",
    "echo", "printf", "pwd", "cd", "export", "set", "unset", "source", ".",
    "which", "where", "env", "printenv", "sleep", "date", "true", "false", "test",
    "open", "start", "explorer", "command", "xargs", "truncate", "split", "csplit",
}

SQL_REF_RE = re.compile(
    r'''(?ix)(?:"([^"\n]+\.sql)"|'([^'\n]+\.sql)'|([^\s;|&<>()"'`]+\.sql))'''
)

HEREDOC_RE = re.compile(
    r"<<-?\s*(?P<q>['\"]?)(?P<tag>[A-Za-z_][\w]*)(?P=q)[^\n]*\n"
    r"(?P<body>[\s\S]*?)(?:\n|\A)[ \t]*(?P=tag)(?:[ \t]*(?:\n|$))"
)

SQL_START_RE = re.compile(
    r"(?is)^\s*[;()\s]*"
    r"(?:(?:/\*.*?\*/|--[^\n]*(?:\n|$))\s*)*"
    r"(SELECT|WITH|INSERT|UPDATE|DELETE|MERGE|REPLACE|CREATE|ALTER|DROP|TRUNCATE|"
    r"GRANT|REVOKE|CALL|EXEC|EXECUTE|BEGIN|START\s+TRANSACTION|COMMIT|ROLLBACK|"
    r"EXPLAIN|ANALYZE|ANALYSE|VACUUM|PRAGMA|SET|VALUES|LOCK|RENAME)\b"
)

SQL_CLIENT_RE = re.compile(
    r"(?i)(?:^|[\s/\\;&|(])(" + "|".join(sorted(map(re.escape, CLIENT_NAMES))) + r")(?:\.exe)?(?=$|[\s;&|)])"
)

DB_DRIVER_RE = re.compile(
    r"(?i)("
    r"\bdmpython\b|\bpyodbc\b|\bpsycopg2?\b|\bpymysql\b|\bmysql\.connector\b|\bmariadb\b|"
    r"\bpymssql\b|\bcx_oracle\b|\boracledb\b|\bsqlite3\b|\bduckdb\b|\bsqlalchemy\b|"
    r"\bjaydebeapi\b|\bjdbc\b|\bdrivermanager\b|\bgetconnection\b|\bsqlconnection\b|"
    r"\bdmconnection\b|\bnpgsql\b|\bdb2\b|\bibm_db\b|\bteradatasql\b|\bpg8000\b|"
    r"\basyncpg\b|\baiomysql\b|\baiosqlite\b|\bduckdb\b|"
    r"require\s*\(\s*['\"](?:mysql2?|pg|sqlite3|better-sqlite3|mssql|oracledb)['\"]\s*\)|"
    r"from\s+['\"](?:mysql2?|pg|sqlite3|better-sqlite3|mssql|oracledb)['\"]"
    r")"
)

EXEC_CALL_RE = re.compile(
    r"(?i)("
    r"\.execute\s*\(|\.executemany\s*\(|\.query\s*\(|\bexecutemany\s*\(|"
    r"\bexecutenonquery\b|\bexecutereader\b|\bexecutescalar\b|\bcreatecommand\b|"
    r"\bpreparestatement\b|\bcreatestatement\b|\bexecutequery\b|\bexecuteupdate\b|"
    r"cursor\s*\("
    r")"
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _read_text_file(path: Path, limit: int = 1_500_000) -> Optional[str]:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if len(data) > limit:
        data = data[:limit]
    for enc in ("utf-8-sig", "utf-8", "gb18030", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return None


def _strip_quotes(tok: str) -> str:
    tok = tok.strip()
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in "\"'`":
        return tok[1:-1]
    return tok


def split_command_segments(cmd: str) -> list[str]:
    """Split a shell command on top-level ; && || | newline (quote aware)."""
    segs: list[str] = []
    buf: list[str] = []
    quote: Optional[str] = None
    i = 0
    n = len(cmd)
    while i < n:
        c = cmd[i]
        if quote:
            buf.append(c)
            if c == "\\" and quote == '"' and i + 1 < n:
                buf.append(cmd[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in "'\"`":
            quote = c
            buf.append(c)
            i += 1
            continue
        two = cmd[i:i + 2]
        if two in ("&&", "||", "|&", ";;"):
            segs.append("".join(buf))
            buf = []
            i += 2
            continue
        if c in "|;\n":
            segs.append("".join(buf))
            buf = []
            i += 1
            continue
        if c == "&" and not (i > 0 and cmd[i - 1] in "><"):
            segs.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(c)
        i += 1
    if buf:
        segs.append("".join(buf))
    return [s.strip() for s in segs if s.strip()]


def _tokenize_segment(seg: str) -> list[str]:
    raw = re.findall(r'"(?:[^"\\]|\\.)*"|\'[^\']*\'|[^\s]+', seg)
    return [_strip_quotes(t) for t in raw]


def parse_segment_program(seg: str) -> tuple[str, list[str]]:
    """Return (program_basename_lower, args)."""
    tokens = _tokenize_segment(seg)
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if re.match(r"^[A-Za-z_]\w*=", t):  # env assignment
            i += 1
            continue
        if re.match(r"^[0-9]*[<>]", t) or t in ("sudo", "env", "nohup", "time", "nice", "command", "exec", "stdbuf"):
            i += 1
            continue
        if not t:
            i += 1
            continue
        prog = os.path.basename(t.replace("\\", "/")).lower()
        if prog.endswith(".exe"):
            prog = prog[:-4]
        return prog, tokens[i + 1:]
    return "", []


def extract_heredocs(cmd: str) -> list[tuple[str, str]]:
    """Return (tag, body) pairs for heredocs in the command."""
    return [(m.group("tag"), m.group("body")) for m in HEREDOC_RE.finditer(cmd)]


def extract_sql_literals(text: str) -> list[str]:
    """Extract quoted string literals that look like SQL statements."""
    found: list[str] = []

    def handle(value: str) -> None:
        value = value.strip()
        if value and SQL_START_RE.match(value):
            found.append(value)

    for pat in (r'"""(?:\\.|[^\\])*?"""', r"'''(?:\\.|[^\\])*?'''"):
        for m in re.finditer(pat, text, re.DOTALL):
            raw = m.group(0)[3:-3]
            handle(_unescape(raw))
    # normal double/single quoted strings (may span lines via heredoc? regex class includes \n)
    for pat in (r'"(?:\\.|[^"\\])*"', r"'(?:\\.|[^'\\])*'"):
        for m in re.finditer(pat, text):
            raw = m.group(0)[1:-1]
            handle(_unescape(raw))
    return found


def _unescape(s: str) -> str:
    return (s.replace("\\n", "\n").replace("\\r", "\r").replace("\\t", "\t")
             .replace('\\"', '"').replace("\\'", "'").replace("\\\\", "\\"))


def _sql_refs_in(text: str) -> list[str]:
    refs: list[str] = []
    for m in SQL_REF_RE.finditer(text):
        ref = m.group(1) or m.group(2) or m.group(3) or ""
        ref = ref.strip()
        if "=" in ref:  # --file=q.sql or -f=q.sql
            ref = ref.split("=", 1)[1]
        if ref.startswith("./") or ref.startswith(".\\"):
            ref = ref[2:]
        if ref:
            refs.append(ref)
    return refs


def _resolve_path(ref: str, cwd: Path) -> Path:
    p = Path(ref)
    if not p.is_absolute():
        p = cwd / p
    return p


def _is_inline_flag(prog: str, args: list[str]) -> bool:
    flags = {"-c", "-e", "--eval", "-E", "-Command", "--command", "-p", "--print"}
    for a in args:
        if a in flags:
            return True
        if prog in {"node", "nodejs", "deno", "bun"} and a in ("-e", "--eval", "-p"):
            return True
    return False


def _collect_segment_script_texts(prog: str, args: list[str], seg: str, cwd: Path) -> list[tuple[str, str]]:
    """(label, text) for script files passed to an interpreter; plus seg itself."""
    texts: list[tuple[str, str]] = [("command", seg)]
    for a in args:
        if not a or a.startswith("-"):
            continue
        try:
            p = _resolve_path(a, cwd)
            if p.is_file() and p.suffix.lower() not in (".sql", ".txt", ".csv", ".json", ".log"):
                txt = _read_text_file(p)
                if txt is not None:
                    texts.append((str(p), txt))
        except (OSError, ValueError):
            continue
    return texts


def _extra_exec_patterns(cmd: str) -> list[str]:
    raw = os.environ.get("SQL_AUDIT_EXEC_PATTERNS", "")
    hits: list[str] = []
    for pat in raw.split(":"):
        pat = pat.strip()
        if not pat:
            continue
        try:
            if re.search(pat, cmd, re.I):
                hits.append(pat)
        except re.error:
            continue
    return hits


def extract_sql_from_command(command: str, cwd: Optional[str] = None) -> tuple[list[str], list[str]]:
    """Extract SQL text fragments from a command (literals, heredocs, .sql files)."""
    cwd_path = Path(cwd).resolve() if cwd else Path.cwd()
    frags: list[str] = []
    notes: list[str] = []

    # 1) direct .sql file references
    for ref in _sql_refs_in(command):
        p = _resolve_path(ref, cwd_path)
        if p.is_file():
            txt = _read_text_file(p)
            if txt is not None and txt.strip():
                frags.append(txt)
                notes.append(f"读取 SQL 文件 {p}")
        else:
            notes.append(f"引用的 SQL 文件不存在或不可读: {p}")

    # 2) heredocs: direct SQL bodies or SQL string literals inside script heredocs
    heredoc_spans: list[tuple[int, int]] = []
    for m in HEREDOC_RE.finditer(command):
        heredoc_spans.append((m.start(), m.end()))
        body = m.group("body")
        if SQL_START_RE.match(body.strip()):
            frags.append(body.strip())
        else:
            frags.extend(extract_sql_literals(body))

    # 3) quoted SQL literals in the command itself (outside heredoc bodies)
    masked_cmd = list(command)
    for s, e in heredoc_spans:
        for i in range(s, min(e, len(masked_cmd))):
            if masked_cmd[i] not in "\r\n":
                masked_cmd[i] = " "
    cmd_without_heredoc = "".join(masked_cmd)
    frags.extend(extract_sql_literals(cmd_without_heredoc))

    # 4) SQL embedded inside interpreter script files passed on the command line
    for seg in split_command_segments(command):
        prog, args = parse_segment_program(seg)
        if prog not in INTERPRETERS:
            continue
        for a in args:
            if not a or a.startswith("-"):
                continue
            try:
                sp = _resolve_path(a, cwd_path)
            except (OSError, ValueError):
                continue
            if not sp.is_file() or sp.suffix.lower() in (".sql", ".txt", ".csv", ".json", ".log"):
                continue
            stxt = _read_text_file(sp)
            if not stxt:
                continue
            frags.extend(extract_sql_literals(stxt))
            for ref in _sql_refs_in(stxt):
                for base in (cwd_path, sp.parent):
                    fp = _resolve_path(ref, base)
                    if fp.is_file():
                        ftxt = _read_text_file(fp)
                        if ftxt and ftxt.strip():
                            frags.append(ftxt)
                        break

    # dedupe preserving order
    seen: set[str] = set()
    unique: list[str] = []
    for f in frags:
        key = f.strip()
        if key and key not in seen:
            seen.add(key)
            unique.append(f.strip())
    return unique, notes


def detect_sql_execution(command: str, cwd: Optional[str] = None) -> tuple[bool, list[str], list[str]]:
    """Return (is_execution, reasons, sql_fragments)."""
    cwd_path = Path(cwd).resolve() if cwd else Path.cwd()
    reasons: list[str] = []
    is_exec = False

    heredocs = extract_heredocs(command)
    heredoc_text = "\n".join(body for _, body in heredocs)

    for seg in split_command_segments(command):
        prog, args = parse_segment_program(seg)
        if not prog:
            continue
        if prog in CLIENT_NAMES:
            is_exec = True
            reasons.append(f"数据库客户端命令: {prog}")
            continue
        if prog.endswith(".sql"):
            is_exec = True
            reasons.append(f"直接执行 SQL 文件: {prog}")
            continue

        if prog in INTERPRETERS:
            texts = _collect_segment_script_texts(prog, args, seg, cwd_path)
            if heredoc_text:
                texts.append(("stdin heredoc", heredoc_text))
            for label, text in texts:
                if DB_DRIVER_RE.search(text) and EXEC_CALL_RE.search(text):
                    is_exec = True
                    reasons.append(f"解释器 {prog} 通过数据库驱动执行 SQL（来源: {label}）")
                    break
                if CLIENT_TOKEN_SEARCH(text):
                    is_exec = True
                    reasons.append(f"解释器 {prog} 调用数据库客户端（来源: {label}）")
                    break
            # interpreter invoked with a .sql file argument (wrapper runner)
            if SQL_REF_RE.search(seg) and not _is_inline_flag(prog, args):
                is_exec = True
                reasons.append(f"解释器 {prog} 带 .sql 文件参数，疑似执行 SQL 脚本")
            continue

        # Non-interpreter program:
        if prog not in NON_EXEC_UTILS:
            if SQL_REF_RE.search(seg):
                is_exec = True
                reasons.append(f"程序 {prog} 带 .sql 文件参数，疑似执行 SQL 脚本")
            # inline code passed to shell-like tools already excluded; nothing else
        # Non-client programs that embed a DB execution call inline (rare)
        elif DB_DRIVER_RE.search(seg) and EXEC_CALL_RE.search(seg) and prog not in NON_EXEC_UTILS:
            is_exec = True
            reasons.append(f"命令包含数据库驱动执行调用: {prog}")

    # custom patterns from env
    for pat in _extra_exec_patterns(command):
        is_exec = True
        reasons.append(f"命中自定义执行模式: {pat}")

    # Deduplicate reasons
    deduped: list[str] = []
    seen: set[str] = set()
    for r in reasons:
        if r not in seen:
            seen.add(r)
            deduped.append(r)

    frags, _ = extract_sql_from_command(command, cwd)
    return is_exec, deduped, frags


def CLIENT_TOKEN_SEARCH(text: str) -> bool:
    return bool(SQL_CLIENT_RE.search(text))


def assess_command(command: str, cwd: Optional[str] = None) -> dict[str, Any]:
    is_exec, reasons, frags = detect_sql_execution(command, cwd)
    return {
        "is_execution": is_exec,
        "reasons": reasons,
        "sql_fragments": frags,
    }


# ---------------------------------------------------------------------------
# Hook / CLI
# ---------------------------------------------------------------------------

def _hook_json(decision: str, reason: str) -> str:
    payload = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason,
        }
    }
    return json.dumps(payload, ensure_ascii=False)


# Output dialects for stdin mode. The audit logic is identical; only the
# transport differs so that a harness other than Claude Code can consume it.
#   claude-code  : Claude Code PreToolUse JSON on stdout, exit code always 0.
#   codex        : same hookSpecificOutput shape, but WARN is emitted as deny —
#                  Codex parses "ask" and then reports the hook as failed and
#                  continues the call, which is a silent allow.
#   hermes       : {"action": "block|approve", "message": "..."} on stdout.
#                  Only action=block (or exit 2) blocks; "approve" escalates to
#                  Hermes' human approval gate, so WARN is never a free pass.
#   generic-json : {"decision": "allow|ask|deny", "reason": "..."} on stdout.
#   exit-code    : nothing on stdout, reason on stderr, exit 0 allow / 1 ask / 2 deny.
HOOK_FORMATS = ("claude-code", "codex", "hermes", "generic-json", "exit-code")
_EXIT_BY_DECISION = {"allow": 0, "ask": 1, "deny": 2}
_CODEX_WARN_NOTE = ("注：Codex 不支持 permissionDecision=ask（解析该值后会把本次钩子判为失败"
                    "并继续执行工具调用，等于放行），因此 WARN 也按 deny 处理。")


def _emit_decision(decision: str, reason: str, output_format: str) -> None:
    if output_format == "claude-code":
        print(_hook_json(decision, reason))
    elif output_format == "codex":
        if decision == "ask":
            decision = "deny"
            reason = f"{reason}\n{_CODEX_WARN_NOTE}"
        print(_hook_json(decision, reason))
    elif output_format == "hermes":
        if decision == "deny":
            print(json.dumps({"action": "block", "message": reason}, ensure_ascii=False))
        elif decision == "ask":
            # No "ask" in Hermes: approve hands the decision to a human gate.
            print(json.dumps({"action": "approve", "message": reason}, ensure_ascii=False))
        # allow: emit nothing — no hook opinion, the tool call proceeds.
    elif output_format == "generic-json":
        print(json.dumps({"decision": decision, "reason": reason}, ensure_ascii=False))
    else:  # exit-code
        print(reason, file=sys.stderr)


def _summary_reason(result: audit_sql.AuditResult, max_items: int = 4) -> str:
    head = f"sql-audit 审计结论：{result.verdict}（意图 {result.intent}）"
    items = []
    for f in result.findings[:max_items]:
        items.append(f"[{f.level}] {f.rule} 行{f.line}: {f.reason}")
    if len(result.findings) > max_items:
        items.append(f"…另有 {len(result.findings) - max_items} 项")
    lines = [head] + items
    if result.verdict == "BLOCKED":
        lines.append("已拦截执行。请先按审计建议修改 SQL 或由使用人员确认后重新审计；"
                     "可用 python scripts/audit_sql.py --file <sql> --intent execute 查看完整报告。")
    elif result.verdict == "WARN":
        lines.append("请确认命中项与风险后再决定是否执行。")
    return "\n".join(lines)


def _audit_guard(command: str, cwd: Optional[str]) -> tuple[bool, Optional[audit_sql.AuditResult], list[str], list[str]]:
    is_exec, reasons, frags = detect_sql_execution(command, cwd)
    if not is_exec:
        return False, None, reasons, []
    if not frags:
        return True, None, reasons, []
    sql = "\n;\n".join(frags)
    result = audit_sql.audit_sql(sql, intent="execute")
    return True, result, reasons, frags


def run_hook_stdin(output_format: str = "claude-code") -> int:
    raw = sys.stdin.read()
    if not raw.strip():
        return 0
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError:
        return 0
    if not isinstance(obj, dict):
        return 0
    tool = str(obj.get("tool_name") or obj.get("toolName") or "")
    ti = obj.get("tool_input") or obj.get("toolInput") or {}
    if not isinstance(ti, dict):
        ti = {}
    command = ti.get("command") or ti.get("cmd") or obj.get("command")
    if not (isinstance(command, str) and command.strip()):
        # Hermes' execute_code carries the program in `code`. Wrap it as
        # `python -c <code>` so the existing interpreter + driver-execute rule
        # applies unchanged: a program that only *writes* SQL text has no driver
        # call and stays allowed (the output path must not be blocked).
        code = ti.get("code") or obj.get("code")
        if isinstance(code, str) and code.strip():
            command = "python -c " + shlex.quote(code)
    cwd = obj.get("cwd") or ti.get("cwd")
    if not isinstance(command, str) or not command.strip():
        return 0

    is_exec, result, reasons, frags = _audit_guard(command, cwd)
    if not is_exec:
        return 0
    if result is None:
        allow_unparsed = os.environ.get("SQL_AUDIT_ALLOW_UNPARSED", "") in ("1", "true", "TRUE", "yes")
        decision = "allow" if allow_unparsed else "deny"
        reason = ("sql-audit: 识别到 SQL 执行操作但无法静态提取 SQL 文本（"
                  + "; ".join(reasons[:3]) + "）。请先审计 SQL 文件/字面量，再执行；"
                  "确需放行可设置 SQL_AUDIT_ALLOW_UNPARSED=1。")
        _emit_decision(decision, reason, output_format)
        return _EXIT_BY_DECISION[decision] if output_format == "exit-code" else 0

    if result.verdict == "PASS":
        return 0
    decision = "deny" if result.verdict == "BLOCKED" else "ask"
    reason = _summary_reason(result)
    _emit_decision(decision, reason, output_format)
    if output_format == "exit-code":
        return _EXIT_BY_DECISION[decision]
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="sql-audit execution gate / PreToolUse hook")
    parser.add_argument("--command", help="Manual mode: command text to classify/audit")
    parser.add_argument("--cwd", help="Working directory used to resolve referenced files")
    parser.add_argument("--json", action="store_true", help="Manual mode: print JSON")
    parser.add_argument("--format", choices=HOOK_FORMATS, default="claude-code",
                        help="stdin mode output dialect "
                             "(claude-code | codex | hermes | generic-json | exit-code; "
                             "default claude-code). Each harness needs its own: hermes maps "
                             "WARN to action=approve, codex maps WARN to deny.")
    args = parser.parse_args(argv)

    if args.command is None or args.command == "-":
        return run_hook_stdin(args.format)

    command = args.command
    is_exec, result, reasons, frags = _audit_guard(command, args.cwd)
    if not is_exec:
        msg = "非 SQL 执行操作，放行（未命中数据库客户端/驱动执行/.sql 执行脚本特征）"
        if args.json:
            print(json.dumps({"is_execution": False, "verdict": "PASS", "message": msg},
                             ensure_ascii=False, indent=2))
        else:
            print(msg)
        return 0
    if result is None:
        msg = ("识别为 SQL 执行操作，但无法静态提取 SQL：" + "; ".join(reasons)
               + "。请先手工审计（python scripts/audit_sql.py --file <sql> --intent execute）。")
        if args.json:
            print(json.dumps({"is_execution": True, "verdict": "BLOCKED",
                              "reasons": reasons, "message": msg},
                             ensure_ascii=False, indent=2))
        else:
            print(msg)
        return 2
    if args.json:
        payload = result.to_dict()
        payload["is_execution"] = True
        payload["reasons"] = reasons
        payload["sql_fragments_count"] = len(frags)
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print("识别为 SQL 执行操作：")
        for r in reasons:
            print(f"- {r}")
        print()
        print(audit_sql.render_text(result))
    return {"PASS": 0, "WARN": 1, "BLOCKED": 2}[result.verdict]


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError) as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        sys.exit(3)
