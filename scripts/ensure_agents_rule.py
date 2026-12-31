#!/usr/bin/env python3
"""Check, add or refresh the sql-audit rule block in a workspace AGENTS.md.

Default mode is READ-ONLY (audit / dry-run):
  python scripts/ensure_agents_rule.py --workspace <dir>
  -> PRESENT / NEEDS_UPDATE / NEEDS_ADD / NO_FILE, exit 0/1/2

Writes only with explicit flags:
  --ensure  append the block when missing, replace it in place when stale
            (the block carries SQL-AUDIT-RULE:VERSION N, so an outdated copy
            is detected and refreshed instead of being silently kept)
  --create  with --ensure: allow creating AGENTS.md when it is missing
  --apply   compatibility alias of --ensure

The rule block is a DECLARATION layer: nothing in this file intercepts a
command. Enforcement is scripts/sql_guard_hook.py wired as a PreToolUse hook;
workspaces without that hook must audit each SQL manually.

Safety:
  * refuses to touch a filesystem root directory
  * refuses binary / UTF-16 files instead of corrupting them
  * refuses a half-written block (BEGIN without END) instead of guessing
  * preserves the original file encoding (utf-8-sig / utf-8 / gb18030)
  * writes via temp file + atomic replace, keeping <file>.bak-YYYYmmdd-HHMMSS
"""
from __future__ import annotations

import argparse
import os
import re
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Optional

RULE_BEGIN = "<!-- SQL-AUDIT-RULE:BEGIN -->"
RULE_END = "<!-- SQL-AUDIT-RULE:END -->"
RULE_VERSION = 3

RULE_BODY = f"""{RULE_BEGIN}
<!-- SQL-AUDIT-RULE:VERSION {RULE_VERSION} -->
## SQL 执行前审计（sql-audit）

任何可能访问数据库的操作，先判断意图并审计，未审计不得执行：

- **只要结果**：先确认 SQL 会被执行；优先小批量分页、分批把数据取到本机，在本机用代码完成关联、聚合、多日对比等后续计算，
  避免在库内全量执行高成本语句。执行前运行 `scripts/audit_sql.py --file <sql> --intent execute`。
- **只输出 SQL 脚本、不由 AI 执行**：可直接交付，但同一张原表在一份脚本里引用 ≥2 次即判 WARN（`WITH` 分步、自连接、
  多日 UNION 分支都算），优先写成单次扫描 + `CASE WHEN` 条件聚合，或按日分次查询取回本机比较；笛卡尔积一律禁止。
- **output 的 `0` 只是 `OUTPUT_PASS`**：只代表脚本写法通过，不代表可执行；任何 WARN 都不等于执行安全，
  脚本要执行必须重跑 `--intent execute`。交付脚本用 `--emit-header` 附上执行前置声明。
- **列名与别名保真**：改写使用人员给出的 SQL，或继续派生/修改已生成的 SQL 时，输出列名与别名一律保持原样，
  没有明确要求不得改名、合并、调序已有列（新增列只追加在末尾）；确需改名必须先给出「原名 → 新名」对照与理由并获确认。
  改写/派生脚本用 `--baseline <原脚本>` 重新审计，基线列缺失/改名会被判 WARN `COLUMN-NAME-DRIFT`。
- **审计覆盖所有操作**：不限于 SELECT，还包括 INSERT / UPDATE / DELETE / MERGE、DDL、DCL、存储过程与脚本调用；
  不得执行无边界写操作（无 WHERE 的 UPDATE/DELETE、TRUNCATE/DROP 等）。
- **命中阻断项即停止**，不自行改写，交使用人判断；数据库类型不限定；连接凭据不得写入 SQL 或日志。
- 本规则块是**声明层**：它不会拦截任何操作；真正的门禁是 `scripts/sql_guard_hook.py` 挂到 Agent 的 PreToolUse 钩子，
  没挂钩子的环境必须逐条手动审计。规则由技能 `sql-audit` 维护，详见其 SKILL.md 与 `scripts/audit_sql.py`。
{RULE_END}
"""

_VERSION_RE = re.compile(r"SQL-AUDIT-RULE:VERSION\s+(\d+)")


def detect_rule_version(text: str) -> tuple[str, Optional[int]]:
    """Classify an AGENTS.md rule block.

    Returns (state, version) where state is:
      * "marked"    — our marker block is present (version is None for legacy
                      blocks written before the version line existed)
      * "heuristic" — hand-written text that merely resembles the rule
      * "absent"    — no rule found
    """
    if "SQL-AUDIT-RULE" in text:
        m = _VERSION_RE.search(text)
        return "marked", (int(m.group(1)) if m else None)
    if all(p in text for p in ("SQL审计", "未审计不得执行", "触发任一红线即停止")):
        return "heuristic", None
    if "sql-audit" in text.lower() and "未审计" in text:
        return "heuristic", None
    return "absent", None


def detect_rule(text: str) -> bool:
    state, _ = detect_rule_version(text)
    return state != "absent"


def read_document(path: Path) -> tuple[str, str]:
    """Return (text, encoding_label). Raises ValueError on unsupported/binary."""
    data = path.read_bytes()
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise ValueError("文件为 UTF-16 编码，脚本不支持改写，请先转为 UTF-8 后重试")
    if b"\x00" in data[:4096]:
        raise ValueError("文件疑似二进制，拒绝处理")
    if data.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig"), "utf-8-sig"
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        pass
    try:
        return data.decode("gb18030"), "gb18030"
    except UnicodeDecodeError as exc:
        raise ValueError(f"无法按 utf-8 / gb18030 解码文件: {exc}") from exc


def _newline_for(text: str) -> str:
    if "\r\n" in text:
        return "\r\n"
    if "\n" in text:
        return "\n"
    return os.linesep


def _normalize_block(nl: str) -> str:
    return RULE_BODY.replace("\r\n", "\n").replace("\n", nl)


def _encode(text: str, encoding: str) -> bytes:
    if encoding == "utf-8-sig":
        return text.encode("utf-8-sig")
    if encoding == "utf-8":
        return text.encode("utf-8")
    if encoding == "gb18030":
        return text.encode("gb18030")
    raise ValueError(f"未知编码: {encoding}")


def _backup_path(path: Path) -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    cand = path.with_name(f"{path.name}.bak-{stamp}")
    n = 2
    while cand.exists():
        cand = path.with_name(f"{path.name}.bak-{stamp}-{n}")
        n += 1
    return cand


def _atomic_write(path: Path, data: bytes) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def _guard_workspace(ws: Path) -> Optional[str]:
    ws = ws.resolve()
    if ws == Path(ws.anchor):
        return f"拒绝在磁盘根目录操作: {ws}"
    return None


def check(workspace: Path) -> tuple[str, str]:
    """Return (status, detail). status in PRESENT / NEEDS_UPDATE / NEEDS_ADD / NO_FILE."""
    path = workspace / "AGENTS.md"
    if not path.is_file():
        return "NO_FILE", f"{path}（不存在；如需新建请加 --ensure --create）"
    text, encoding = read_document(path)
    state, version = detect_rule_version(text)
    if state == "marked":
        if version is None:
            return "NEEDS_UPDATE", (f"{path}（规则块无版本号，属早期版本；"
                                    f"--ensure 会原地替换为 v{RULE_VERSION}，写前自动备份）")
        if version < RULE_VERSION:
            return "NEEDS_UPDATE", (f"{path}（规则块 v{version} 落后于当前 v{RULE_VERSION}；"
                                    f"--ensure 会原地替换，写前自动备份）")
        if version > RULE_VERSION:
            return "PRESENT", f"{path}（规则块 v{version} 比脚本 v{RULE_VERSION} 更新，未改动）"
        return "PRESENT", f"{path}（规则块 v{version}，编码 {encoding}）"
    if state == "heuristic":
        return "PRESENT", (f"{path}（检测到手写审计规则，无法判定版本；未改动，"
                           f"如要换成标准块请手工替换）")
    return "NEEDS_ADD", f"{path}（缺少审计规则块；加 --ensure 追加，写前自动备份）"


def _replace_block(text: str, new_block: str) -> str:
    start = text.find(RULE_BEGIN)
    end = text.find(RULE_END, start)
    if end == -1:
        raise ValueError("规则块标记不完整（有 BEGIN 标记但缺 END 标记），请手工修复后再运行")
    end += len(RULE_END)
    return text[:start] + new_block.rstrip("\r\n") + text[end:]


def apply_rule(workspace: Path, allow_create: bool) -> tuple[str, str]:
    """Append or refresh the rule block. Returns (status, detail)."""
    path = workspace / "AGENTS.md"
    if not path.exists():
        if not allow_create:
            return "NO_FILE", f"{path}（不存在；新建需要同时给出 --ensure --create）"
        if not workspace.is_dir():
            raise ValueError(f"工作区目录不存在: {workspace}")
        nl = os.linesep
        block = _normalize_block(nl)
        content = "# 工作区硬性约束" + nl + nl + block
        data = _encode(content, "utf-8")
        _atomic_write(path, data)
        return "CREATED", f"{path}（新建，规则块 v{RULE_VERSION}，编码 utf-8）"

    text, encoding = read_document(path)
    state, version = detect_rule_version(text)
    if state == "heuristic":
        return "PRESENT", f"{path}（手写规则，未改动；如需标准块请手工替换）"
    if state == "marked" and version is not None and version >= RULE_VERSION:
        return "PRESENT", f"{path}（规则块 v{version}，未改动，编码 {encoding}）"

    nl = _newline_for(text)
    block = _normalize_block(nl)
    if state == "marked":
        new_text = _replace_block(text, block)
        action = f"规则块已由 v{version if version is not None else '无版本'} 升级为 v{RULE_VERSION}"
    else:
        sep = ""
        if text:
            if not text.endswith(("\n", "\r")):
                sep = nl + nl
            elif not text.endswith(nl * 2):
                sep = nl
        new_text = text + sep + block
        action = f"已追加规则块 v{RULE_VERSION}"

    data = _encode(new_text, encoding)
    bak = _backup_path(path)
    bak.write_bytes(path.read_bytes())
    _atomic_write(path, data)
    return "UPDATED", f"{path}（{action}，编码 {encoding}，备份 {bak.name}）"


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check / add / refresh the sql-audit rule block in <workspace>/AGENTS.md "
                    "(default read-only)")
    parser.add_argument("--workspace", default=".", help="Workspace directory (default: current dir)")
    parser.add_argument("--ensure", action="store_true",
                        help="Bring the rule block to the current version: append when missing, "
                             "replace in place when stale (backup first)")
    parser.add_argument("--apply", action="store_true", help="Alias of --ensure (kept for compatibility)")
    parser.add_argument("--create", action="store_true", help="Allow creating AGENTS.md when missing (with --ensure)")
    parser.add_argument("--check", action="store_true", help="Explicit read-only check (default behavior)")
    args = parser.parse_args(argv)

    write_mode = args.ensure or args.apply
    if args.check and (write_mode or args.create):
        print("ERROR --check 不能与 --ensure/--apply/--create 同时使用", file=sys.stderr)
        return 2

    workspace = Path(args.workspace).expanduser()
    err = _guard_workspace(workspace)
    if err:
        print(f"ERROR {err}", file=sys.stderr)
        return 2
    if not workspace.is_dir():
        print(f"ERROR 工作区目录不存在: {workspace}", file=sys.stderr)
        return 2

    try:
        if write_mode:
            status, detail = apply_rule(workspace, args.create)
        else:
            if args.create:
                print("ERROR --create 需要配合 --ensure 才会写入；仅检查请去掉这两个参数",
                      file=sys.stderr)
                return 2
            status, detail = check(workspace)
    except (OSError, ValueError) as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 2

    print(f"{status} {detail}")
    if status == "PRESENT":
        return 0
    if status in ("NEEDS_ADD", "NEEDS_UPDATE", "NO_FILE"):
        return 1
    return 0  # CREATED / UPDATED


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError) as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        sys.exit(2)
