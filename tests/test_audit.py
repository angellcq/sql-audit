#!/usr/bin/env python3
"""Unit tests for sql-audit v2 (stdlib unittest, no third-party deps).

Run from the sql-audit directory:
    python -m unittest discover -s tests -v
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import audit_sql  # noqa: E402
import ensure_agents_rule  # noqa: E402
import sql_guard_hook  # noqa: E402


def codes(result: audit_sql.AuditResult) -> set[str]:
    return {f.rule.split("（")[0] for f in result.findings}


class AuditModesTests(unittest.TestCase):
    BLOCK_EXAMPLE = (
        "SELECT COUNT(*) FROM c_fi_hlj_ljkf_db.yfkxsb_b t2 "
        "JOIN c_fi_hlj_ljkf_db.yfkxsb_b t1 ON t1.def2 = t2.def2 "
        "WHERE t1.dayidx = '2026-12-22' AND t2.dayidx = '2026-12-23'"
    )

    def test_original_block_example_execute_is_blocked(self):
        r = audit_sql.audit_sql(self.BLOCK_EXAMPLE, intent="execute")
        self.assertEqual(r.verdict, "BLOCKED")
        self.assertTrue(any(c.startswith("SAME-TABLE-MULTI-REF") for c in codes(r)), codes(r))

    def test_original_block_example_output_is_warn(self):
        r = audit_sql.audit_sql(self.BLOCK_EXAMPLE, intent="output")
        self.assertEqual(r.verdict, "WARN")
        self.assertFalse(any(f.level == "BLOCKED" for f in r.findings))

    def test_select_count_star_not_flagged_as_select_star(self):
        r = audit_sql.audit_sql(
            "SELECT COUNT(*) FROM yfkxsb_b WHERE dayidx = '2026-12-22'", intent="execute")
        self.assertEqual(r.verdict, "PASS", codes(r))
        self.assertFalse(any(c.startswith("SELECT-STAR") for c in codes(r)))

    def test_execute_single_table_filtered_select_passes(self):
        r = audit_sql.audit_sql(
            "SELECT def2, dfmc FROM yfkxsb_b WHERE dayidx = '2026-12-22'", intent="execute")
        self.assertEqual(r.verdict, "PASS", r.notes)

    def test_execute_two_day_cte_blocked(self):
        sql = (
            "WITH d1 AS (SELECT def2, dfmc FROM t WHERE dayidx = '2026-12-22'), "
            "d2 AS (SELECT def2, dfmc FROM t WHERE dayidx = '2026-12-23') "
            "SELECT d1.def2 FROM d1 JOIN d2 ON d2.def2 = d1.def2"
        )
        r = audit_sql.audit_sql(sql, intent="execute")
        self.assertEqual(r.verdict, "BLOCKED")
        self.assertTrue(any(c.startswith("SAME-TABLE-MULTI-REF") for c in codes(r)), codes(r))

    def test_output_two_day_cte_warns_not_passes(self):
        """Two CTEs on the same base table must WARN: WITH is not a
        materialization guarantee, so output PASS would be a false assurance."""
        sql = (
            "WITH d1 AS (\n"
            "    SELECT def2, dfmc FROM yfkxsb_b WHERE dayidx = '2026-12-22'\n"
            "), d2 AS (\n"
            "    SELECT def2, dfmc FROM yfkxsb_b WHERE dayidx = '2026-12-23'\n"
            ")\n"
            "SELECT d1.def2, d1.dfmc AS dfmc_22, d2.dfmc AS dfmc_23\n"
            "FROM d1 JOIN d2 ON d2.def2 = d1.def2\n"
            "WHERE COALESCE(d1.dfmc, '#') <> COALESCE(d2.dfmc, '#');\n"
        )
        r = audit_sql.audit_sql(sql, intent="output")
        self.assertEqual(r.verdict, "WARN", codes(r))
        self.assertIn("SAME-TABLE-MULTI-REF-OUTPUT", codes(r))
        self.assertFalse(any(f.level == "BLOCKED" for f in r.findings))

    def test_output_union_branches_same_table_warn(self):
        sql = (
            "SELECT def2 FROM t WHERE dayidx = '2026-12-22'\n"
            "UNION ALL\n"
            "SELECT def2 FROM t WHERE dayidx = '2026-12-23'"
        )
        r = audit_sql.audit_sql(sql, intent="output")
        self.assertEqual(r.verdict, "WARN", codes(r))
        self.assertIn("SAME-TABLE-MULTI-REF-OUTPUT", codes(r))

    def test_output_single_table_single_ref_still_passes(self):
        r = audit_sql.audit_sql(
            "SELECT def2, dfmc FROM t WHERE dayidx = '2026-12-22'", intent="output")
        self.assertEqual(r.verdict, "PASS", codes(r))

    def test_output_pass_label_is_output_pass(self):
        r = audit_sql.audit_sql(
            "SELECT def2 FROM t WHERE dayidx = '2026-12-22'", intent="output")
        self.assertEqual(r.verdict, "PASS")
        self.assertEqual(r.verdict_label, "OUTPUT_PASS")
        self.assertFalse(r.execution_approved)
        self.assertTrue(r.requires_execute_audit)

    def test_execute_pass_is_the_only_approved_state(self):
        clean = "SELECT a FROM t WHERE dayidx = '2026-12-22'"
        r_exec = audit_sql.audit_sql(clean, intent="execute")
        self.assertEqual(r_exec.verdict, "PASS")
        self.assertEqual(r_exec.verdict_label, "PASS")
        self.assertTrue(r_exec.execution_approved)
        self.assertFalse(r_exec.requires_execute_audit)

        r_warn = audit_sql.audit_sql(
            "SELECT a.id FROM t a JOIN u b ON a.id = b.id WHERE a.dayidx = '2026-12-22'",
            intent="execute")
        self.assertEqual(r_warn.verdict, "WARN", codes(r_warn))
        self.assertFalse(r_warn.execution_approved)
        self.assertTrue(r_warn.requires_execute_audit)

    def test_json_carries_approval_fields(self):
        r = audit_sql.audit_sql(
            "SELECT def2 FROM t WHERE dayidx = '2026-12-22'", intent="output")
        d = r.to_dict()
        self.assertEqual(d["verdict"], "PASS")
        self.assertEqual(d["verdict_label"], "OUTPUT_PASS")
        self.assertFalse(d["execution_approved"])
        self.assertTrue(d["requires_execute_audit"])
        self.assertEqual(d["approval_scope"], "static-redlines-only")

    def test_schema_qualified_same_basename_counts_as_duplicate(self):
        """Known limitation, pinned on purpose: _unquote_ident keeps only the
        last identifier part, so s1.t and s2.t collapse to the same name. The
        auditor errs toward a warning; do not 'fix' this into a blind spot."""
        sql = "SELECT a.id FROM s1.t a JOIN s2.t b ON a.id = b.id"
        r = audit_sql.audit_sql(sql, intent="output")
        self.assertEqual(r.verdict, "WARN", codes(r))
        self.assertIn("SAME-TABLE-MULTI-REF-OUTPUT", codes(r))

    def test_select_star_execute_blocked_output_warn(self):
        sql = "SELECT * FROM t WHERE dayidx = '2026-12-22'"
        r_exec = audit_sql.audit_sql(sql, intent="execute")
        self.assertEqual(r_exec.verdict, "BLOCKED")
        self.assertIn("SELECT-STAR", codes(r_exec))
        r_out = audit_sql.audit_sql(sql, intent="output")
        self.assertEqual(r_out.verdict, "WARN", codes(r_out))
        self.assertTrue(any(c.startswith("SELECT-STAR") for c in codes(r_out)), codes(r_out))

    def test_alias_star_execute_blocked(self):
        sql = "SELECT t.* FROM t WHERE dayidx = '2026-12-22'"
        r = audit_sql.audit_sql(sql, intent="execute")
        self.assertEqual(r.verdict, "BLOCKED")
        self.assertIn("SELECT-STAR", codes(r))

    def test_unbounded_delete_and_update_blocked(self):
        for sql in ("DELETE FROM t", "UPDATE t SET a = 1"):
            with self.subTest(sql=sql):
                r = audit_sql.audit_sql(sql, intent="execute")
                self.assertEqual(r.verdict, "BLOCKED")
                self.assertTrue(any(c.startswith("EXEC-UNBOUNDED-WRITE") for c in codes(r)), codes(r))

    def test_bounded_write_warns_execute_and_output(self):
        for sql in (
            "DELETE FROM t WHERE dayidx = '2026-12-22'",
            "UPDATE t SET a = 1 WHERE dayidx = '2026-12-22'",
            "INSERT INTO t (a) SELECT a FROM s WHERE dayidx = '2026-12-22'",
        ):
            with self.subTest(sql=sql):
                r = audit_sql.audit_sql(sql, intent="execute")
                self.assertEqual(r.verdict, "WARN", codes(r))
                self.assertFalse(any(f.level == "BLOCKED" for f in r.findings))
                r2 = audit_sql.audit_sql(sql, intent="output")
                self.assertEqual(r2.verdict, "WARN", codes(r2))

    def test_ddl_and_dcl_execute_blocked_output_warn(self):
        statements = [
            "TRUNCATE TABLE t",
            "DROP TABLE t",
            "ALTER TABLE t ADD COLUMN c INT",
            "CREATE TABLE t2 (a INT)",
            "GRANT SELECT ON t TO u",
        ]
        for sql in statements:
            with self.subTest(sql=sql):
                r = audit_sql.audit_sql(sql, intent="execute")
                self.assertEqual(r.verdict, "BLOCKED", codes(r))
                r2 = audit_sql.audit_sql(sql, intent="output")
                self.assertEqual(r2.verdict, "WARN", codes(r2))
                self.assertFalse(any(f.level == "BLOCKED" for f in r2.findings))

    def test_routine_call_warns_not_pass(self):
        r = audit_sql.audit_sql("CALL some_proc(1, 2)", intent="execute")
        self.assertNotEqual(r.verdict, "PASS", codes(r))

    def test_cartesian_blocked_in_both_modes(self):
        cases = [
            "SELECT a.x FROM t a CROSS JOIN u b WHERE a.dayidx = '2026-12-22'",
            "SELECT a.x FROM t a JOIN u b WHERE a.dayidx = '2026-12-22'",
            "SELECT a.x FROM t a, u b WHERE a.dayidx = '2026-12-22'",
            "SELECT a.x FROM t a, u b",
        ]
        for sql in cases:
            for intent in ("execute", "output"):
                with self.subTest(sql=sql, intent=intent):
                    r = audit_sql.audit_sql(sql, intent=intent)
                    self.assertEqual(r.verdict, "BLOCKED", f"{codes(r)} {r.notes}")

    def test_explicit_join_with_on_warns_execute_only(self):
        sql = (
            "SELECT a.x, b.y FROM t a JOIN u b ON b.id = a.id "
            "WHERE a.dayidx = '2026-12-22'"
        )
        r_exec = audit_sql.audit_sql(sql, intent="execute")
        self.assertEqual(r_exec.verdict, "WARN", codes(r_exec))
        self.assertTrue(any(c.startswith("MULTI-TABLE-JOIN") for c in codes(r_exec)), codes(r_exec))
        self.assertFalse(any(f.level == "BLOCKED" for f in r_exec.findings))

    def test_old_style_comma_join_with_condition_warns_not_cartesian(self):
        sql = (
            "SELECT a.x, b.y FROM t a, u b "
            "WHERE a.id = b.id AND a.dayidx = '2026-12-22'"
        )
        r = audit_sql.audit_sql(sql, intent="execute")
        self.assertEqual(r.verdict, "WARN", codes(r))
        self.assertNotIn("CARTESIAN", codes(r))

    def test_multiday_in_warns(self):
        sql = (
            "SELECT def2, dfmc FROM t "
            "WHERE dayidx IN ('2026-12-22', '2026-12-23')"
        )
        r = audit_sql.audit_sql(sql, intent="execute")
        self.assertEqual(r.verdict, "WARN")
        self.assertTrue(any(c.startswith("MULTI-DAY") for c in codes(r)), codes(r))

    def test_no_filter_scan_warns(self):
        r = audit_sql.audit_sql("SELECT a, b FROM t", intent="execute")
        self.assertEqual(r.verdict, "WARN")
        self.assertTrue(any(c.startswith("NO-FILTER") for c in codes(r)), codes(r))

    def test_multi_statement_any_blocked_blocks_all(self):
        sql = (
            "SELECT a FROM t WHERE dayidx = '2026-12-22';\n"
            "DELETE FROM u;\n"
            "SELECT b FROM v WHERE dayidx = '2026-12-22';"
        )
        r = audit_sql.audit_sql(sql, intent="execute")
        self.assertEqual(r.verdict, "BLOCKED")
        self.assertEqual(len(r.statement_types), 3)
        self.assertTrue(any(f.line == 2 and f.level == "BLOCKED" for f in r.findings))


class IntentTests(unittest.TestCase):
    def test_classify_execute_request(self):
        intent, reason, signals = audit_sql.classify_intent("帮我跑一下这个 SQL，把结果导出")
        self.assertEqual(intent, "execute")
        self.assertTrue(reason)

    def test_classify_explicit_output_only(self):
        for text in ("只生成 SQL 脚本，不要执行", "仅输出脚本，不要跑", "帮我写 SQL，别执行，我只自己看"):
            with self.subTest(text=text):
                intent, _, _ = audit_sql.classify_intent(text)
                self.assertEqual(intent, "output")

    def test_negative_phrases_override_execute_verbs(self):
        intent, _, _ = audit_sql.classify_intent("先跑一下看看，不要执行写入")
        self.assertEqual(intent, "output")

    def test_default_is_execute_when_no_signal(self):
        intent, _, _ = audit_sql.classify_intent(None)
        self.assertEqual(intent, "execute")
        intent2, _, _ = audit_sql.classify_intent("今天天气不错")
        self.assertEqual(intent2, "execute")

    def test_auto_intent_affects_verdict(self):
        sql = "SELECT * FROM t WHERE dayidx = '2026-12-22'"
        r_exec = audit_sql.audit_sql(sql, intent="auto", context="帮我跑一下把结果给我")
        self.assertEqual(r_exec.intent, "execute")
        self.assertEqual(r_exec.verdict, "BLOCKED")
        r_out = audit_sql.audit_sql(sql, intent="auto", context="只要生成 SQL 脚本，不要执行")
        self.assertEqual(r_out.intent, "output")
        self.assertEqual(r_out.verdict, "WARN")


class HookDetectionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_detects_db_clients(self):
        commands = [
            'sqlcmd -S srv -Q "SELECT a FROM t WHERE dayidx = \'2026-12-22\'"',
            'psql -h h -c "SELECT 1"',
            'mysql -e "UPDATE t SET a=1 WHERE id=1"',
            'sqlite3 data.db "SELECT a FROM t"',
            'duckdb -c "SELECT a FROM t"',
            'sqlplus user/pass@db @q.sql',
            'disql user/pass@host:5236',
            'isql -S s -U u -P p -i q.sql',
        ]
        for cmd in commands:
            with self.subTest(cmd=cmd):
                is_exec, reasons, _ = sql_guard_hook.detect_sql_execution(cmd, str(self.tmp))
                self.assertTrue(is_exec, reasons)

    def test_not_execution_for_read_write_file_commands(self):
        (self.tmp / "q.sql").write_text("SELECT a FROM t", encoding="utf-8")
        commands = [
            "cat q.sql",
            "type q.sql",
            "grep -n SELECT q.sql",
            'echo "SELECT 1" > out.sql',
            "git status",
            "notepad q.sql",
            "python -c \"print(open('q.sql').read())\"",
        ]
        for cmd in commands:
            with self.subTest(cmd=cmd):
                is_exec, reasons, _ = sql_guard_hook.detect_sql_execution(cmd, str(self.tmp))
                self.assertFalse(is_exec, f"{cmd} -> {reasons}")

    def test_heredoc_write_is_not_execution(self):
        cmd = "cat > q.sql <<'EOF'\nSELECT a FROM t WHERE dayidx = '2026-12-22'\nEOF\n"
        is_exec, reasons, _ = sql_guard_hook.detect_sql_execution(cmd, str(self.tmp))
        self.assertFalse(is_exec, reasons)

    def test_heredoc_client_execution_extracts_sql(self):
        cmd = "sqlcmd -S srv <<'EOF'\nSELECT a FROM t WHERE dayidx = '2026-12-22'\nEOF\n"
        is_exec, reasons, frags = sql_guard_hook.detect_sql_execution(cmd, str(self.tmp))
        self.assertTrue(is_exec, reasons)
        self.assertTrue(any("SELECT a FROM t" in f for f in frags), frags)

    def test_driver_inline_execution_detected_and_extracted(self):
        cmd = (
            'python -c "import dmPython; c = dmPython.connect(); '
            "c.cursor().execute('SELECT a FROM t WHERE dayidx = \\'2026-12-22\\'')\""
        )
        is_exec, reasons, frags = sql_guard_hook.detect_sql_execution(cmd, str(self.tmp))
        self.assertTrue(is_exec, reasons)
        self.assertTrue(any("SELECT a FROM t" in f for f in frags), frags)

    def test_python_runner_with_sql_file_detected(self):
        (self.tmp / "q.sql").write_text(
            "SELECT a FROM t WHERE dayidx = '2026-12-22'", encoding="utf-8")
        (self.tmp / "run_sql.py").write_text("# runner\nprint('hi')\n", encoding="utf-8")
        cmd = "python run_sql.py q.sql"
        is_exec, reasons, frags = sql_guard_hook.detect_sql_execution(cmd, str(self.tmp))
        self.assertTrue(is_exec, reasons)
        self.assertTrue(any("SELECT a FROM t" in f for f in frags), frags)

    def test_python_script_with_driver_execute_detected_and_extracts(self):
        script = self.tmp / "run.py"
        script.write_text(
            "import sqlite3\n"
            "con = sqlite3.connect('a.db')\n"
            "con.execute(\"SELECT * FROM t WHERE dayidx = '2026-12-22'\")\n",
            encoding="utf-8",
        )
        cmd = "python run.py"
        is_exec, reasons, frags = sql_guard_hook.detect_sql_execution(cmd, str(self.tmp))
        self.assertTrue(is_exec, reasons)
        self.assertTrue(any("SELECT * FROM t" in f for f in frags), frags)

    def test_shell_wrapper_with_client_detected_and_extracts(self):
        (self.tmp / "q.sql").write_text(
            "SELECT a FROM t WHERE dayidx = '2026-12-22'", encoding="utf-8")
        script = self.tmp / "run.sh"
        script.write_text(
            "#!/bin/bash\n"
            "sqlcmd -S srv -i q.sql -Q \"SELECT a FROM t WHERE dayidx = '2026-12-22'\"\n",
            encoding="utf-8",
        )
        cmd = "bash run.sh"
        is_exec, reasons, frags = sql_guard_hook.detect_sql_execution(cmd, str(self.tmp))
        self.assertTrue(is_exec, reasons)
        self.assertTrue(any("SELECT a FROM t" in f for f in frags), frags)

    def test_direct_sql_file_program_is_execution(self):
        is_exec, reasons, _ = sql_guard_hook.detect_sql_execution(
            "./query.sql", str(self.tmp))
        self.assertTrue(is_exec, reasons)

    def test_sql_client_inside_pipeline_detected(self):
        cmd = "echo query | sqlplus user/pass@db"
        is_exec, reasons, _ = sql_guard_hook.detect_sql_execution(cmd, str(self.tmp))
        self.assertTrue(is_exec, reasons)

    def test_custom_env_exec_pattern(self):
        old = os.environ.get("SQL_AUDIT_EXEC_PATTERNS")
        os.environ["SQL_AUDIT_EXEC_PATTERNS"] = r"myrunner\s+--sql"
        try:
            is_exec, reasons, _ = sql_guard_hook.detect_sql_execution(
                "myrunner --sql foo", str(self.tmp))
            self.assertTrue(is_exec, reasons)
            self.assertTrue(any("自定义执行模式" in r for r in reasons), reasons)
        finally:
            if old is None:
                os.environ.pop("SQL_AUDIT_EXEC_PATTERNS", None)
            else:
                os.environ["SQL_AUDIT_EXEC_PATTERNS"] = old

    def test_manual_cli_blocked_and_non_exec(self):
        blocked = sql_guard_hook.main([
            "--command",
            "sqlcmd -S s -Q \"SELECT * FROM t WHERE dayidx = '2026-12-22'\"",
            "--cwd", str(self.tmp),
        ])
        self.assertEqual(blocked, 2)
        allowed = sql_guard_hook.main([
            "--command", "cat q.sql", "--cwd", str(self.tmp)
        ])
        self.assertEqual(allowed, 0)


class HookStdinTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.script = str(SCRIPTS / "sql_guard_hook.py")

    def tearDown(self):
        self._tmp.cleanup()

    def _run(self, payload: dict, env_extra: dict | None = None,
             extra_args: list[str] | None = None) -> tuple[int, str]:
        env = os.environ.copy()
        env.pop("SQL_AUDIT_ALLOW_UNPARSED", None)
        if env_extra:
            env.update(env_extra)
        proc = subprocess.run(
            [sys.executable, self.script] + list(extra_args or []),
            input=json.dumps(payload, ensure_ascii=False),
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            env=env, timeout=30,
        )
        return proc.returncode, proc.stdout

    def _run_full(self, payload: dict, extra_args: list[str]) -> subprocess.CompletedProcess:
        env = os.environ.copy()
        env.pop("SQL_AUDIT_ALLOW_UNPARSED", None)
        return subprocess.run(
            [sys.executable, self.script] + extra_args,
            input=json.dumps(payload, ensure_ascii=False),
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            env=env, timeout=30,
        )

    def _payload(self, command: str) -> dict:
        return {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": command},
            "cwd": str(self.tmp),
        }

    def test_non_execution_silent_allow(self):
        rc, out = self._run(self._payload("cat q.sql"))
        self.assertEqual(rc, 0)
        self.assertEqual(out.strip(), "")

    def test_safe_execution_passes_silently(self):
        cmd = 'sqlcmd -S s -Q "SELECT a FROM t WHERE dayidx = \'2026-12-22\'"'
        rc, out = self._run(self._payload(cmd))
        self.assertEqual(rc, 0)
        self.assertEqual(out.strip(), "", out)

    def test_blocked_execution_denied(self):
        cmd = 'sqlcmd -S s -Q "SELECT * FROM t WHERE dayidx = \'2026-12-22\'"'
        rc, out = self._run(self._payload(cmd))
        self.assertEqual(rc, 0)
        data = json.loads(out)
        hs = data["hookSpecificOutput"]
        self.assertEqual(hs["hookEventName"], "PreToolUse")
        self.assertEqual(hs["permissionDecision"], "deny")
        self.assertIn("BLOCKED", hs["permissionDecisionReason"])

    def test_warn_execution_asks_confirmation(self):
        cmd = 'psql -c "UPDATE t SET a = 1 WHERE dayidx = \'2026-12-22\'"'
        rc, out = self._run(self._payload(cmd))
        self.assertEqual(rc, 0)
        hs = json.loads(out)["hookSpecificOutput"]
        self.assertEqual(hs["permissionDecision"], "ask")
        self.assertIn("WARN", hs["permissionDecisionReason"])

    def test_unparsed_execution_denied_by_default(self):
        cmd = "sqlcmd -S s -i does_not_exist_12345.sql"
        rc, out = self._run(self._payload(cmd))
        self.assertEqual(rc, 0)
        hs = json.loads(out)["hookSpecificOutput"]
        self.assertEqual(hs["permissionDecision"], "deny")
        self.assertIn("无法静态提取", hs["permissionDecisionReason"])

    def test_unparsed_execution_allowed_with_env(self):
        cmd = "sqlcmd -S s -i does_not_exist_12345.sql"
        rc, out = self._run(self._payload(cmd), {"SQL_AUDIT_ALLOW_UNPARSED": "1"})
        self.assertEqual(rc, 0)
        hs = json.loads(out)["hookSpecificOutput"]
        self.assertEqual(hs["permissionDecision"], "allow")

    def test_runner_script_with_blocked_literal_denied(self):
        (self.tmp / "run.py").write_text(
            "import sqlite3\n"
            "con = sqlite3.connect('a.db')\n"
            "con.execute(\"SELECT * FROM t WHERE dayidx = '2026-12-22'\")\n",
            encoding="utf-8",
        )
        rc, out = self._run(self._payload("python run.py"))
        self.assertEqual(rc, 0)
        hs = json.loads(out)["hookSpecificOutput"]
        self.assertEqual(hs["permissionDecision"], "deny")

    def test_invalid_stdin_is_ignored(self):
        proc = subprocess.run(
            [sys.executable, self.script], input="not json",
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "")

    # -- --format dialects: same audit logic, different transport ------------

    def test_exit_code_format_maps_warn_to_1(self):
        cmd = 'psql -c "UPDATE t SET a = 1 WHERE dayidx = \'2026-12-22\'"'
        proc = self._run_full(self._payload(cmd), ["--format", "exit-code"])
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "")
        self.assertIn("WARN", proc.stderr)

    def test_exit_code_format_maps_blocked_to_2(self):
        cmd = 'sqlcmd -S s -Q "SELECT * FROM t WHERE dayidx = \'2026-12-22\'"'
        proc = self._run_full(self._payload(cmd), ["--format", "exit-code"])
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "")
        self.assertIn("BLOCKED", proc.stderr)

    def test_exit_code_format_silent_zero_on_pass(self):
        cmd = 'sqlcmd -S s -Q "SELECT a FROM t WHERE dayidx = \'2026-12-22\'"'
        proc = self._run_full(self._payload(cmd), ["--format", "exit-code"])
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "")
        self.assertEqual(proc.stderr.strip(), "")

    def test_exit_code_format_unparsed_execution_denies(self):
        cmd = "sqlcmd -S s -i does_not_exist_12345.sql"
        proc = self._run_full(self._payload(cmd), ["--format", "exit-code"])
        self.assertEqual(proc.returncode, 2)
        self.assertIn("无法静态提取", proc.stderr)

    def test_generic_json_format_carries_decision_key(self):
        cmd = 'sqlcmd -S s -Q "SELECT * FROM t WHERE dayidx = \'2026-12-22\'"'
        rc, out = self._run(self._payload(cmd), extra_args=["--format", "generic-json"])
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertEqual(data["decision"], "deny")
        self.assertIn("BLOCKED", data["reason"])
        self.assertNotIn("hookSpecificOutput", data)

    def test_generic_formats_accept_plain_command_key(self):
        # Non-Claude-Code harnesses need only {"command": ..., "cwd": ...}.
        payload = {"command": 'sqlcmd -S s -Q "SELECT * FROM t WHERE dayidx = \'2026-12-22\'"',
                   "cwd": str(self.tmp)}
        proc = self._run_full(payload, ["--format", "exit-code"])
        self.assertEqual(proc.returncode, 2, proc.stderr)

    def test_generic_format_non_execution_is_silent_zero(self):
        proc = self._run_full({"command": "cat q.sql", "cwd": str(self.tmp)},
                              ["--format", "generic-json"])
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "")

    # -- hermes dialect: block / approve, never a silent pass for WARN --------

    def test_hermes_format_blocked_uses_action_block(self):
        cmd = 'sqlcmd -S s -Q "SELECT * FROM t WHERE dayidx = \'2026-12-22\'"'
        rc, out = self._run(self._payload(cmd), extra_args=["--format", "hermes"])
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertEqual(data["action"], "block")
        self.assertIn("BLOCKED", data["message"])
        # Hermes rejects shapes it does not know; keep the read side narrow.
        self.assertNotIn("hookSpecificOutput", data)
        self.assertEqual(set(data), {"action", "message"})

    def test_hermes_format_warn_escalates_to_approve(self):
        # Hermes only blocks on action=block / exit 2; any other non-zero exit
        # is reported and the call continues, so WARN must not be "allow".
        cmd = 'psql -c "UPDATE t SET a = 1 WHERE dayidx = \'2026-12-22\'"'
        rc, out = self._run(self._payload(cmd), extra_args=["--format", "hermes"])
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertEqual(data["action"], "approve")
        self.assertIn("WARN", data["message"])

    def test_hermes_format_pass_is_silent_failure_open(self):
        cmd = 'sqlcmd -S s -Q "SELECT a FROM t WHERE dayidx = \'2026-12-22\'"'
        rc, out = self._run(self._payload(cmd), extra_args=["--format", "hermes"])
        self.assertEqual(rc, 0)
        self.assertEqual(out.strip(), "")

    def test_hermes_format_unparsed_execution_blocks(self):
        cmd = "sqlcmd -S s -i does_not_exist_12345.sql"
        rc, out = self._run(self._payload(cmd), extra_args=["--format", "hermes"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["action"], "block")

    def test_hermes_format_execute_code_payload_is_audited(self):
        # Hermes execute_code sends `code`, not `command`; wrapping it as
        # `python -c` reuses the driver-execute detection unchanged.
        payload = {"hook_event_name": "PreToolUse", "tool_name": "execute_code",
                   "tool_input": {"code": "import sqlite3\n"
                                          "con = sqlite3.connect('x.db')\n"
                                          "con.execute(\"DELETE FROM t\")\n"},
                   "cwd": str(self.tmp)}
        rc, out = self._run(payload, extra_args=["--format", "hermes"])
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertEqual(data["action"], "block")
        self.assertIn("EXEC-UNBOUNDED-WRITE", data["message"])

    def test_hermes_format_execute_code_writing_sql_text_is_allowed(self):
        # `code` that only writes a .sql file is the output path, not execution.
        payload = {"hook_event_name": "PreToolUse", "tool_name": "execute_code",
                   "tool_input": {"code": "open('q.sql', 'w').write(\"SELECT * FROM t\")\n"},
                   "cwd": str(self.tmp)}
        rc, out = self._run(payload, extra_args=["--format", "hermes"])
        self.assertEqual(rc, 0)
        self.assertEqual(out.strip(), "")

    # -- codex dialect: WARN must be deny (ask is not supported) --------------

    def test_codex_format_warn_is_denied_with_note(self):
        cmd = 'psql -c "UPDATE t SET a = 1 WHERE dayidx = \'2026-12-22\'"'
        rc, out = self._run(self._payload(cmd), extra_args=["--format", "codex"])
        self.assertEqual(rc, 0)
        hs = json.loads(out)["hookSpecificOutput"]
        self.assertEqual(hs["permissionDecision"], "deny")
        self.assertIn("WARN", hs["permissionDecisionReason"])
        self.assertIn("不支持 permissionDecision=ask", hs["permissionDecisionReason"])

    def test_codex_format_blocked_is_denied(self):
        cmd = 'sqlcmd -S s -Q "SELECT * FROM t WHERE dayidx = \'2026-12-22\'"'
        rc, out = self._run(self._payload(cmd), extra_args=["--format", "codex"])
        self.assertEqual(rc, 0)
        hs = json.loads(out)["hookSpecificOutput"]
        self.assertEqual(hs["hookEventName"], "PreToolUse")
        self.assertEqual(hs["permissionDecision"], "deny")

    def test_codex_format_pass_and_non_execution_are_silent(self):
        payloads = [
            self._payload('sqlcmd -S s -Q "SELECT a FROM t WHERE dayidx = \'2026-12-22\'"'),
            self._payload("cat q.sql"),
        ]
        for payload in payloads:
            proc = self._run_full(payload, ["--format", "codex"])
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout.strip(), "")


class EnsureAgentsTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self._tmp.name)
        self.script = str(SCRIPTS / "ensure_agents_rule.py")

    def tearDown(self):
        self._tmp.cleanup()

    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, self.script, "--workspace", str(self.ws), *args],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=30,
        )

    def test_missing_file_check_is_readonly(self):
        proc = self._run()
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertTrue(proc.stdout.startswith("NO_FILE"))
        self.assertFalse((self.ws / "AGENTS.md").exists())

    def test_apply_without_create_refuses(self):
        proc = self._run("--apply")
        self.assertEqual(proc.returncode, 1)
        self.assertTrue(proc.stdout.startswith("NO_FILE"))
        self.assertFalse((self.ws / "AGENTS.md").exists())

    def test_create_then_present_and_no_extra_backup(self):
        proc = self._run("--apply", "--create")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(proc.stdout.startswith("CREATED"))
        path = self.ws / "AGENTS.md"
        text = path.read_text(encoding="utf-8")
        self.assertIn(ensure_agents_rule.RULE_BEGIN, text)
        self.assertIn("sql-audit", text)
        self.assertFalse(list(self.ws.glob("AGENTS.md.bak-*")))

        proc2 = self._run()
        self.assertEqual(proc2.returncode, 0)
        self.assertTrue(proc2.stdout.startswith("PRESENT"))
        proc3 = self._run("--apply")
        self.assertEqual(proc3.returncode, 0)
        self.assertTrue(proc3.stdout.startswith("PRESENT"))
        self.assertFalse(list(self.ws.glob("AGENTS.md.bak-*")))

    def test_create_without_apply_refused(self):
        proc = self._run("--create")
        self.assertEqual(proc.returncode, 2)
        self.assertFalse((self.ws / "AGENTS.md").exists())

    def test_gbk_file_is_preserved_with_backup(self):
        path = self.ws / "AGENTS.md"
        original = "# 规则\n\n已有中文内容\n".encode("gb18030")
        path.write_bytes(original)

        chk = self._run()
        self.assertEqual(chk.returncode, 1)
        self.assertTrue(chk.stdout.startswith("NEEDS_ADD"))
        self.assertEqual(path.read_bytes(), original)

        proc = self._run("--apply")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(proc.stdout.startswith("UPDATED"))
        baks = list(self.ws.glob("AGENTS.md.bak-*"))
        self.assertEqual(len(baks), 1)
        self.assertEqual(baks[0].read_bytes(), original)
        raw = path.read_bytes()
        with self.assertRaises(UnicodeDecodeError):
            raw.decode("utf-8")
        decoded = raw.decode("gb18030")
        self.assertIn("已有中文内容", decoded)
        self.assertIn("SQL-AUDIT-RULE", decoded)

        chk2 = self._run()
        self.assertEqual(chk2.returncode, 0)
        self.assertTrue(chk2.stdout.startswith("PRESENT"))

    def test_utf8_bom_crlf_preserved(self):
        path = self.ws / "AGENTS.md"
        original = b"\xef\xbb\xbf" + "# 规则\r\n\r\n内容\r\n".encode("utf-8")
        path.write_bytes(original)
        proc = self._run("--apply")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        raw = path.read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"))
        text = raw.decode("utf-8-sig")
        self.assertIn("内容", text)
        self.assertIn("SQL-AUDIT-RULE", text)
        # new lines in appended block follow CRLF
        appended = text.split(ensure_agents_rule.RULE_BEGIN, 1)[1]
        self.assertIn("\r\n", appended)
        self.assertNotIn("\n", appended.replace("\r\n", ""))

    def test_utf16_file_refused_untouched(self):
        path = self.ws / "AGENTS.md"
        original = b"\xff\xfe" + "# 规则\n".encode("utf-16-le")
        path.write_bytes(original)
        proc = self._run("--apply")
        self.assertEqual(proc.returncode, 2)
        self.assertTrue((proc.stdout + proc.stderr).startswith("ERROR"))
        self.assertEqual(path.read_bytes(), original)
        self.assertFalse(list(self.ws.glob("AGENTS.md.bak-*")))

    def test_binary_file_refused_untouched(self):
        path = self.ws / "AGENTS.md"
        original = b"abc\x00def"
        path.write_bytes(original)
        proc = self._run("--apply")
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(path.read_bytes(), original)

    def test_conflicting_flags_error(self):
        proc = self._run("--check", "--apply")
        self.assertEqual(proc.returncode, 2)

    def test_existing_rule_detected_by_old_phrases(self):
        path = self.ws / "AGENTS.md"
        path.write_text("SQL审计：未审计不得执行；触发任一红线即停止。\n", encoding="utf-8")
        proc = self._run()
        self.assertEqual(proc.returncode, 0)
        self.assertTrue(proc.stdout.startswith("PRESENT"))

    def test_missing_workspace_dir_errors(self):
        proc = subprocess.run(
            [sys.executable, self.script, "--workspace", str(self.ws / "nope")],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertTrue((proc.stdout + proc.stderr).startswith("ERROR"))

    def test_stale_block_is_reported_and_ensure_upgrades_in_place(self):
        path = self.ws / "AGENTS.md"
        stale = ("# 项目规则\n\n"
                 f"{ensure_agents_rule.RULE_BEGIN}\n"
                 "## SQL 执行前审计（旧版）\n\n"
                 "用 `WITH ... AS` 分步组织，避免重复扫描。\n"
                 f"{ensure_agents_rule.RULE_END}\n\n"
                 "## 其他规则\n\n保持原样。\n")
        path.write_text(stale, encoding="utf-8")

        chk = self._run()
        self.assertEqual(chk.returncode, 1, chk.stdout)
        self.assertTrue(chk.stdout.startswith("NEEDS_UPDATE"))

        proc = self._run("--ensure")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(proc.stdout.startswith("UPDATED"))
        text = path.read_text(encoding="utf-8")
        self.assertEqual(text.count(ensure_agents_rule.RULE_BEGIN), 1)
        self.assertIn(f"SQL-AUDIT-RULE:VERSION {ensure_agents_rule.RULE_VERSION}", text)
        self.assertIn("其他规则", text)
        self.assertTrue(text.startswith("# 项目规则"))
        self.assertNotIn("旧版", text)
        self.assertEqual(len(list(self.ws.glob("AGENTS.md.bak-*"))), 1)

        again = self._run("--ensure")
        self.assertEqual(again.returncode, 0)
        self.assertTrue(again.stdout.startswith("PRESENT"))
        self.assertEqual(len(list(self.ws.glob("AGENTS.md.bak-*"))), 1)

    def test_half_written_block_is_refused(self):
        path = self.ws / "AGENTS.md"
        broken = f"# 规则\n\n{ensure_agents_rule.RULE_BEGIN}\n没有结束标记\n"
        path.write_text(broken, encoding="utf-8")
        proc = self._run("--ensure")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("缺 END 标记", proc.stderr)
        self.assertEqual(path.read_text(encoding="utf-8"), broken)

    def test_ensure_create_flag_writes_versioned_block(self):
        proc = self._run("--ensure", "--create")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(proc.stdout.startswith("CREATED"))
        text = (self.ws / "AGENTS.md").read_text(encoding="utf-8")
        self.assertIn(f"SQL-AUDIT-RULE:VERSION {ensure_agents_rule.RULE_VERSION}", text)
        self.assertIn("声明层", text)

    def test_ensure_requires_explicit_create_for_missing_file(self):
        proc = self._run("--ensure")
        self.assertEqual(proc.returncode, 1)
        self.assertTrue(proc.stdout.startswith("NO_FILE"))
        self.assertFalse((self.ws / "AGENTS.md").exists())


class CliTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.script = str(SCRIPTS / "audit_sql.py")

    def tearDown(self):
        self._tmp.cleanup()

    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, self.script, *args],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=30,
        )

    def test_cli_pass_warn_blocked_exit_codes(self):
        r0 = self._run("--sql", "SELECT a FROM t WHERE dayidx = '2026-12-22'",
                       "--intent", "execute")
        self.assertEqual(r0.returncode, 0, r0.stdout + r0.stderr)
        self.assertIn("PASS", r0.stdout)

        r1 = self._run("--sql", "SELECT * FROM t WHERE dayidx = '2026-12-22'",
                       "--intent", "output")
        self.assertEqual(r1.returncode, 1)
        self.assertIn("WARN", r1.stdout)

        r2 = self._run("--sql", "SELECT * FROM t WHERE dayidx = '2026-12-22'",
                       "--intent", "execute")
        self.assertEqual(r2.returncode, 2)
        self.assertIn("BLOCKED", r2.stdout)

    def test_cli_output_pass_never_says_safe_to_execute(self):
        proc = self._run("--sql", "SELECT a FROM t WHERE dayidx = '2026-12-22'",
                         "--intent", "output")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("OUTPUT_PASS", proc.stdout)
        self.assertIn("执行安全：未认证", proc.stdout)
        self.assertNotIn("是否执行：是", proc.stdout)

    def test_cli_json_output(self):
        proc = self._run("--sql", "SELECT a FROM t WHERE dayidx = '2026-12-22'",
                         "--intent", "execute", "--json")
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertEqual(data["verdict"], "PASS")
        self.assertEqual(data["intent"], "execute")
        self.assertEqual(data["statement_types"][0]["type"], "SELECT")

    def test_cli_gbk_file(self):
        p = self.tmp / "q.sql"
        p.write_bytes("-- 中文注释\nSELECT a AS 金额 FROM t WHERE dayidx = '2026-12-22';\n"
                      .encode("gb18030"))
        proc = self._run("--file", str(p), "--intent", "execute")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("PASS", proc.stdout)

    def test_cli_auto_intent_with_context(self):
        p = self.tmp / "q.sql"
        p.write_text("SELECT * FROM t WHERE dayidx = '2026-12-22'", encoding="utf-8")
        proc = self._run("--file", str(p), "--intent", "auto",
                         "--context", "只生成 SQL 脚本，不要执行")
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertIn("意图：output", proc.stdout)

    def test_cli_no_input_errors(self):
        proc = self._run()
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--file", proc.stderr + proc.stdout)

    def test_cli_command_without_extractable_sql_errors(self):
        proc = self._run("--command", "python no_sql_here.py")
        self.assertEqual(proc.returncode, 3)

    def test_cli_emit_header_warn_carries_rule_and_reaudit(self):
        sql = ("WITH d1 AS (SELECT def2, dfmc FROM t WHERE dayidx = '2026-12-22'), "
               "d2 AS (SELECT def2, dfmc FROM t WHERE dayidx = '2026-12-23') "
               "SELECT d1.def2 FROM d1 JOIN d2 ON d2.def2 = d1.def2")
        proc = self._run("--sql", sql, "--intent", "output", "--emit-header")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("-- SQL-AUDIT: WARN [SAME-TABLE-MULTI-REF-OUTPUT]", proc.stdout)
        self.assertIn("--intent execute", proc.stdout)
        self.assertIn("改动 SQL 后需重新审计", proc.stdout)

    def test_cli_emit_header_json_adds_array(self):
        proc = self._run("--sql", "SELECT a FROM t WHERE dayidx = '2026-12-22'",
                         "--intent", "output", "--json", "--emit-header")
        data = json.loads(proc.stdout)
        self.assertTrue(data["header"][0].startswith("-- SQL-AUDIT: OUTPUT_PASS"))
        self.assertTrue(all(line.startswith("--") for line in data["header"]))

    def test_cli_execute_pass_header_states_static_scope_only(self):
        proc = self._run("--sql", "SELECT a FROM t WHERE dayidx = '2026-12-22'",
                         "--intent", "execute", "--emit-header")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("-- SQL-AUDIT: PASS", proc.stdout)
        self.assertIn("放行范围：仅静态红线", proc.stdout)

    def test_cli_header_out_writes_copy_and_keeps_input(self):
        p = self.tmp / "q.sql"
        original = "SELECT * FROM t WHERE dayidx = '2026-12-22';\n"
        p.write_text(original, encoding="utf-8")
        out = self.tmp / "q.audited.sql"
        proc = self._run("--file", str(p), "--intent", "output", "--header-out", str(out))
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertEqual(p.read_text(encoding="utf-8"), original)
        body = out.read_text(encoding="utf-8")
        self.assertTrue(body.startswith("-- SQL-AUDIT: WARN"), body[:200])
        self.assertIn(original.strip(), body)
        self.assertIn(str(p), body)  # re-audit command names the real source file

    def test_cli_header_out_refuses_to_overwrite_input(self):
        p = self.tmp / "q.sql"
        original = "SELECT * FROM t WHERE dayidx = '2026-12-22';\n"
        p.write_text(original, encoding="utf-8")
        proc = self._run("--file", str(p), "--intent", "output", "--header-out", str(p))
        self.assertEqual(proc.returncode, 3)
        self.assertIn("不能指向被审计的输入文件", proc.stderr)
        self.assertEqual(p.read_text(encoding="utf-8"), original)


if __name__ == "__main__":
    unittest.main(verbosity=2)
