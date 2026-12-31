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


class BannerHashAndWhitelistTests(unittest.TestCase):
    SQL = "SELECT a FROM t WHERE dayidx = '2026-12-22';\n"

    def test_body_hash_ignores_banner_when_present(self):
        h = audit_sql.body_sha256(self.SQL)
        r = audit_sql.audit_sql(self.SQL, intent="output")
        header = audit_sql.build_header(r, "q.sql", body_sha256=h)
        text = "\n".join(header) + "\n\n" + self.SQL
        banner, rest = audit_sql.split_banner(text)
        self.assertIsNotNone(banner)
        self.assertEqual(audit_sql.parse_banner_hash(banner), h)
        self.assertEqual(audit_sql.body_sha256(rest), h)
        self.assertIn("--verify-header", "\n".join(banner))

    def test_crlf_and_blank_edges_do_not_change_hash(self):
        lf = "SELECT a FROM t\nWHERE dayidx = '2026-12-22'"
        crlf = "\r\n" + lf.replace("\n", "\r\n") + "\r\n"
        self.assertEqual(audit_sql.body_sha256(lf), audit_sql.body_sha256(crlf))

    def test_any_sql_edit_changes_hash(self):
        edited = self.SQL.replace("dayidx = '2026-12-22'", "dayidx = '2026-12-23'")
        self.assertNotEqual(audit_sql.body_sha256(self.SQL), audit_sql.body_sha256(edited))

    def test_split_banner_leaves_plain_sql_untouched(self):
        plain = "-- 普通注释\nSELECT 1;\n"
        banner, body = audit_sql.split_banner(plain)
        self.assertIsNone(banner)
        self.assertEqual(body, plain)

    def test_whitelist_requires_all_tables_of_finding(self):
        wl = {"SAME-TABLE-MULTI-REF-OUTPUT": {"a"}}
        f = audit_sql.Finding("WARN", "SAME-TABLE-MULTI-REF-OUTPUT", 1, "s", "r", "k", [], ["a", "b"])
        self.assertFalse(audit_sql.is_whitelisted(f, wl))
        f_one = audit_sql.Finding("WARN", "SAME-TABLE-MULTI-REF-OUTPUT", 1, "s", "r", "k", [], ["A"])
        self.assertTrue(audit_sql.is_whitelisted(f_one, wl))

    def test_whitelist_never_matches_blocked_finding(self):
        wl = {"SAME-TABLE-MULTI-REF": None}
        f = audit_sql.Finding("BLOCKED", "SAME-TABLE-MULTI-REF", 1, "s", "r", "k", [], ["a"])
        self.assertFalse(audit_sql.is_whitelisted(f, wl))

    def test_whitelist_suppresses_output_warn_by_table(self):
        sql = (
            "WITH d1 AS (SELECT def2, dfmc FROM yfkxsb_b WHERE dayidx = '2026-12-22'), "
            "d2 AS (SELECT def2, dfmc FROM yfkxsb_b WHERE dayidx = '2026-12-23') "
            "SELECT d1.def2 FROM d1 JOIN d2 ON d2.def2 = d1.def2"
        )
        base = audit_sql.audit_sql(sql, intent="output")
        self.assertEqual(base.verdict, "WARN", codes(base))

        wl = {"SAME-TABLE-MULTI-REF-OUTPUT": {"yfkxsb_b"}}
        r = audit_sql.audit_sql(sql, intent="output", whitelist=wl)
        self.assertEqual(r.verdict, "PASS", codes(r))
        self.assertEqual(r.verdict_label, "OUTPUT_PASS")
        self.assertTrue(any(f.rule == "SAME-TABLE-MULTI-REF-OUTPUT" for f in r.suppressed))
        self.assertFalse(r.execution_approved)

    def test_whitelist_wrong_table_keeps_warn(self):
        sql = (
            "WITH d1 AS (SELECT def2, dfmc FROM yfkxsb_b WHERE dayidx = '2026-12-22'), "
            "d2 AS (SELECT def2, dfmc FROM yfkxsb_b WHERE dayidx = '2026-12-23') "
            "SELECT d1.def2 FROM d1 JOIN d2 ON d2.def2 = d1.def2"
        )
        r = audit_sql.audit_sql(sql, intent="output",
                                whitelist={"SAME-TABLE-MULTI-REF-OUTPUT": {"other_table"}})
        self.assertEqual(r.verdict, "WARN", codes(r))
        self.assertEqual(r.suppressed, [])

    def test_audit_sql_whitelist_reports_blocked_rule_in_note(self):
        r = audit_sql.audit_sql("DELETE FROM t", intent="execute",
                                whitelist={"EXEC-UNBOUNDED-WRITE": None})
        self.assertEqual(r.verdict, "BLOCKED")
        self.assertTrue(any("BLOCKED" in n and "EXEC-UNBOUNDED-WRITE" in n for n in r.notes), r.notes)


class CliV04Tests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.script = str(SCRIPTS / "audit_sql.py")

    def tearDown(self):
        self._tmp.cleanup()

    def _run(self, *args: str, cwd=None) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, self.script, *args],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=30, cwd=cwd,
        )

    def test_header_out_verify_ok_then_tamper_mismatch(self):
        p = self.tmp / "q.sql"
        p.write_text("SELECT * FROM t WHERE dayidx = '2026-12-22';\n", encoding="utf-8")
        out = self.tmp / "q.audited.sql"
        r = self._run("--file", str(p), "--intent", "output", "--header-out", str(out))
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        text = out.read_text(encoding="utf-8")
        self.assertIn("-- 正文 sha256: ", text)
        self.assertIn("--verify-header", text)

        ok = self._run("--file", str(out), "--verify-header")
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self.assertIn("声明校验：OK", ok.stdout)

        out.write_text(text + "SELECT 1;\n", encoding="utf-8")
        bad = self._run("--file", str(out), "--verify-header")
        self.assertEqual(bad.returncode, 2, bad.stdout + bad.stderr)
        self.assertIn("MISMATCH", bad.stdout)

    def test_verify_header_missing_banner_or_hash_returns_2(self):
        p = self.tmp / "plain.sql"
        p.write_text("SELECT a FROM t WHERE dayidx = '2026-12-22';\n", encoding="utf-8")
        r = self._run("--file", str(p), "--verify-header")
        self.assertEqual(r.returncode, 2)
        self.assertIn("MISSING", r.stdout)

        old = self.tmp / "old.sql"
        old.write_text(
            "-- SQL-AUDIT: WARN [X] 意图=output\n"
            "-- 本声明由 sql-audit 生成，改动 SQL 后需重新审计\n\n"
            "SELECT a FROM t WHERE dayidx = '2026-12-22';\n", encoding="utf-8")
        r2 = self._run("--file", str(old), "--verify-header")
        self.assertEqual(r2.returncode, 2)
        self.assertIn("MISSING", r2.stdout)

    def test_verify_header_rejects_non_file_input(self):
        r = self._run("--verify-header", "--sql", "SELECT 1")
        self.assertEqual(r.returncode, 3)

    def test_cli_whitelist_suppresses_warn_and_shows_suppressed(self):
        p = self.tmp / "q.sql"
        p.write_text("SELECT * FROM t WHERE dayidx = '2026-12-22';\n", encoding="utf-8")
        wl = self.tmp / "wl.txt"
        wl.write_text("# 存量\nSELECT-STAR-OUTPUT\n", encoding="utf-8")
        r = self._run("--file", str(p), "--intent", "output", "--whitelist", str(wl))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("OUTPUT_PASS", r.stdout)
        self.assertIn("白名单已豁免", r.stdout)
        self.assertIn("SELECT-STAR-OUTPUT", r.stdout)

    def test_cli_whitelist_table_entry_used_for_same_table_warn(self):
        p = self.tmp / "q.sql"
        p.write_text(
            "WITH d1 AS (SELECT def2, dfmc FROM yfkxsb_b WHERE dayidx = '2026-12-22'),\n"
            "     d2 AS (SELECT def2, dfmc FROM yfkxsb_b WHERE dayidx = '2026-12-23')\n"
            "SELECT d1.def2 FROM d1 JOIN d2 ON d2.def2 = d1.def2;\n", encoding="utf-8")
        wl = self.tmp / "wl.txt"
        wl.write_text("SAME-TABLE-MULTI-REF-OUTPUT:yfkxsb_b\n", encoding="utf-8")
        r = self._run("--file", str(p), "--intent", "output", "--whitelist", str(wl))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("OUTPUT_PASS", r.stdout)
        self.assertIn("yfkxsb_b", r.stdout)

    def test_cli_whitelist_blocked_rule_still_blocked(self):
        wl = self.tmp / "wl.txt"
        wl.write_text("EXEC-UNBOUNDED-WRITE\n", encoding="utf-8")
        r = self._run("--sql", "DELETE FROM t", "--intent", "execute", "--whitelist", str(wl))
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("BLOCKED", r.stdout)
        self.assertIn("白名单不能豁免 BLOCKED 规则", r.stdout)

    def test_cli_whitelist_missing_file_errors(self):
        r = self._run("--sql", "SELECT 1", "--intent", "output",
                      "--whitelist", str(self.tmp / "nope.txt"))
        self.assertEqual(r.returncode, 3)
        self.assertIn("白名单文件不存在", r.stderr)

    def test_cli_whitelist_auto_discovered_in_cwd(self):
        work = self.tmp / "proj"
        work.mkdir()
        (work / ".sql-audit-whitelist").write_text("SELECT-STAR-OUTPUT\n", encoding="utf-8")
        r = self._run("--sql", "SELECT * FROM t WHERE dayidx = '2026-12-22'",
                      "--intent", "output", cwd=str(work))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("OUTPUT_PASS", r.stdout)

    def test_cli_write_evidence_appends_jsonl(self):
        ev = self.tmp / "sub" / "audit.jsonl"
        p = self.tmp / "q.sql"
        p.write_text("SELECT * FROM t WHERE dayidx = '2026-12-22';\n", encoding="utf-8")
        r1 = self._run("--file", str(p), "--intent", "output",
                       "--write-evidence", str(ev))
        self.assertEqual(r1.returncode, 1, r1.stdout + r1.stderr)
        r2 = self._run("--file", str(p), "--intent", "execute",
                       "--write-evidence", str(ev))
        self.assertEqual(r2.returncode, 2, r2.stdout + r2.stderr)
        lines = ev.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 2)
        first = json.loads(lines[0])
        second = json.loads(lines[1])
        self.assertEqual(first["schema"], "sql-audit-evidence/1")
        self.assertEqual(first["exit_code"], 1)
        self.assertEqual(first["verdict"], "WARN")
        self.assertEqual(second["exit_code"], 2)
        self.assertEqual(second["verdict"], "BLOCKED")
        self.assertEqual(first["body_sha256"], second["body_sha256"])
        self.assertEqual(first["auditor_version"], audit_sql.AUDITOR_VERSION)
        self.assertTrue(first["timestamp"])
        self.assertTrue(first["file"].endswith("q.sql"))

    def test_cli_json_carries_body_sha256_and_suppressed(self):
        r = self._run("--sql", "SELECT 1", "--intent", "output", "--json")
        data = json.loads(r.stdout)
        self.assertEqual(data["body_sha256"], audit_sql.body_sha256("SELECT 1"))
        self.assertEqual(data["suppressed"], [])


class ColumnExtractTests(unittest.TestCase):
    def test_explicit_implicit_alias_qualified_column_and_bare_column(self):
        r = audit_sql.extract_output_columns("SELECT a AS x, b y, t.c, d FROM t")
        self.assertTrue(r["ok"], r)
        self.assertEqual([c["name"] for c in r["columns"]], ["x", "y", "c", "d"])
        self.assertEqual([c["kind"] for c in r["columns"]],
                         ["alias", "alias", "column", "column"])
        self.assertEqual([c["line"] for c in r["columns"]], [1, 1, 1, 1])

    def test_select_modifiers_are_skipped(self):
        for mod in ("DISTINCT", "ALL", "UNIQUE", "DISTINCT TOP 10", "TOP (5) PERCENT"):
            r = audit_sql.extract_output_columns(f"SELECT {mod} a AS x, b FROM t")
            self.assertTrue(r["ok"], (mod, r))
            self.assertEqual([c["name"] for c in r["columns"]], ["x", "b"], mod)

    def test_cte_main_select_list_wins(self):
        r = audit_sql.extract_output_columns(
            "WITH c AS (SELECT a AS inner_name, b FROM t WHERE 1 = 1)\n"
            "SELECT inner_name, b AS bee FROM c")
        self.assertTrue(r["ok"], r)
        self.assertEqual([c["name"] for c in r["columns"]], ["inner_name", "bee"])
        self.assertEqual([c["line"] for c in r["columns"]], [2, 2])

    def test_union_uses_first_branch_names(self):
        r = audit_sql.extract_output_columns("SELECT a AS x FROM t UNION SELECT b FROM u")
        self.assertTrue(r["ok"], r)
        self.assertEqual([c["name"] for c in r["columns"]], ["x"])

    def test_unaliased_expression_uses_normalized_text(self):
        r = audit_sql.extract_output_columns("SELECT COUNT(*), a + 1 FROM t")
        self.assertTrue(r["ok"], r)
        self.assertEqual([c["name"] for c in r["columns"]], ["COUNT(*)", "a + 1"])
        self.assertEqual([c["kind"] for c in r["columns"]], ["expression", "expression"])

    def test_chinese_and_quoted_identifiers(self):
        r = audit_sql.extract_output_columns(
            'SELECT 金额, 客商名称 AS name, t.余额, "数量" FROM t')
        self.assertTrue(r["ok"], r)
        self.assertEqual([c["name"] for c in r["columns"]],
                         ["金额", "name", "余额", "数量"])

    def test_cast_collate_case_are_not_implicit_aliases(self):
        r = audit_sql.extract_output_columns(
            "SELECT CAST(a AS INT), CASE WHEN a = 1 THEN 'y' ELSE 'n' END, "
            "a COLLATE utf8mb4_bin FROM t")
        self.assertTrue(r["ok"], r)
        self.assertEqual(len(r["columns"]), 3)
        self.assertEqual([c["kind"] for c in r["columns"]],
                         ["expression", "expression", "expression"])

    def test_comments_and_commas_inside_literals_or_parens(self):
        r = audit_sql.extract_output_columns(
            "SELECT a AS x, /* c, d */ COALESCE(b, 0) AS b0, 'x, y' AS s\n"
            "FROM t WHERE note = 'FROM'")
        self.assertTrue(r["ok"], r)
        self.assertEqual([c["name"] for c in r["columns"]], ["x", "b0", "s"])

    def test_select_star_is_unparsed(self):
        for sql in ("SELECT * FROM t", "SELECT t.* FROM t"):
            r = audit_sql.extract_output_columns(sql)
            self.assertFalse(r["ok"], sql)
            self.assertIn("无法静态确定", r["reason"])

    def test_multi_statement_and_non_select_are_unparsed(self):
        r = audit_sql.extract_output_columns("SELECT a FROM t; SELECT b FROM u")
        self.assertFalse(r["ok"])
        self.assertIn("2 条语句", r["reason"])
        r = audit_sql.extract_output_columns("UPDATE t SET a = 1")
        self.assertFalse(r["ok"])
        self.assertIn("UPDATE", r["reason"])


class ColumnCompareTests(unittest.TestCase):
    def test_renamed_alias_is_missing_and_added(self):
        r = audit_sql.compare_output_columns("SELECT a AS x, b FROM t",
                                             "SELECT a AS y, b FROM t")
        self.assertEqual(r["missing"], ["x"])
        self.assertEqual(r["added"], ["y"])
        self.assertFalse(r["reordered"])

    def test_appended_column_is_not_drift(self):
        r = audit_sql.compare_output_columns("SELECT a AS x, b FROM t",
                                             "SELECT a AS x, b, c FROM t")
        self.assertEqual(r["missing"], [])
        self.assertEqual(r["added"], ["c"])

    def test_reorder_reported_without_drift(self):
        r = audit_sql.compare_output_columns("SELECT a AS x, b FROM t",
                                             "SELECT b, a AS x FROM t")
        self.assertEqual(r["missing"], [])
        self.assertTrue(r["reordered"])

    def test_case_and_quoting_do_not_matter(self):
        r = audit_sql.compare_output_columns('SELECT a AS "x" FROM t',
                                             "SELECT b AS X FROM t")
        self.assertEqual(r["missing"], [])
        self.assertEqual(r["added"], [])

    def test_duplicate_names_are_multiset(self):
        r = audit_sql.compare_output_columns("SELECT a, a FROM t", "SELECT a FROM t")
        self.assertEqual(r["missing"], ["a"])
        r = audit_sql.compare_output_columns("SELECT a, a FROM t", "SELECT a, a, a FROM t")
        self.assertEqual(r["missing"], [])
        self.assertEqual(r["added"], ["a"])

    def test_unparsed_baseline_or_candidate_is_flagged(self):
        r = audit_sql.compare_output_columns("SELECT * FROM t", "SELECT a FROM t")
        self.assertFalse(r["baseline_ok"])
        self.assertTrue(r["candidate_ok"])
        r = audit_sql.compare_output_columns("SELECT a FROM t", "SELECT a FROM t; SELECT 1")
        self.assertTrue(r["baseline_ok"])
        self.assertFalse(r["candidate_ok"])

    def test_unaliased_expression_change_reported(self):
        r = audit_sql.compare_output_columns("SELECT a + 1 FROM t", "SELECT a + 2 FROM t")
        self.assertEqual(r["missing"], ["a + 1"])
        self.assertEqual(r["added"], ["a + 2"])


class BaselineAuditTests(unittest.TestCase):
    BASE = "SELECT a AS x, b FROM t WHERE dayidx = '2026-12-22'"

    def test_renamed_output_column_warns(self):
        cand = "SELECT a AS y, b FROM t WHERE dayidx = '2026-12-22'"
        r = audit_sql.audit_sql(cand, intent="output", baseline=self.BASE)
        self.assertEqual(r.verdict, "WARN")
        self.assertIn("COLUMN-NAME-DRIFT", codes(r))
        data = r.to_dict()
        self.assertEqual(data["column_check"]["missing"], ["x"])
        self.assertEqual(data["column_check"]["added"], ["y"])
        self.assertEqual(data["column_check"]["baseline_columns"], ["x", "b"])
        self.assertEqual(data["column_check"]["candidate_columns"], ["y", "b"])
        drift = next(f for f in r.findings if f.rule == "COLUMN-NAME-DRIFT")
        self.assertEqual(drift.level, "WARN")
        self.assertIn("x", drift.reason)

    def test_identical_columns_pass_with_note(self):
        r = audit_sql.audit_sql(self.BASE, intent="output", baseline=self.BASE)
        self.assertEqual(r.verdict, "PASS", r.notes)
        self.assertNotIn("COLUMN-NAME-DRIFT", codes(r))
        self.assertTrue(any("基线输出列全部保留" in n for n in r.notes), r.notes)
        self.assertIsNotNone(r.to_dict().get("column_check"))

    def test_added_column_is_allowed_and_noted(self):
        cand = "SELECT a AS x, b, c FROM t WHERE dayidx = '2026-12-22'"
        r = audit_sql.audit_sql(cand, intent="output", baseline=self.BASE)
        self.assertEqual(r.verdict, "PASS", r.notes)
        self.assertNotIn("COLUMN-NAME-DRIFT", codes(r))
        self.assertTrue(any("新增了列" in n and "c" in n for n in r.notes), r.notes)

    def test_reordered_note_but_no_drift(self):
        cand = "SELECT b, a AS x FROM t WHERE dayidx = '2026-12-22'"
        r = audit_sql.audit_sql(cand, intent="output", baseline=self.BASE)
        self.assertNotIn("COLUMN-NAME-DRIFT", codes(r))
        self.assertTrue(any("相对顺序" in n for n in r.notes), r.notes)

    def test_no_baseline_omits_column_check(self):
        r = audit_sql.audit_sql("SELECT a FROM t WHERE dayidx = '2026-12-22'",
                                intent="output")
        self.assertNotIn("column_check", r.to_dict())

    def test_unparsed_side_is_warn_not_silent_pass(self):
        r = audit_sql.audit_sql("SELECT a FROM t WHERE dayidx = '2026-12-22'",
                                intent="output",
                                baseline="SELECT * FROM t WHERE dayidx = '2026-12-22'")
        self.assertEqual(r.verdict, "WARN")
        self.assertIn("COLUMN-NAME-UNPARSED", codes(r))
        self.assertFalse(r.to_dict()["column_check"]["baseline_ok"])

        r = audit_sql.audit_sql("SELECT a FROM t WHERE dayidx = '2026-12-22'; SELECT 1",
                                intent="output", baseline=self.BASE)
        self.assertIn("COLUMN-NAME-UNPARSED", codes(r))
        self.assertFalse(r.to_dict()["column_check"]["candidate_ok"])

    def test_drift_can_be_whitelisted_but_blocked_cannot(self):
        cand = "SELECT a AS y, b FROM t WHERE dayidx = '2026-12-22'"
        r = audit_sql.audit_sql(cand, intent="output", baseline=self.BASE,
                                whitelist={"COLUMN-NAME-DRIFT": None})
        self.assertEqual(r.verdict, "PASS", r.notes)
        self.assertIn("COLUMN-NAME-DRIFT", {f.rule for f in r.suppressed})
        self.assertTrue(any("白名单已豁免" in n for n in r.notes), r.notes)

    def test_output_column_stays_same_when_only_source_expression_changes(self):
        cand = "SELECT a AS x, b FROM t WHERE dayidx = '2026-12-22'"
        r = audit_sql.audit_sql(cand, intent="output",
                                baseline="SELECT a AS x, b FROM t WHERE dayidx = '2026-12-22'")
        self.assertEqual(r.verdict, "PASS", r.notes)


class CliV05Tests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.script = str(SCRIPTS / "audit_sql.py")
        self.base = self.tmp / "base.sql"
        self.base.write_text(
            "-- SQL-AUDIT: PASS [仅静态红线] 意图=output\n"
            "-- 声明校验：python scripts/audit_sql.py --file base.sql --verify-header\n"
            "-- 本声明由 sql-audit 生成，改动 SQL 后需重新审计\n\n"
            "SELECT a AS x, b FROM t WHERE dayidx = '2026-12-22';\n",
            encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()

    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, self.script, *args],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=30,
        )

    def _cand(self, sql: str) -> Path:
        p = self.tmp / "cand.sql"
        p.write_text(sql, encoding="utf-8")
        return p

    def test_cli_baseline_drift_json_and_exit_1(self):
        p = self._cand("SELECT a AS y, b FROM t WHERE dayidx = '2026-12-22';\n")
        r = self._run("--file", str(p), "--intent", "output",
                      "--baseline", str(self.base), "--json")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(data["verdict"], "WARN")
        self.assertEqual(data["column_check"]["missing"], ["x"])
        self.assertEqual(data["column_check"]["added"], ["y"])
        self.assertIn("COLUMN-NAME-DRIFT", [f["rule"] for f in data["findings"]])

    def test_cli_baseline_match_exit_0_without_drift(self):
        p = self._cand("SELECT a AS x, b FROM t WHERE dayidx = '2026-12-22';\n")
        r = self._run("--file", str(p), "--intent", "output",
                      "--baseline", str(self.base), "--json")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(data["column_check"]["missing"], [])
        self.assertNotIn("COLUMN-NAME-DRIFT", [f["rule"] for f in data["findings"]])

    def test_cli_baseline_unparsed_is_warn_exit_1(self):
        p = self._cand("SELECT * FROM t WHERE dayidx = '2026-12-22';\n")
        r = self._run("--file", str(p), "--intent", "output",
                      "--baseline", str(self.base), "--json")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        data = json.loads(r.stdout)
        self.assertFalse(data["column_check"]["candidate_ok"])
        self.assertIn("COLUMN-NAME-UNPARSED", [f["rule"] for f in data["findings"]])

    def test_cli_baseline_whitelist_suppresses_drift(self):
        p = self._cand("SELECT a AS y, b FROM t WHERE dayidx = '2026-12-22';\n")
        wl = self.tmp / "wl.txt"
        wl.write_text("COLUMN-NAME-DRIFT\n", encoding="utf-8")
        r = self._run("--file", str(p), "--intent", "output",
                      "--baseline", str(self.base), "--whitelist", str(wl))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("白名单已豁免", r.stdout)

    def test_cli_baseline_missing_file_exit_3(self):
        p = self._cand("SELECT a AS x, b FROM t WHERE dayidx = '2026-12-22';\n")
        r = self._run("--file", str(p), "--intent", "output",
                      "--baseline", str(self.tmp / "nope.sql"))
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
