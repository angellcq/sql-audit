// sql-audit OpenCode plugin — a thin shim over scripts/sql_guard_hook.py.
//
// Contract: this file carries transport only. Every audit decision is made by
//
//   python <sql_guard_hook.py> --format exit-code --command "<the bash command>"
//
// Exit codes: 0 = pass (or not a SQL-executing command), 1 = WARN, 2 = BLOCKED.
// If you want different audit behaviour, change scripts/audit_sql.py or
// scripts/sql_guard_hook.py — never re-implement a rule here, or the two copies
// will disagree and the shim will start lying about what is covered.
//
// Blocking model: OpenCode blocks a tool call when a `tool.execute.before` hook
// throws, so this shim throws for both BLOCKED and WARN — OpenCode has no "ask"
// grade to escalate to. That is deliberate: a WARN is not an execution approval
// (SAME-TABLE-MULTI-REF, NO-FILTER-SCAN, WRITE-DML all land there), so letting
// it through silently is exactly the failure this plugin exists to prevent.
//
// Failure policy: a missing interpreter, a missing hook script, a timeout, or a
// hook exit code other than 1/2 disables enforcement for that call and prints a
// warning once. A guard that cannot run must not brick the shell — but it must
// also never look like it ran, hence the warning.
//
// Install: copy this file to ~/.config/opencode/plugins/sql-audit.ts
// (or point `plugin` at the directory holding it), then either
//   * copy scripts/sql_guard_hook.py next to it (sidecar), or
//   * set SQL_AUDIT_HOOK=/abs/path/to/sql_guard_hook.py, or
//   * rely on the skill install location (HERMES_HOME/skills/sql-audit/...).
// Env knobs: SQL_AUDIT_PYTHON, SQL_AUDIT_HOOK, SQL_AUDIT_ALLOW_UNPARSED=1,
// SQL_AUDIT_EXEC_PATTERNS (when set, the cheap prefilter is skipped).

import { execFile } from "node:child_process"
import { existsSync } from "node:fs"
import { homedir } from "node:os"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"

// Cheap traffic filter, NOT a decision. It only skips commands that cannot
// carry SQL or a SQL-executing entry point: no SQL keyword, no DB client or
// interpreter name, no .sql reference. It is a strict superset of what the hook
// detects — when in doubt it runs the hook. SQL_AUDIT_EXEC_PATTERNS turns it
// off entirely (those patterns are invisible to this file by design).
const PREFILTER =
  /\.sql\b|select|insert|update|delete|merge|truncate|drop|alter|create|grant|revoke|call|exec|psql|mysql|mariadb|sqlcmd|sqlplus|disql|dmsql|osql|isql|sqlite|duckdb|gsql|bteq|clickhouse|python|node|bun|deno|perl|ruby|php|dotnet|java|jdbc|odbc/i

const HOOK_TIMEOUT_MS = 15000

let resolved // undefined = not probed yet, null = unavailable, {python, hook} = ready
let warned = false
let warnedFilterless = false

function warnOnce(message) {
  if (warned) return
  warned = true
  console.warn(`[sql-audit] ${message} — 本次及后续调用不做 SQL 审计（未拦截，不是通过）`)
}

function hookCandidates() {
  const out = []
  if (process.env.SQL_AUDIT_HOOK) out.push(process.env.SQL_AUDIT_HOOK)
  try {
    out.push(join(dirname(fileURLToPath(import.meta.url)), "sql_guard_hook.py"))
  } catch {
    // import.meta.url unavailable (non-ESM loader) — fall through to fixed paths
  }
  const home = homedir()
  const hermesHome = process.env.HERMES_HOME || join(home, "AppData", "Local", "hermes")
  out.push(join(hermesHome, "skills", "sql-audit", "scripts", "sql_guard_hook.py"))
  out.push(join(home, ".claude", "skills", "sql-audit", "scripts", "sql_guard_hook.py"))
  out.push(join(home, ".config", "opencode", "skills", "sql-audit", "scripts", "sql_guard_hook.py"))
  return out
}

function execP(file, args) {
  return new Promise((resolve) => {
    execFile(
      file,
      args,
      { timeout: HOOK_TIMEOUT_MS, windowsHide: true, maxBuffer: 1024 * 1024 },
      (error, stdout, stderr) => {
        const killed = error && (error.killed || error.signal)
        const code = error && typeof error.code === "number" ? error.code : error ? -1 : 0
        resolve({ code, stdout: String(stdout || ""), stderr: String(stderr || ""), killed })
      },
    )
  })
}

async function resolveGuard() {
  if (resolved !== undefined) return resolved
  const hook = hookCandidates().find((path) => path && existsSync(path))
  if (!hook) {
    warnOnce("找不到 sql_guard_hook.py（设置 SQL_AUDIT_HOOK 指向它）")
    resolved = null
    return resolved
  }
  const interpreters = [process.env.SQL_AUDIT_PYTHON, "python", "python3"].filter(Boolean)
  for (const python of interpreters) {
    const probe = await execP(python, ["-c", "import sys; sys.exit(0)"])
    if (probe.code === 0) {
      resolved = { python, hook }
      return resolved
    }
  }
  warnOnce(`找不到可用的 Python 解释器（试过 ${interpreters.join(", ")}）`)
  resolved = null
  return resolved
}

async function guard(tool, container) {
  if (!container || typeof container !== "object") return
  const command = container.command
  if (typeof command !== "string" || !command.trim()) return
  if (!process.env.SQL_AUDIT_EXEC_PATTERNS && !PREFILTER.test(command)) return
  if (process.env.SQL_AUDIT_EXEC_PATTERNS && !warnedFilterless) {
    warnedFilterless = true
    console.warn("[sql-audit] SQL_AUDIT_EXEC_PATTERNS 已设置：跳过前置过滤，每条命令都交给审计器")
  }

  const guardBin = await resolveGuard()
  if (!guardBin) return

  const result = await execP(guardBin.python, [guardBin.hook, "--format", "exit-code", "--command", command])
  if (result.code === 0) return
  if (result.code === 1 || result.code === 2) {
    const verdict = result.code === 2 ? "BLOCKED" : "WARN"
    const detail = (result.stderr || result.stdout).trim() || `退出码 ${result.code}`
    throw new Error(`[sql-audit] ${verdict}\n${detail}`)
  }
  // 3 = auditor could not read/resolve its own input; anything else = transport
  // failure. Neither is an audit verdict, so do not fake one.
  warnOnce(`审计器执行失败（退出码 ${result.code}${result.killed ? "，超时" : ""}）`)
}

const SqlAuditPlugin = {
  id: "sql-audit",

  // OpenCode 2.x entrypoint: `{tool, sessionID, agent, messageID, id, input}`.
  async setup(ctx) {
    if (!(await resolveGuard())) return
    await ctx?.tool?.hook?.("execute.before", (e) => guard(e?.tool, e?.input))
  },

  // OpenCode 1.x entrypoint: `{tool, sessionID, callID}`.
  async server() {
    if (!(await resolveGuard())) return {}
    return {
      "tool.execute.before": (input, output) => guard(input?.tool, output?.args),
    }
  },
}

export default SqlAuditPlugin
export { SqlAuditPlugin }
