/**
 * sql-audit hook for DeepSeek Harness (DSH).
 *
 * Transport only: this plugin listens to DSH's async tools/pre-execute
 * waterfall, forwards pwsh/bash command text to the existing
 * scripts/sql_guard_hook.py, and translates its generic-json verdict into a
 * DSH PreToolDecision. Audit rules stay in the skill; this file has none.
 */

import { spawn } from 'node:child_process'
import { existsSync } from 'node:fs'
import { homedir } from 'node:os'
import { isAbsolute, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

export const name = 'sql-audit-dsh'
export const inject = ['tools']

/** DSH's built-in shell tools that take a `command` string. */
export const SHELL_TOOL_NAMES = Object.freeze(['pwsh', 'bash'])

const DEFAULT_TIMEOUT_MS = 15_000
const MAX_CAPTURE = 1024 * 1024

function guardTimeoutMs(env = process.env) {
  const parsed = Number.parseInt(env.SQL_AUDIT_DSH_TIMEOUT_MS ?? '', 10)
  return Number.isFinite(parsed) && parsed > 0 ? parsed : DEFAULT_TIMEOUT_MS
}

function commandName(executable) {
  return executable.split(/[\\/]/).pop() || executable
}

function clip(text, max = 600) {
  const value = String(text ?? '').trim()
  return value.length > max ? `${value.slice(0, max)}…` : value
}

function localHermesDir(env) {
  if (env.HERMES_HOME) return env.HERMES_HOME
  if (process.platform === 'win32') {
    return join(env.LOCALAPPDATA || join(homedir(), 'AppData', 'Local'), 'hermes')
  }
  return join(homedir(), '.hermes')
}

/**
 * Where to find the guard script. The deployed global skill copy comes first
 * after SQL_AUDIT_HOOK so DSH and Hermes audit with one shared set of rules;
 * the repository-relative path stays as a fallback so a standalone checkout
 * still works. Copying scripts/*.py into the deployed copy is part of a skill
 * upgrade, because edits in the repository no longer take effect by themselves.
 */
export function hookPathCandidates(env = process.env) {
  const candidates = []
  if (env.SQL_AUDIT_HOOK) candidates.push(env.SQL_AUDIT_HOOK)
  candidates.push(join(localHermesDir(env), 'skills', 'sql-audit', 'scripts', 'sql_guard_hook.py'))
  candidates.push(fileURLToPath(new URL('../../scripts/sql_guard_hook.py', import.meta.url)))
  candidates.push(join(homedir(), '.hermes', 'skills', 'sql-audit', 'scripts', 'sql_guard_hook.py'))
  candidates.push(join(homedir(), '.claude', 'skills', 'sql-audit', 'scripts', 'sql_guard_hook.py'))
  candidates.push(join(homedir(), '.dsh', 'skills', 'sql-audit', 'scripts', 'sql_guard_hook.py'))
  return [...new Set(candidates.map((candidate) => resolve(candidate)))]
}

export function resolveHookPath(env = process.env) {
  for (const candidate of hookPathCandidates(env)) {
    if (existsSync(candidate)) return candidate
  }
  return null
}

function pythonCandidates(env = process.env) {
  const explicit = env.SQL_AUDIT_PYTHON?.trim()
  if (explicit) return [explicit]
  return process.platform === 'win32' ? ['python', 'python3', 'py'] : ['python3', 'python']
}

/**
 * Run the guard with one UTF-8 JSON command on stdin.
 * `-X utf8` is required on Windows: without it Python encodes stdout/stderr
 * with the ANSI code page and the JSON reasons arrive as invalid UTF-8.
 */
function runGuard(python, hook, payload, timeout, signal) {
  return new Promise((finish) => {
    if (signal?.aborted) {
      finish({ stdout: '', stderr: '', code: null, error: null, timedOut: false, aborted: true })
      return
    }

    let child
    try {
      child = spawn(python, ['-X', 'utf8', hook, '--format', 'generic-json'], {
        windowsHide: true,
        stdio: ['pipe', 'pipe', 'pipe'],
      })
    } catch (error) {
      finish({ stdout: '', stderr: '', code: null, error, timedOut: false, aborted: false })
      return
    }

    let stdout = ''
    let stderr = ''
    let spawnError = null
    let timedOut = false
    let aborted = false
    let settled = false
    let timer
    let hardTimer

    const onAbort = () => {
      aborted = true
      try { child.kill() } catch { /* already gone */ }
    }

    const settle = (code) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      clearTimeout(hardTimer)
      signal?.removeEventListener('abort', onAbort)
      finish({ stdout, stderr, code, error: spawnError, timedOut, aborted })
    }

    timer = setTimeout(() => {
      timedOut = true
      try { child.kill() } catch { /* already gone */ }
      // Never leave a tool call waiting forever if a child ignores kill.
      hardTimer = setTimeout(() => settle(null), 2000)
    }, timeout)

    signal?.addEventListener('abort', onAbort, { once: true })
    child.on('error', (error) => { spawnError = error; settle(null) })
    child.on('close', (code) => settle(code))
    child.stdout.setEncoding('utf8')
    child.stderr.setEncoding('utf8')
    child.stdout.on('data', (chunk) => {
      if (stdout.length < MAX_CAPTURE) stdout += chunk.slice(0, MAX_CAPTURE - stdout.length)
    })
    child.stderr.on('data', (chunk) => {
      if (stderr.length < MAX_CAPTURE) stderr += chunk.slice(0, MAX_CAPTURE - stderr.length)
    })
    child.stdin.on('error', () => { /* process exited before reading; close/error reports it */ })
    try { child.stdin.end(payload) } catch (error) { spawnError = error }
  })
}

function guardFailure(message) {
  return { kind: 'error', message }
}

/** Translate the guard's documented generic-json contract into a verdict. */
function interpretGuardResult(result, timeout) {
  if (result.aborted) return { kind: 'aborted' }
  if (result.error) {
    return guardFailure(`无法启动 SQL 审计器：${result.error.message ?? String(result.error)}`)
  }
  if (result.timedOut) {
    return guardFailure(`SQL 审计器在 ${timeout}ms 内没有完成，已终止。`)
  }
  if (result.code !== 0) {
    const detail = clip(result.stderr || result.stdout) || '没有错误输出'
    return guardFailure(`SQL 审计器异常退出（退出码 ${result.code}）：${detail}`)
  }

  const text = result.stdout.replace(/^\uFEFF/, '').trim()
  // The guard prints nothing for PASS (including non-SQL commands).
  if (!text) return { kind: 'allow' }

  let parsed
  try {
    parsed = JSON.parse(text)
  } catch {
    return guardFailure(`SQL 审计器返回了无法解析的输出：${clip(text)}`)
  }
  if (!parsed || typeof parsed !== 'object' || !['allow', 'ask', 'deny'].includes(parsed.decision)) {
    return guardFailure(`SQL 审计器返回了未知的决策：${clip(text)}`)
  }
  if (parsed.decision === 'allow') return { kind: 'allow' }
  const reason = typeof parsed.reason === 'string' ? parsed.reason.trim() : ''
  if (!reason) return guardFailure(`SQL 审计器返回 ${parsed.decision} 但没有说明原因：${clip(text)}`)
  return { kind: parsed.decision, reason }
}

function shellCall(exec) {
  if (!exec || !SHELL_TOOL_NAMES.includes(exec.name)) return null
  const args = exec.arguments
  if (!args || typeof args !== 'object') return null
  if (typeof args.command !== 'string' || args.command.trim() === '') return null
  return {
    command: args.command,
    workdir: typeof args.workdir === 'string' && args.workdir.trim() !== '' ? args.workdir : undefined,
  }
}

/**
 * Resolve the same starting directory the shell tool will use: the session's
 * working directory, or the explicitly requested workdir relative to it.
 */
function auditCwd(ctx, exec, workdir) {
  const requested = typeof workdir === 'string' && workdir.trim() !== '' ? workdir : null
  if (requested && isAbsolute(requested)) return resolve(requested)

  let base = exec.host && typeof exec.host.cwd === 'string' ? exec.host.cwd : undefined
  if (!base) {
    try {
      const workingDirectory = ctx.get('workingDirectory')
      if (workingDirectory && exec.agent && exec.agent.session) {
        base = workingDirectory.get(exec.agent.session)
      }
    } catch {
      // No session / service: fall back below. The command text is still audited.
    }
  }
  if (typeof base !== 'string' || base === '') base = process.cwd()
  return requested ? resolve(base, requested) : resolve(base)
}

function askDecision(reason, displayReason, downstream) {
  const extra = downstream && downstream.kind === 'ask' && downstream.reason
    ? `\n\n其他策略也要求确认：${downstream.reason}`
    : ''
  return {
    ...(downstream && downstream.kind === 'ask' ? downstream : {}),
    kind: 'ask',
    reason: `${reason}${extra}`,
    displayReason,
  }
}

const WARN_DISPLAY = Object.freeze({
  en: 'SQL audit warning — approve this command?',
  zh: 'SQL 审计警告 — 是否仍要执行？',
})

const ERROR_DISPLAY = Object.freeze({
  en: 'SQL audit did not run — approval required',
  zh: 'SQL 审计未运行 — 需要确认',
})

/**
 * Build the async tools/pre-execute listener. Exported separately so adapter
 * tests can drive the exact waterfall contract without booting DSH.
 */
export function createSqlAuditHook(ctx) {
  const state = { python: null }

  async function audit(exec, call) {
    const hook = resolveHookPath()
    if (!hook) {
      return guardFailure(`找不到 sql_guard_hook.py。已查找：${hookPathCandidates().join('；')}`)
    }

    const candidates = state.python
      ? [state.python, ...pythonCandidates().filter((candidate) => candidate !== state.python)]
      : pythonCandidates()
    const payload = JSON.stringify({
      tool_name: exec.name,
      tool_input: { command: call.command },
      cwd: auditCwd(ctx, exec, call.workdir),
    })
    const timeout = guardTimeoutMs()
    let spawnFailure = null

    for (const python of candidates) {
      const result = await runGuard(python, hook, payload, timeout, exec.signal)
      if (result.error && ['ENOENT', 'EACCES'].includes(result.error.code)) {
        spawnFailure = result.error
        if (state.python === python) state.python = null
        continue
      }
      if (!result.error) state.python = python
      return interpretGuardResult(result, timeout)
    }

    return guardFailure(
      `无法启动 Python 解释器（尝试：${candidates.join(', ')}）：${spawnFailure?.message ?? '未知错误'}。可设置 SQL_AUDIT_PYTHON 指定 python.exe。`,
    )
  }

  return async function sqlAuditPreExecute(exec, next) {
    const call = shellCall(exec)
    if (!call) return next()
    if (exec.signal?.aborted) return { kind: 'cancel' }

    // Let other pre-execute policies run too. A downstream denial/cancel is
    // final; a downstream ask is preserved when this audit allows.
    const downstream = (await next()) ?? { kind: 'allow' }
    if (downstream.kind === 'deny' || downstream.kind === 'cancel') return downstream
    if (exec.signal?.aborted) return { kind: 'cancel' }

    const verdict = await audit(exec, call)
    if (verdict.kind === 'aborted') return { kind: 'cancel' }
    if (verdict.kind === 'allow') return downstream
    if (verdict.kind === 'ask') return askDecision(verdict.reason, WARN_DISPLAY, downstream)
    if (verdict.kind === 'deny') {
      return {
        kind: 'deny',
        reason: verdict.reason,
        info: { name: 'SqlAuditBlocked', code: 'SQL_AUDIT_BLOCKED' },
      }
    }

    // Fail closed: if Python/the hook is missing, timed out, crashed or gave
    // malformed output, ask a human instead of silently claiming enforcement.
    const reason = [
      'sql-audit 钩子未能完成审计，本次命令的执行尚未经过 SQL 审计。',
      verdict.message,
      '请先检查 Python / SQL_AUDIT_PYTHON 与 sql_guard_hook.py / SQL_AUDIT_HOOK 的设置，再决定是否允许。',
    ].join('\n')
    return askDecision(reason, ERROR_DISPLAY, downstream)
  }
}

export function apply(ctx) {
  ctx.on('tools/pre-execute', createSqlAuditHook(ctx))
}
