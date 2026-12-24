import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

import * as plugin from '../index.js'

const HOOK_PATH = fileURLToPath(new URL('../../../scripts/sql_guard_hook.py', import.meta.url))
process.env.SQL_AUDIT_HOOK = HOOK_PATH
delete process.env.SQL_AUDIT_PYTHON
delete process.env.SQL_AUDIT_DSH_TIMEOUT_MS
delete process.env.SQL_AUDIT_ALLOW_UNPARSED
delete process.env.SQL_AUDIT_EXEC_PATTERNS

const agent = { session: { id: 'test-session' } }

function fakeContext(workdir = process.cwd()) {
  const listeners = new Map()
  return {
    listeners,
    get(service) {
      if (service !== 'workingDirectory') return undefined
      return { get: (session) => (session === agent.session ? workdir : undefined) }
    },
    on(name, listener) {
      listeners.set(name, listener)
      return () => listeners.delete(name)
    },
  }
}

function shellExec(command, extra = {}) {
  return {
    name: 'pwsh',
    arguments: { command, description: 'hook test' },
    agent,
    signal: new AbortController().signal,
    ...extra,
  }
}

const allow = async () => ({ kind: 'allow' })
const hook = plugin.createSqlAuditHook(fakeContext())

test('bundle exports a DSH tools/pre-execute listener', () => {
  const ctx = fakeContext()
  plugin.apply(ctx)
  assert.equal(typeof ctx.listeners.get('tools/pre-execute'), 'function')
  assert.ok(plugin.inject.includes('tools'))
})

test('non-shell tool calls delegate untouched', async () => {
  const downstream = { kind: 'ask', reason: 'another policy' }
  let calls = 0
  const result = await hook(
    { name: 'read', arguments: { file_path: 'README.md' }, agent },
    async () => { calls += 1; return downstream },
  )
  assert.equal(calls, 1)
  assert.equal(result, downstream)
})

test('bash calls use the same guard path as pwsh', async () => {
  const result = await hook(shellExec('psql -c "SELECT * FROM users"', { name: 'bash' }), allow)
  assert.equal(result.kind, 'deny')
  assert.match(result.reason, /SELECT-STAR/)
})

test('benign shell command passes and preserves downstream ask', async () => {
  assert.deepEqual(await hook(shellExec('ls -la'), allow), { kind: 'allow' })
  const downstreamAsk = { kind: 'ask', reason: 'another policy' }
  assert.equal(await hook(shellExec('ls -la'), async () => downstreamAsk), downstreamAsk)
})

test('SELECT * is denied', async () => {
  const result = await hook(shellExec('psql -c "SELECT * FROM users"'), allow)
  assert.equal(result.kind, 'deny')
  assert.match(result.reason, /SELECT-STAR/)
  assert.equal(result.info.code, 'SQL_AUDIT_BLOCKED')
})

test('unqualified DELETE is denied', async () => {
  const result = await hook(shellExec('psql -c "DELETE FROM t"'), allow)
  assert.equal(result.kind, 'deny')
  assert.match(result.reason, /EXEC-UNBOUNDED-WRITE/)
})

test('WARN becomes ask and carries the audit reason', async () => {
  const result = await hook(shellExec('psql -c "UPDATE t SET a=1 WHERE id=1"'), allow)
  assert.equal(result.kind, 'ask')
  assert.match(result.reason, /WRITE-DML/)
  assert.equal(result.displayReason.zh, 'SQL 审计警告 — 是否仍要执行？')
})

test('downstream deny/cancel wins; downstream ask is retained alongside WARN', async () => {
  const denied = { kind: 'deny', reason: 'blocked by another policy' }
  assert.equal(await hook(shellExec('psql -c "DELETE FROM t"'), async () => denied), denied)
  const cancelled = { kind: 'cancel' }
  assert.equal(await hook(shellExec('psql -c "DELETE FROM t"'), async () => cancelled), cancelled)

  const otherAsk = { kind: 'ask', reason: 'another policy' }
  const result = await hook(shellExec('psql -c "UPDATE t SET a=1 WHERE id=1"'), async () => otherAsk)
  assert.equal(result.kind, 'ask')
  assert.match(result.reason, /WRITE-DML/)
  assert.match(result.reason, /其他策略也要求确认：another policy/)
  assert.equal(result.displayReason.zh, 'SQL 审计警告 — 是否仍要执行？')
})

test('relative workdir is resolved against the session working directory', async () => {
  const root = mkdtempSync(join(tmpdir(), 'sql-audit-dsh-'))
  try {
    mkdirSync(join(root, 'subdir'))
    writeFileSync(join(root, 'subdir', 'danger.sql'), 'SELECT * FROM users;\n', 'utf8')
    const workdirHook = plugin.createSqlAuditHook(fakeContext(root))
    const result = await workdirHook(shellExec('psql -f danger.sql', {
      arguments: { command: 'psql -f danger.sql', description: 'workdir test', workdir: 'subdir' },
    }), allow)
    assert.equal(result.kind, 'deny')
    assert.match(result.reason, /SELECT-STAR/)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('missing Python fails closed with an approval request, not silent allow', async () => {
  const previous = process.env.SQL_AUDIT_PYTHON
  process.env.SQL_AUDIT_PYTHON = 'sql-audit-python-that-does-not-exist-7c4b'
  try {
    const missingPythonHook = plugin.createSqlAuditHook(fakeContext())
    const result = await missingPythonHook(shellExec('ls -la'), allow)
    assert.equal(result.kind, 'ask')
    assert.match(result.reason, /未能完成审计/)
    assert.match(result.reason, /无法启动 Python 解释器/)
    assert.equal(result.displayReason.zh, 'SQL 审计未运行 — 需要确认')
  } finally {
    if (previous === undefined) delete process.env.SQL_AUDIT_PYTHON
    else process.env.SQL_AUDIT_PYTHON = previous
  }
})

test('an aborted call cancels without invoking the guard', async () => {
  const controller = new AbortController()
  controller.abort()
  let calls = 0
  const result = await hook(shellExec('psql -c "DELETE FROM t"', { signal: controller.signal }), async () => {
    calls += 1
    return { kind: 'allow' }
  })
  assert.deepEqual(result, { kind: 'cancel' })
  assert.equal(calls, 0)
})
