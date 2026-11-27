/**
 * dsh-sign —— 宿主半段的自测脚本（不依赖 Harness 运行时）。
 *
 * 用最小的假 ctx 驱动真实的 store / crypto / access / routes 代码，覆盖：
 *   - keyfile 与 passphrase 两种密钥箱的创建、解锁、上锁、迁移；
 *   - ask / auto / deny 三种权限的判定路径；
 *   - 排队批准 → 授权 → 读取 → 计数授权耗尽；
 *   - 面板 HTTP 接口的围栏与主要端点。
 *
 * 运行方式（Node 22+）：
 *   node test/host.test.js
 *
 * 这里只验证「不依赖 Harness 的部分」；工具注册与 UI 渲染在真实安装后另验。
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { randomBytes } from 'node:crypto'
import { Readable } from 'node:stream'
import os from 'node:os'
import path from 'node:path'

import { Vault, encryptWithKey } from '../lib/crypto.js'
import { SecretStore } from '../lib/store.js'
import { decideRead } from '../lib/access.js'
import { handlePanelRequest } from '../lib/routes.js'

/** 每个用例一个临时目录，结束后删除。 */
const roots = []
function tempRoot() {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'dsh-sign-test-'))
  roots.push(dir)
  return dir
}

/** 钥匙串不可用时的回落私钥路径（与 Vault 内部一致）。 */
function passwordFallbackPath(dir) {
  return path.join(dir, 'vault.private.key')
}

/** 日志静音，避免测试输出噪声。 */
const logger = { warn() {}, info() {}, debug() {} }

/**
 * 内存版钥匙串：模拟系统钥匙串的三个动作（get/set/remove）。
 *
 * 测试不该往真实登录钥匙串里写东西，所以这里用一个对象顶上；接口与
 * `lib/keychain.js` 里的后端完全一致，被测代码无法区分。
 */
function makeMemoryKeychain() {
  const slots = new Map()
  return {
    backend: 'memory-test-keychain',
    slots,
    async available() {
      return { ok: true }
    },
    async get() {
      const value = slots.get('key')
      return value === undefined ? { ok: false, missing: true } : { ok: true, value }
    },
    async set(value) {
      slots.set('key', value)
      return { ok: true }
    },
    async remove() {
      slots.delete('key')
      return { ok: true }
    },
  }
}

/** 组装一套 store + 假 ctx（默认私钥进内存钥匙串）。 */
async function makeStore(options = {}) {
  const dir = options.dir ?? tempRoot()
  const keychain = options.keychain ?? makeMemoryKeychain()
  const vault = new Vault({
    dir,
    keychain,
    keychainFallback: options.fallback === true ? 'file' : 'error',
    logger,
  })
  if (vault.status === 'empty') await vault.provision({ passphrase: options.passphrase })
  else await vault.unlockWithKeyring()
  const config = {
    defaultPolicy: 'ask',
    maxEntries: 500,
    auditLimit: 400,
    requestTtlMs: 15 * 60_000,
    // 面板页脚会读这些字段，测试里与 index.js 的投影保持一致。
    protection: vault.protection,
    allowAgentDelete: false,
    directory: dir,
    ...options.config,
  }
  const store = new SecretStore({ vault, config, logger })
  const ctx = {
    logger,
    counter: 0,
    services: options.services ?? {},
    get(name) {
      return this.services[name]
    },
  }
  return { dir, vault, store, config, ctx, keychain }
}

let failures = 0
async function test(name, body) {
  try {
    await body()
    console.log(`  ok   ${name}`)
  } catch (error) {
    failures += 1
    console.error(`  FAIL ${name}`)
    console.error(`       ${error instanceof Error ? error.stack : String(error)}`)
  }
}

/* --------------------------------------------------------- 加密与钥匙串 */

await test('密钥箱文件权限 0600，且内容里没有明文密钥或私钥', async () => {
  const { dir, store } = await makeStore()
  store.saveEntry({ name: 'pre5 MySQL', secret: 'cybertron@2023', policy: 'auto' }, 'user')
  const raw = readFileSync(path.join(dir, 'vault.json'), 'utf8')
  assert.equal(raw.includes('cybertron@2023'), false, 'vault.json 不应含明文条目')
  assert.match(raw, /"algorithm": "aes-256-gcm"/)
  assert.equal(statSync(path.join(dir, 'vault.json')).mode & 0o777, 0o600)

  const descriptor = JSON.parse(raw)
  // 默认是椭圆曲线格式：只有公钥与被包裹的数据密钥，没有私钥。
  assert.equal(descriptor.version, 2)
  assert.equal(typeof descriptor.publicKey, 'string')
  assert.equal(Buffer.from(descriptor.publicKey, 'base64').length, 44, 'X25519 SPKI 应为 44 字节')
  assert.equal(typeof descriptor.wrap.epk, 'string')
  assert.equal(descriptor.privateKey, undefined, 'vault.json 里不应出现私钥字段')
  // 目录里不应再出现旧版的数据密钥文件。
  assert.equal(existsSync(path.join(dir, 'vault.key')), false)
})

await test('私钥写进钥匙串，不进磁盘也不进 argv', async () => {
  const { dir, keychain, vault } = await makeStore()
  const stored = keychain.slots.get('key')
  assert.equal(typeof stored, 'string')
  assert.equal(Buffer.from(stored, 'base64').length, 48, 'X25519 PKCS8 应为 48 字节')
  // 私钥既不在 vault.json，也不在回落文件。
  const raw = readFileSync(path.join(dir, 'vault.json'), 'utf8')
  assert.equal(raw.includes(stored), false)
  assert.equal(existsSync(passwordFallbackPath(dir)), false)
  assert.equal(vault.keySource, 'memory-test-keychain')
})

await test('换掉钥匙串私钥后解不开（换机/换用户即失效）', async () => {
  const dir = tempRoot()
  const keychain = makeMemoryKeychain()
  const first = new Vault({ dir, keychain, logger })
  await first.provision()
  first.write({ entries: [{ id: 'x', name: 'a', secret: 's' }] })

  // 另一台机器/另一个用户：钥匙串里是另一把私钥。
  const other = makeMemoryKeychain()
  const second = new Vault({ dir, keychain: other, logger })
  const unlocked = await second.unlockWithKeyring()
  assert.equal(unlocked.ok, false, '私钥不同就应该解不开')
  assert.match(second.lastError, /解包|私钥/)
})

await test('密文被篡改时解密抛出而不是返回垃圾', async () => {
  const { dir, store, vault } = await makeStore()
  store.saveEntry({ name: 'a', secret: 'value-1' }, 'user')
  const file = path.join(dir, 'vault.json')
  const descriptor = JSON.parse(readFileSync(file, 'utf8'))
  const bytes = Buffer.from(descriptor.payload.data, 'base64')
  bytes[0] = bytes[0] ^ 0xff
  descriptor.payload.data = bytes.toString('base64')
  writeFileSync(file, JSON.stringify(descriptor))
  // 旧实例会在读之前刷新描述，因此读也会失败。
  assert.throws(() => vault.read())
})

await test('被包裹的数据密钥被篡改时拒绝解锁', async () => {
  const dir = tempRoot()
  const keychain = makeMemoryKeychain()
  const vault = new Vault({ dir, keychain, logger })
  await vault.provision()
  const file = path.join(dir, 'vault.json')
  const descriptor = JSON.parse(readFileSync(file, 'utf8'))
  const bytes = Buffer.from(descriptor.wrap.data, 'base64')
  bytes[0] = bytes[0] ^ 0xff
  descriptor.wrap.data = bytes.toString('base64')
  writeFileSync(file, JSON.stringify(descriptor))

  const reopened = new Vault({ dir, keychain, logger })
  const unlocked = await reopened.unlockWithKeyring()
  assert.equal(unlocked.ok, false)
})

await test('口令是第二把锁：只有钥匙串私钥解不开，还要口令', async () => {
  const { vault, store } = await makeStore({ passphrase: 'correct horse' })
  store.saveEntry({ name: 'prod token', secret: 'tok-123456789', policy: 'auto' }, 'user')
  assert.equal(vault.protection, 'keyring+passphrase')
  vault.lock()
  assert.equal(vault.locked, true)
  assert.throws(() => store.listEntries(), /锁定/)
  assert.throws(() => vault.unlockWithPassphrase('wrong'), /不正确/)
  vault.unlockWithPassphrase('correct horse')
  assert.equal(vault.locked, false)
  assert.equal(store.listEntries().length, 1)
})

await test('密码箱文件被拷走但私钥不在时不可读', async () => {
  const dir = tempRoot()
  const keychain = makeMemoryKeychain()
  const vault = new Vault({ dir, keychain, logger })
  await vault.provision()
  vault.write({ entries: [{ id: 'x', name: 'a', secret: 's' }] })

  // 模拟「只拷了 vault.json」：钥匙串里没有私钥，也没有回落文件。
  const fresh = new Vault({ dir, keychain: makeMemoryKeychain(), logger })
  const result = await fresh.unlockWithKeyring()
  assert.equal(result.ok, false)
})

await test('钥匙串不可用且未允许回落时报错，而不是悄悄写明文密钥文件', async () => {
  const dir = tempRoot()
  const failing = makeMemoryKeychain()
  failing.set = async () => ({ ok: false, reason: '沙箱拒绝访问钥匙串' })
  const vault = new Vault({ dir, keychain: failing, keychainFallback: 'error', logger })
  const created = await vault.provision()
  assert.equal(created.ok, false)
  assert.match(created.reason, /钥匙串/)
  assert.equal(existsSync(passwordFallbackPath(dir)), false, '不应留下回落私钥文件')
})

await test('允许回落时把私钥写进 0600 文件，并在面板状态里标明来源', async () => {
  const dir = tempRoot()
  const failing = makeMemoryKeychain()
  failing.set = async () => ({ ok: false, reason: '钥匙串未授权' })
  const vault = new Vault({ dir, keychain: failing, keychainFallback: 'file', logger })
  const created = await vault.provision()
  assert.equal(created.ok, true)
  assert.equal(created.backend, 'file-fallback')
  const mode = statSync(passwordFallbackPath(dir)).mode & 0o777
  assert.equal(mode, 0o600)
  vault.write({ entries: [] })
  const reopened = new Vault({ dir, keychain: failing, keychainFallback: 'file', logger })
  assert.equal((await reopened.unlockWithKeyring()).ok, true)
})

await test('旧版 v1 密钥箱自动迁移到椭圆曲线格式', async () => {
  const dir = tempRoot()
  const keychain = makeMemoryKeychain()
  // 造一个 v1 箱子：数据密钥在 vault.key，载荷用该密钥加密。
  const dataKey = randomBytes(32)
  writeFileSync(path.join(dir, 'vault.key'), `${dataKey.toString('base64')}\n`, { mode: 0o600 })
  const body = JSON.stringify({ version: 1, entries: [{ id: 'legacy', name: '旧条目', secret: 'old-secret' }], audit: [], requests: [] })
  // 真实 v1 数据用旧 AAD 加密，测试必须照这个来造，否则测的是假数据。
  const legacyAad = Buffer.from('dsh-sign:vault:v1')
  writeFileSync(
    path.join(dir, 'vault.json'),
    JSON.stringify({ version: 1, protection: 'keyfile', payload: encryptWithKey(dataKey, body, legacyAad), updatedAt: Date.now() }),
    { mode: 0o600 },
  )

  const vault = new Vault({ dir, keychain, logger })
  assert.equal(vault.descriptor.version, 1)
  const migrated = await vault.migrate()
  assert.equal(migrated.ok, true)
  assert.equal(migrated.migrated, true)
  assert.equal(vault.descriptor.version, 2)
  assert.equal(existsSync(path.join(dir, 'vault.key')), false, '迁移后应删掉旧数据密钥文件')
  assert.equal(vault.read().entries[0].name, '旧条目')
})

/* --------------------------------------------------------------- 权限判定 */

await test('auto 直接放行，ask 走排队，deny 永久拒绝', async () => {
  const { store, ctx } = await makeStore()
  const auto = store.saveEntry({ name: 'auto one', secret: 'a', policy: 'auto' }, 'user')
  const ask = store.saveEntry({ name: 'ask one', secret: 'b', policy: 'ask' }, 'user')
  const deny = store.saveEntry({ name: 'deny one', secret: 'c', policy: 'deny' }, 'user')

  const autoVerdict = await decideRead({ store, ctx, entry: store.rawEntry(auto.id), sessionId: 's1' })
  assert.equal(autoVerdict.decision, 'allowed')

  const askVerdict = await decideRead({ store, ctx, entry: store.rawEntry(ask.id), sessionId: 's1' })
  assert.equal(askVerdict.decision, 'pending', '没有交互面时必须排队')
  assert.equal(store.listRequests().length, 1)

  const denyVerdict = await decideRead({ store, ctx, entry: store.rawEntry(deny.id), sessionId: 's1' })
  assert.equal(denyVerdict.decision, 'denied')
  assert.equal(store.listRequests().length, 1, 'deny 不排队')
})

await test('排队批准后 ask 条目可读，撤销后再次排队', async () => {
  const { store, ctx } = await makeStore()
  const entry = store.saveEntry({ name: 'db', secret: 'pw', policy: 'ask' }, 'user')
  const first = await decideRead({ store, ctx, entry: store.rawEntry(entry.id), sessionId: 's2' })
  assert.equal(first.decision, 'pending')

  const request = store.listRequests()[0]
  store.decideRequest(request.id, 'approve', 'user', { expiresAt: Date.now() + 10 * 60_000, remainingUses: 0 })

  const second = await decideRead({ store, ctx, entry: store.rawEntry(entry.id), sessionId: 's2' })
  assert.equal(second.decision, 'allowed')
  assert.match(second.via, /^grant:/)

  // 别的 Session 不受影响。
  const other = await decideRead({ store, ctx, entry: store.rawEntry(entry.id), sessionId: 's3' })
  assert.equal(other.decision, 'pending')

  store.clearGrant(entry.id, 's2', 'user')
  const third = await decideRead({ store, ctx, entry: store.rawEntry(entry.id), sessionId: 's2' })
  assert.equal(third.decision, 'pending')
})

await test('计数型授权用尽后重新排队', async () => {
  const { store, ctx } = await makeStore()
  const entry = store.saveEntry({ name: 'limited', secret: 'pw', policy: 'ask' }, 'user')
  store.setGrant(entry.id, 's4', { expiresAt: 0, remainingUses: 2 }, 'user')
  assert.equal((await decideRead({ store, ctx, entry: store.rawEntry(entry.id), sessionId: 's4' })).decision, 'allowed')
  store.consumeGrant(entry.id, 's4')
  assert.equal((await decideRead({ store, ctx, entry: store.rawEntry(entry.id), sessionId: 's4' })).decision, 'allowed')
  store.consumeGrant(entry.id, 's4')
  assert.equal((await decideRead({ store, ctx, entry: store.rawEntry(entry.id), sessionId: 's4' })).decision, 'pending')
})

await test('过期授权不再生效', async () => {
  const { store, ctx } = await makeStore()
  const entry = store.saveEntry({ name: 'expiring', secret: 'pw', policy: 'ask' }, 'user')
  store.setGrant(entry.id, 's5', { expiresAt: Date.now() - 1000, remainingUses: 0 }, 'user')
  assert.equal((await decideRead({ store, ctx, entry: store.rawEntry(entry.id), sessionId: 's5' })).decision, 'pending')
})

await test('交互面可用时，一次批准只放行一次', async () => {
  const asked = []
  const ctx = {
    logger,
    get(name) {
      if (name !== 'userQuestions') return undefined
      return {
        async askTimed(request, callId, timeoutMs) {
          asked.push({ request, callId, timeoutMs })
          return { answers: [{ id: 'dsh-sign-approve', selected: ['Allow once'] }] }
        },
      }
    },
  }
  const { store } = await makeStore()
  const entry = store.saveEntry({ name: 'prompted', secret: 'pw', policy: 'ask' }, 'user')
  const exec = { agent: { id: 's6' }, callId: 'call-1', signal: new AbortController().signal }
  const first = await decideRead({ store, ctx, entry: store.rawEntry(entry.id), sessionId: 's6', exec })
  assert.equal(first.decision, 'allowed')
  assert.equal(first.oneShot, true)
  assert.equal(asked.length, 1)
  // 单次批准不写授权，因此第二次仍要问。
  const second = await decideRead({ store, ctx, entry: store.rawEntry(entry.id), sessionId: 's6', exec })
  assert.equal(second.decision, 'allowed')
  assert.equal(asked.length, 2)
})

await test('交互面选 15 分钟时写入限时授权，之后不再询问', async () => {
  let calls = 0
  const ctx = {
    logger,
    get(name) {
      if (name !== 'userQuestions') return undefined
      return {
        async askTimed() {
          calls += 1
          return { answers: [{ id: 'dsh-sign-approve', selected: ['Allow for 15 minutes'] }] }
        },
      }
    },
  }
  const { store } = await makeStore()
  const entry = store.saveEntry({ name: 'timed', secret: 'pw', policy: 'ask' }, 'user')
  const exec = { agent: { id: 's7' }, callId: 'call-2', signal: new AbortController().signal }
  assert.equal((await decideRead({ store, ctx, entry: store.rawEntry(entry.id), sessionId: 's7', exec })).decision, 'allowed')
  assert.equal((await decideRead({ store, ctx, entry: store.rawEntry(entry.id), sessionId: 's7', exec })).decision, 'allowed')
  assert.equal(calls, 1)
})

await test('交互面选拒绝时不排队', async () => {
  const ctx = {
    logger,
    get() {
      return { async askTimed() { return { answers: [{ id: 'dsh-sign-approve', selected: ['Deny'] }] } } }
    },
  }
  const { store } = await makeStore()
  const entry = store.saveEntry({ name: 'refused', secret: 'pw', policy: 'ask' }, 'user')
  const exec = { agent: { id: 's8' }, callId: 'call-3', signal: new AbortController().signal }
  const verdict = await decideRead({ store, ctx, entry: store.rawEntry(entry.id), sessionId: 's8', exec })
  assert.equal(verdict.decision, 'denied')
  assert.equal(store.listRequests().length, 0)
})

/* ------------------------------------------------------------- 写入与审计 */

await test('更新时省略 secret 保留原值，且不改权限', async () => {
  const { store } = await makeStore()
  const entry = store.saveEntry({ name: 'keep', secret: 'original', policy: 'ask' }, 'agent')
  const updated = store.saveEntry({ id: entry.id, name: 'keep renamed', note: '环境：pre5' }, 'agent')
  assert.equal(updated.name, 'keep renamed')
  assert.equal(updated.policy, 'ask')
  const raw = store.rawEntry(entry.id)
  assert.equal(raw.secret, 'original')
  assert.equal(raw.note, '环境：pre5')
})

await test('更新时显式携带 policy 会被接受（人改权限走这条）', async () => {
  const { store } = await makeStore()
  const entry = store.saveEntry({ name: 'p', secret: 'v', policy: 'ask' }, 'user')
  const updated = store.saveEntry({ id: entry.id, name: 'p', policy: 'auto' }, 'user')
  assert.equal(updated.policy, 'auto')
})

await test('审计记录了读取、批准与拒绝', async () => {
  const { store, ctx } = await makeStore()
  const allowed = store.saveEntry({ name: 'audit-auto', secret: 'auto-plaintext-value', policy: 'auto' }, 'agent')
  const denied = store.saveEntry({ name: 'audit-deny', secret: 'denied-plaintext-value', policy: 'deny' }, 'agent')
  await decideRead({ store, ctx, entry: store.rawEntry(allowed.id), sessionId: 's9' })
  await decideRead({ store, ctx, entry: store.rawEntry(denied.id), sessionId: 's9' })
  store.markUsed(allowed.id, 'agent', 's9')
  const rows = store.listAudit(50)
  const actions = rows.map((row) => row.action)
  assert.ok(actions.includes('entry.create'))
  assert.ok(actions.includes('secret.read'))
  assert.ok(rows.some((row) => row.status === 'denied'))
  // 审计里不应出现明文密钥值。
  const serialized = JSON.stringify(rows)
  assert.equal(serialized.includes('auto-plaintext-value'), false)
  assert.equal(serialized.includes('denied-plaintext-value'), false)
})

await test('条目里存的环境变量按变量名归一化，非法名被拒绝', async () => {
  const { store } = await makeStore()
  assert.throws(
    () => store.saveEntry({ name: 'bad env', env: { '1BAD': 'x' } }, 'user'),
    /环境变量名/,
  )
  const entry = store.saveEntry({ name: 'env ok', env: { DB_HOST: '10.0.0.1', DB_PASS: 'p' } }, 'user')
  assert.deepEqual(store.rawEntry(entry.id).env, { DB_HOST: '10.0.0.1', DB_PASS: 'p' })
})

await test('条目名重复时 find 报 ambiguous，精确名唯一命中', async () => {
  const { store } = await makeStore()
  store.saveEntry({ name: 'pre5 MySQL', secret: 'a' }, 'user')
  store.saveEntry({ name: 'pre5 MySQL 2', secret: 'b' }, 'user')
  assert.equal(store.find('pre5 MySQL').entry.name, 'pre5 MySQL')
  assert.equal(store.find('pre5 My').error, 'ambiguous')
  assert.equal(store.find('nothing here').error, 'not_found')
})

/* ------------------------------------------------------------ 面板路由 */

/** 造一个能通过围栏的假请求。 */
function fakeRequest({ method = 'GET', path: routePath = '/api/dsh-sign/status', body, origin, site = 'same-origin' }) {
  /**
   * 用真实的可读流承载请求体。
   *
   * 早先这里用 queueMicrotask 手动派发 data/end：一旦被测代码在读取请求体
   * 之前先 await 一次（比如等密钥箱初始化），事件就会在监听器注册前发完，
   * readBody 永远等不到 end，测试挂住。流会自己缓冲，直到有人监听。
   */
  const base = {
    method,
    url: routePath,
    headers: { host: '127.0.0.1:50981', ...(origin === undefined ? {} : { origin }), 'sec-fetch-site': site },
    socket: { remoteAddress: '127.0.0.1' },
    destroy() {},
  }
  if (body === undefined) return { ...base, ...Readable.from([]) }
  const stream = Readable.from([Buffer.from(JSON.stringify(body))])
  // 用流的事件接口覆盖 on/once，其余字段沿用上面的假请求。
  return Object.assign(stream, base)
}

/** 造一个收集响应的假 res。 */
function fakeResponse() {
  return {
    statusCode: 200,
    headers: {},
    payload: undefined,
    headersSent: false,
    setHeader(name, value) {
      this.headers[name] = value
    },
    writeHead(status, headers) {
      this.statusCode = status
      this.headers = { ...this.headers, ...headers }
      this.headersSent = true
    },
    end(chunk) {
      this.payload = chunk === undefined ? undefined : JSON.parse(chunk)
      this.headersSent = true
    },
  }
}

/** 调一次接口；`readConnection` 用于模拟宿主连接服务的判定。 */
async function call(service, options) {
  const res = fakeResponse()
  await handlePanelRequest({
    req: fakeRequest(options),
    res,
    service,
    prefix: '/api/dsh-sign',
    ...(options.readConnection === undefined ? {} : { readConnection: options.readConnection }),
  })
  return res
}

/** 组装面板需要的 service 门面（与 index.js 的形状一致，去掉定时器）。 */
async function makeService(options = {}) {
  const { vault, store, config } = await makeStore(options)
  const service = {
    config,
    vault,
    store,
    saveSecret: (input, actor) => store.saveEntry(input, actor),
    // 测试里不弹真实系统认证框：默认放行，个别用例显式传拒绝。
    confirmHuman: options.confirmHuman ?? (async () => ({ ok: true, code: 'skipped' })),
    unlock(passphrase) {
      try {
        vault.unlockWithPassphrase(passphrase)
        return { ok: true, status: store.status() }
      } catch (error) {
        return { ok: false, status: store.status(), message: error.message }
      }
    },
    lock() {
      vault.lock()
      return { ok: true, status: store.status() }
    },
    async unlockWithKeyring() {
      const result = await vault.unlockWithKeyring()
      return result.ok === true
        ? { ok: true, status: store.status() }
        : { ok: false, status: store.status(), message: result.reason }
    },
    addPassphrase(passphrase) {
      try {
        vault.addPassphrase(passphrase)
        return { ok: true, status: store.status() }
      } catch (error) {
        return { ok: false, status: store.status(), message: error.message }
      }
    },
    async revealForHuman(id, passphrase) {
      if (vault.locked) return { ok: false, code: 'locked', message: '密钥箱已锁定。' }
      const entry = store.rawEntry(id)
      if (entry === undefined) return { ok: false, code: 'missing', message: '该条目已不存在。' }
      if (entry.policy === 'deny' && vault.descriptor?.passphraseWrap !== undefined) {
        if (typeof passphrase !== 'string' || passphrase === '') {
          return { ok: false, code: 'passphrase-required', name: entry.name }
        }
        if (!vault.verifyPassphrase(passphrase)) return { ok: false, code: 'passphrase-wrong', message: '口令不正确。' }
      }
      // 与 index.js 同序：口令之后再过系统认证（systemAuth 为 all 时任何条目都要）。
      if (entry.policy === 'deny' || config.systemAuth === 'all') {
        const confirmed = await service.confirmHuman(`查看密钥「${entry.name}」`)
        if (confirmed.ok !== true) {
          return { ok: false, code: 'auth-required', message: confirmed.message ?? '需要系统认证' }
        }
      }
      store.markUsed(entry.id, 'user', 'panel')
      return {
        ok: true,
        entry: {
          id: entry.id,
          name: entry.name,
          kind: entry.kind,
          ...(entry.secret === undefined ? {} : { secret: entry.secret }),
          ...(entry.env === undefined ? {} : { env: { ...entry.env } }),
        },
      }
    },
  }
  return service
}

await test('面板 /status 返回条目数与保护模式', async () => {
  const service = await makeService()
  service.store.saveEntry({ name: 'x', secret: 'v' }, 'user')
  const res = await call(service, { path: '/api/dsh-sign/status' })
  assert.equal(res.statusCode, 200)
  assert.equal(res.payload.entryCount, 1)
  assert.equal(res.payload.config.protection, 'keyring')
})

await test('面板 /entries 只给掩码，不含明文', async () => {
  const service = await makeService()
  service.store.saveEntry({ name: 'masked', secret: 'sup3rsecretvalue' }, 'user')
  const res = await call(service, { path: '/api/dsh-sign/entries' })
  const text = JSON.stringify(res.payload)
  assert.equal(text.includes('sup3rsecretvalue'), false)
  assert.ok(text.includes('secretPreview'))
})

await test('面板 reveal 返回明文（这是人的动作）', async () => {
  const service = await makeService()
  const entry = service.store.saveEntry({ name: 'reveal me', secret: 'plain-value', policy: 'auto' }, 'user')
  const res = await call(service, {
    method: 'POST',
    path: '/api/dsh-sign/entry/reveal',
    body: { id: entry.id },
  })
  assert.equal(res.statusCode, 200)
  assert.equal(res.payload.entry.secret, 'plain-value')
})

await test('passphrase 模式下 deny 条目查看要口令', async () => {
  const service = await makeService({ passphrase: 'pp' })
  const entry = service.store.saveEntry({ name: 'deny me', secret: 'hidden', policy: 'deny' }, 'user')
  const noPass = await call(service, { method: 'POST', path: '/api/dsh-sign/entry/reveal', body: { id: entry.id } })
  assert.equal(noPass.statusCode, 400)
  assert.equal(noPass.payload.code, 'passphrase-required')
  const wrong = await call(service, {
    method: 'POST',
    path: '/api/dsh-sign/entry/reveal',
    body: { id: entry.id, passphrase: 'nope' },
  })
  assert.equal(wrong.statusCode, 403)
  const right = await call(service, {
    method: 'POST',
    path: '/api/dsh-sign/entry/reveal',
    body: { id: entry.id, passphrase: 'pp' },
  })
  assert.equal(right.statusCode, 200)
  assert.equal(right.payload.entry.secret, 'hidden')
})

await test('面板批准排队申请后条目对 agent 可读', async () => {
  const service = await makeService()
  const entry = service.store.saveEntry({ name: 'queued', secret: 'q', policy: 'ask' }, 'user')
  service.store.requestAccess(service.store.rawEntry(entry.id), 'session-x', '排查 pre5 连接')
  const request = service.store.listRequests()[0]
  const res = await call(service, {
    method: 'POST',
    path: '/api/dsh-sign/request/decide',
    body: { requestId: request.id, decision: 'approve', minutes: 10 },
  })
  assert.equal(res.statusCode, 200)
  assert.equal(res.payload.status, 'approved')
  const verdict = await decideRead({
    store: service.store,
    ctx: { logger, get: () => undefined },
    entry: service.store.rawEntry(entry.id),
    sessionId: 'session-x',
  })
  assert.equal(verdict.decision, 'allowed')
})

await test('改权限只改权限，不动密钥与其他字段', async () => {
  const service = await makeService()
  const entry = service.store.saveEntry(
    { name: 'policy target', secret: 'keep-me', policy: 'ask', note: '备注', username: 'root' },
    'user',
  )
  const res = await call(service, {
    method: 'POST',
    path: '/api/dsh-sign/entry/policy',
    body: { id: entry.id, policy: 'auto' },
  })
  assert.equal(res.statusCode, 200)
  const raw = service.store.rawEntry(entry.id)
  assert.equal(raw.policy, 'auto')
  assert.equal(raw.secret, 'keep-me')
  assert.equal(raw.note, '备注')
  assert.equal(raw.username, 'root')
})

await test('宿主判定为放行时，非回环请求也接受', async () => {
  const service = await makeService()
  const res = fakeResponse()
  const req = fakeRequest({ path: '/api/dsh-sign/status' })
  // 模拟通过反向代理访问：对端是代理地址，但宿主信任该 authority 且 cookie 已通过。
  req.socket.remoteAddress = '10.0.0.9'
  req.headers['sec-fetch-site'] = 'cross-site'
  await handlePanelRequest({
    req,
    res,
    service,
    prefix: '/api/dsh-sign',
    readConnection: () => ({ requestRejection: () => undefined }),
  })
  assert.equal(res.statusCode, 200)
  assert.equal(res.payload.entryCount, 0)
})

await test('宿主判定 401 时返回 401，不再走本地围栏', async () => {
  const service = await makeService()
  const res = fakeResponse()
  const req = fakeRequest({ path: '/api/dsh-sign/status' })
  await handlePanelRequest({
    req,
    res,
    service,
    prefix: '/api/dsh-sign',
    readConnection: () => ({ requestRejection: () => 401 }),
  })
  assert.equal(res.statusCode, 401)
  assert.equal(res.payload.code, 'BROWSER_SESSION')
})

await test('宿主判定服务缺失或抛错时回落到仅回环', async () => {
  const service = await makeService()
  // 缺失服务：非回环被拒。
  const missing = fakeResponse()
  const external = fakeRequest({ path: '/api/dsh-sign/status' })
  external.socket.remoteAddress = '10.0.0.9'
  await handlePanelRequest({
    req: external,
    res: missing,
    service,
    prefix: '/api/dsh-sign',
    readConnection: () => {
      throw new Error('service is not composed')
    },
  })
  assert.equal(missing.statusCode, 403)
  assert.equal(missing.payload.code, 'LOOPBACK_ONLY')

  // 判定器自身抛错：同样 fail-closed 到仅回环（本机请求仍然放行）。
  const thrown = fakeResponse()
  await handlePanelRequest({
    req: fakeRequest({ path: '/api/dsh-sign/status' }),
    res: thrown,
    service,
    prefix: '/api/dsh-sign',
    readConnection: () => ({
      requestRejection() {
        throw new Error('cookie store unavailable')
      },
    }),
  })
  assert.equal(thrown.statusCode, 200)
})

await test('非回环请求被拒', async () => {
  const service = await makeService()
  const res = fakeResponse()
  const req = fakeRequest({ path: '/api/dsh-sign/status' })
  req.socket.remoteAddress = '10.1.2.3'
  await handlePanelRequest({ req, res, service, prefix: '/api/dsh-sign' })
  assert.equal(res.statusCode, 403)
  assert.equal(res.payload.code, 'LOOPBACK_ONLY')
})

await test('跨站请求被拒', async () => {
  const service = await makeService()
  const res = fakeResponse()
  const req = fakeRequest({ path: '/api/dsh-sign/status', site: 'cross-site' })
  await handlePanelRequest({ req, res, service, prefix: '/api/dsh-sign' })
  assert.equal(res.statusCode, 403)
  assert.equal(res.payload.code, 'CROSS_SITE')
})

await test('不支持的方法返回 405，未知路径返回 404', async () => {
  const service = await makeService()
  const wrongMethod = await call(service, { method: 'DELETE', path: '/api/dsh-sign/status' })
  assert.equal(wrongMethod.statusCode, 405)
  const missing = await call(service, { path: '/api/dsh-sign/nope' })
  assert.equal(missing.statusCode, 404)
})

/* --------------------------------------------------- 系统级身份确认（闸门） */

await test('deny 条目查看要先过系统认证，被拒则不给明文', async () => {
  const service = await makeService({
    confirmHuman: async () => ({ ok: false, code: 'denied', message: '系统认证未通过' }),
  })
  const entry = service.store.saveEntry({ name: 'prod root', secret: 'top-secret', policy: 'deny' }, 'user')
  const res = await call(service, { method: 'POST', path: '/api/dsh-sign/entry/reveal', body: { id: entry.id } })
  assert.equal(res.statusCode, 403)
  assert.equal(res.payload.code, 'auth-required')
  assert.equal(JSON.stringify(res.payload).includes('top-secret'), false, '认证没过就不能返回明文')
})

await test('deny 条目在认证通过后才返回明文', async () => {
  const service = await makeService({ confirmHuman: async () => ({ ok: true, code: 'ok' }) })
  const entry = service.store.saveEntry({ name: 'prod root', secret: 'top-secret', policy: 'deny' }, 'user')
  const res = await call(service, { method: 'POST', path: '/api/dsh-sign/entry/reveal', body: { id: entry.id } })
  assert.equal(res.statusCode, 200)
  assert.equal(res.payload.entry.secret, 'top-secret')
})

await test('auto/ask 条目查看不弹系统认证（日常使用不被拦）', async () => {
  let calls = 0
  const service = await makeService({
    confirmHuman: async () => {
      calls += 1
      return { ok: true, code: 'ok' }
    },
  })
  const auto = service.store.saveEntry({ name: 'auto one', secret: 'a', policy: 'auto' }, 'user')
  const ask = service.store.saveEntry({ name: 'ask one', secret: 'b', policy: 'ask' }, 'user')
  await call(service, { method: 'POST', path: '/api/dsh-sign/entry/reveal', body: { id: auto.id } })
  await call(service, { method: 'POST', path: '/api/dsh-sign/entry/reveal', body: { id: ask.id } })
  assert.equal(calls, 0, '普通条目查看不该每次都要求指纹')
})

await test('批准 agent 申请要过系统认证；拒绝不弹', async () => {
  let calls = 0
  const service = await makeService({
    confirmHuman: async () => {
      calls += 1
      return { ok: false, code: 'denied', message: '系统认证未通过' }
    },
  })
  const entry = service.store.saveEntry({ name: 'db', secret: 'pw', policy: 'ask' }, 'user')
  service.store.requestAccess(service.store.rawEntry(entry.id), 'session-x', '排查')
  const request = service.store.listRequests()[0]

  // 拒绝：不需要认证，直接生效。
  const denied = await call(service, {
    method: 'POST',
    path: '/api/dsh-sign/request/decide',
    body: { requestId: request.id, decision: 'deny' },
  })
  assert.equal(denied.statusCode, 200)
  assert.equal(calls, 0, '拒绝不该弹系统认证')

  // 重新排一条，批准：认证不过就拒绝。
  service.store.requestAccess(service.store.rawEntry(entry.id), 'session-y', '再排查')
  const pending = service.store.listRequests()[0]
  const approved = await call(service, {
    method: 'POST',
    path: '/api/dsh-sign/request/decide',
    body: { requestId: pending.id, decision: 'approve', minutes: 10 },
  })
  assert.equal(approved.statusCode, 403)
  assert.equal(calls, 1)
  // 申请仍然在队列里，没被误消费。
  assert.equal(service.store.listRequests().length, 1)
})

await test('对话内点「允许」之后还要再过系统认证，被拒则不放行', async () => {
  const { store, ctx } = await makeStore()
  const entry = store.saveEntry({ name: 'prompted', secret: 'v', policy: 'ask' }, 'user')
  const exec = { agent: { id: 's1' }, callId: 'call-1', signal: new AbortController().signal }
  // 交互面回答「允许一次」，但系统认证拒绝。
  const ctxWithQuestions = {
    ...ctx,
    get(name) {
      if (name !== 'userQuestions') return undefined
      return {
        async askTimed() {
          return { answers: [{ id: 'dsh-sign-approve', selected: ['Allow once'] }] }
        },
      }
    },
  }
  const verdict = await decideRead({
    store,
    ctx: ctxWithQuestions,
    entry: store.rawEntry(entry.id),
    sessionId: 's1',
    exec,
    confirm: async () => ({ ok: false, code: 'denied', message: '系统认证未通过' }),
  })
  assert.equal(verdict.decision, 'denied')
})

await test('系统认证缺席时不拦（非 macOS 上如实记录而不是假装验证）', async () => {
  const { store, ctx } = await makeStore()
  const entry = store.saveEntry({ name: 'plain', secret: 'v', policy: 'ask' }, 'user')
  const exec = { agent: { id: 's2' }, callId: 'call-2', signal: new AbortController().signal }
  const ctxWithQuestions = {
    ...ctx,
    get(name) {
      if (name !== 'userQuestions') return undefined
      return {
        async askTimed() {
          return { answers: [{ id: 'dsh-sign-approve', selected: ['Allow once'] }] }
        },
      }
    },
  }
  // 没有传 confirm：闸门只管交互面，不应该因为「没有系统认证」而拒绝。
  const verdict = await decideRead({
    store,
    ctx: ctxWithQuestions,
    entry: store.rawEntry(entry.id),
    sessionId: 's2',
    exec,
  })
  assert.equal(verdict.decision, 'allowed')
})

/* ------------------------------------------------- 系统钥匙串后端（仅本机） */

await test('createKeychain 返回当前平台的后端，并如实报告可用性', async () => {
  const { createKeychain } = await import('../lib/keychain.js')
  const backend = createKeychain({ service: 'dsh-sign-test', account: 'probe' })
  const expected =
    process.platform === 'darwin' ? 'macos-keychain' : process.platform === 'win32' ? 'windows-dpapi' : 'secret-service'
  assert.equal(backend.backend, expected)
  const probe = await backend.available()
  // 可用性取决于本机环境（沙箱里可能被拒），这里只要求「有明确结论」。
  assert.equal(typeof probe.ok, 'boolean')
  if (probe.ok !== true) assert.equal(typeof probe.reason, 'string')
})

/**
 * 真实后端往返：用一个临时钥匙串顶替登录钥匙串。
 *
 * 沙箱会拒绝写真实登录钥匙串（UNIX[Operation not permitted]），而显式路径
 * 读写不依赖默认钥匙串，也不会污染用户的登录钥匙串。整段在 finally 里清理。
 */
await test('macOS 后端可写入/读回/删除临时钥匙串中的私钥', async () => {
  if (process.platform !== 'darwin') return
  const { execFileSync } = await import('node:child_process')
  const { createMacKeychain } = await import('../lib/keychain.js')
  const dir = tempRoot()
  const keychainPath = path.join(dir, 'probe.keychain-db')
  const password = `probe-${randomBytes(6).toString('hex')}`
  const security = (args) => {
    try {
      return execFileSync('/usr/bin/security', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
    } catch (error) {
      return undefined
    }
  }
  try {
    security(['create-keychain', '-p', password, keychainPath])
    security(['unlock-keychain', '-p', password, keychainPath])
    const backend = createMacKeychain('dsh-sign-test', 'probe', keychainPath)
    const value = 'MII-test-private-key-material'
    const written = await backend.set(value)
    assert.equal(written.ok, true, `写入失败：${written.reason ?? ''}`)
    assert.deepEqual(await backend.get(), { ok: true, value })
    assert.equal((await backend.remove()).ok, true)
    assert.equal((await backend.get()).ok, false)
  } finally {
    security(['delete-keychain', keychainPath])
  }
})

/* ----------------------------------------------------------------- 收尾 */

for (const dir of roots) {
  try {
    rmSync(dir, { recursive: true, force: true })
  } catch {
    // 临时目录清理失败不影响结论。
  }
}

if (failures > 0) {
  console.error(`\n${failures} 个用例失败`)
  process.exitCode = 1
} else {
  console.log('\n全部用例通过')
}
