# 附录 B：v3 落地路线（未来愿景，暂不排期）

> **这不是当前任务**：本文件是 [VISION.md](VISION.md) 的附录，把 [SECURITY_V3.md](SECURITY_V3.md)
> 冻结的协议拆成阶段，供**将来**真的需要时直接执行——现在不排期、不排人、不动代码。
> 触发条件写在 VISION.md §5；任一条件成立前，保持 v2 现状是正确选择。
> 若将来启动：按阶段交付，每阶段独立验证，**不要跨阶段并行改密码学**；提交由用户决定，
> 本文件不含任何 `git commit` 步骤。

**Goal:** 把 dsh-sign 从「加密的密码箱」升级为「凭据能力 Broker」：Agent 通过 Capability
申请 `read`/`execute`，Broker 独立持有解密能力并按策略执行，默认不把明文交给 Agent；
同时把口令 KDF 升级为 Argon2id、存储切到 SQLite、审计独立并可校验。

**Architecture:** 现有插件（`index.js` + `lib/*`）继续承载工具与面板，但不再直接解密：
新增独立 Broker 子进程（UDS + 启动令牌 + JSON-RPC），持有 SK/DK 并执行 Policy/Grant/Proxy/Audit；
插件进程退化为 runtime client。v3.0 与 Agent 同 UID（详见 SECURITY_V3 §3.3 A 档），
不宣称恶意 Agent 隔离；真隔离（独立系统用户 + LaunchDaemon）作为 Phase 8 的可选加固包。

**Tech Stack:** Node.js（ESM，运行时零第三方依赖）、`node:crypto`（X25519 / HKDF / AES-256-GCM /
Argon2id）、`node:sqlite`、Unix Domain Socket、现有自建测试框架（`test/*.test.js`）。

**Coding Standards:**
- 运行时零第三方依赖（与现有插件一致）；新增依赖必须先经方案评审。
- ESM + `node:` 前缀导入；不引入构建步骤。
- 注释与文档用中文，标识符/命令/路径保持英文原文。
- 密码学常量（info/AAD/KDF 参数）集中在一处导出，禁止在调用点内联字符串。
- 所有落盘写操作原子化（临时文件 + fsync + rename）；文件权限 0600 / 目录 0700。
- 不吞错误：认证失败、降级、审计写入失败都必须可观测，禁止静默 `catch {}`。
- 审计动作名必须与源码字符串一致（`test/docs.test.js` 会核）。
- 测试不依赖 Harness 运行时：用最小假 `ctx` 驱动真实模块（沿用现状）。

**Reliability Design（IPC / 存储面）：**

| # | 面 | 决策 |
|---|---|---|
| WR-1 | `credential.request/create/update` 等写方法 | `idempotencyKey` + `idempotency` 表唯一主键；重放返回存储结果，不重复写 |
| WR-1 | Capability 消费 | 条件 UPDATE + `token_hash` 唯一索引，在同一事务内扣减并执行，杜绝并发双花 |
| WR-1 | 迁移锁 | `vault.db.lock` `O_EXCL`，30 s 超时，进程退出即释放（文件描述符） |
| WR-2 | 条目密文 / payload | 写事务提交后才更新内存缓存；缓存仅存元数据，不缓存明文 |
| WR-3 | 面板轮询 `/requests` | 1 s 间隔 + 指数退避上限 10 s；空结果不放大查询（`LIMIT 50` + `status='pending'` 索引） |
| WR-4 | Broker 出站（Proxy） | `timeoutMs ≤ 10s` 由操作登记声明；`redirect: 'error'`；仅对 GET 允许 1 次重试（幂等），POST 不重试 |
| WR-4 | Broker 调用 | 单请求 30 s 硬超时；连接断开即取消（`AbortController`） |
| WR-5 | 审计写 + 业务写 | 审计独立库、异步有界队列；队列满或写失败 → `audit.write_failed` + 面板降级标记，不阻塞业务 |
| WR-5 | Broker 生命周期 | 宿主退出时 SIGTERM → 等 5 s → SIGKILL；重启后旧 `serverSessionId` 全部失效 |

---

## 现状映射（改动落点）

| 现状文件 | v3 目标 | 处置 |
|---|---|---|
| `lib/crypto.js` | `lib/crypto/x25519.js` `hkdf.js` `aes-gcm.js` `envelope.js` `argon2.js` `memory.js` | 拆分重写；旧文件在 Phase 7 删除 |
| `lib/store.js` | `lib/vault/{repository,manager,schema,migration}.js` | 领域模型保留（`normalizeEntryInput`/`publicEntry`/`LIMITS` 平移） |
| `lib/access.js` | `lib/access/{policy,grant,capability}.js` | 判定从「会话×条目」升级为 Capability |
| `lib/keychain.js` | `lib/platform/keychain.js` | 复用 macOS/Linux/Windows 后端，接口不变 |
| `lib/sysauth.js` | `lib/platform/authentication.js` + `lib/trusted-ui/` | 保留 LAContext，改为 challenge 绑定 |
| `lib/tools.js` `lib/routes.js` `client.js` | `lib/runtime-client/{client,session}.js` + 现有工具/面板改走 IPC | 逐步接线，Phase 7 切换 |
| `index.js` | 新增 `lib/broker/{main,server,session,dispatcher}.js` | 插件 `apply` 负责拉起 Broker |
| `docs/SECURITY.md` | `docs/SECURITY.md`（v3 切换后重写） | 迁移完成、Gate 通过后替换 |

---

# Phase 0：可行性与前置门（必须先跑完）

**目标**：在写任何 v3 代码前，用可复现的命令确认四个前置事实。任何一项不成立，先停下来改方案，
不要继续写几十个文件。

### Task 0.1：运行时能力探针

**Files:** Create `scripts/probe-v3.mjs`

- [ ] **Step 1：写探针脚本**

```javascript
// scripts/probe-v3.mjs
import { argon2Sync, generateKeyPairSync, hkdfSync } from 'node:crypto'

const report = {
  node: process.version,
  electron: process.versions.electron ?? null,
  argon2Sync: typeof argon2Sync,
  hkdfSync: typeof hkdfSync,
}

const keyPair = generateKeyPairSync('x25519')
const jwk = keyPair.publicKey.export({ format: 'jwk' })
report.rawPublicKeyBytes = Buffer.from(jwk.x, 'base64url').length

const started = Date.now()
argon2Sync('argon2id', {
  message: Buffer.from('probe'),
  nonce: Buffer.from('0123456789abcdef'),
  memory: 65536,
  passes: 3,
  parallelism: 4,
  tagLength: 32,
})
report.argon2Ms = Date.now() - started

try {
  const { DatabaseSync } = await import('node:sqlite')
  const database = new DatabaseSync(':memory:')
  database.exec('CREATE TABLE probe (k TEXT PRIMARY KEY)')
  report.sqlite = 'ok'
  database.close()
} catch (error) {
  report.sqlite = `failed: ${error.message}`
}

console.log(JSON.stringify(report, null, 2))
```

- [ ] **Step 2：在宿主运行时里跑**

Run:
```bash
ELECTRON_RUN_AS_NODE=1 "/Applications/DeepSeek Harness.app/Contents/MacOS/DeepSeek Harness" scripts/probe-v3.mjs
```

Expected（2026-12-02 本机实测）：`argon2Sync` 为 `function`、`rawPublicKeyBytes=32`、
`argon2Ms` 约 90、`sqlite` 为 `ok`。

- [ ] **Step 3：把结论写进 `docs/DEVLOG.md`**（不引用未提交的 commit）

### Task 0.2：Broker 子进程探针

**Files:** Create `scripts/probe-broker.mjs`

- [ ] **Step 1：写脚本**——父进程 `spawn(process.execPath, [child])` 时带
`env: { ELECTRON_RUN_AS_NODE: '1' }`，通过 `stdio: ['ignore','pipe','pipe','pipe']` 的第 4 个 fd
送一次性令牌；子进程从 `fs.readFileSync(3)` 读令牌并回写 socket 路径。

- [ ] **Step 2：跑并断言**

Run:
```bash
ELECTRON_RUN_AS_NODE=1 "/Applications/DeepSeek Harness.app/Contents/MacOS/DeepSeek Harness" scripts/probe-broker.mjs
```

Expected：子进程打印 `broker started`，父进程从第 4 个 fd 收到同一令牌；`ps -ef | grep probe-broker`
看不到令牌（证明没有经 argv/env 传递）。

### Task 0.3：UDS 权限实事确认

- [ ] **Step 1：建 socket 并观察权限**

Run:
```bash
node -e "const net=require('node:net');const s=net.createServer();s.listen(process.env.HOME+'/.dsh/probe.sock',()=>{require('node:fs').chmodSync(process.env.HOME+'/.dsh/probe.sock',0o600);const st=require('node:fs').statSync(process.env.HOME+'/.dsh/probe.sock');console.log((st.mode&0o777).toString(8));s.close();require('node:fs').unlinkSync(process.env.HOME+'/.dsh/probe.sock')})"
```

Expected：`600`。

- [ ] **Step 2：确认 Node 没有 peer credential API**

Run: `node -e "const net=require('node:net');console.log(typeof net.Socket.prototype.getPeerCredentials)"`

Expected：`undefined` → 结论写进 `docs/SECURITY_V3.md` §3.1（已写）。**不要**在代码里假装能校验 UID。

### Task 0.4：迁移素材盘点

- [ ] **Step 1：确认本机 v2 vault 形态**

Run:
```bash
python3 -c "import json;d=json.load(open('$HOME/.dsh/dsh-sign/vault.json'));print(d['version'], d['protection'], d['keySource'])"
```

Expected（本机）：`2 keyring macos-keychain`，无 `passphraseWrap`。

- [ ] **Step 2：记录条目数与审计条数（不解密明文）**

在 v2 代码下用只读脚本读 `payload` 并只统计 `entries.length` / `audit.length`，结果写进
`docs/DEVLOG.md`，作为迁移验收的对照基线。

### Phase 0 判定门

- [ ] 四项全绿 → 进入 Phase 1。
- [ ] 若 `argon2Sync` 缺失 → **停止**，回到 SECURITY_V3 §16 D1 重新定档；禁止降级到 scrypt 静默发布。
- [ ] 若 `node:sqlite` 缺失 → 停止，改用文件存储的方案需重新评审。
- [ ] 若 Broker 子进程拉起失败 → 退化为「同进程 Broker」并明确降低宣称（仅静态加密 + 不暴露明文）。

---

# Phase 1：密码学内核（可独立发布，不依赖 Broker）

**目标**：`lib/crypto/*` 只做密码学，不知道 Agent/Policy；与 v2 读兼容。此阶段结束可独立跑测试，
但仍不影响现有发布路径。

### Task 1.1：编码与常量模块

**Files:** Create `lib/crypto/constants.js`, `test/crypto/envelope.test.js`（沿用现有 `test()` 风格）

- [ ] **Step 1：写失败测试**

```javascript
import assert from 'node:assert/strict'
import { PROTOCOL, envelopeContext, payloadContext, entryContext } from '../../lib/crypto/constants.js'

const ctx = envelopeContext({ vaultId: 'vault_01', keyId: 'broker-key-001', keyVersion: 1, recipientPublicKey: 'AAA', ephemeralPublicKey: 'BBB' })
assert.match(ctx, /^dsh-sign\/envelope\/v3\|purpose=dek-wrap\|vaultId=vault_01\|/)
assert.equal(PROTOCOL.envelope, 'dsh-sign/envelope/v3')
assert.equal(entryContext({ vaultId: 'vault_01', entryId: 'sec_1', field: 'secret' }),
  'dsh-sign/entry/v3|vaultId=vault_01|entryId=sec_1|field=secret')
```

- [ ] **Step 2：跑测试确认失败**

Run: `node test/crypto/envelope.test.js`
Expected: FAIL（`Cannot find module .../constants.js`）

- [ ] **Step 3：实现**

```javascript
// lib/crypto/constants.js
export const PROTOCOL = {
  envelope: 'dsh-sign/envelope/v3',
  payload: 'dsh-sign/payload/v3',
  entry: 'dsh-sign/entry/v3',
  factorDevice: 'device',
  factorCombined: 'combined',
}

const field = (name, value) => `|${name}=${value}`

export function envelopeContext({ vaultId, keyId, keyVersion, recipientPublicKey, ephemeralPublicKey }) {
  return PROTOCOL.envelope +
    field('purpose', 'dek-wrap') +
    field('vaultId', vaultId) +
    field('keyId', keyId) +
    field('keyVersion', keyVersion) +
    field('recipientPub', recipientPublicKey) +
    field('ephemeralPub', ephemeralPublicKey)
}

export function payloadContext({ vaultId, schemaVersion, payloadVersion }) {
  return PROTOCOL.payload + field('vaultId', vaultId) + field('schemaVersion', schemaVersion) + field('payloadVersion', payloadVersion)
}

export function entryContext({ vaultId, entryId, field: name }) {
  return PROTOCOL.entry + field('vaultId', vaultId) + field('entryId', entryId) + field('field', name)
}
```

- [ ] **Step 4：跑测试确认通过**

Run: `node test/crypto/envelope.test.js`
Expected: PASS

### Task 1.2：X25519 与原始密钥编码

**Files:** Create `lib/crypto/x25519.js`; Modify `test/crypto/envelope.test.js`

- [ ] **Step 1：写失败测试（RFC 7748 §6.1 向量）**

```javascript
import { generateKeyPairRaw, sharedSecret, exportPublicRaw } from '../../lib/crypto/x25519.js'

const alice = generateKeyPairRaw()
const bob = generateKeyPairRaw()
const sharedA = sharedSecret(alice.privateKey, exportPublicRaw(bob.publicKey))
const sharedB = sharedSecret(bob.privateKey, exportPublicRaw(alice.publicKey))
assert.deepEqual(sharedA, sharedB)
assert.equal(sharedA.length, 32)
// 低阶点（全零公钥）必须拒绝
assert.throws(() => sharedSecret(alice.privateKey, Buffer.alloc(32)), /shared secret/)
```

- [ ] **Step 2：跑测试确认失败**

Run: `node test/crypto/envelope.test.js`
Expected: FAIL（模块不存在）

- [ ] **Step 3：实现**

```javascript
// lib/crypto/x25519.js
import { createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync } from 'node:crypto'

const RAW_LENGTH = 32

export function generateKeyPairRaw() {
  const { publicKey, privateKey } = generateKeyPairSync('x25519')
  return {
    publicKey: createPublicKey(publicKey),
    privateKey: createPrivateKey(privateKey.export({ type: 'pkcs8', format: 'der' })),
  }
}

export function exportPublicRaw(publicKey) {
  return Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url')
}

export function importPublicRaw(raw) {
  if (raw.length !== RAW_LENGTH) throw new Error('x25519: public key must be 32 bytes')
  return createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: Buffer.from(raw).toString('base64url') }, format: 'jwk' })
}

export function sharedSecret(privateKey, peerRaw) {
  const shared = diffieHellman({ privateKey, publicKey: importPublicRaw(peerRaw) })
  if (shared.length !== RAW_LENGTH || shared.every((byte) => byte === 0)) {
    throw new Error('x25519: shared secret rejected (low-order point)')
  }
  return shared
}
```

- [ ] **Step 4：跑测试确认通过**

Run: `node test/crypto/envelope.test.js`
Expected: PASS

### Task 1.3：AES-GCM 与信封

**Files:** Create `lib/crypto/aes-gcm.js`, `lib/crypto/envelope.js`

- [ ] **Step 1：写失败测试**

```javascript
import { createEnvelope, openEnvelope } from '../../lib/crypto/envelope.js'
import { generateKeyPairRaw, exportPublicRaw } from '../../lib/crypto/x25519.js'

const broker = generateKeyPairRaw()
const dataKey = Buffer.alloc(32, 7)
const ctx = { vaultId: 'vault_01', keyId: 'broker-key-001', keyVersion: 1 }
const envelope = await createEnvelope({ publicKey: exportPublicRaw(broker.publicKey), dataKey, context: ctx })
assert.equal(envelope.method, 'x25519-hkdf-sha256-aes256gcm')
assert.deepEqual(await openEnvelope(envelope, { privateKey: broker.privateKey, context: ctx }), dataKey)

const tampered = { ...envelope, nonce: Buffer.from(envelope.nonce).fill(0).toString('base64url') }
await assert.rejects(openEnvelope(tampered, { privateKey: broker.privateKey, context: ctx }))
```

- [ ] **Step 2：跑测试确认失败**

Run: `node test/crypto/envelope.test.js`
Expected: FAIL

- [ ] **Step 3：实现**

```javascript
// lib/crypto/envelope.js
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto'
import { envelopeContext } from './constants.js'
import { exportPublicRaw, generateKeyPairRaw, sharedSecret } from './x25519.js'

const METHOD = 'x25519-hkdf-sha256-aes256gcm'

function toBase64Url(value) { return Buffer.from(value).toString('base64url') }
function fromBase64Url(value) { return Buffer.from(String(value), 'base64url') }

export async function createEnvelope({ publicKey, dataKey, context }) {
  const ephemeral = generateKeyPairRaw()
  const ephemeralPublicKey = exportPublicRaw(ephemeral.publicKey)
  const recipientPublicKey = toBase64Url(publicKey)
  const salt = randomBytes(32)
  const shared = sharedSecret(ephemeral.privateKey, publicKey)
  const info = Buffer.from(envelopeContext({ ...context, recipientPublicKey, ephemeralPublicKey: toBase64Url(ephemeralPublicKey) }), 'utf8')
  const kek = Buffer.from(hkdfSync('sha256', shared, salt, info, 32))
  const nonce = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', kek, nonce)
  cipher.setAAD(info)
  const ciphertext = Buffer.concat([cipher.update(dataKey), cipher.final()])
  return {
    version: 1, method: METHOD, recipientKeyId: context.keyId,
    ephemeralPublicKey: toBase64Url(ephemeralPublicKey), salt: toBase64Url(salt),
    nonce: toBase64Url(nonce), ciphertext: toBase64Url(ciphertext), tag: toBase64Url(cipher.getAuthTag()),
  }
}

export async function openEnvelope(envelope, { privateKey, context }) {
  if (envelope?.method !== METHOD) throw new Error('envelope: unsupported method')
  const recipientPublicKey = toBase64Url(exportPublicRaw(context.recipientPublicKey ?? context.publicKey))
  const info = Buffer.from(envelopeContext({
    ...context,
    recipientPublicKey,
    ephemeralPublicKey: envelope.ephemeralPublicKey,
  }), 'utf8')
  const shared = sharedSecret(privateKey, fromBase64Url(envelope.ephemeralPublicKey))
  const kek = Buffer.from(hkdfSync('sha256', shared, fromBase64Url(envelope.salt), info, 32))
  const decipher = createDecipheriv('aes-256-gcm', kek, fromBase64Url(envelope.nonce))
  decipher.setAAD(info)
  decipher.setAuthTag(fromBase64Url(envelope.tag))
  return Buffer.concat([decipher.update(fromBase64Url(envelope.ciphertext)), decipher.final()])
}
```

- [ ] **Step 4：跑测试**

Run: `node test/crypto/envelope.test.js`
Expected: PASS

### Task 1.4：Argon2id 与组合因子

**Files:** Create `lib/crypto/argon2.js`

- [ ] **Step 1：写失败测试**

```javascript
import { derivePassphraseKey, DEFAULT_ARGON2 } from '../../lib/crypto/argon2.js'
const salt = Buffer.from('0123456789abcdef')
const key = derivePassphraseKey('correct horse battery staple', salt)
assert.equal(key.length, 32)
assert.deepEqual(DEFAULT_ARGON2, { algorithm: 'argon2id', memoryKiB: 65536, passes: 3, parallelism: 4 })
```

- [ ] **Step 2：跑测试确认失败** → `node test/crypto/envelope.test.js` → FAIL

- [ ] **Step 3：实现**

```javascript
// lib/crypto/argon2.js
import { argon2Sync } from 'node:crypto'

export const DEFAULT_ARGON2 = {
  algorithm: 'argon2id',
  memoryKiB: 65536,
  passes: 3,
  parallelism: 4,
}

export function derivePassphraseKey(passphrase, salt, params = DEFAULT_ARGON2) {
  if (typeof passphrase !== 'string' || passphrase.length === 0) throw new Error('passphrase required')
  if (params.algorithm !== 'argon2id') throw new Error('argon2: unsupported algorithm')
  return Buffer.from(argon2Sync('argon2id', {
    message: Buffer.from(passphrase, 'utf8'),
    nonce: Buffer.from(salt),
    memory: params.memoryKiB,
    passes: params.passes,
    parallelism: params.parallelism,
    tagLength: 32,
  }))
}
```

- [ ] **Step 4：跑测试** → PASS

### Task 1.5：密钥清零工具

**Files:** Create `lib/crypto/memory.js`

- [ ] **Step 1：写失败测试**——`wipe(buf)` 后 `buf.every((b) => b === 0)` 为真；对非 Buffer 抛错。

- [ ] **Step 2：实现**

```javascript
export function wipe(buffer) {
  if (!Buffer.isBuffer(buffer)) throw new Error('wipe: buffer required')
  buffer.fill(0)
}
```

- [ ] **Step 3：跑测试** → PASS

### Phase 1 验收

- [ ] `node test/crypto/envelope.test.js` 全绿。
- [ ] 篡改 epk/salt/nonce/ciphertext/tag/AAD 六种情况都有对应用例且拒绝（Gate G1/G2）。
- [ ] `npm test` 仍全绿（此阶段未接入 v3，旧测试不受影响）。

---

# Phase 2：Vault v3 存储

### Task 2.1：schema 与迁移文件一致

**Files:** Create `lib/vault/schema.js`, `migrations/001_initial.sql`, `test/vault/schema.test.js`

- [ ] **Step 1：`migrations/001_initial.sql` 与 SECURITY_V3 §7.1 的 DDL 完全一致**（逐字复制）。
- [ ] **Step 2：`lib/vault/schema.js` 导出 `SCHEMA_VERSION = 3` 与 `readSchema()`（读 sql 文件）。
- [ ] **Step 3：测试**：在内存库执行 DDL，断言表名集合为
`meta/key_wrap/payload/entries/grants/requests/idempotency`，且 `entries` 无 `secret` 明文列。
- [ ] **Step 4：跑** `node test/vault/schema.test.js` → PASS

### Task 2.2：Repository（读写与事务）

**Files:** Create `lib/vault/repository.js`, `test/vault/repository.test.js`

- [ ] **Step 1：失败测试**：打开临时库 → `putMeta`/`getMeta` 往返；`createEntry` 后
`listEntries` 返回元数据且不含明文；重复 `idempotencyKey` 返回同一结果且只写一行。
- [ ] **Step 2：实现**：`openDatabase`（`journal_mode=WAL`、`secure_delete=ON`、`foreign_keys=ON`）、
`transaction(fn)`（`BEGIN IMMEDIATE` / `COMMIT` / 失败 `ROLLBACK`）、条目与 grant 的 CRUD。
- [ ] **Step 3：跑测试** → PASS

### Task 2.3：VaultManager（解锁与条目加解密）

**Files:** Create `lib/vault/manager.js`, `test/vault/manager.test.js`

- [ ] **Step 1：失败测试**：初始化 → 写一个条目 → 关闭重开 → `readSecret` 得到原值；
把条目 A 的 `secret_ciphertext` 复制给条目 B → `readSecret` 抛错（Gate G3）。
- [ ] **Step 2：实现**：`initialize`（生成身份 B、DK、ciphertext）、`unlock`（信封 + 可选口令）、
`lock`、`getEntryMetadata`、`readSecret(entryId)`、`putEntry`、`payloadWrites` 轮换计数。
- [ ] **Step 3：跑测试** → PASS

### Task 2.4：v2 → v3 迁移

**Files:** Create `lib/vault/migration.js`, `test/vault/migration.test.js`（用真实 v1/v2 夹具）

- [ ] **Step 1：造夹具**：用现有 `lib/crypto.js` 生成一个 v2 vault.json + 内存钥匙串私钥（沿用
`test/host.test.js` 的 `createMemoryKeychain`）。
- [ ] **Step 2：失败测试**：`migrateV2ToV3` 后 `vault.db` 可完整解密，条目数一致；`vault.v2.json` 权限 0400；
中途抛错（注入第 9 步失败）→ `vault.db` 不存在、原 vault.json 未动（Gate G11）。
- [ ] **Step 3：实现**：按 SECURITY_V3 §13.2 的 12 步；锁 `O_EXCL`；`fsync` 文件与目录；
失败清理 tmp。
- [ ] **Step 4：跑测试** → PASS

### Phase 2 验收

- [ ] `node test/vault/*.test.js` 全绿；Gate G3/G11 通过。
- [ ] 迁移跑一遍本机真实 vault 副本（先 `cp` 到临时目录，**不要**直接动 `~/.dsh/dsh-sign`）。

---

# Phase 3：Broker 进程与 IPC 客户端

### Task 3.1：Broker 入口与生命周期

**Files:** Create `lib/broker/main.js`, `lib/broker/lifecycle.js`, `lib/runtime-client/broker-process.js`

- [ ] **Step 1：失败测试**：假 spawn → 启动令牌经 fd 3 传递，broker 回写 `ready`；SIGTERM 后 5 s 内退出。
- [ ] **Step 2：实现**：`main` 读 fd 3、校验长度 32、`listen` socket（先 `chmod 0600`）、
把 pid/socket 路径写到 `public/broker-info.json`（0600）。
- [ ] **Step 3：跑测试** → PASS

### Task 3.2：会话与分派

**Files:** Create `lib/broker/server.js`, `lib/broker/session.js`, `lib/broker/dispatcher.js`,
`test/broker/ipc.test.js`

- [ ] **Step 1：失败测试**：
  - 未 `hello` 直接调 `entry.list` → `-32001`；
  - 错误令牌 → 断开；
  - 单条消息 > 64 KiB → 断开；
  - broker 重启后旧 `sessionId` → `-32001`。
- [ ] **Step 2：实现**：JSON-RPC 解析、方法表、每连接串行队列、`serverSessionId` 随机 32B、
重启即失效（不持久化）。
- [ ] **Step 3：跑测试** → PASS

### Task 3.3：Runtime client

**Files:** Create `lib/runtime-client/client.js`, `test/broker/client.test.js`

- [ ] **Step 1：失败测试**：client 自动重连一次（broker 重启），超时 30 s 抛错，不无限重试。
- [ ] **Step 2：实现**：连接池（单连接）、`call(method, params)`、超时、错误码映射。
- [ ] **Step 3：跑测试** → PASS

### Phase 3 验收

- [ ] 手工演练：`node lib/broker/main.js`（无令牌）必须拒绝启动。
- [ ] `lsof -U | grep broker.sock` 只看到宿主与 broker 两个进程。
- [ ] Gate G13 用 `curl` 无 cookie 打面板接口 → 401/403。

---

# Phase 4：Capability / Policy

### Task 4.1：Capability token 与原子消费

**Files:** Create `lib/access/capability.js`, `test/access/capability.test.js`

- [ ] **Step 1：失败测试（Gate G5/G6）**：
```javascript
// 并发消费同一个 maxUses=1 的 token：只允许一次成功
const results = await Promise.all([consume(token), consume(token)])
assert.equal(results.filter((r) => r.ok === true).length, 1)
```
另测：过期、跨 session、跨 entry、operation 不符 → 全部拒绝。
- [ ] **Step 2：实现**：`issueGrant`（生成 token、存 hash）、`consumeGrant`（SECURITY_V3 §9.3 的条件 UPDATE
`RETURNING`）、`revokeGrant`。
- [ ] **Step 3：跑测试** → PASS

### Task 4.2：Policy Engine

**Files:** Create `lib/access/policy.js`

- [ ] **Step 1：失败测试**：`deny` 恒拒；`auto` 只对配置 scope 放行；`ask` 返回 `require_approval`；
未知策略 → `deny`。
- [ ] **Step 2：实现**：`decide({ entry, operation, scope, session })`，优先级严格按 §9.1。
- [ ] **Step 3：跑测试** → PASS

### Task 4.3：Pending Request 与审批

**Files:** Create `lib/access/requests.js`, `test/access/requests.test.js`

- [ ] **Step 1：失败测试**：请求去重（同 entry+session 已有 pending → 返回原 id）；TTL 超时自动
`expired`；批准生成 Capability 且原请求置 `approved`。
- [ ] **Step 2：实现**：`createRequest` / `listPending` / `decideRequest(requestId, 'approve'|'deny', approvalId)`。
- [ ] **Step 3：跑测试** → PASS

### Phase 4 验收

- [ ] Gate G5/G6/G7 全过；审计里出现 `access.request` / `access.approve` / `access.deny` / `grant.issue` /
`grant.exhausted`（与 v2 动作名兼容，`docs.test.js` 仍可核）。

---

# Phase 5：Credential Proxy

### Task 5.1：操作登记与参数校验

**Files:** Create `lib/proxy/registry.js`, `lib/proxy/validators.js`, `test/proxy/registry.test.js`

- [ ] **Step 1：失败测试**：未登记 operation → 拒绝；host 不在白名单 → 拒绝；
路径参数含 `/` 或 `..` → 拒绝；`allowedScopes` 不含所需 scope → 拒绝。
- [ ] **Step 2：实现**：GitHub 三操作（`github.repo.get` / `github.issue.get` / `github.user.get`），
`pathTemplate` 填充 + 字符白名单。
- [ ] **Step 3：跑测试** → PASS

### Task 5.2：出站引擎（SSRF / 重定向 / 体积 / 超时）

**Files:** Create `lib/proxy/engine.js`, `test/proxy/engine.test.js`

- [ ] **Step 1：失败测试**：`http://127.0.0.1`、`http://10.0.0.1`、`169.254.169.254` 全部拒绝；
302 响应 → 拒绝（不跟随）；响应 2 MiB → 截断并报错；超时 → 中止（Gate G8/G9）。
- [ ] **Step 2：实现**：`node:https` 请求 + 自定义 `lookup`（先解析再拒绝私网）；`servername`、
`rejectUnauthorized: true`；不读代理环境变量；`maxResponseBytes`；`AbortSignal.timeout`。
- [ ] **Step 3：跑测试** → PASS

### Phase 5 验收

- [ ] 用真实 GitHub token 跑一次 `github.repo.get`（**只在测试环境**），确认响应里不回显 token。
- [ ] Gate G8/G9 通过。

---

# Phase 6：审计独立库与 Hash Chain

### Task 6.1：append-only 审计与链

**Files:** Create `lib/audit/repository.js`, `lib/audit/chain.js`, `test/audit/chain.test.js`

- [ ] **Step 1：失败测试**：追加 3 条事件 → `verifyChain` 通过；改第 2 条 `detail` → 返回断裂 seq（Gate G10）；
`prevHash` 初始为 32 字节零。
- [ ] **Step 2：实现**：canonical 编码（`\u001f` 分隔 + 固定字段序）、SHA-256 链、单事务追加。
- [ ] **Step 3：跑测试** → PASS

### Task 6.2：有界异步队列

- [ ] **Step 1：失败测试**：队列满（默认 500）→ 丢弃最旧并记 `audit.write_failed`；业务写入不回滚。
- [ ] **Step 2：实现**：`enqueue(event)` + `drain()`；进程退出前 flush（`process.on('beforeExit')`）。
- [ ] **Step 3：跑测试** → PASS

### Phase 6 验收

- [ ] `node scripts/audit-verify.mjs <db>` 对正常库输出 `ok`；对篡改库输出断裂 seq。

---

# Phase 7：接线与切换（工具 / 面板 / 迁移 / 文档）

### Task 7.1：工具改走 Broker

**Files:** Modify `lib/tools.js`（`lib/runtime-client/client.js` 注入）

- [ ] **Step 1：失败测试**：`secret_get` 在 `deny` 下返回 `denied`；`ask` 下返回 `pending` 并带 `requestId`；
`allow` 时返回 `via: capability`。
- [ ] **Step 2：实现**：五个工具保留名字（兼容提示词），内部改调 IPC；新增 `secret_use`
（`execute`）与 operation 参数。
- [ ] **Step 3：跑测试** → PASS

### Task 7.2：面板改走 Broker

**Files:** Modify `lib/routes.js`, `client.js`

- [ ] **Step 1：失败测试（浏览器桩）**：待授权列表显示 Broker 保存的文案；批准按钮发
`request.decide` 且带 `approvalId`。
- [ ] **Step 2：实现**：路由转发 IPC；保留 `requestRejection` 委托与 64 KiB 上限；新增「代理操作」标签页。
- [ ] **Step 3：跑测试** → PASS

### Task 7.3：系统认证绑定 challenge

**Files:** Modify `lib/sysauth.js`（改名 `lib/platform/authentication.js` 并保留导出别名）

- [ ] **Step 1：失败测试**：认证结果只能用于发起它的 `challengeId`；重放第二次 → 拒绝；超时 120 s → 拒绝。
- [ ] **Step 2：实现**：`createChallenge(requestId)` / `verifyChallenge(challengeId, result)`。
- [ ] **Step 3：跑测试** → PASS

### Task 7.4：真实迁移与开关

**Files:** Modify `index.js`, `cordis.patch.yml`（新增 `vaultFormat: 'v2'|'v3'` 配置）

- [ ] **Step 1：失败测试**：`vaultFormat: 'v3'` 且 v2 文件存在 → 自动迁移；迁移失败 → 插件仍以 v2 可用并
面板提示（不得让整个 profile 起不来）。
- [ ] **Step 2：实现**：`apply` 内按 `vaultFormat` 分支；v3 分支拉起 Broker、客户端接入；卸载 `ctx.effect` 时
SIGTERM。
- [ ] **Step 3：跑测试** → PASS

### Task 7.5：文档切换

- [ ] **Step 1：把 `docs/SECURITY.md` 的正文替换为 v3 定稿内容**，并在文首保留「v2 已归档」链接到
`docs/SECURITY_V2_ARCHIVE.md`（从 git 历史取 v2 正文，勿丢审计动作名块，`docs.test.js` 依赖它）。
- [ ] **Step 2：`docs/DEVLOG.md` 追加一节**，说明为什么 v3 只在 Gate 通过后切换、以及 A3/A4 仍不设防。
- [ ] **Step 3：README 的三条权限表与「加密方案」章节按 v3 重写**，明确 A 档边界。
- [ ] **Step 4：跑** `node test/docs.test.js` → PASS。

### Phase 7 验收

- [ ] `npm test` 全绿。
- [ ] 用**真实 vault 副本**完整走一遍：v2 → v3 → 读一条 → 写一条 → 锁 → 解锁 → 审计校验。
- [ ] Gate G1–G14 逐条勾选，结果贴进 `docs/DEVLOG.md`。

---

# Phase 8（可选）：真隔离加固包（v3.2）

**目标**：把 `SECURITY_V3.md` §3.3 C 档做成一次性部署包。**不做完这一阶段，不得在文案里宣称隔离**。

### Task 8.1：部署脚本与系统服务

**Files:** Create `packaging/macos/install-broker.sh`, `packaging/macos/com.dsh-sign.broker.plist`

- [ ] **Step 1：脚本生成独立用户 `_dsh_broker`（`sysadminctl` / `dscl`），安装 LaunchDaemon，
把 vault.db / broker 私钥的属主改成该用户。脚本必须由用户手动在终端执行（插件不自提权）。
- [ ] **Step 2：Broker 以 `_dsh_broker` 身份 listen socket，socket `0660` 属组 `_dsh_broker`，
客户端组可写；用 `SO_PEERCRED`（Linux）/ `LOCAL_PEERCRED`（macOS，需原生模块或辅助进程）校验 UID。
- [ ] **Step 3：验收**：以 `admin` 身份 `cat vault.db` → Permission denied；伪造 `actor=user` 请求 → 拒绝。

> 注意：DSH 目前不支持以独立身份启动 Agent（ADR-005 的上游依赖）。这一阶段只能先隔离 Broker，
> Agent 仍是交互用户，因此 A3 仍不完全设防——必须在文档里写明。

---

## 风险与回滚

| 风险 | 触发 | 处置 |
|---|---|---|
| Argon2 缺失 | 运行时 Node < 24 | Phase 0 停止；禁止静默降级 |
| SQLite 实验性 API 变化 | Electron 升级 | 固定 `node:sqlite` 用法，测试覆盖；升级前跑 Phase 2 测试 |
| Broker 子进程起不来 | 沙箱 / 打包差异 | 退化为同进程 Broker，并降级文案；记录原因 |
| 迁移损坏 | 迁移中断 | tmp 文件 + 原 v2 未动；锁文件残留由 `O_EXCL` + pid 检查处理 |
| 面板 404 复发 | webServer 组合顺序 | 沿用 `ctx.inject(['webServer'])`（v2 已踩过） |
| 审计写失败 | 磁盘满 | 有界队列 + `audit.write_failed` + 面板降级标记 |

**禁止**：任何步骤里自动把 v3 降级回 v2；任何模型可触发的路径直接解密 vault。

---

## 验收清单（Release Gate，对应 SECURITY_V3 §15）

- [ ] G1 信封篡改 6 种全部拒绝
- [ ] G2 低阶点/全零共享秘密中止
- [ ] G3 条目密文跨 entryId 挪动认证失败
- [ ] G4 缺设备因子 / 缺口令均解不开
- [ ] G5 并发消费一次性 Capability 只成功一次
- [ ] G6 过期 / 跨 Session / 跨条目拒绝
- [ ] G7 deny 条目经 read/execute 拒绝
- [ ] G8 非白名单 host / 私网 IP / 重定向拒绝
- [ ] G9 超大响应截断、超时中止
- [ ] G10 审计链篡改检测
- [ ] G11 迁移中断可回滚
- [ ] G12 日志 / 错误 / 审计不含明文或密钥
- [ ] G13 面板围栏（无同源 cookie 拒绝）
- [ ] G14 同 DK 下 nonce 不复用

---

## 若将来启动（启动条件见 VISION.md §5）

- [ ] **先跑 Phase 0**，把四项探针结果贴回本文件；任何一项红，先改方案再写码。
- [ ] 由用户确认 SECURITY_V3 §16 的 D1（接受 A 档并如实标注，还是必须先做 C 档）与 D2（是否保留
  `secret_get` 兼容入口）。
- [ ] 确认后按 Phase 1 → 2 → 3 顺序实施；每阶段结束跑 `npm test` 并回填本文件的验收项。
- [ ] 全部 Gate 通过后，再单独决定是否发布（`npm run market` 重生成 `index.json`）。

**在那之前**：本文件与 SECURITY_V3 只作为评审标尺使用（对照安全边界是否被无意改弱），不产生任何任务。
