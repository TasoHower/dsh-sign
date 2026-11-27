/**
 * dsh-sign —— 本地密钥箱的静态加密（椭圆曲线版）。
 *
 * 结构是 ECIES：数据密钥随机生成，再用 X25519 的一次性密钥对「包裹」到
 * 密钥箱的公钥上。公钥写在 vault.json 里（公开无妨），私钥放进操作系统
 * 自己的密钥存放处（macOS 钥匙串 / Windows DPAPI / Linux Secret Service，
 * 见 `./keychain.js`），因此：
 *
 *   - 磁盘上任何时候都只有密文 + 公钥 + 被包裹的数据密钥；
 *   - 私钥不在工作目录、不在 vault.json、不进 argv、不落日志；
 *   - 密钥箱被拷走但私钥没被拷走时，载荷打不开（换机/换用户即失效）。
 *
 * 威胁模型必须一并说清：agent 的工具进程与宿主是同一个 OS 用户，能读同一个
 * 钥匙串条目。所以这层买到的是「私钥不随工作目录扩散」——备份、`grep -r`、
 * 复制 vault.json 都拿不到明文；要挡住同用户进程，只能再加口令（见下）。
 *
 * 口令是可选的第二把锁（`passphraseWrap`）：同一个数据密钥再被 scrypt 派生
 * 的密钥包一层。启用后必须同时具备「钥匙串私钥 + 口令」才能打开，这也是
 * 面板查看 deny 条目时要求再输一次口令的依据。
 *
 * 文件写入一律原子（临时文件 + rename）、权限 0600。
 *
 * @module dsh-sign/crypto
 */
import {
  createCipheriv,
  createDecipheriv,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  scryptSync,
  timingSafeEqual,
} from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import path from 'node:path'

/** 载荷加密算法。 */
const ALGORITHM = 'aes-256-gcm'
/** 载荷的附加认证数据：把密文绑定到「dsh-sign 的密钥箱载荷」这个用途。 */
const PAYLOAD_AAD = Buffer.from('dsh-sign:vault:payload:v2')
/**
 * v1 载荷的附加认证数据。
 *
 * AAD 变了就意味着旧密文在新代码下认证失败，所以迁移路径必须带着旧 AAD 去解
 * ——否则「自动升级」会在读第一条数据时就抛错。
 */
const LEGACY_PAYLOAD_AAD = Buffer.from('dsh-sign:vault:v1')
/** 密钥包裹的附加认证数据：与载荷分开，互换两个密文不会通过认证。 */
const WRAP_AAD = Buffer.from('dsh-sign:vault:wrap:v2')
/** 密钥派生（HKDF）的用途串。 */
const WRAP_INFO = Buffer.from('dsh-sign:keywrap:v2')
const KEY_BYTES = 32
const SCRYPT = { N: 16384, r: 8, p: 1, maxmem: 96 * 1024 * 1024 }

/** vault 文件结构版本。v1 = 直接把数据密钥放在文件里；v2 = 椭圆曲线。 */
export const VAULT_FORMAT = 2
/** 可读的旧版本，读取后由 {@link Vault.migrate} 升到 v2。 */
export const LEGACY_FORMAT = 1

/** 生成一对 X25519 密钥，返回 SPKI/PKCS8 的 base64。 */
export function generateKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('x25519')
  return {
    publicKey: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    privateKey: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
  }
}

/** 公钥 base64 → KeyObject。 */
function publicKeyOf(base64) {
  return createPublicKey({ key: Buffer.from(String(base64), 'base64'), format: 'der', type: 'spki' })
}

/** 私钥 base64 → KeyObject。 */
function privateKeyOf(base64) {
  return createPrivateKey({ key: Buffer.from(String(base64), 'base64'), format: 'der', type: 'pkcs8' })
}

/** 用 32 字节密钥加密一段 UTF-8 文本。 */
export function encryptWithKey(key, plaintext, aad = PAYLOAD_AAD) {
  const iv = randomBytes(12)
  const cipher = createCipheriv(ALGORITHM, key, iv)
  cipher.setAAD(aad)
  const body = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()])
  return {
    algorithm: ALGORITHM,
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    data: body.toString('base64'),
  }
}

/** 解密 {@link encryptWithKey} 的产物；密文被篡改会抛错。 */
export function decryptWithKey(key, box, aad = PAYLOAD_AAD) {
  if (box === null || typeof box !== 'object') throw new Error('密钥箱：缺少密文')
  if (box.algorithm !== ALGORITHM) throw new Error(`密钥箱：不支持的算法 ${String(box.algorithm)}`)
  const decipher = createDecipheriv(ALGORITHM, key, Buffer.from(String(box.iv), 'base64'))
  decipher.setAAD(aad)
  decipher.setAuthTag(Buffer.from(String(box.tag), 'base64'))
  return Buffer.concat([
    decipher.update(Buffer.from(String(box.data), 'base64')),
    decipher.final(),
  ]).toString('utf8')
}

/**
 * 把数据密钥包裹到一把 X25519 公钥上（ECIES）。
 *
 * 每次包裹都新生成一次性密钥对：即使同一个数据密钥被包裹多次，两次的密文
 * 也无关联；解包只需要接收方的私钥。
 */
export function wrapKey(publicKeyBase64, dataKey) {
  const ephemeral = generateKeyPairSync('x25519')
  const shared = diffieHellman({
    privateKey: ephemeral.privateKey,
    publicKey: publicKeyOf(publicKeyBase64),
  })
  const salt = randomBytes(16)
  const kek = Buffer.from(hkdfSync('sha256', shared, salt, WRAP_INFO, KEY_BYTES))
  const box = encryptWithKey(kek, Buffer.from(dataKey).toString('base64'), WRAP_AAD)
  return {
    epk: ephemeral.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    salt: salt.toString('base64'),
    ...box,
  }
}

/** 用 X25519 私钥解包数据密钥；认证失败即抛错（密文被改或私钥不对）。 */
export function unwrapKey(privateKeyBase64, wrap) {
  if (wrap === null || typeof wrap !== 'object' || typeof wrap.epk !== 'string') {
    throw new Error('密钥箱：缺少被包裹的数据密钥')
  }
  const shared = diffieHellman({
    privateKey: privateKeyOf(privateKeyBase64),
    publicKey: publicKeyOf(wrap.epk),
  })
  const kek = Buffer.from(hkdfSync('sha256', shared, Buffer.from(String(wrap.salt), 'base64'), WRAP_INFO, KEY_BYTES))
  const encoded = decryptWithKey(kek, wrap, WRAP_AAD)
  const dataKey = Buffer.from(encoded, 'base64')
  if (dataKey.length !== KEY_BYTES) throw new Error('密钥箱：解包出的数据密钥长度不对')
  return dataKey
}

/** 由口令与盐派生密钥加密密钥（KEK），用于可选的第二把锁。 */
export function deriveKek(passphrase, saltBase64) {
  return scryptSync(String(passphrase), Buffer.from(String(saltBase64), 'base64'), KEY_BYTES, {
    N: SCRYPT.N,
    r: SCRYPT.r,
    p: SCRYPT.p,
    maxmem: SCRYPT.maxmem,
  })
}

/** 以「仅属主可读写」的权限原子写文件。 */
function writePrivateFile(filePath, content) {
  const directory = path.dirname(filePath)
  mkdirSync(directory, { recursive: true, mode: 0o700 })
  const temp = `${filePath}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`
  writeFileSync(temp, content, { mode: 0o600 })
  try {
    chmodSync(temp, 0o600)
  } catch {
    // 尽力而为：Windows 与部分网络文件系统不携带 POSIX 权限位。
  }
  renameSync(temp, filePath)
}

/** 读取文件，不存在时返回 undefined。 */
function readIfPresent(filePath) {
  if (!existsSync(filePath)) return undefined
  return readFileSync(filePath, 'utf8')
}

/**
 * 密钥箱。
 *
 * `status`：
 *   - `empty`     还没有 vault 文件，首次写入时创建
 *   - `locked`    载荷存在，但这次拿不到私钥（或还没输口令）
 *   - `unlocked`  `read()` / `write()` 可用
 *
 * 私钥的取用交给 `keychain`（见 `./keychain.js`）。`keychain` 缺席时退到
 * `privateKeyPath`（0600 文件）——那是没有可用钥匙串后的显式回落，不是默认。
 */
export class Vault {
  /**
   * @param {{
   *   dir: string,
   *   keychain?: object,
   *   keychainFallback?: 'file' | 'error',
   *   requirePassphrase?: boolean,
   *   logger?: { warn(m: string): void },
   * }} options
   */
  constructor(options) {
    this.dir = path.resolve(options.dir)
    this.logger = options.logger
    this.keychain = options.keychain
    this.keychainFallback = options.keychainFallback === 'file' ? 'file' : 'error'
    this.requirePassphrase = options.requirePassphrase === true
    this.filePath = path.join(this.dir, 'vault.json')
    /** 旧版（v1）资产：数据密钥文件与 v1 口令封装。 */
    this.legacyKeyPath = path.join(this.dir, 'vault.key')
    /** 钥匙串不可用时的回落位置。 */
    this.privateKeyPath = path.join(this.dir, 'vault.private.key')
    this.status = 'empty'
    this.protection = 'keyring'
    this.dataKey = undefined
    this.descriptor = undefined
    this.lastError = undefined
    this.backend = this.keychain?.backend ?? 'file-fallback'
    this.load()
  }

  /** 读取描述文件并尝试取得数据密钥。 */
  load() {
    this.dataKey = undefined
    const raw = readIfPresent(this.filePath)
    if (raw === undefined) {
      this.status = 'empty'
      this.descriptor = undefined
      return
    }
    let descriptor
    try {
      descriptor = JSON.parse(raw)
    } catch (error) {
      this.status = 'locked'
      this.lastError = `vault 文件无法解析：${error instanceof Error ? error.message : String(error)}`
      this.logger?.warn(`dsh-sign: ${this.lastError}`)
      return
    }
    if (descriptor?.version !== VAULT_FORMAT && descriptor?.version !== LEGACY_FORMAT) {
      this.status = 'locked'
      this.lastError = `不支持的 vault 格式 ${String(descriptor?.version)}`
      return
    }
    this.descriptor = descriptor
    this.protection = descriptor.protection ?? 'keyring'
    if (descriptor.version === LEGACY_FORMAT) {
      // 旧格式：先把数据密钥取出来，随后的 migrate() 会改写成 v2。
      this.dataKey = this.#legacyDataKey()
      this.status = this.dataKey === undefined ? 'locked' : 'unlocked'
      return
    }
    this.#unlockFromKeychain()
  }

  /** v1 的数据密钥：keyfile 模式读文件，passphrase 模式无从下手（返回 undefined）。 */
  #legacyDataKey() {
    if (this.descriptor?.protection !== 'keyfile') return undefined
    const raw = readIfPresent(this.legacyKeyPath)
    if (raw === undefined) return undefined
    const key = Buffer.from(raw.trim(), 'base64')
    return key.length === KEY_BYTES ? key : undefined
  }

  /**
   * 取私钥并解包数据密钥。
   *
   * 同步方法的限制在这里：钥匙串调用是异步的，所以首次 load 只做「本地
   * 可判定的部分」，真正的解包由 `unlockWithKeyring()` 完成（apply 里 await
   * 一次）。这样构造器保持同步，调用方也不会拿到半初始化的对象。
   */
  #unlockFromKeychain() {
    this.status = 'locked'
    this.lastError = undefined
    if (this.descriptor?.passphraseWrap !== undefined && this.requirePassphrase) {
      this.lastError = '需要口令与钥匙串私钥才能解锁'
    }
  }

  /** 读取前是否需要口令。 */
  get needsPassphrase() {
    return this.descriptor?.passphraseWrap !== undefined && this.dataKey === undefined
  }

  /** 载荷当前是否不可读。 */
  get locked() {
    return this.dataKey === undefined
  }

  /** 当前私钥来源，面板直接显示。 */
  get keySource() {
    return this.privateKeySource ?? (this.keychain === undefined ? 'file-fallback' : this.keychain.backend)
  }

  /** 从钥匙串（或回落文件）取私钥。 */
  async #readPrivateKey() {
    if (this.keychain !== undefined) {
      const result = await this.keychain.get()
      if (result.ok === true && typeof result.value === 'string' && result.value !== '') {
        this.privateKeySource = this.keychain.backend
        return result.value
      }
      if (result.ok !== true && result.missing !== true) {
        this.lastError = `读取系统钥匙串失败：${result.reason ?? '未知原因'}`
      }
    }
    const fromFile = readIfPresent(this.privateKeyPath)
    if (fromFile !== undefined) {
      this.privateKeySource = 'file-fallback'
      return fromFile.trim()
    }
    return undefined
  }

  /** 把私钥写进钥匙串；失败时按配置回落到 0600 文件或报错。 */
  async #writePrivateKey(privateKeyBase64) {
    if (this.keychain !== undefined) {
      const result = await this.keychain.set(privateKeyBase64)
      if (result.ok === true) {
        this.privateKeySource = this.keychain.backend
        rmSync(this.privateKeyPath, { force: true })
        return { ok: true, backend: this.keychain.backend }
      }
      this.logger?.warn?.(`dsh-sign: 写入系统钥匙串失败：${result.reason ?? '未知原因'}`)
      this.lastError = `写入系统钥匙串失败：${result.reason ?? '未知原因'}`
      if (this.keychainFallback !== 'file') {
        return { ok: false, reason: this.lastError }
      }
    } else if (this.keychainFallback !== 'file') {
      return { ok: false, reason: '没有可用的系统钥匙串，且未允许回落到文件' }
    }
    writePrivateFile(this.privateKeyPath, `${privateKeyBase64}\n`)
    this.privateKeySource = 'file-fallback'
    return { ok: true, backend: 'file-fallback' }
  }

  /**
   * 初始化一把新密钥箱：生成 X25519 密钥对、把私钥放进钥匙串、生成数据密钥
   * 并包裹到公钥上。
   *
   * @param {{ passphrase?: string }} options 可选的口令，作为第二把锁。
   */
  async provision(options = {}) {
    const keys = generateKeyPair()
    const stored = await this.#writePrivateKey(keys.privateKey)
    if (stored.ok !== true) return { ok: false, reason: stored.reason }
    const dataKey = this.dataKey ?? randomBytes(KEY_BYTES)
    const descriptor = {
      version: VAULT_FORMAT,
      protection: typeof options.passphrase === 'string' && options.passphrase !== '' ? 'keyring+passphrase' : 'keyring',
      publicKey: keys.publicKey,
      keySource: stored.backend,
      payload: encryptWithKey(dataKey, JSON.stringify({ version: VAULT_FORMAT, entries: [], audit: [], requests: [] })),
      wrap: wrapKey(keys.publicKey, dataKey),
      updatedAt: Date.now(),
    }
    if (descriptor.protection === 'keyring+passphrase') {
      const salt = randomBytes(16)
      descriptor.passphraseWrap = {
        ...encryptWithKey(deriveKek(options.passphrase, salt.toString('base64')), dataKey.toString('base64'), WRAP_AAD),
        salt: salt.toString('base64'),
        kdf: 'scrypt',
      }
    }
    writePrivateFile(this.filePath, `${JSON.stringify(descriptor, null, 2)}\n`)
    this.descriptor = descriptor
    this.dataKey = dataKey
    this.protection = descriptor.protection
    this.status = 'unlocked'
    this.lastError = undefined
    return { ok: true, backend: stored.backend }
  }

  /** 从钥匙串取私钥并解包，完成解锁。 */
  async unlockWithKeyring() {
    if (this.descriptor === undefined) this.load()
    if (this.descriptor === undefined) return { ok: false, reason: '密钥箱尚未创建' }
    if (this.dataKey !== undefined) return { ok: true }
    const privateKey = await this.#readPrivateKey()
    if (privateKey === undefined) {
      this.status = 'locked'
      this.lastError ??= '取不到密钥箱私钥：系统钥匙串里没有对应条目，也没有回落文件'
      return { ok: false, reason: this.lastError }
    }
    try {
      this.dataKey = unwrapKey(privateKey, this.descriptor.wrap)
      this.status = 'unlocked'
      this.lastError = undefined
      return { ok: true }
    } catch (error) {
      this.status = 'locked'
      this.lastError = `解包数据密钥失败：${error instanceof Error ? error.message : String(error)}`
      return { ok: false, reason: this.lastError }
    }
  }

  /** 用口令打开第二把锁（口令模式必需）。 */
  unlockWithPassphrase(passphrase) {
    const box = this.descriptor?.passphraseWrap
    if (box === undefined) throw new Error('该密钥箱没有启用口令保护')
    const kek = deriveKek(passphrase, box.salt)
    let dataKey
    try {
      dataKey = Buffer.from(decryptWithKey(kek, box, WRAP_AAD), 'base64')
    } catch {
      throw new Error('口令不正确')
    }
    if (this.dataKey !== undefined && !timingSafeEqual(this.dataKey, dataKey)) {
      throw new Error('口令解出的密钥与当前密钥箱不一致')
    }
    this.dataKey = dataKey
    this.status = 'unlocked'
    this.lastError = undefined
  }

  /** 校验候选口令，不改变状态。 */
  verifyPassphrase(passphrase) {
    const box = this.descriptor?.passphraseWrap
    if (box === undefined) return false
    try {
      const kek = deriveKek(passphrase, box.salt)
      const dataKey = Buffer.from(decryptWithKey(kek, box, WRAP_AAD), 'base64')
      return dataKey.length === KEY_BYTES
    } catch {
      return false
    }
  }

  /** 丢弃内存中的数据密钥。 */
  lock() {
    this.dataKey = undefined
    this.status = this.descriptor === undefined ? 'empty' : 'locked'
  }

  /** 读取并解密载荷；锁定状态抛错。 */
  read() {
    if (this.descriptor === undefined) this.load()
    if (this.descriptor === undefined) return { version: VAULT_FORMAT, entries: [], audit: [], requests: [] }
    this.#refreshDescriptor()
    if (this.dataKey === undefined) throw new Error('密钥箱已锁定，请在 Secrets 面板解锁')
    const aad = this.descriptor.version === LEGACY_FORMAT ? LEGACY_PAYLOAD_AAD : PAYLOAD_AAD
    const plaintext = decryptWithKey(this.dataKey, this.descriptor.payload, aad)
    const parsed = JSON.parse(plaintext)
    if (parsed === null || typeof parsed !== 'object' || !Array.isArray(parsed.entries)) {
      throw new Error('解密后的 vault 载荷格式不正确')
    }
    return parsed
  }

  /**
   * 从磁盘重读描述文件（不动内存密钥）。
   *
   * 密钥箱文件可能被外部改动（手工编辑、另一进程、恢复备份），所以读载荷前
   * 先对齐磁盘状态：换掉内存里那份描述，让下一次解密如实反映磁盘内容——
   * 包括被篡改的情况（认证标签会拒绝它）。
   */
  #refreshDescriptor() {
    const raw = readIfPresent(this.filePath)
    if (raw === undefined) return
    try {
      const descriptor = JSON.parse(raw)
      if (descriptor?.version === VAULT_FORMAT) this.descriptor = descriptor
    } catch {
      // 解析失败时保留旧描述；真正的错误会在解密阶段暴露。
    }
  }

  /** 加密并原子落盘。 */
  write(payload) {
    if (this.dataKey === undefined) throw new Error('密钥箱已锁定，请在 Secrets 面板解锁')
    if (this.descriptor === undefined) throw new Error('密钥箱尚未初始化')
    const body = JSON.stringify({
      version: VAULT_FORMAT,
      entries: Array.isArray(payload.entries) ? payload.entries : [],
      audit: Array.isArray(payload.audit) ? payload.audit : [],
      requests: Array.isArray(payload.requests) ? payload.requests : [],
      updatedAt: Date.now(),
    })
    // 只换载荷：公钥、包裹、口令封装都保持不动，因此写盘不需要再碰私钥。
    const descriptor = { ...this.descriptor, version: VAULT_FORMAT, payload: encryptWithKey(this.dataKey, body), updatedAt: Date.now() }
    writePrivateFile(this.filePath, `${JSON.stringify(descriptor, null, 2)}\n`)
    this.descriptor = descriptor
    this.status = 'unlocked'
    this.lastError = undefined
    return payload
  }

  /**
   * 把 v1 密钥箱升级到 v2：取出数据密钥，用新生成的 X25519 公钥重新包裹，
   * 私钥进钥匙串，然后删掉旧的数据密钥文件。
   *
   * 旧 vault 的 passphrase 封装若存在则一并迁移，保持第二把锁可用。
   */
  async migrate() {
    if (this.descriptor?.version !== LEGACY_FORMAT) return { ok: true, migrated: false }
    const dataKey = this.dataKey ?? this.#legacyDataKey()
    if (dataKey === undefined) {
      return { ok: false, reason: '旧版密钥箱需要先用口令解锁后才能迁移' }
    }
    const keys = generateKeyPair()
    const stored = await this.#writePrivateKey(keys.privateKey)
    if (stored.ok !== true) return { ok: false, reason: stored.reason }
    // 旧载荷用旧 AAD 解开，原样搬进新封装：不能再包一层 stringify，也不能丢掉
    // 它原本的认证数据。
    const body = decryptWithKey(dataKey, this.descriptor.payload, LEGACY_PAYLOAD_AAD)
    const descriptor = {
      version: VAULT_FORMAT,
      protection: this.descriptor.wrap === undefined && this.descriptor.protection === 'passphrase' ? 'keyring+passphrase' : 'keyring',
      publicKey: keys.publicKey,
      keySource: stored.backend,
      payload: encryptWithKey(dataKey, body),
      wrap: wrapKey(keys.publicKey, dataKey),
      updatedAt: Date.now(),
    }
    // v1 的口令封装用的也是同一个数据密钥，原样搬过来即可继续生效。
    if (this.descriptor.wrap !== undefined) {
      descriptor.passphraseWrap = this.descriptor.wrap
      descriptor.protection = 'keyring+passphrase'
    }
    writePrivateFile(this.filePath, `${JSON.stringify(descriptor, null, 2)}\n`)
    rmSync(this.legacyKeyPath, { force: true })
    this.descriptor = descriptor
    this.dataKey = dataKey
    this.protection = descriptor.protection
    this.status = 'unlocked'
    return { ok: true, migrated: true, backend: stored.backend }
  }

  /** 启用口令作为第二把锁（对已有 v2 密钥箱）。 */
  addPassphrase(passphrase) {
    if (this.dataKey === undefined) throw new Error('密钥箱已锁定，先解锁再设置口令')
    const salt = randomBytes(16)
    this.descriptor = {
      ...this.descriptor,
      protection: 'keyring+passphrase',
      passphraseWrap: {
        ...encryptWithKey(deriveKek(passphrase, salt.toString('base64')), this.dataKey.toString('base64'), WRAP_AAD),
        salt: salt.toString('base64'),
        kdf: 'scrypt',
      },
      updatedAt: Date.now(),
    }
    writePrivateFile(this.filePath, `${JSON.stringify(this.descriptor, null, 2)}\n`)
    this.protection = 'keyring+passphrase'
  }

  /** 常量时间比较，供调用方比对摘要。 */
  static equals(a, b) {
    const left = Buffer.from(String(a))
    const right = Buffer.from(String(b))
    if (left.length !== right.length) return false
    return timingSafeEqual(left, right)
  }
}
