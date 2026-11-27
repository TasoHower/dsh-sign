/**
 * dsh-sign —— 本地密钥箱的静态加密。
 *
 * 威胁模型必须先说清楚，因为它决定设计：
 * agent 的工具进程（bash、read……）与 Harness 宿主是同一个 OS 用户，
 * 所以任何文件权限方案都挡不住它们。这里真正买到的是：
 *
 *   - vault 载荷是 AES-256-GCM 密文，`grep -r password ~/Documents`
 *     和随手打的 zip 备份只会拿到密文；
 *   - `protection: 'passphrase'` 模式下数据密钥根本不在磁盘上，只有人在面板里
 *     解锁后才可用——这是唯一「锁定状态对 agent 真正不可读」的模式；
 *   - `protection: 'keyfile'`（默认）把数据密钥以 0600 放在同一个目录，
 *     因此无人值守读取可用。它保护的是静态数据，不是对抗同用户进程。
 *
 * 这里写出的文件永不含明文密钥；每次写入都是原子写（临时文件 + rename）
 * 且权限 0600。
 *
 * @module dsh-sign/crypto
 */
import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  scryptSync,
  timingSafeEqual,
} from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import path from 'node:path'

/** 加密算法，以及绑定用途的附加认证数据。 */
const ALGORITHM = 'aes-256-gcm'
const AAD = Buffer.from('dsh-sign:vault:v1')
const KEY_BYTES = 32
const SCRYPT = { N: 16384, r: 8, p: 1, maxmem: 96 * 1024 * 1024 }

/** vault 文件结构版本；改动必须配套迁移路径。 */
export const VAULT_FORMAT = 1

/** 用 32 字节密钥加密一段 UTF-8 文本。 */
export function encryptWithKey(key, plaintext) {
  const iv = randomBytes(12)
  const cipher = createCipheriv(ALGORITHM, key, iv)
  cipher.setAAD(AAD)
  const body = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()])
  return {
    algorithm: ALGORITHM,
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    data: body.toString('base64'),
  }
}

/** 解密 {@link encryptWithKey} 的产物；密文被篡改会抛错。 */
export function decryptWithKey(key, box) {
  if (box === null || typeof box !== 'object') throw new Error('密钥箱：缺少密文')
  if (box.algorithm !== ALGORITHM) throw new Error(`密钥箱：不支持的算法 ${String(box.algorithm)}`)
  const decipher = createDecipheriv(ALGORITHM, key, Buffer.from(String(box.iv), 'base64'))
  decipher.setAAD(AAD)
  decipher.setAuthTag(Buffer.from(String(box.tag), 'base64'))
  return Buffer.concat([
    decipher.update(Buffer.from(String(box.data), 'base64')),
    decipher.final(),
  ]).toString('utf8')
}

/** 由口令与每个 vault 独立的盐派生密钥加密密钥（KEK）。 */
export function deriveKek(passphrase, saltBase64) {
  const salt = Buffer.from(String(saltBase64), 'base64')
  return scryptSync(String(passphrase), salt, KEY_BYTES, {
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
 * vault：密钥材料 + 加密载荷。
 *
 * `status` 取值：
 *   - `empty`    还没有 vault 文件，首次写入时创建
 *   - `locked`   载荷存在但数据密钥不可用
 *   - `unlocked` `read()` / `write()` 可用
 */
export class Vault {
  /** @param {{ dir: string, protection: 'keyfile'|'passphrase', logger?: { warn(m: string): void } }} options */
  constructor(options) {
    this.dir = path.resolve(options.dir)
    this.protection = options.protection === 'passphrase' ? 'passphrase' : 'keyfile'
    this.logger = options.logger
    this.filePath = path.join(this.dir, 'vault.json')
    this.keyPath = path.join(this.dir, 'vault.key')
    this.status = 'empty'
    this.dataKey = undefined
    this.descriptor = undefined
    this.lastError = undefined
    this.load()
  }

  /** 读取磁盘上的描述文件；keyfile 模式同时取回数据密钥。 */
  load() {
    this.dataKey = undefined
    const raw = readIfPresent(this.filePath)
    if (raw === undefined) {
      this.status = 'empty'
      return
    }
    try {
      this.descriptor = JSON.parse(raw)
      if (this.descriptor?.version !== VAULT_FORMAT) {
        throw new Error(`不支持的 vault 格式 ${String(this.descriptor?.version)}`)
      }
    } catch (error) {
      this.descriptor = undefined
      this.status = 'locked'
      this.lastError = `vault 文件无法解析：${error instanceof Error ? error.message : String(error)}`
      this.logger?.warn(`dsh-sign: ${this.lastError}`)
      return
    }
    if (this.descriptor.protection === 'keyfile') {
      const keyRaw = readIfPresent(this.keyPath)
      if (keyRaw === undefined) {
        this.status = 'locked'
        this.lastError = `vault 密钥文件缺失：${this.keyPath}`
        return
      }
      const key = Buffer.from(keyRaw.trim(), 'base64')
      if (key.length !== KEY_BYTES) {
        this.status = 'locked'
        this.lastError = 'vault 密钥文件格式不正确'
        return
      }
      this.dataKey = key
      this.protection = 'keyfile'
      this.status = 'unlocked'
      this.lastError = undefined
      return
    }
    this.protection = 'passphrase'
    this.status = 'locked'
    this.lastError = undefined
  }

  /** 读取前是否需要口令。 */
  get needsPassphrase() {
    return this.protection === 'passphrase' && this.status !== 'unlocked'
  }

  /** 载荷当前是否不可读。 */
  get locked() {
    return this.status === 'locked'
  }

  /** 用人的口令解锁 passphrase 模式的 vault。 */
  unlock(passphrase) {
    if (this.descriptor === undefined) this.load()
    const wrap = this.descriptor?.wrap
    if (wrap === undefined) throw new Error('该 vault 没有可解锁的口令封装')
    const kek = deriveKek(passphrase, wrap.salt)
    let dataKey
    try {
      dataKey = Buffer.from(decryptWithKey(kek, wrap), 'base64')
    } catch {
      throw new Error('口令不正确')
    }
    if (dataKey.length !== KEY_BYTES) throw new Error('被封装的密钥已损坏')
    // 接受之前先证明这把钥匙确实能打开载荷。
    decryptWithKey(dataKey, this.descriptor.payload)
    this.dataKey = dataKey
    this.status = 'unlocked'
    this.lastError = undefined
  }

  /** 丢弃内存中的密钥（仅 passphrase 模式）。 */
  lock() {
    if (this.protection !== 'passphrase') return
    this.dataKey = undefined
    this.status = this.descriptor === undefined ? 'empty' : 'locked'
  }

  /**
   * 从磁盘重读描述文件（不动内存密钥）。
   *
   * 凭据文件可能被外部改动（手工编辑、另一进程、恢复备份），所以读载荷前
   * 先对齐磁盘状态：发现描述文件变了就换掉内存里的那份，让下一次解密如实
   * 反映磁盘内容——包括被篡改的情况。
   */
  refresh() {
    const raw = readIfPresent(this.filePath)
    if (raw === undefined) return
    try {
      const descriptor = JSON.parse(raw)
      if (descriptor?.version === VAULT_FORMAT) this.descriptor = descriptor
    } catch {
      // 解析失败时保留旧描述；真正的错误会在解密阶段暴露。
    }
  }

  /** 读取并解密载荷；锁定状态抛错。 */
  read() {
    if (this.descriptor === undefined) this.load()
    else this.refresh()
    if (this.descriptor === undefined) return { version: VAULT_FORMAT, entries: [], auditSeq: 0 }
    if (this.dataKey === undefined) throw new Error('密钥箱已锁定，请在 Secrets 面板解锁')
    const plaintext = decryptWithKey(this.dataKey, this.descriptor.payload)
    const parsed = JSON.parse(plaintext)
    if (parsed === null || typeof parsed !== 'object' || !Array.isArray(parsed.entries)) {
      throw new Error('解密后的 vault 载荷格式不正确')
    }
    return parsed
  }

  /** 加密并原子落盘。 */
  write(payload) {
    if (this.dataKey === undefined) throw new Error('密钥箱已锁定，请在 Secrets 面板解锁')
    const body = JSON.stringify({
      version: VAULT_FORMAT,
      entries: Array.isArray(payload.entries) ? payload.entries : [],
      audit: Array.isArray(payload.audit) ? payload.audit : [],
      requests: Array.isArray(payload.requests) ? payload.requests : [],
      updatedAt: Date.now(),
    })
    const descriptor = {
      version: VAULT_FORMAT,
      protection: this.protection,
      payload: encryptWithKey(this.dataKey, body),
      updatedAt: Date.now(),
    }
    // 已有口令封装时原样保留，避免每次写入都要求重新输入口令。
    if (this.protection === 'passphrase' && this.descriptor?.wrap !== undefined) {
      descriptor.wrap = this.descriptor.wrap
    }
    writePrivateFile(this.filePath, `${JSON.stringify(descriptor, null, 2)}\n`)
    this.descriptor = descriptor
    this.status = 'unlocked'
    this.lastError = undefined
    return payload
  }

  /**
   * 按配置创建 vault；对已有的 keyfile vault 可迁移成口令保护。
   *
   * @param {{ passphrase?: string }} options
   */
  provision(options = {}) {
    const passphrase = typeof options.passphrase === 'string' ? options.passphrase : ''
    if (passphrase.length > 0) {
      const dataKey = this.dataKey ?? randomBytes(KEY_BYTES)
      const salt = randomBytes(16)
      const kek = deriveKek(passphrase, salt.toString('base64'))
      const payload =
        this.descriptor?.payload ?? encryptWithKey(dataKey, JSON.stringify({ version: VAULT_FORMAT, entries: [], audit: [], requests: [] }))
      const descriptor = {
        version: VAULT_FORMAT,
        protection: 'passphrase',
        payload,
        wrap: { ...encryptWithKey(kek, dataKey.toString('base64')), salt: salt.toString('base64'), kdf: 'scrypt' },
        updatedAt: Date.now(),
      }
      writePrivateFile(this.filePath, `${JSON.stringify(descriptor, null, 2)}\n`)
      // 口令模式不再保留磁盘上的数据密钥。
      rmSync(this.keyPath, { force: true })
      this.dataKey = dataKey
      this.descriptor = descriptor
      this.protection = 'passphrase'
      this.status = 'unlocked'
      this.lastError = undefined
      return
    }
    if (this.dataKey === undefined) {
      const dataKey = randomBytes(KEY_BYTES)
      writePrivateFile(this.keyPath, `${dataKey.toString('base64')}\n`)
      this.dataKey = dataKey
    }
    this.protection = 'keyfile'
    this.write(this.descriptor === undefined ? { entries: [] } : this.read())
  }

  /** 校验候选口令是否正确，但不改变当前状态。 */
  verify(passphrase) {
    const wrap = this.descriptor?.wrap
    if (wrap === undefined) return false
    try {
      const kek = deriveKek(passphrase, wrap.salt)
      const dataKey = Buffer.from(decryptWithKey(kek, wrap), 'base64')
      return dataKey.length === KEY_BYTES
    } catch {
      return false
    }
  }

  /** 常量时间比较，供调用方比对摘要。 */
  static equals(a, b) {
    const left = Buffer.from(String(a))
    const right = Buffer.from(String(b))
    if (left.length !== right.length) return false
    return timingSafeEqual(left, right)
  }
}
