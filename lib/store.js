/**
 * dsh-sign —— 密钥箱的领域模型：条目、逐条权限、授权、待授权队列与审计。
 *
 * 全部数据都放在加密载荷里（见 `./crypto.js`），因此条目在磁盘上的形态
 * 不会出现在 grep、备份或截图里。本模块负责的正是插件的核心——权限判定：
 *
 *   auto  agent 需要时可直接取用
 *   ask   agent 必须先拿到授权（对话内实时询问，或无法询问时在面板里排队
 *         等待人批准）；授权可以是一次性、限时或长期有效
 *   deny  agent 永远拿不到；只有人能在面板里查看
 *
 * 授权按 Session 记录，这样同一 profile 里一个 agent 的长期授权不会悄悄
 * 让另一个 agent 也获得读权限。
 *
 * @module dsh-sign/store
 */
import { createHash } from 'node:crypto'

import { clampInt, describeError, maskSecret, newId, oneOf, stringList, text } from './util.js'

/** 面板与工具都认识的条目类型。 */
export const KINDS = ['password', 'token', 'private-key', 'env', 'note']

/** 访问权限，由弱到强。 */
export const POLICIES = ['auto', 'ask', 'deny']

/** 上限，防止一个失控的 agent 把密钥箱撑爆。 */
export const LIMITS = {
  entries: 500,
  nameLength: 120,
  userLength: 160,
  urlLength: 500,
  noteLength: 2000,
  secretLength: 32 * 1024,
  envKeys: 64,
  tags: 16,
  tagLength: 40,
  audit: 2000,
  requests: 100,
}

/** 审计里用的短摘要：需要比对但不暴露原值。 */
function digestOf(value) {
  return createHash('sha256').update(String(value)).digest('hex').slice(0, 12)
}

/**
 * 把外部传入的条目体归一化成存储形态；非法输入抛错。
 *
 * `options.allowMissingValue` 用于更新路径：改备注、改账号时不必重新提供
 * 密钥，因此此时允许 secret 与 env 同时缺失。
 */
export function normalizeEntryInput(input, options = {}) {
  if (input === null || typeof input !== 'object') throw new Error('条目必须是对象')
  const name = text(input.name)
  if (name === undefined) throw new Error('name 必填')
  if (name.length > LIMITS.nameLength) throw new Error(`name 最多 ${LIMITS.nameLength} 个字符`)
  const kind = oneOf(text(input.kind), KINDS, 'password')
  const secret = typeof input.secret === 'string' ? input.secret : undefined
  const env = {}
  if (input.env !== null && typeof input.env === 'object' && !Array.isArray(input.env)) {
    const keys = Object.keys(input.env).slice(0, LIMITS.envKeys)
    for (const key of keys) {
      const cleanKey = text(key)
      if (cleanKey === undefined || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(cleanKey)) {
        throw new Error(`环境变量名 "${String(key)}" 不合法`)
      }
      const cleanValue = input.env[key]
      if (typeof cleanValue !== 'string') throw new Error(`环境变量 "${cleanKey}" 的值必须是字符串`)
      if (cleanValue.length > LIMITS.secretLength) throw new Error(`环境变量 "${cleanKey}" 的值过长`)
      env[cleanKey] = cleanValue
    }
  }
  const hasSecret = secret !== undefined && secret !== ''
  const hasEnv = Object.keys(env).length > 0
  if (!hasSecret && !hasEnv && options.allowMissingValue !== true) {
    throw new Error('必须提供 secret 或至少一个环境变量')
  }
  if (secret !== undefined && secret.length > LIMITS.secretLength) {
    throw new Error(`secret 最多 ${LIMITS.secretLength} 个字符`)
  }
  const policy = input.policy === undefined ? options.defaultPolicy : oneOf(text(input.policy), POLICIES, undefined)
  if (input.policy !== undefined && policy === undefined) {
    throw new Error(`policy 必须是 ${POLICIES.join(' / ')} 之一`)
  }
  const entry = {
    name,
    kind,
    policy: policy ?? 'ask',
    tags: stringList(input.tags, LIMITS.tags).map((tag) => tag.slice(0, LIMITS.tagLength)),
  }
  const username = text(input.username)
  if (username !== undefined) entry.username = username.slice(0, LIMITS.userLength)
  const url = text(input.url)
  if (url !== undefined) entry.url = url.slice(0, LIMITS.urlLength)
  const note = text(input.note)
  if (note !== undefined) entry.note = note.slice(0, LIMITS.noteLength)
  if (hasEnv) entry.env = env
  if (hasSecret) entry.secret = secret
  return entry
}

/** 面板可见的字段：不含密钥，只有掩码预览。 */
export function publicEntry(entry) {
  const view = {
    id: entry.id,
    name: entry.name,
    kind: entry.kind,
    policy: entry.policy,
    tags: [...(entry.tags ?? [])],
    createdAt: entry.createdAt,
    updatedAt: entry.updatedAt,
    source: entry.source ?? 'user',
    hasSecret: entry.secret !== undefined,
    hasEnv: entry.env !== undefined,
  }
  if (entry.username !== undefined) view.username = entry.username
  if (entry.url !== undefined) view.url = entry.url
  if (entry.note !== undefined) view.note = entry.note
  if (entry.secret !== undefined) view.secretPreview = maskSecret(entry.secret)
  if (entry.env !== undefined) {
    view.envKeys = Object.keys(entry.env)
    view.envPreviews = Object.fromEntries(Object.entries(entry.env).map(([key, value]) => [key, maskSecret(value)]))
  }
  if (entry.lastUsedAt !== undefined) view.lastUsedAt = entry.lastUsedAt
  if (entry.usageCount !== undefined) view.usageCount = entry.usageCount
  if (entry.grants !== undefined) {
    const now = Date.now()
    view.grants = Object.entries(entry.grants)
      .filter(([, grant]) => grant.expiresAt === 0 || grant.expiresAt > now)
      .map(([sessionId, grant]) => ({
        sessionId,
        expiresAt: grant.expiresAt,
        remainingUses: grant.remainingUses,
      }))
  }
  return view
}

/**
 * 密钥箱存储。
 *
 * 读取都经过 `Vault.read()`，锁定时会抛错；因此这里每个公开方法都把
 * 「锁定」当作一种可报告的状态，而不是吞掉异常——面板和 agent 工具都能
 * 据此告诉人下一步该做什么。
 */
export class SecretStore {
  /**
   * @param {{
   *   vault: import('./crypto.js').Vault,
   *   config: object,
   *   logger?: object,
   *   now?: () => number,
   *   ready?: Promise<void>,
   * }} options
   *
   * `ready` 是插件初始化（生成密钥对、把私钥写进系统钥匙串、迁移旧格式）
   * 的完成信号。所有读写在入口处先 await 它，因此同步的存储 API 不必关心
   * 「钥匙串调用是异步的」这件事。
   */
  constructor(options) {
    this.vault = options.vault
    this.config = options.config ?? {}
    this.logger = options.logger
    this.now = options.now ?? (() => Date.now())
    this.ready = options.ready ?? Promise.resolve()
  }

  /** 等初始化完成；失败已被初始化流程吞掉并记在 vault.lastError 上。 */
  async whenReady() {
    await this.ready
  }

  /* --------------------------------------------------------------- 载荷 */

  /** 在一个同步临界区里读-改-写载荷。 */
  #mutate(mutate) {
    const payload = this.vault.read()
    // 旧版本或手工编辑可能缺字段，这里补齐一次。
    if (!Array.isArray(payload.entries)) payload.entries = []
    if (!Array.isArray(payload.audit)) payload.audit = []
    if (!Array.isArray(payload.requests)) payload.requests = []
    const result = mutate(payload)
    try {
      this.vault.write(payload)
    } catch (error) {
      // 写入失败（目录只读、磁盘满、权限被改）必须让人看懂下一步，而不是
      // 把系统错误直接抛给模型。此时磁盘上的旧载荷仍然完整。
      throw new Error(`密钥箱写入失败：${describeError(error)}。请检查 ${this.vault.dir} 的权限与磁盘空间`)
    }
    return result
  }

  /** 把列表裁回上限内（老的先丢）。 */
  #trim(payload) {
    const auditLimit = clampInt(this.config.auditLimit, LIMITS.audit, 50, LIMITS.audit)
    if (payload.audit.length > auditLimit) payload.audit = payload.audit.slice(-auditLimit)
    const now = this.now()
    payload.requests = payload.requests.filter((request) => request.expiresAt > now)
    if (payload.requests.length > LIMITS.requests) payload.requests = payload.requests.slice(-LIMITS.requests)
  }

  /** 追加一行审计；日志写满也不抛错。 */
  #audit(payload, row) {
    payload.audit.push({ id: newId('aud'), at: this.now(), ...row })
  }

  /** 供工具层记录它自己判定的拒绝。 */
  record(row) {
    if (this.vault.locked) return
    this.#mutate((payload) => {
      this.#audit(payload, row)
      this.#trim(payload)
    })
  }

  /* --------------------------------------------------------------- 读取 */

  /** 面板头部需要的健康信息。 */
  status() {
    let entryCount = 0
    let pending = 0
    if (!this.vault.locked) {
      try {
        const payload = this.vault.read()
        entryCount = Array.isArray(payload.entries) ? payload.entries.length : 0
        pending = Array.isArray(payload.requests) ? payload.requests.length : 0
      } catch (error) {
        this.logger?.warn?.(`dsh-sign: 读取密钥箱失败：${describeError(error)}`)
      }
    }
    return {
      vault: this.vault.status,
      // protection 现在描述「钥匙串 + 可选口令」，面板据此决定显示什么
      protection: this.vault.protection,
      keySource: this.vault.keySource,
      algorithm: 'X25519 + HKDF-SHA256 + AES-256-GCM',
      needsPassphrase: this.vault.needsPassphrase,
      path: this.vault.filePath,
      entryCount,
      pendingCount: pending,
      lastError: this.vault.lastError,
    }
  }

  /** 全部条目的面板视图，最近使用优先。 */
  listEntries() {
    const payload = this.vault.read()
    return [...payload.entries]
      .map(publicEntry)
      .sort((left, right) => (right.lastUsedAt ?? right.updatedAt) - (left.lastUsedAt ?? left.updatedAt))
  }

  /** 按 id 取原始条目。 */
  rawEntry(id) {
    const payload = this.vault.read()
    return payload.entries.find((entry) => entry.id === id)
  }

  /**
   * 把调用方给的 id 或名称解析成唯一条目。
   *
   * @returns {{ entry: object } | { error: 'not_found' } | { error: 'ambiguous', candidates: object[] }}
   */
  find(query) {
    const wanted = text(query)
    const payload = this.vault.read()
    const entries = payload.entries
    if (wanted === undefined) return { error: 'not_found' }
    const byId = entries.find((entry) => entry.id === wanted)
    if (byId !== undefined) return { entry: byId }
    const lowered = wanted.toLowerCase()
    const exact = entries.filter((entry) => entry.name.toLowerCase() === lowered)
    if (exact.length === 1) return { entry: exact[0] }
    if (exact.length > 1) return { error: 'ambiguous', candidates: exact.map(publicEntry) }
    const partial = entries.filter(
      (entry) =>
        entry.name.toLowerCase().includes(lowered) ||
        (entry.tags ?? []).some((tag) => tag.toLowerCase() === lowered) ||
        (entry.url ?? '').toLowerCase().includes(lowered) ||
        (entry.username ?? '').toLowerCase() === lowered,
    )
    if (partial.length === 1) return { entry: partial[0] }
    if (partial.length > 1) {
      return {
        error: 'ambiguous',
        candidates: partial.map((entry) => ({
          id: entry.id,
          name: entry.name,
          kind: entry.kind,
          policy: entry.policy,
        })),
      }
    }
    return { error: 'not_found' }
  }

  /* --------------------------------------------------------------- 写入 */

  /**
   * 新建或更新一个条目。
   *
   * 更新时若省略 `secret` / `env`，则保留原值，这样 agent 可以只改备注或
   * 权限说明而不必再碰密钥；权限本身不会被更新路径改动（见下面的显式判断）。
   */
  saveEntry(input, actor) {
    const editing = text(input?.id)
    return this.#mutate((payload) => {
      const entries = payload.entries
      const existing = editing === undefined ? undefined : entries.find((entry) => entry.id === editing)
      if (editing !== undefined && existing === undefined) throw new Error(`找不到 id 为 ${editing} 的条目`)
      const defaultPolicy = oneOf(this.config.defaultPolicy, POLICIES, 'ask')
      // 更新旧条目时，若调用方没显式给 policy，就沿用旧值：避免 agent 借
      // 一次编辑把 ask 悄悄变成 auto。
      const presetPolicy = existing === undefined ? undefined : existing.policy
      const normalized = normalizeEntryInput(
        { ...input, policy: input?.policy ?? presetPolicy },
        { defaultPolicy, allowMissingValue: existing !== undefined },
      )
      if (existing !== undefined) {
        const updated = {
          ...existing,
          ...normalized,
          id: existing.id,
          createdAt: existing.createdAt,
          updatedAt: this.now(),
          source: existing.source,
        }
        // 省略的字段按「保持原值」处理。
        if (input?.secret === undefined && existing.secret !== undefined) updated.secret = existing.secret
        else if (input?.secret === undefined) delete updated.secret
        if (input?.env === undefined && existing.env !== undefined) updated.env = existing.env
        const index = entries.indexOf(existing)
        entries[index] = updated
        this.#audit(payload, {
          action: 'entry.update',
          actor,
          entryId: updated.id,
          entryName: updated.name,
          status: 'ok',
        })
        this.#trim(payload)
        return publicEntry(updated)
      }
      if (entries.length >= clampInt(this.config.maxEntries, LIMITS.entries, 1, LIMITS.entries)) {
        throw new Error('密钥箱已满，请先删除一个条目')
      }
      const created = {
        id: newId('sec'),
        ...normalized,
        createdAt: this.now(),
        updatedAt: this.now(),
        source: actor === 'agent' ? 'agent' : 'user',
      }
      entries.push(created)
      this.#audit(payload, {
        action: 'entry.create',
        actor,
        entryId: created.id,
        entryName: created.name,
        status: 'ok',
      })
      this.#trim(payload)
      return publicEntry(created)
    })
  }

  /** 删除一个条目，以及指向它的授权与待办。 */
  deleteEntry(id, actor) {
    return this.#mutate((payload) => {
      const index = payload.entries.findIndex((entry) => entry.id === id)
      if (index < 0) throw new Error(`找不到 id 为 ${id} 的条目`)
      const [removed] = payload.entries.splice(index, 1)
      payload.requests = payload.requests.filter((request) => request.entryId !== id)
      this.#audit(payload, {
        action: 'entry.delete',
        actor,
        entryId: removed.id,
        entryName: removed.name,
        status: 'ok',
      })
      this.#trim(payload)
      return { id: removed.id, name: removed.name }
    })
  }

  /* --------------------------------------------------------------- 授权 */

  /** 某个 Session 当前对某条目持有的有效授权。 */
  activeGrant(entry, sessionId) {
    const grants = entry.grants ?? {}
    const now = this.now()
    for (const key of [sessionId, '*']) {
      const grant = grants[key]
      if (grant === undefined) continue
      const expired = grant.expiresAt !== 0 && grant.expiresAt <= now
      const exhausted = grant.remainingUses !== 0 && grant.remainingUses <= 0
      if (!expired && !exhausted) return { sessionId: key, grant }
    }
    return undefined
  }

  /** 写入或替换一条授权；`expiresAt: 0` 表示不过期。 */
  setGrant(entryId, sessionId, options, actor) {
    return this.#mutate((payload) => {
      const entry = payload.entries.find((candidate) => candidate.id === entryId)
      if (entry === undefined) throw new Error(`找不到 id 为 ${entryId} 的条目`)
      entry.grants = entry.grants ?? {}
      entry.grants[sessionId] = {
        expiresAt: options.expiresAt ?? 0,
        remainingUses: options.remainingUses ?? 0,
        createdAt: this.now(),
      }
      this.#audit(payload, {
        action: 'grant.issue',
        actor,
        entryId: entry.id,
        entryName: entry.name,
        status: 'ok',
        detail:
          options.expiresAt === 0
            ? '不过期'
            : `${Math.max(0, Math.round((options.expiresAt - this.now()) / 1000))} 秒`,
      })
      this.#trim(payload)
      return entry.grants[sessionId]
    })
  }

  /** 撤销某个 Session 的授权（`*` 表示全体）。 */
  clearGrant(entryId, sessionId, actor) {
    return this.#mutate((payload) => {
      const entry = payload.entries.find((candidate) => candidate.id === entryId)
      if (entry === undefined) throw new Error(`找不到 id 为 ${entryId} 的条目`)
      if (entry.grants !== undefined) delete entry.grants[sessionId]
      this.#audit(payload, {
        action: 'grant.revoke',
        actor,
        entryId: entry.id,
        entryName: entry.name,
        status: 'ok',
      })
      this.#trim(payload)
      return true
    })
  }

  /**
   * 一次成功读取后消耗一次计数型授权。
   *
   * `remainingUses: 0` 表示不限次数，所以「用完了」不能落成 0——那会变成
   * 永久可用。计数型授权把额度用尽时直接删掉，等下一条读取重新走申请。
   */
  consumeGrant(entryId, sessionId) {
    if (this.vault.locked) return
    this.#mutate((payload) => {
      const entry = payload.entries.find((candidate) => candidate.id === entryId)
      const grants = entry?.grants
      const grant = grants?.[sessionId]
      if (grant === undefined || grant.remainingUses <= 0) return
      grant.remainingUses -= 1
      if (grant.remainingUses === 0) {
        delete grants[sessionId]
        this.#audit(payload, {
          action: 'grant.exhausted',
          actor: 'agent',
          entryId: entry.id,
          entryName: entry.name,
          sessionId,
          status: 'ok',
        })
      }
      this.#trim(payload)
    })
  }

  /** 记录一次成功读取：用量计数 + 审计。 */
  markUsed(entryId, actor, sessionId) {
    return this.#mutate((payload) => {
      const entry = payload.entries.find((candidate) => candidate.id === entryId)
      if (entry === undefined) return undefined
      entry.lastUsedAt = this.now()
      entry.usageCount = (entry.usageCount ?? 0) + 1
      this.#audit(payload, {
        action: 'secret.read',
        actor,
        entryId: entry.id,
        entryName: entry.name,
        sessionId,
        status: 'ok',
        detail: digestOf(`${entry.id}:${this.now()}`),
      })
      this.#trim(payload)
      return { lastUsedAt: entry.lastUsedAt, usageCount: entry.usageCount }
    })
  }

  /* --------------------------------------------------------------- 请求 */

  /** 为无法实时询问的调用方把授权申请排进队列。 */
  requestAccess(entry, sessionId, reason) {
    return this.#mutate((payload) => {
      const existing = payload.requests.find(
        (request) => request.entryId === entry.id && request.sessionId === sessionId,
      )
      if (existing !== undefined) return existing
      const request = {
        id: newId('req'),
        entryId: entry.id,
        entryName: entry.name,
        sessionId,
        reason: text(reason) ?? 'agent 想读取这个密钥',
        createdAt: this.now(),
        expiresAt: this.now() + clampInt(this.config.requestTtlMs, 15 * 60_000, 60_000, 24 * 3600_000),
        status: 'pending',
      }
      payload.requests.push(request)
      this.#audit(payload, {
        action: 'access.request',
        actor: 'agent',
        entryId: entry.id,
        entryName: entry.name,
        sessionId,
        status: 'pending',
        detail: request.reason,
      })
      this.#trim(payload)
      return request
    })
  }

  /** 待授权申请，最早优先。 */
  listRequests() {
    const payload = this.vault.read()
    return [...payload.requests].sort((left, right) => left.createdAt - right.createdAt)
  }

  /**
   * 裁定一条排队申请：批准会为发起 Session 写授权并清掉队列行，
   * 拒绝只清掉队列行。
   */
  decideRequest(requestId, decision, actor, options = {}) {
    return this.#mutate((payload) => {
      const request = payload.requests.find((candidate) => candidate.id === requestId)
      if (request === undefined) throw new Error('该申请已不在待处理队列中')
      const entry = payload.entries.find((candidate) => candidate.id === request.entryId)
      payload.requests = payload.requests.filter((candidate) => candidate.id !== requestId)
      if (decision !== 'approve') {
        this.#audit(payload, {
          action: 'access.deny',
          actor,
          entryId: request.entryId,
          entryName: request.entryName,
          sessionId: request.sessionId,
          status: 'denied',
        })
        this.#trim(payload)
        return { id: request.id, status: 'denied' }
      }
      if (entry === undefined) {
        this.#audit(payload, {
          action: 'access.approve',
          actor,
          entryId: request.entryId,
          entryName: request.entryName,
          sessionId: request.sessionId,
          status: 'missing',
          detail: '批准落盘前条目已被删除',
        })
        this.#trim(payload)
        return { id: request.id, status: 'missing' }
      }
      entry.grants = entry.grants ?? {}
      const expiresAt = options.expiresAt ?? 0
      const remainingUses = options.remainingUses ?? 0
      entry.grants[request.sessionId] = { expiresAt, remainingUses, createdAt: this.now() }
      this.#audit(payload, {
        action: 'access.approve',
        actor,
        entryId: entry.id,
        entryName: entry.name,
        sessionId: request.sessionId,
        status: 'ok',
        detail: expiresAt === 0 ? '不过期' : `${Math.max(0, Math.round((expiresAt - this.now()) / 1000))} 秒`,
      })
      this.#trim(payload)
      return { id: request.id, status: 'approved', entryId: entry.id, sessionId: request.sessionId }
    })
  }

  /** 最近的审计行，末尾是最新的。 */
  listAudit(limit = 100) {
    const payload = this.vault.read()
    const take = clampInt(limit, 100, 1, 500)
    return payload.audit.slice(-take)
  }
}
