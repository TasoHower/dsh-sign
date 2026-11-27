/**
 * dsh-sign —— Harness 的密钥箱，形态类似浏览器的密码管理器，但多了一件
 * Chrome 不需要考虑的事：另一个使用者是 *agent*，所以每个条目都带一条
 * 权限，决定 agent 能自行取用到什么程度。
 *
 * 它做什么
 * --------
 *   - 把密码、令牌、私钥、环境变量块和备注存进 `$DSH_HOME` 下同一个
 *     AES-256-GCM 密钥箱文件（权限 0600、原子写）；
 *   - 给 agent 提供 secret_list / secret_get / secret_save /
 *     secret_request_access / secret_audit 五个工具；
 *   - 按权限决定每次读取：auto（agent 直接拿）、ask（人要批准：对话内实时
 *     询问，或在面板排队）、deny（agent 永远拿不到，只有人能在面板看）；
 *   - 把每次读取、保存、批准和拒绝都记进密钥箱内的审计，「agent 到底有没有
 *     看过生产密码」因此有答案；
 *   - 所有这一切都能在侧边栏面板里看到和操作。
 *
 * 威胁模型 —— 信任它之前请先读这段
 * ---------------------------------
 * agent 的工具进程与宿主是同一个 OS 用户，所以任何文件权限方案都挡不住
 * 它们。密钥箱因此 *不是* 对抗「刻意读自己主目录文件」的代码的边界。它提供：
 *   - 静态保护：载荷是密文，备份、grep、截图都不会泄露明文；
 *   - passphrase 模式下是真实边界：数据密钥不落盘，锁定期间 agent 解不开
 *     任何东西；在面板里查看 deny 条目还要再输一次口令，而 agent 没有；
 *   - 对「配合的 agent」的权限控制与审计，这是常态。
 * keyfile 模式（默认）把密钥放在密钥箱旁以便无人值守读取：它保护载荷，
 * 但不防 agent。面板上会如实写明这一点。
 *
 * @module dsh-sign
 */
import { mkdirSync } from 'node:fs'
import path from 'node:path'

import { Vault } from './lib/crypto.js'
import { SecretStore, POLICIES } from './lib/store.js'
import { registerSecretTools } from './lib/tools.js'
import { handlePanelRequest } from './lib/routes.js'
import { clampInt, describeError, expandHome, flag, oneOf, resolveDshHome, text } from './lib/util.js'

/** 稳定的插件名；bundle patch 的行 id 与它一致。 */
export const name = 'dsh-sign'

/** `tools` 必需；面板还需要 `webServer`。其余都是可选服务。 */
export const inject = ['tools']

/** 浏览器半段调用的 API 前缀。 */
export const API_PREFIX = '/api/dsh-sign'

/** 归一化行配置。 */
function resolveConfig(raw) {
  const config = raw !== null && typeof raw === 'object' ? raw : {}
  const home = resolveDshHome()
  const directory = text(config.directory) ?? path.join(home, 'dsh-sign')
  return {
    directory: expandHome(directory),
    protection: oneOf(text(config.protection), ['keyfile', 'passphrase'], 'keyfile'),
    defaultPolicy: oneOf(text(config.defaultPolicy), POLICIES, 'ask'),
    allowAgentDelete: flag(config.allowAgentDelete, false),
    maxEntries: clampInt(config.maxEntries, 500, 1, 500),
    auditLimit: clampInt(config.auditLimit, 800, 50, 2000),
    inlineApprovalTtlMs: clampInt(config.inlineApprovalTtlMs, 120_000, 15_000, 15 * 60_000),
    requestTtlMs: clampInt(config.requestTtlMs, 15 * 60_000, 60_000, 24 * 3600_000),
    lockIdleMinutes: clampInt(config.lockIdleMinutes, 0, 0, 24 * 60),
    promptNote: flag(config.promptNote, true),
  }
}

/**
 * 宿主半段。
 *
 * @param {object} ctx Cordis 插件上下文。
 * @param {object} rawConfig 该行的 `config` 映射。
 */
export function apply(ctx, rawConfig) {
  const config = resolveConfig(rawConfig)
  mkdirSync(config.directory, { recursive: true, mode: 0o700 })

  const vault = new Vault({
    dir: config.directory,
    protection: config.protection,
    logger: ctx.logger,
  })

  // 全新安装按 keyfile 模式惰性创建：空安装不该因为目录不可写而启动失败；
  // passphrase 模式必须由人来建，不能悄悄塞一个密钥文件了事。
  if (vault.status === 'empty' && config.protection === 'keyfile') {
    try {
      vault.provision()
    } catch (error) {
      ctx.logger?.warn?.(`dsh-sign: 无法在 ${vault.filePath} 创建密钥箱：${describeError(error)}`)
    }
  }

  const store = new SecretStore({ vault, config, logger: ctx.logger })

  /* ------------------------------------------------------- 空闲自动上锁 */

  let idleTimer
  const touchIdle = () => {
    if (config.lockIdleMinutes <= 0) return
    if (idleTimer !== undefined) clearTimeout(idleTimer)
    idleTimer = setTimeout(() => {
      idleTimer = undefined
      if (vault.status === 'unlocked' && vault.protection === 'passphrase') {
        vault.lock()
        ctx.logger?.info?.('dsh-sign: 密钥箱因空闲已自动上锁')
      }
    }, config.lockIdleMinutes * 60_000)
    idleTimer.unref?.()
  }
  ctx.effect(
    () => () => {
      if (idleTimer !== undefined) clearTimeout(idleTimer)
      idleTimer = undefined
    },
    'dsh-sign: 空闲上锁定时器',
  )

  /* ------------------------------------------------- 工具与面板共用的服务 */

  const service = {
    config,
    vault,
    store,
    /** 两个入口都走这里；工具路径对新条目强制 ask。 */
    saveSecret(input, actor) {
      touchIdle()
      return store.saveEntry(input, actor)
    },
    /** 用口令解锁，并记一次活动时间。 */
    unlock(passphrase) {
      try {
        vault.unlock(passphrase)
        touchIdle()
        store.record({ action: 'vault.unlock', actor: 'user', status: 'ok' })
        return { ok: true, status: store.status() }
      } catch (error) {
        return { ok: false, status: store.status(), message: describeError(error) }
      }
    },
    /** 丢弃 passphrase 模式下的内存密钥。 */
    lock() {
      if (vault.protection !== 'passphrase') return { ok: false, message: '该密钥箱是 keyfile 保护，无需上锁' }
      vault.lock()
      store.record({ action: 'vault.lock', actor: 'user', status: 'ok' })
      return { ok: true, status: store.status() }
    },
    /** 创建密钥箱，或把 keyfile 模式迁移成口令保护。 */
    provision(passphrase) {
      vault.provision({ passphrase })
      store.record({ action: 'vault.provision', actor: 'user', status: 'ok', detail: vault.protection })
      return { ok: true, status: store.status() }
    },
    /**
     * 供人查看一个条目。`deny` 在口令模式下要再验一次口令——这是唯一让
     * 「连 agent 也读不到」成立的机制，所以复用它而不是另设开关。
     */
    revealForHuman(id, passphrase) {
      if (vault.locked) return { ok: false, code: 'locked', message: '密钥箱已锁定。' }
      const entry = store.rawEntry(id)
      if (entry === undefined) return { ok: false, code: 'missing', message: '该条目已不存在。' }
      if (entry.policy === 'deny' && vault.protection === 'passphrase') {
        if (typeof passphrase !== 'string' || passphrase === '') {
          return { ok: false, code: 'passphrase-required', name: entry.name }
        }
        if (!vault.verify(passphrase)) {
          return { ok: false, code: 'passphrase-wrong', message: '口令不正确。' }
        }
      }
      touchIdle()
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

  /* --------------------------------------------------------------- 工具 */

  registerSecretTools(ctx, { store, config, service })

  /* --------------------------------------------------------------- 路由 */

  const webServer = ctx.get('webServer')
  if (webServer !== undefined && typeof webServer.register === 'function') {
    // 信任判定延迟到请求时读取：apply 阶段 connection 可能还没组合完成。
    const readConnection = () => ctx.get('connection')
    ctx.effect(
      () =>
        webServer.register({
          kind: 'prefix',
          path: API_PREFIX,
          handler: (req, res) => handlePanelRequest({ req, res, service, prefix: API_PREFIX, readConnection }),
        }),
      'dsh-sign: 面板 API 路由',
    )
  } else {
    ctx.logger?.warn?.('dsh-sign: 未挂载 ctx.webServer，Secrets 面板将无法访问宿主')
  }

  /* ------------------------------------------------------------- 提示词 */

  if (config.promptNote) {
    ctx.effect(() => {
      const systemPrompt = ctx.get('systemPrompt')
      if (systemPrompt === undefined || typeof systemPrompt.section !== 'function') return () => {}
      // 段落顺序必须落在相邻工具说明附近：紧跟 subagent 说明之后，排在
      // 「工具 SDK」之前。名字必须是 Harness 中央登记的放置点，未登记的
      // 名字会得到 undefined，而 section() 拒绝非有限数字。
      const anchor =
        typeof systemPrompt.getSectionOrder === 'function' ? systemPrompt.getSectionOrder('TOOL_SUBAGENT') : undefined
      const order = Number.isFinite(anchor) ? anchor + 10 : 2_810
      return systemPrompt.section({
        name: 'dsh-sign:vault',
        order,
        text: [
          'A secrets vault is mounted (tools: secret_list, secret_get, secret_save, secret_request_access, secret_audit).',
          'Call secret_list before asking the user for a password or token: an entry may already exist.',
          'secret_get is the only way to read one. Each entry has a policy: "auto" returns immediately, "ask" needs the user\'s approval (an inline prompt, or an approval they grant in the Secrets panel, after which you retry), and "deny" is never returned to you.',
          'When you learn a credential while working, store it with secret_save so the next task does not repeat the search: describe the environment in `note`, and never paste a secret into a file, a commit, or your reply.',
        ].join(' '),
        interpolate: false,
      })
    }, 'dsh-sign: 提示词段落')
  }

  ctx.logger?.info?.(
    `dsh-sign: 密钥箱位于 ${vault.filePath}（${vault.status}，${vault.protection}）；当前 ${store.status().entryCount} 条`,
  )
}

/** 供测试与文档引用。 */
export const __internal = { resolveConfig, API_PREFIX, POLICIES }
