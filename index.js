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
import { BACKEND_LABELS, createKeychain } from './lib/keychain.js'
import { SecretStore, POLICIES } from './lib/store.js'
import { registerSecretTools } from './lib/tools.js'
import { handlePanelRequest } from './lib/routes.js'
import { describeAuthFailure, verifyWithSystem } from './lib/sysauth.js'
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
    // 私钥默认进系统钥匙串（macOS 钥匙串 / Windows DPAPI / Linux Secret Service）。
    // allowKeychainFallback 决定钥匙串不可用时是否退回 $DSH_HOME 下的 0600 文件：
    // 默认允许（否则一个被系统拒绝的钥匙串会让密钥箱彻底不可用），但回退一定
    // 写日志并在面板上明确标成「私钥回落为本地文件」，不做无声降级。
    keychainService: text(config.keychainService) ?? 'dsh-sign',
    keychainAccount: text(config.keychainAccount) ?? 'vault-private-key',
    allowKeychainFallback: flag(config.allowKeychainFallback, true),
    defaultPolicy: oneOf(text(config.defaultPolicy), POLICIES, 'ask'),
    allowAgentDelete: flag(config.allowAgentDelete, false),
    maxEntries: clampInt(config.maxEntries, 500, 1, 500),
    auditLimit: clampInt(config.auditLimit, 800, 50, 2000),
    inlineApprovalTtlMs: clampInt(config.inlineApprovalTtlMs, 120_000, 15_000, 15 * 60_000),
    requestTtlMs: clampInt(config.requestTtlMs, 15 * 60_000, 60_000, 24 * 3600_000),
    lockIdleMinutes: clampInt(config.lockIdleMinutes, 0, 0, 24 * 60),
    promptNote: flag(config.promptNote, true),
    // 系统级身份确认的口径：
    //   'deny'  只有查看 deny 条目、以及批准 agent 的申请时才要（默认）
    //   'all'   任何一次查看明文都要
    //   'off'   完全不弹（沙箱/无头环境用；面板会如实标注）
    systemAuth:
      oneOf(text(config.systemAuth), ['deny', 'all', 'off'], 'deny'),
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

  const keychain = createKeychain({ service: config.keychainService, account: config.keychainAccount })
  const vault = new Vault({
    dir: config.directory,
    keychain,
    keychainFallback: config.allowKeychainFallback ? 'file' : 'error',
    logger: ctx.logger,
  })

  /**
   * 初始化是异步的（钥匙串调用是异步的），而插件 apply 是同步的。
   * 因此这里只启动一次「首次准备」，读写前统一 await 它：
   *   - 空目录 → 生成 X25519 密钥对、私钥进钥匙串、建立 v2 密钥箱；
   *   - v1 旧箱 → 顺带迁移到椭圆曲线格式；
   *   - 已有 v2 → 从钥匙串取私钥解包数据密钥。
   * 失败不抛出（否则整个 profile 起不来），只记下原因由面板与工具如实报告。
   */
  const ready = (async () => {
    try {
      if (vault.status === 'empty') {
        const created = await vault.provision()
        if (created.ok !== true) {
          ctx.logger?.warn?.(`dsh-sign: 无法创建密钥箱：${created.reason ?? '未知原因'}`)
          return
        }
        ctx.logger?.info?.(`dsh-sign: 已在 ${config.directory} 建立密钥箱，私钥存放于 ${created.backend}`)
        return
      }
      if (vault.descriptor?.version === 1) {
        const migrated = await vault.migrate()
        if (migrated.ok === true && migrated.migrated === true) {
          ctx.logger?.info?.(`dsh-sign: 旧版密钥箱已迁移到椭圆曲线格式，私钥存放于 ${migrated.backend}`)
          return
        }
        if (migrated.ok !== true) ctx.logger?.warn?.(`dsh-sign: 旧版密钥箱迁移失败：${migrated.reason}`)
      }
      if (vault.locked && !vault.needsPassphrase) {
        const unlocked = await vault.unlockWithKeyring()
        if (unlocked.ok !== true) ctx.logger?.warn?.(`dsh-sign: 密钥箱未能自动解锁：${unlocked.reason}`)
      }
    } catch (error) {
      ctx.logger?.warn?.(`dsh-sign: 密钥箱初始化失败：${describeError(error)}`)
    }
  })()

  const store = new SecretStore({ vault, config, logger: ctx.logger, ready })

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

  /**
   * 系统级身份确认：所有「人要看明文 / 人要批准 agent」的动作都先过这里。
   *
   * 判定顺序写在一处，避免两条路径各写一套：
   *   - `systemAuth: 'off'`（或无头/非 macOS）→ 直接放行，并把这件事记进审计，
   *     因为「没有第二因素」本身就是需要留痕的事实；
   *   - 否则弹系统认证（Touch ID / Apple Watch / 登录密码），拿到明确成功才放行；
   *   - 拒绝、超时、无从弹起，一律拒绝。
   */
  const confirmHuman = async (purpose, options = {}) => {
    if (config.systemAuth === 'off') {
      store.record({ action: 'sysauth.skipped', actor: 'user', status: 'ok', detail: `systemAuth=off：${purpose}` })
      return { ok: true, code: 'skipped' }
    }
    if (process.platform !== 'darwin') {
      // 其它平台暂时没有等价实现：如实记录并放行，而不是假装验证过了。
      store.record({
        action: 'sysauth.unavailable',
        actor: 'user',
        status: 'ok',
        detail: `平台 ${process.platform} 暂不支持系统认证：${purpose}`,
      })
      return { ok: true, code: 'unsupported' }
    }
    const result = await verifyWithSystem({ reason: purpose, logger: ctx.logger })
    store.record({
      action: result.ok ? 'sysauth.pass' : 'sysauth.fail',
      actor: 'user',
      status: result.ok ? 'ok' : 'denied',
      detail: result.ok ? purpose : `${purpose}（${result.code}）`,
    })
    if (result.ok) return result
    return { ok: false, code: result.code, message: describeAuthFailure(result) }
  }

  const service = {
    config,
    vault,
    store,
    confirmHuman,
    /** 两个入口都走这里；工具路径对新条目强制 ask。 */
    saveSecret(input, actor) {
      touchIdle()
      return store.saveEntry(input, actor)
    },
    /** 用口令解开第二把锁，并记一次活动时间。 */
    unlock(passphrase) {
      try {
        vault.unlockWithPassphrase(passphrase)
        touchIdle()
        store.record({ action: 'vault.unlock', actor: 'user', status: 'ok' })
        return { ok: true, status: store.status() }
      } catch (error) {
        return { ok: false, status: store.status(), message: describeError(error) }
      }
    },
    /** 丢弃内存中的数据密钥，回到锁定态。 */
    lock() {
      vault.lock()
      store.record({ action: 'vault.lock', actor: 'user', status: 'ok' })
      return { ok: true, status: store.status() }
    },
    /** 从系统钥匙串重新取私钥解锁（用户重进面板时的常规动作）。 */
    async unlockWithKeyring() {
      const result = await vault.unlockWithKeyring()
      if (result.ok !== true) return { ok: false, status: store.status(), message: result.reason }
      touchIdle()
      store.record({ action: 'vault.unlock', actor: 'user', status: 'ok', detail: 'keyring' })
      return { ok: true, status: store.status() }
    },
    /** 为已有密钥箱启用口令，作为第二把锁。 */
    addPassphrase(passphrase) {
      try {
        vault.addPassphrase(passphrase)
        store.record({ action: 'vault.passphrase.enable', actor: 'user', status: 'ok' })
        return { ok: true, status: store.status() }
      } catch (error) {
        return { ok: false, status: store.status(), message: describeError(error) }
      }
    },
    /**
     * 供人查看一个条目。
     *
     * 两道叠加的门，按危险程度触发：
     *   1. `deny` 条目要看明文 → 先过口令（如果启用了），再过系统认证；
     *   2. `systemAuth: 'all'` → 任何明文查看都要系统认证。
     * 口令与系统认证解决的是不同的问题：口令是「agent 不知道的那个字符串」，
     * 系统认证是「此刻坐在机器前的是不是本人」。都不做的话，一次误点就够了。
     */
    async revealForHuman(id, passphrase) {
      if (vault.locked) return { ok: false, code: 'locked', message: '密钥箱已锁定。' }
      const entry = store.rawEntry(id)
      if (entry === undefined) return { ok: false, code: 'missing', message: '该条目已不存在。' }
      const needsAuth = entry.policy === 'deny' || config.systemAuth === 'all'
      if (needsAuth) {
        const confirmed = await confirmHuman(`查看密钥「${entry.name}」`)
        if (confirmed.ok !== true) {
          return { ok: false, code: 'auth-required', message: confirmed.message ?? '需要系统认证' }
        }
      }
      // deny 条目在启用了口令时要求再验一次口令：钥匙串私钥 agent 也能拿，
      // 口令它没有，这是「连 agent 也读不到」唯一站得住的机制。
      if (entry.policy === 'deny' && vault.descriptor?.passphraseWrap !== undefined) {
        if (typeof passphrase !== 'string' || passphrase === '') {
          return { ok: false, code: 'passphrase-required', name: entry.name }
        }
        if (!vault.verifyPassphrase(passphrase)) {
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

  // 信任判定延迟到请求时读取：apply 阶段 connection 可能还没组合完成。
  const readConnection = () => ctx.get('connection')

  /**
   * 用 `ctx.inject` 等 webServer 就位，而不是在 apply 里一次性 `ctx.get`。
   *
   * 这里曾经踩过一个坑：apply 时如果 webServer 还没组合完成，`ctx.get` 返回
   * undefined，路由就此永远不注册——插件自己一切正常、工具也在，但面板所有
   * 请求都 404，而且没有任何线索指向「顺序」。服务组合顺序会随重启变化，
   * 所以必须用 inject 声明依赖，让注册在服务可用时发生；卸载时由 effect 回收。
   */
  ctx.inject(['webServer'], (host) => {
    const webServer = host.webServer
    if (webServer === undefined || typeof webServer.register !== 'function') {
      host.logger?.warn?.('dsh-sign: webServer 服务不可用，Secrets 面板将无法访问宿主')
      return
    }
    host.effect(
      () =>
        webServer.register({
          kind: 'prefix',
          path: API_PREFIX,
          handler: (req, res) => handlePanelRequest({ req, res, service, prefix: API_PREFIX, readConnection }),
        }),
      'dsh-sign: 面板 API 路由',
    )
  })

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
