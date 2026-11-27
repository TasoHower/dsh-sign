/**
 * dsh-sign —— 面板的 HTTP 接口。
 *
 * 面板是 React 插槽，调不到宿主方法，所以走 `/api/dsh-sign/*`。本模块是
 * 整个边界，而且这是一条「人的边界」：这里每条路由都执行人在面板里主动
 * 要求的动作（查看、保存、改权限、批准、解锁）。工具无法触达这里，所以
 * 这里的 reveal 可以直接返回明文，而 secret_get 必须过访问闸门。
 *
 * 围栏按顺序：
 *   1. 宿主信任面优先——`ctx.connection.requestRejection()` 是 DSH 自己的
 *      权威判定（信任主机、非跨站、同源，加上签名 cookie 认证）；它说拒绝
 *      就拒绝。宿主没有这个服务时（老版本 / 独立 CLI）退到下面的本地判定，
 *      即 fail-closed 到「仅回环 + 同源」。
 *   2. 仅回环——对端不是回环地址就拒绝，避免一个绑到局域网上的 Host 把
 *      密码清单暴露出去；
 *   3. 同源——跨站的 `Origin` / `Sec-Fetch-Site` 一律拒绝，别的页面就无法
 *      借用户的 cookie 驱动这些路由；
 *   4. 每条路由的方法白名单。
 *
 * 为什么第 1 步必须委托而不是自己复刻：cookie 的签名密钥、信任主机表、
 * 过期与轮换都在宿主里，插件复刻一份必然分叉。
 *
 * @module dsh-sign/routes
 */
import { describeError, text } from './util.js'

/** 超过这个长度的请求体在解析前就拒绝。 */
const MAX_BODY = 64 * 1024

/** 各平台下回环地址的写法。 */
const LOOPBACK = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1'])

/**
 * 委托宿主的信任判定。
 *
 * 三种结果必须区分清楚，否则会在「没有判定者」和「判定者说放行」之间
 * 混为一谈，从而误把可信的远程主机挡在门外（或反过来放行本应拒绝的来源）：
 *
 *   - `{ kind: 'allow' }`  宿主明确放行：信任主机表、非跨站、cookie 均已通过，
 *                          此时不再施加「仅回环」，否则可信主机永远用不了面板；
 *   - `{ kind: 'deny' }`   宿主明确拒绝，按它给的状态码回绝；
 *   - `{ kind: 'absent' }` 没有可委托的服务或判定抛错：由本地围栏（仅回环）兜底。
 *
 * @param {import('node:http').IncomingMessage} req
 * @param {() => unknown} readConnection
 */
function hostVerdict(req, readConnection) {
  let service
  try {
    service = readConnection()
  } catch {
    // 服务在组合中或已卸载时 ctx.get 可能抛；按「没有判定者」处理。
    return { kind: 'absent' }
  }
  if (service === null || typeof service !== 'object') return { kind: 'absent' }
  if (typeof service.requestRejection !== 'function') return { kind: 'absent' }
  let verdict
  try {
    // 成员调用：宿主方法依赖 this（信任主机表、cookie 校验器），不能抽出来单调。
    verdict = service.requestRejection(req)
  } catch {
    return { kind: 'absent' }
  }
  if (verdict === undefined) return { kind: 'allow' }
  if (verdict === 401) {
    return { kind: 'deny', status: 401, code: 'BROWSER_SESSION', message: '需要已登录的浏览器会话' }
  }
  return { kind: 'deny', status: 403, code: 'UNTRUSTED_AUTHORITY', message: '该来源没有访问面板的权限' }
}

/** 对端是否为回环地址。 */
function isLoopback(req) {
  const address = req.socket?.remoteAddress
  if (typeof address !== 'string') return false
  if (LOOPBACK.has(address)) return true
  return address.startsWith('127.')
}

/** 请求看起来是否来自同源。 */
function sameOrigin(req) {
  const site = req.headers['sec-fetch-site']
  if (typeof site === 'string' && site !== 'same-origin' && site !== 'none') return false
  const origin = req.headers.origin
  if (typeof origin !== 'string' || origin === '') return true
  const host = req.headers.host
  if (typeof host !== 'string') return false
  try {
    return new URL(origin).host === host
  } catch {
    return false
  }
}

/** 写一个带加固头的 JSON 响应。 */
function sendJson(res, status, body) {
  const payload = JSON.stringify(body)
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
    'x-content-type-options': 'nosniff',
  })
  res.end(payload)
}

/** 一个可映射到状态码与错误码的拒绝。 */
class RouteError extends Error {
  constructor(status, message, code) {
    super(message)
    this.status = status
    this.code = code
  }
}

/** 读取并解析有长度上限的 JSON 请求体。 */
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0
    const chunks = []
    req.on('data', (chunk) => {
      size += chunk.length
      if (size > MAX_BODY) {
        reject(new RouteError(413, '请求体过大', 'BODY_TOO_LARGE'))
        req.destroy()
        return
      }
      chunks.push(chunk)
    })
    req.on('end', () => {
      if (chunks.length === 0) {
        resolve({})
        return
      }
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'))
        if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
          reject(new RouteError(400, '请求体必须是 JSON 对象', 'BAD_BODY'))
          return
        }
        resolve(parsed)
      } catch {
        reject(new RouteError(400, '请求体不是合法 JSON', 'BAD_BODY'))
      }
    })
    req.on('error', reject)
  })
}

/** 把存储层或密钥箱的异常翻成 400 并给出可读原因。 */
function asRouteError(error) {
  if (error instanceof RouteError) return error
  const message = describeError(error)
  if (/锁定/.test(message)) return new RouteError(423, message, 'LOCKED')
  return new RouteError(400, message, 'INVALID')
}

/** 取一个必填的非空字符串字段。 */
function requireText(body, field) {
  const value = text(body[field])
  if (value === undefined) throw new RouteError(400, `缺少字段 "${field}"`, 'MISSING_FIELD')
  return value
}

/** 把生效配置投影给面板页脚。 */
function shapeConfig(config) {
  return {
    protection: config.protection,
    defaultPolicy: config.defaultPolicy,
    allowAgentDelete: config.allowAgentDelete,
    maxEntries: config.maxEntries,
    directory: config.directory,
  }
}

/** 端点表；`path` 相对前缀，`methods` 是方法白名单。 */
const ROUTES = [
  {
    path: '/status',
    methods: ['GET'],
    handle: ({ service }) => ({
      // 前端要的是扁平结构，这里直接铺开，避免多一层嵌套。
      ...service.store.status(),
      config: shapeConfig(service.config),
    }),
  },
  {
    path: '/unlock',
    methods: ['POST'],
    handle: ({ service, body }) => {
      const passphrase = requireText(body, 'passphrase')
      const result = service.unlock(passphrase)
      if (!result.ok) throw new RouteError(403, result.message ?? '解锁失败', 'UNLOCK_FAILED')
      return result
    },
  },
  {
    path: '/lock',
    methods: ['POST'],
    handle: ({ service }) => service.lock(),
  },
  {
    path: '/unlock-keyring',
    methods: ['POST'],
    handle: async ({ service }) => service.unlockWithKeyring(),
  },
  {
    // 给已有密钥箱加口令（第二把锁）。密钥箱本身由插件初始化时自动建立，
    // 所以这里不做「新建」，只做「加锁」。
    path: '/passphrase',
    methods: ['POST'],
    handle: ({ service, body }) => {
      const passphrase = requireText(body, 'passphrase')
      if (passphrase.length < 8) throw new RouteError(400, '口令至少 8 位', 'WEAK_PASSPHRASE')
      return service.addPassphrase(passphrase)
    },
  },
  {
    path: '/entries',
    methods: ['GET'],
    handle: ({ service }) => ({
      status: service.store.status(),
      entries: service.vault.locked ? [] : service.store.listEntries(),
    }),
  },
  {
    path: '/entry/save',
    methods: ['POST'],
    handle: ({ service, body }) => ({
      entry: service.saveSecret(body.entry ?? body, 'user'),
      status: service.store.status(),
    }),
  },
  {
    path: '/entry/delete',
    methods: ['POST'],
    handle: ({ service, body }) => {
      const id = requireText(body, 'id')
      if (service.vault.locked) throw new RouteError(423, '密钥箱已锁定', 'LOCKED')
      return { removed: service.store.deleteEntry(id, 'user'), status: service.store.status() }
    },
  },
  {
    // 任何一次消息明文查看都可能触发系统认证（Touch ID / 登录密码），
    // 所以这里是 async，并且要把「认证被拒」和「口令不对」区分开：
    // 前者回 403 让面板提示重试，后者也是 403，但原因不同。
    path: '/entry/reveal',
    methods: ['POST'],
    handle: async ({ service, body }) => {
      const id = requireText(body, 'id')
      const result = await service.revealForHuman(id, text(body.passphrase))
      if (!result.ok) {
        const status = result.code === 'passphrase-wrong' || result.code === 'auth-required' ? 403 : 400
        throw new RouteError(status, result.message ?? '拒绝查看', result.code)
      }
      return result
    },
  },
  {
    // 面板在「批准 agent 申请」这类动作前主动要一次身份确认。
    path: '/confirm',
    methods: ['POST'],
    handle: async ({ service, body }) => {
      const purpose = text(body.purpose) ?? 'dsh-sign 确认是你本人'
      const result = await service.confirmHuman(purpose)
      if (result.ok !== true) throw new RouteError(403, result.message ?? '系统认证未通过', result.code)
      return { ok: true, code: result.code }
    },
  },
  {
    path: '/entry/policy',
    methods: ['POST'],
    handle: ({ service, body }) => {
      const id = requireText(body, 'id')
      const policy = requireText(body, 'policy')
      if (service.vault.locked) throw new RouteError(423, '密钥箱已锁定', 'LOCKED')
      const entry = service.store.rawEntry(id)
      if (entry === undefined) throw new RouteError(404, '条目不存在', 'NOT_FOUND')
      // 权限是唯一只有人能改的字段：走存储层保存以复用归一化与审计。
      const saved = service.store.saveEntry(
        {
          id,
          name: entry.name,
          kind: entry.kind,
          policy,
          ...(entry.username === undefined ? {} : { username: entry.username }),
        },
        'user',
      )
      return { entry: saved }
    },
  },
  {
    path: '/entry/grant',
    methods: ['POST'],
    handle: ({ service, body }) => {
      const id = requireText(body, 'id')
      const sessionId = requireText(body, 'sessionId')
      if (service.vault.locked) throw new RouteError(423, '密钥箱已锁定', 'LOCKED')
      const minutes = Number.isFinite(body.minutes) ? Math.max(0, Math.trunc(body.minutes)) : 0
      const uses = Number.isFinite(body.uses) ? Math.max(0, Math.trunc(body.uses)) : 0
      const grant = service.store.setGrant(
        id,
        sessionId,
        { expiresAt: minutes === 0 ? 0 : Date.now() + minutes * 60_000, remainingUses: uses },
        'user',
      )
      return { grant }
    },
  },
  {
    path: '/entry/revoke',
    methods: ['POST'],
    handle: ({ service, body }) => {
      const id = requireText(body, 'id')
      const sessionId = requireText(body, 'sessionId')
      if (service.vault.locked) throw new RouteError(423, '密钥箱已锁定', 'LOCKED')
      return { revoked: service.store.clearGrant(id, sessionId, 'user') }
    },
  },
  {
    path: '/requests',
    methods: ['GET'],
    handle: ({ service }) => ({ requests: service.vault.locked ? [] : service.store.listRequests() }),
  },
  {
    path: '/request/decide',
    methods: ['POST'],
    handle: async ({ service, body }) => {
      const id = requireText(body, 'requestId')
      const decision = text(body.decision) === 'approve' ? 'approve' : 'deny'
      if (service.vault.locked) throw new RouteError(423, '密钥箱已锁定', 'LOCKED')
      // 批准等于把一条密钥交给 agent：这是唯一会「扩权」的人工动作，
      // 所以先让它过一次系统认证；拒绝不需要（少一道麻烦没有任何收益）。
      if (decision === 'approve') {
        const confirmed = await service.confirmHuman('批准 agent 读取一条密钥')
        if (confirmed.ok !== true) {
          throw new RouteError(403, confirmed.message ?? '系统认证未通过', confirmed.code ?? 'auth-required')
        }
      }
      const minutes = Number.isFinite(body.minutes) ? Math.max(0, Math.trunc(body.minutes)) : 15
      const uses = Number.isFinite(body.uses) ? Math.max(0, Math.trunc(body.uses)) : 0
      return service.store.decideRequest(
        id,
        decision,
        'user',
        decision === 'approve'
          ? { expiresAt: minutes === 0 ? 0 : Date.now() + minutes * 60_000, remainingUses: uses }
          : {},
      )
    },
  },
  {
    path: '/audit',
    methods: ['GET'],
    handle: ({ service, url }) => {
      const limit = Number.parseInt(String(url.searchParams.get('limit') ?? ''), 10)
      return { rows: service.vault.locked ? [] : service.store.listAudit(Number.isFinite(limit) ? limit : 100) }
    },
  },
]

/**
 * 分发一次面板请求。
 *
 * @param {{ req: import('node:http').IncomingMessage, res: import('node:http').ServerResponse, service: object, prefix: string, readConnection?: () => unknown }} options
 */
export async function handlePanelRequest(options) {
  const { req, res, service, prefix, readConnection } = options
  try {
    // 先问宿主的权威判定；只有它缺席时才用本地围栏。
    const verdict = typeof readConnection === 'function' ? hostVerdict(req, readConnection) : { kind: 'absent' }
    if (verdict.kind === 'deny') {
      sendJson(res, verdict.status, { error: verdict.message, code: verdict.code })
      return
    }
    if (verdict.kind === 'absent') {
      if (!isLoopback(req)) {
        sendJson(res, 403, { error: 'Secrets 面板只允许从本机访问', code: 'LOOPBACK_ONLY' })
        return
      }
      if (!sameOrigin(req)) {
        sendJson(res, 403, { error: '拒绝跨站请求', code: 'CROSS_SITE' })
        return
      }
    }
    const url = new URL(req.url ?? '/', 'http://localhost')
    const suffix = url.pathname.slice(prefix.length) || '/'
    const route = ROUTES.find((candidate) => candidate.path === suffix)
    if (route === undefined) {
      sendJson(res, 404, { error: `没有这个接口：${suffix}`, code: 'NO_ROUTE' })
      return
    }
    const method = (req.method ?? 'GET').toUpperCase()
    if (!route.methods.includes(method)) {
      res.setHeader('allow', route.methods.join(', '))
      sendJson(res, 405, { error: `${method} 不允许`, code: 'METHOD' })
      return
    }
    // 初始化（生成密钥对、写系统钥匙串、迁移旧格式）是异步的；先等它完成，
    // 否则第一条请求可能读到还没解锁的密钥箱。
    if (typeof service.store?.whenReady === 'function') await service.store.whenReady()
    const body = method === 'POST' ? await readBody(req) : {}
    const payload = await route.handle({ service, body, url, req })
    sendJson(res, 200, payload)
  } catch (error) {
    const mapped = asRouteError(error)
    if (!res.headersSent) sendJson(res, mapped.status, { error: mapped.message, code: mapped.code ?? 'ERROR' })
    else res.end()
  }
}
