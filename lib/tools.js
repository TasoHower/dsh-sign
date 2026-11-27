/**
 * dsh-sign —— 面向模型的工具。
 *
 * 几个要点先写清楚：
 *
 *   - `secret_list` 是发现路径：只给元数据，永不返回值，模型因此可以在不碰
 *     密钥的前提下判断「是不是已经有人存过」。
 *   - `secret_get` 是唯一的揭示入口，且必须过访问闸门；被拒绝时返回普通的
 *     结果（带可执行提示），不抛异常，这样回合还能继续。
 *   - `secret_save` 之所以存在，是因为用户要 agent 顺手把环境信息记下来。
 *     它可以新建条目、可以改备注/URL/账号，但既不能把已有条目的权限提到
 *     `auto`，也不能删东西——这两件事都等于自己给自己扩权。
 *   - 所有工具都返回有界 JSON，细节留在密钥箱里。
 *
 * 参数用 Harness 的作者 DSL（逐属性 `required: true`）；结果 schema 用原始
 * JSON Schema（逐对象 `required: [...]`），这是两边都接受的强制子集。
 *
 * @module dsh-sign/tools
 */
import { decideRead, resolveEntry, revealValue } from './access.js'
import { text } from './util.js'

/** 把揭示结果渲染成模型读到的文本。 */
function renderReveal(value) {
  if (value.decision !== 'allowed') {
    return [{ type: 'text', text: value.message ?? '未获得密钥访问授权。' }]
  }
  const lines = [`密钥：${value.name}`]
  if (value.username !== undefined) lines.push(`账号：${value.username}`)
  if (value.url !== undefined) lines.push(`地址：${value.url}`)
  if (value.note !== undefined) lines.push(`说明：${value.note}`)
  if (value.secret !== undefined) lines.push(`值：${value.secret}`)
  if (value.env !== undefined) {
    lines.push('环境变量：')
    for (const [key, entryValue] of Object.entries(value.env)) lines.push(`  ${key}=${entryValue}`)
  }
  if (value.via !== undefined) lines.push(`（授权方式：${value.via}）`)
  return [{ type: 'text', text: lines.join('\n') }]
}

/** 把被拒绝的揭示收拢成声明的结果形状。 */
function refusedReveal(decision, message, extra = {}) {
  return { decision, message, ...extra }
}

/**
 * 注册全部密钥工具。
 *
 * @param {object} ctx 宿主插件上下文（必须已有 `tools`）。
 * @param {{ store: import('./store.js').SecretStore, config: object, service: object }} deps
 */
export function registerSecretTools(ctx, deps) {
  const { store, config, service } = deps

  /**
   * 每个工具执行前都先等初始化完成。
   *
   * 初始化里包含「生成 X25519 密钥对 + 把私钥写进系统钥匙串」这类异步动作，
   * 而工具注册是同步的；没有这道等待，第一个读到密钥箱的调用可能撞上还没
   * 建好的箱子。`whenReady` 从不抛错（失败记在 vault.lastError 上）。
   */
  const ready = () => (typeof store.whenReady === 'function' ? store.whenReady() : Promise.resolve())

  /* --------------------------------------------------------- secret_list */

  ctx.tools.register({
    name: 'secret_list',
    description:
      'List stored secrets (name, account, URL, tags, access policy and masked preview). Never returns a value. Use it to discover what is available before calling secret_get.',
    parameters: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Optional filter matched against name, tag, URL and account.' },
        policy: {
          type: 'string',
          enum: ['auto', 'ask', 'deny'],
          description: 'Only list entries with this access policy.',
        },
      },
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          vault: { type: 'string' },
          count: { type: 'number' },
          entries: {
            type: 'array',
            items: {
              type: 'object',
              properties: {
                id: { type: 'string' },
                name: { type: 'string' },
                kind: { type: 'string' },
                policy: { type: 'string' },
                username: { type: 'string' },
                url: { type: 'string' },
                tags: { type: 'array', items: { type: 'string' } },
                secretPreview: { type: 'string' },
                envKeys: { type: 'array', items: { type: 'string' } },
                granted: { type: 'boolean' },
              },
              required: ['id', 'name', 'kind', 'policy'],
              additionalProperties: false,
            },
          },
          message: { type: 'string' },
        },
        required: ['vault', 'count', 'entries'],
        additionalProperties: false,
      },
      render: (_args, value) => {
        if (value.entries.length === 0) {
          return [{ type: 'text', text: value.message ?? '还没有存储任何密钥。' }]
        }
        const rows = value.entries.map((entry) => {
          const parts = [`- ${entry.name} [${entry.policy}] (${entry.kind})`]
          if (entry.username !== undefined) parts.push(`账号 ${entry.username}`)
          if (entry.url !== undefined) parts.push(entry.url)
          if (entry.secretPreview !== undefined) parts.push(entry.secretPreview)
          if (entry.envKeys !== undefined && entry.envKeys.length > 0) parts.push(`变量：${entry.envKeys.join(', ')}`)
          if (entry.granted === true) parts.push('本会话已授权')
          parts.push(`id ${entry.id}`)
          return parts.join(' | ')
        })
        return [{ type: 'text', text: `共 ${value.count} 条：\n${rows.join('\n')}` }]
      },
    },
    async execute(args, exec) {
      await ready()
      const status = store.status()
      if (store.vault.locked) {
        return {
          vault: status.vault,
          count: 0,
          entries: [],
          message:
            status.needsPassphrase === true
              ? '密钥箱已锁定，请让用户在 Secrets 面板解锁。'
              : `密钥箱不可用${status.lastError === undefined ? '' : `：${status.lastError}`}。`,
        }
      }
      const entries = store.listEntries()
      const query = text(args.query)?.toLowerCase()
      const policy = text(args.policy)
      const sessionId = exec.agent?.id ?? 'unknown'
      const filtered = entries
        .filter((entry) => (policy === undefined ? true : entry.policy === policy))
        .filter((entry) => {
          if (query === undefined) return true
          const haystack = [entry.name, entry.url, entry.username, ...(entry.tags ?? [])]
            .filter((part) => typeof part === 'string')
            .join(' ')
            .toLowerCase()
          return haystack.includes(query)
        })
        .map((entry) => {
          const held = store.activeGrant(entry, sessionId)
          return {
            id: entry.id,
            name: entry.name,
            kind: entry.kind,
            policy: entry.policy,
            ...(entry.username === undefined ? {} : { username: entry.username }),
            ...(entry.url === undefined ? {} : { url: entry.url }),
            ...(entry.tags === undefined ? {} : { tags: entry.tags }),
            ...(entry.secretPreview === undefined ? {} : { secretPreview: entry.secretPreview }),
            ...(entry.envKeys === undefined ? {} : { envKeys: entry.envKeys }),
            granted: held !== undefined,
          }
        })
      return { vault: status.vault, count: filtered.length, entries: filtered }
    },
  })

  /* ---------------------------------------------------------- secret_get */

  ctx.tools.register({
    name: 'secret_get',
    description:
      'Reveal one stored secret by id or name. The access policy decides: auto returns it immediately; ask requires the user to approve (prompted in the conversation, or queued in the Secrets panel for you to retry after); deny always refuses. Never write the value into a file or a message that outlives the task.',
    parameters: {
      type: 'object',
      properties: {
        name: {
          type: 'string',
          description: 'Entry id or name. A unique name fragment also matches.',
        },
        reason: {
          type: 'string',
          description: 'One short sentence shown to the user in the approval prompt: what you need it for.',
        },
        include_secret: {
          type: 'boolean',
          description: 'Set false to fetch only the account, URL, note and environment, without the value.',
        },
      },
      required: ['name'],
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          decision: { type: 'string', enum: ['allowed', 'denied', 'pending', 'missing'] },
          name: { type: 'string' },
          kind: { type: 'string' },
          username: { type: 'string' },
          url: { type: 'string' },
          note: { type: 'string' },
          secret: { type: 'string' },
          env: { type: 'object', additionalProperties: true },
          via: { type: 'string' },
          requestId: { type: 'string' },
          message: { type: 'string' },
        },
        required: ['decision'],
        additionalProperties: false,
      },
      render: (_args, value) => renderReveal(value),
    },
    async execute(args, exec) {
      await ready()
      const status = store.status()
      if (store.vault.locked) {
        return refusedReveal(
          'denied',
          status.needsPassphrase === true
            ? '密钥箱已锁定，请让用户在 Secrets 面板解锁。'
            : `密钥箱不可用${status.lastError === undefined ? '' : `：${status.lastError}`}。`,
        )
      }
      const found = resolveEntry(store, args.name)
      if (found.entry === undefined) return refusedReveal('missing', found.message)
      const entry = found.entry
      const sessionId = exec.agent?.id ?? 'unknown'
      const verdict = await decideRead({
        store,
        ctx,
        entry,
        sessionId,
        exec,
        reason: text(args.reason),
        actor: 'agent',
        // 人在对话里点了「允许」之后还要过一次系统认证：点按钮的成本太低，
        // 真正的第二因素是系统自己验的那一次。
        confirm: (purpose) => service.confirmHuman(purpose),
      })
      if (verdict.decision !== 'allowed') {
        // 闸门自己已经记过 deny / 实时拒绝，这里只补记排队与缺项。
        if (verdict.decision === 'pending' || verdict.decision === 'missing') {
          store.record({
            action: 'secret.read',
            actor: 'agent',
            entryId: entry.id,
            entryName: entry.name,
            sessionId,
            status: verdict.decision,
            detail: verdict.message,
          })
        }
        return refusedReveal(verdict.decision, verdict.message ?? '未获得访问授权。', {
          name: entry.name,
          kind: entry.kind,
          ...(verdict.requestId === undefined ? {} : { requestId: verdict.requestId }),
        })
      }
      const includeSecret = args.include_secret !== false
      const revealed = includeSecret ? revealValue(entry) : {}
      // 单次批准不消耗授权；计数型授权每读一次扣一次。
      if (verdict.oneShot !== true) store.consumeGrant(entry.id, sessionId)
      store.markUsed(entry.id, 'agent', sessionId)
      return {
        decision: 'allowed',
        name: entry.name,
        kind: entry.kind,
        ...(entry.username === undefined ? {} : { username: entry.username }),
        ...(entry.url === undefined ? {} : { url: entry.url }),
        ...(entry.note === undefined ? {} : { note: entry.note }),
        ...revealed,
        ...(verdict.via === undefined ? {} : { via: verdict.via }),
      }
    },
  })

  /* --------------------------------------------------------- secret_save */

  ctx.tools.register({
    name: 'secret_save',
    description:
      'Store or correct one secret (password, token, private key, environment block, or note) so later tasks can use it. A new entry always starts with policy "ask", because a human decides what becomes freely readable. Pass id to update: omitting secret and env keeps the stored values while correcting the note, URL or account.',
    parameters: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Existing entry id to update. Omit to create a new entry.' },
        name: {
          type: 'string',
          description: 'Human-readable name, such as "pre5 MySQL" or "mergebot token".',
        },
        kind: {
          type: 'string',
          enum: ['password', 'token', 'private-key', 'env', 'note'],
          description: 'What sort of secret this is. Defaults to password; use env for environment variables.',
        },
        username: { type: 'string', description: 'Account, when the secret belongs to one.' },
        url: { type: 'string', description: 'Where the secret is used, such as a host or console URL.' },
        secret: { type: 'string', description: 'The password, token or key. Omit to keep the stored value.' },
        env: {
          type: 'object',
          additionalProperties: true,
          description: 'Environment variables to store with the entry, as a name-to-value object.',
        },
        note: {
          type: 'string',
          description: 'How to use it, which environment it belongs to, anything the next reader needs.',
        },
        tags: { type: 'array', items: { type: 'string' }, description: 'Short labels used by secret_list filters.' },
      },
      required: ['name'],
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          status: { type: 'string', enum: ['created', 'updated', 'refused'] },
          id: { type: 'string' },
          name: { type: 'string' },
          policy: { type: 'string' },
          message: { type: 'string' },
        },
        required: ['status'],
        additionalProperties: false,
      },
      render: (_args, value) => [
        { type: 'text', text: value.message ?? `${value.status} ${value.name ?? ''}`.trim() },
      ],
    },
    async execute(args) {
      await ready()
      if (store.vault.locked) {
        return { status: 'refused', message: '密钥箱已锁定，请让用户在 Secrets 面板解锁。' }
      }
      const editing = text(args.id)
      if (editing !== undefined && store.rawEntry(editing) === undefined) {
        return { status: 'refused', message: `找不到 id 为 ${editing} 的条目。` }
      }
      const saved = service.saveSecret(
        {
          id: editing,
          name: args.name,
          kind: args.kind,
          username: args.username,
          url: args.url,
          secret: args.secret,
          env: args.env,
          note: args.note,
          tags: args.tags,
          // 新条目强制 ask；更新时交给 store 沿用旧权限（agent 不能改权限）。
          ...(editing === undefined ? { policy: 'ask' } : {}),
        },
        'agent',
      )
      const created = editing === undefined
      return {
        status: created ? 'created' : 'updated',
        id: saved.id,
        name: saved.name,
        policy: saved.policy,
        message: created
          ? `已保存 "${saved.name}"（权限 ask）。之后读取需要用户批准；用户可以在 Secrets 面板把它改成自动取用。`
          : `已更新 "${saved.name}"（权限 ${saved.policy}）。`,
      }
    },
  })

  /* ------------------------------------------------------- secret_delete */

  ctx.tools.register({
    name: 'secret_delete',
    description:
      'Remove one stored secret. Agent-side deletion is disabled by default because it destroys credentials the user relies on; when disabled this reports what to do instead.',
    parameters: {
      type: 'object',
      properties: { id: { type: 'string', description: 'Entry id to remove.' } },
      required: ['id'],
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          status: { type: 'string', enum: ['deleted', 'refused'] },
          message: { type: 'string' },
        },
        required: ['status', 'message'],
        additionalProperties: false,
      },
      render: (_args, value) => [{ type: 'text', text: value.message }],
    },
    async execute(args) {
      await ready()
      if (store.vault.locked) return { status: 'refused', message: '密钥箱已锁定。' }
      if (config.allowAgentDelete !== true) {
        return {
          status: 'refused',
          message: 'agent 侧删除已禁用。请让用户在 Secrets 面板里删除。',
        }
      }
      const entry = store.rawEntry(text(args.id) ?? '')
      if (entry === undefined) return { status: 'refused', message: `找不到 id 为 ${String(args.id)} 的条目。` }
      store.deleteEntry(entry.id, 'agent')
      return { status: 'deleted', message: `已删除 "${entry.name}"。` }
    },
  })

  /* ---------------------------------------------- secret_request_access */

  ctx.tools.register({
    name: 'secret_request_access',
    description:
      'Queue an approval request for one secret without waiting for it, so you can keep working while the user decides. Never returns the value; approve in the Secrets panel, then call secret_get.',
    parameters: {
      type: 'object',
      properties: {
        name: { type: 'string', description: 'Entry id or name.' },
        reason: { type: 'string', description: 'What you need it for; shown to the user.' },
      },
      required: ['name'],
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          status: { type: 'string', enum: ['queued', 'already-granted', 'refused'] },
          requestId: { type: 'string' },
          message: { type: 'string' },
        },
        required: ['status', 'message'],
        additionalProperties: false,
      },
      render: (_args, value) => [{ type: 'text', text: value.message }],
    },
    async execute(args, exec) {
      await ready()
      if (store.vault.locked) return { status: 'refused', message: '密钥箱已锁定。' }
      const found = resolveEntry(store, args.name)
      if (found.entry === undefined) return { status: 'refused', message: found.message }
      const sessionId = exec.agent?.id ?? 'unknown'
      if (found.entry.policy === 'deny') {
        return { status: 'refused', message: `"${found.entry.name}" 的权限是 deny，只有人能查看。` }
      }
      if (found.entry.policy === 'auto' || store.activeGrant(found.entry, sessionId) !== undefined) {
        return {
          status: 'already-granted',
          message: `"${found.entry.name}" 在本会话已可读取，直接调用 secret_get。`,
        }
      }
      const request = store.requestAccess(found.entry, sessionId, text(args.reason))
      return {
        status: 'queued',
        requestId: request.id,
        message: `已申请 "${found.entry.name}" 的访问权限。用户在 Secrets 面板批准后再调用 secret_get。`,
      }
    },
  })

  /* -------------------------------------------------------- secret_audit */

  ctx.tools.register({
    name: 'secret_audit',
    description: 'Show who read which secret and when, newest last.',
    parameters: {
      type: 'object',
      properties: { limit: { type: 'number', description: 'How many rows to return, 1-200. Defaults to 30.' } },
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          rows: {
            type: 'array',
            items: {
              type: 'object',
              properties: {
                at: { type: 'number' },
                action: { type: 'string' },
                entryName: { type: 'string' },
                actor: { type: 'string' },
                status: { type: 'string' },
                detail: { type: 'string' },
              },
              required: ['at', 'action'],
              additionalProperties: false,
            },
          },
        },
        required: ['rows'],
        additionalProperties: false,
      },
      render: (_args, value) => {
        if (value.rows.length === 0) return [{ type: 'text', text: '还没有审计记录。' }]
        const lines = value.rows.map((row) => {
          const when = new Date(row.at).toISOString().replace('T', ' ').slice(0, 19)
          return `- ${when} ${row.action} ${row.entryName ?? ''} [${row.status ?? 'ok'}] ${row.actor ?? ''}`.trim()
        })
        return [{ type: 'text', text: lines.join('\n') }]
      },
    },
    async execute(args) {
      await ready()
      if (store.vault.locked) return { rows: [] }
      const limit = Math.min(200, Math.max(1, Math.trunc(Number(args.limit ?? 30)) || 30))
      return {
        rows: store.listAudit(limit).map((row) => ({
          at: row.at,
          action: row.action,
          ...(row.entryName === undefined ? {} : { entryName: row.entryName }),
          ...(row.actor === undefined ? {} : { actor: row.actor }),
          ...(row.status === undefined ? {} : { status: row.status }),
          ...(row.detail === undefined ? {} : { detail: row.detail }),
        })),
      }
    },
  })
}
