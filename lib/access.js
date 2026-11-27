/**
 * dsh-sign —— 访问闸门：对某个条目、某个 Session，一次性判定现在能不能把值交出去。
 *
 * 闸门就是这个插件的重点，所以整个流程在这里写一遍，而不是在工具、HTTP
 * 路由和面板里各自再推一遍：
 *
 *   1. `deny`  → 拒绝。既不返回值也不排队；只有人能在面板里看。
 *   2. `auto`  → 放行，并记审计。
 *   3. `ask`   → 当前 Session 已持有有效授权（面板或上一次批准发的）就放行。
 *                否则向人征求一次决定：
 *                  a. 调用方是活跃 agent 且处在工具调用里时，走 Harness 的
 *                     提问面（userQuestions），人在会话里看到真实提示并作答；
 *                     人点「允许」之后还会再要一次系统级确认（Touch ID /
 *                     登录密码），因为点一下按钮的成本太低；
 *                  b. 该交互能力不可用，或人在时限内没回答，就把申请排进
 *                     面板队列，并告知调用方批准后再来。
 *
 * 只有第 3 条是交互路径，而且不会无限阻塞：实时等待有时限，排队有 TTL。
 *
 * @module dsh-sign/access
 */
import { describeError, text } from './util.js'

/** 实时审批的等待上限。 */
const INLINE_TIMEOUT_MS = 120_000

/** 实时审批的选项文案，和下面判定时使用的字面量必须一致。 */
const OPTION_ONCE = 'Allow once'
const OPTION_TIMED = 'Allow for 15 minutes'
const OPTION_DENY = 'Deny'

/** 15 分钟授权窗口。 */
const TIMED_GRANT_MS = 15 * 60_000

/**
 * 在对话内实时询问一个人：是否允许这个 agent 读取该条目。
 *
 * @returns {Promise<'allow-once'|'allow-timed'|'deny'|'unavailable'>}
 */
async function askInline(ctx, exec, entry, reason) {
  const questions = ctx.get('userQuestions')
  if (questions === undefined || typeof questions.askTimed !== 'function') return 'unavailable'
  const agent = exec?.agent
  const callId = exec?.callId
  // 没有活跃 agent 或没有工具调用身份时，提问面无法把人叫出来。
  if (agent === undefined || callId === undefined) return 'unavailable'
  const detail = [
    reason === undefined ? 'The agent asked for a stored secret.' : reason,
    entry.url === undefined ? undefined : `URL: ${entry.url}`,
    entry.username === undefined ? undefined : `Account: ${entry.username}`,
    entry.note === undefined ? undefined : `Note: ${entry.note}`,
  ]
    .filter((line) => line !== undefined)
    .join('\n')
  let answer
  try {
    answer = await questions.askTimed(
      {
        agent,
        signal: exec.signal,
        questions: [
          {
            id: 'dsh-sign-approve',
            header: 'Secret access',
            question: `Allow this agent to read "${entry.name}"?`,
            detail,
            options: [
              { label: OPTION_ONCE, description: 'Return the value for this call only.' },
              { label: OPTION_TIMED, description: 'Remember the approval for this session for 15 minutes.' },
              { label: OPTION_DENY, description: 'Refuse; keep the secret in the vault.' },
            ],
          },
        ],
      },
      callId,
      INLINE_TIMEOUT_MS,
    )
  } catch (error) {
    ctx.logger?.warn?.(`dsh-sign: 实时审批提示失败：${describeError(error)}`)
    return 'unavailable'
  }
  if (answer === null || typeof answer !== 'object') return 'unavailable'
  if (answer.pending === true) return 'unavailable'
  if (!Array.isArray(answer.answers)) return 'unavailable'
  const item = answer.answers.find((candidate) => candidate?.id === 'dsh-sign-approve')
  const selected = item?.selected?.[0]
  if (selected === undefined) return 'unavailable'
  if (selected === OPTION_ONCE) return 'allow-once'
  if (selected === OPTION_TIMED) return 'allow-timed'
  if (selected === OPTION_DENY) return 'deny'
  return 'unavailable'
}

/**
 * 判定一次读取。
 *
 * @param {object} options
 * @param {import('./store.js').SecretStore} options.store
 * @param {object} options.ctx 宿主插件上下文（用于取可选服务）。
 * @param {object} options.entry 原始条目。
 * @param {string} options.sessionId 发起方 Session。
 * @param {object} [options.exec] 工具执行上下文（从工具调用时传入）。
 * @param {string} [options.reason] 调用方的用途说明。
 * @param {string} [options.actor] `agent` 或 `user`。
 * @returns {Promise<{ decision: string, grant?: object, requestId?: string, message?: string, via?: string, oneShot?: boolean }>}
 */
export async function decideRead(options) {
  const { store, ctx, entry, sessionId, exec, reason, actor = 'agent' } = options

  if (entry.policy === 'deny') {
    store.record({
      action: 'secret.read',
      actor,
      entryId: entry.id,
      entryName: entry.name,
      sessionId,
      status: 'denied',
      detail: 'policy is deny',
    })
    return {
      decision: 'denied',
      message: `"${entry.name}" 的权限是 deny：只有人能在 Secrets 面板里查看。`,
    }
  }

  if (entry.policy === 'auto') {
    return { decision: 'allowed', via: 'policy:auto' }
  }

  const held = store.activeGrant(entry, sessionId)
  if (held !== undefined) {
    return { decision: 'allowed', grant: held.grant, via: `grant:${held.sessionId}` }
  }

  const ask = await askInline(ctx, exec, entry, reason)

  /**
   * 人点了「允许」还不足以放行。
   *
   * 对话里点一下按钮的成本太低：误点、屏幕没锁、别人顺手点，都会把一条
   * 生产密码交出去。所以人做出肯定回答之后，再要一次系统级确认
   * （Touch ID / Apple Watch / 登录密码），由操作系统自己验。
   *
   * 拒绝的回答不需要再验——少一道麻烦没有任何收益。
   */
  const needsSystemCheck = ask === 'allow-once' || ask === 'allow-timed'
  if (needsSystemCheck && typeof options.confirm === 'function') {
    const confirmed = await options.confirm(`允许 agent 读取密钥「${entry.name}」`)
    if (confirmed !== null && typeof confirmed === 'object' && confirmed.ok === false) {
      store.record({
        action: 'access.deny',
        actor: 'user',
        entryId: entry.id,
        entryName: entry.name,
        sessionId,
        status: 'denied',
        detail: `系统认证未通过：${confirmed.code ?? 'unknown'}`,
      })
      return {
        decision: 'denied',
        message: confirmed.message ?? '系统认证未通过，未放行。',
      }
    }
  }

  if (ask === 'allow-once') {
    store.record({
      action: 'access.approve',
      actor: 'user',
      entryId: entry.id,
      entryName: entry.name,
      sessionId,
      status: 'ok',
      detail: '实时批准，单次',
    })
    return { decision: 'allowed', via: 'inline:once', oneShot: true }
  }
  if (ask === 'allow-timed') {
    store.setGrant(entry.id, sessionId, { expiresAt: Date.now() + TIMED_GRANT_MS, remainingUses: 0 }, 'user')
    store.record({
      action: 'access.approve',
      actor: 'user',
      entryId: entry.id,
      entryName: entry.name,
      sessionId,
      status: 'ok',
      detail: '实时批准，15 分钟',
    })
    return { decision: 'allowed', via: 'inline:timed' }
  }
  if (ask === 'deny') {
    store.record({
      action: 'access.deny',
      actor: 'user',
      entryId: entry.id,
      entryName: entry.name,
      sessionId,
      status: 'denied',
      detail: '实时拒绝',
    })
    return { decision: 'denied', message: `用户拒绝了 "${entry.name}" 的访问。` }
  }

  // 没有可用的交互面：把申请排进队列，让人在面板批准后 agent 重试。
  const request = store.requestAccess(entry, sessionId, reason)
  return {
    decision: 'pending',
    requestId: request.id,
    message: `"${entry.name}" 需要授权。申请已排进 Secrets 面板队列；请让用户在那里批准，然后再调用一次本工具。`,
  }
}

/** 把调用方参数解析成唯一条目，并把存储层的判定翻成可读消息。 */
export function resolveEntry(store, query) {
  const found = store.find(query)
  if (found.entry !== undefined) return found
  if (found.error === 'ambiguous') {
    const names = found.candidates.map((candidate) => `"${candidate.name}" (${candidate.id})`).join('、')
    return {
      error: 'ambiguous',
      message: `"${text(query)}" 匹配到多个密钥：${names}。请传精确的 id。`,
    }
  }
  return {
    error: 'not_found',
    message: `没有匹配 "${text(query)}" 的密钥。可以先用 secret_list 看看存了什么。`,
  }
}

/** 组装一次揭示返回的值。 */
export function revealValue(entry) {
  const value = {}
  if (entry.secret !== undefined) value.secret = entry.secret
  if (entry.env !== undefined) value.env = { ...entry.env }
  return value
}
