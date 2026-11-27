/**
 * dsh-sign —— 系统级身份确认（macOS LocalAuthentication）。
 *
 * 面板里「点一下就能看明文」这件事本身就是个问题：手一滑、桌面没锁、别人
 * 坐在你机器前，一次点击就足够。所以最敏感的动作在服务端再加一道系统确认：
 * Touch ID / Apple Watch / 登录密码，由 macOS 自己弹、自己验。
 *
 * 为什么用 osascript + JXA 而不是原生模块：
 *   - 插件要能直接装进任意 profile，不该要求用户先编译一个 .node 模块；
 *   - `osascript` 是系统自带，`ObjC.import('LocalAuthentication')` 能直接
 *     调到 LAContext，语义与原生调用一致；
 *   - 认证由系统进程完成，本插件的进程里既不接触生物特征数据，也无法伪造
 *     一个「成功」——这正是它比在页面里再点一次 Checkbox 有意义的地方。
 *
 * 三条实现纪律：
 *   1. **不阻塞事件循环**：认证是异步子进程，宿主照常服务其它会话。
 *   2. **同一时刻只弹一个**：并发请求排队，否则会出现多个系统弹窗互相盖住。
 *   3. **超时即拒绝**：没等到结果就当拒绝，绝不因为「还没回应」而放行。
 *
 * @module dsh-sign/sysauth
 */
import { execFile } from 'node:child_process'
import { readFileSync, rmSync } from 'node:fs'
import { randomBytes } from 'node:crypto'
import { tmpdir } from 'node:os'
import path from 'node:path'

/** 认证等待上限：够慢的人按指纹、输密码，又不至于把请求挂死。 */
const AUTH_TIMEOUT_MS = 120_000

/**
 * 在 JXA 里跑的认证脚本。
 *
 * 结果通过 `run(argv)` 的返回值写到 stdout，同时也落一份到临时文件：
 * stdout 偶尔会被系统噪声污染（键盘布局警告等），文件是可靠的出口。
 *
 * `LAPolicyDeviceOwnerAuthentication` 而不是 `...BiometricsOnly`：后者在没有
 * Touch ID 的机器上直接不可用，而前者允许「指纹或登录密码」二选一，正好对应
 * 用户说的「输入密码或者验证指纹」。
 */
const AUTH_SCRIPT = `
function run(argv) {
  ObjC.import('Foundation')
  ObjC.import('LocalAuthentication')
  const outPath = String(argv[0])
  const reason = String(argv[1] || 'dsh-sign')
  const result = { ok: false, code: 'unknown', message: '' }
  let ctx = null
  try {
    ctx = $.LAContext.alloc.init
    const policy = $.LAPolicyDeviceOwnerAuthentication
    if (!ctx.canEvaluatePolicyError(policy, null)) {
      result.code = 'unavailable'
      result.message = '此设备没有可用的系统认证（未设置登录密码，或未启用 Touch ID）'
    } else {
      try { ctx.localizedCancelTitle = '取消' } catch (error) {}
      try { ctx.localizedFallbackTitle = '使用密码' } catch (error) {}
      let settled = false
      let granted = false
      let description = ''
      ctx.evaluatePolicyLocalizedReasonReply(policy, reason, (success, error) => {
        settled = true
        granted = success === true
        if (!granted) {
          try { description = String(error.localizedDescription.js) } catch (inner) { description = '认证未通过' }
        }
      })
      const deadline = Date.now() + 120000
      while (!settled && Date.now() < deadline) {
        $.NSRunLoop.currentRunLoop.runModeBeforeDate($.NSDefaultRunLoopMode, $.NSDate.dateWithTimeIntervalSinceNow(0.05))
      }
      if (!settled) {
        result.code = 'timeout'
        result.message = '等待系统认证超时'
        try { ctx.invalidate() } catch (error) {}
      } else if (granted) {
        result.ok = true
        result.code = 'ok'
      } else {
        result.code = 'denied'
        result.message = description || '认证未通过'
      }
    }
  } catch (error) {
    result.code = 'error'
    result.message = String(error)
  }
  const text = JSON.stringify(result)
  try {
    $.NSString.alloc.initWithUTF8String(text)
      .writeToFileAtomicallyEncodingError(outPath, true, $.NSUTF8StringEncoding, null)
  } catch (writeError) {}
  return text
}
`

/**
 * 一条串行队列：同一个进程里同一时刻只弹一个系统认证框。
 *
 * 不排队的话，用户连点两次「查看」会出现两个叠在一起的系统弹窗，第二个人
 * 关掉第一个时结果就乱了。
 */
let queue = Promise.resolve()

/**
 * 请求一次系统身份确认。
 *
 * @param {{ reason: string, timeoutMs?: number, platform?: string, logger?: { warn(m: string): void } }} options
 * @returns {Promise<{ ok: boolean, code: string, message?: string }>}
 */
export function verifyWithSystem(options) {
  const platform = options.platform ?? process.platform
  const run = async () => {
    if (platform !== 'darwin') {
      return { ok: false, code: 'unsupported', message: '系统级身份确认目前只在 macOS 上可用' }
    }
    return runMacAuth(options)
  }
  const task = queue.then(run, run)
  // 让队列在失败后继续可用。
  queue = task.then(
    () => undefined,
    () => undefined,
  )
  return task
}

/** 真正跑一次 osascript。 */
function runMacAuth(options) {
  const logger = options.logger
  const timeoutMs = options.timeoutMs ?? AUTH_TIMEOUT_MS
  const resultPath = path.join(tmpdir(), `dsh-sign-auth-${randomBytes(8).toString('hex')}.json`)
  const reason = typeof options.reason === 'string' && options.reason !== '' ? options.reason : 'dsh-sign 需要确认是你本人'
  return new Promise((resolve) => {
    execFile(
      '/usr/bin/osascript',
      ['-l', 'JavaScript', '-e', AUTH_SCRIPT, resultPath, reason],
      { timeout: timeoutMs, killSignal: 'SIGKILL', windowsHide: true, maxBuffer: 256 * 1024 },
      (error, stdout) => {
        const cleanup = () => {
          try {
            rmSync(resultPath, { force: true })
          } catch {
            // 临时文件清不掉不影响结论。
          }
        }
        // 1) 优先读结果文件：stdout 可能被系统警告掺进噪声。
        let parsed
        try {
          parsed = JSON.parse(readFileSync(resultPath, 'utf8'))
        } catch {
          // 2) 退化到 stdout。
          const trimmed = typeof stdout === 'string' ? stdout.trim() : ''
          const start = trimmed.lastIndexOf('{"ok"')
          if (start >= 0) {
            try {
              parsed = JSON.parse(trimmed.slice(start))
            } catch {
              parsed = undefined
            }
          }
        }
        cleanup()
        if (parsed !== undefined && typeof parsed === 'object') {
          if (parsed.ok === true) return resolve({ ok: true, code: 'ok' })
          return resolve({
            ok: false,
            code: typeof parsed.code === 'string' ? parsed.code : 'denied',
            message: typeof parsed.message === 'string' ? parsed.message : undefined,
          })
        }
        // 没有可用结果：被超时杀掉，或 osascript 本身失败。两者都按拒绝处理。
        if (error !== null && error.killed === true) {
          return resolve({ ok: false, code: 'timeout', message: '等待系统认证超时' })
        }
        logger?.warn?.(`dsh-sign: 系统认证不可用：${error === null ? '没有返回结果' : String(error.message)}`)
        return resolve({ ok: false, code: 'error', message: '系统认证没有返回结果' })
      },
    )
  })
}

/**
 * 把一次认证结果翻成给人看的一句话。
 *
 * @param {{ ok: boolean, code: string, message?: string }} result
 */
export function describeAuthFailure(result) {
  if (result.code === 'denied') return result.message === undefined ? '系统认证未通过' : `系统认证未通过：${result.message}`
  if (result.code === 'timeout') return '系统认证超时，请重试'
  if (result.code === 'unavailable') return result.message ?? '此设备当前无法进行系统认证'
  if (result.code === 'unsupported') return result.message ?? '系统级身份确认只在 macOS 上可用'
  return result.message === undefined ? '系统认证失败' : `系统认证失败：${result.message}`
}
