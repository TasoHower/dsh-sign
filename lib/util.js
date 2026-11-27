/**
 * dsh-sign —— 宿主侧通用小工具。
 *
 * 刻意不依赖任何 DSH 包：这个 bundle 要装进任意 profile，宿主半段不该
 * 引入 profile 解析不到的包。这里只用 Node 内置能力。
 *
 * @module dsh-sign/util
 */
import { randomBytes } from 'node:crypto'
import os from 'node:os'
import path from 'node:path'

/** 与部署一致地解析 harness home：环境变量优先，其次 ~/.dsh。 */
export function resolveDshHome() {
  const fromEnv = process.env.DSH_HOME
  if (typeof fromEnv === 'string' && fromEnv.trim() !== '') return path.resolve(fromEnv)
  return path.join(os.homedir(), '.dsh')
}

/** 展开开头的 `~`，让配置里的路径写法贴近 shell 习惯。 */
export function expandHome(input) {
  if (input === '~') return os.homedir()
  if (input.startsWith('~/') || input.startsWith('~\\')) return path.join(os.homedir(), input.slice(2))
  return input
}

/** 生成一个带前缀、不可猜的标识。 */
export function newId(prefix) {
  return `${prefix}_${randomBytes(8).toString('hex')}`
}

/** 转成去空白的字符串；空白返回 undefined。 */
export function text(value) {
  if (typeof value !== 'string') return undefined
  const trimmed = value.trim()
  return trimmed === '' ? undefined : trimmed
}

/** 取值必须落在允许集合内，否则回落默认值。 */
export function oneOf(value, allowed, fallback) {
  return allowed.includes(value) ? value : fallback
}

/** 把取值夹到 `[min, max]` 的整数区间。 */
export function clampInt(value, fallback, min, max) {
  const parsed = typeof value === 'number' ? value : Number.parseInt(String(value ?? ''), 10)
  if (!Number.isFinite(parsed)) return fallback
  return Math.min(max, Math.max(min, Math.trunc(parsed)))
}

/** 布尔型配置的宽松解析，缺省时用 fallback。 */
export function flag(value, fallback) {
  if (typeof value === 'boolean') return value
  if (value === 'true') return true
  if (value === 'false') return false
  return fallback
}

/** 字符串列表归一化：去空白、去空项、去重、保留顺序。 */
export function stringList(value, limit = 24) {
  const source = Array.isArray(value) ? value : typeof value === 'string' ? value.split(/[,，\s]+/) : []
  const out = []
  for (const item of source) {
    const clean = text(typeof item === 'string' ? item : String(item ?? ''))
    if (clean === undefined) continue
    if (out.includes(clean)) continue
    out.push(clean)
    if (out.length >= limit) break
  }
  return out
}

/** 给界面看的掩码：足够长时保留首尾少量字符。 */
export function maskSecret(value) {
  const points = Array.from(String(value ?? ''))
  if (points.length === 0) return ''
  if (points.length <= 8) return '•'.repeat(Math.max(4, points.length))
  return `${points.slice(0, 2).join('')}${'•'.repeat(Math.min(24, points.length - 6))}${points.slice(-4).join('')}`
}

/** 把未知错误压成一行可读文本。 */
export function describeError(error) {
  if (error instanceof Error) return error.message
  return String(error)
}
