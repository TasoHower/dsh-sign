/**
 * dsh-sign —— 把私钥放进操作系统自己的密钥存放处。
 *
 * 这一层解决的是「私钥不该躺在工作目录里」：口令模式之外，最自然的位置就是
 * 系统钥匙串/凭据管理器。三个平台各有一套官方工具，全都以子进程方式调用，
 * 不引入任何原生模块（插件要能直接装进任意 profile）：
 *
 *   macOS   /usr/bin/security（钥匙串）
 *   Linux   secret-tool（Secret Service / GNOME Keyring / KWallet）
 *   Windows DPAPI（PowerShell 的 ConvertFrom-SecureString，按用户加密）
 *
 * 三条实现纪律：
 *   1. **私钥不进 argv。** 命令行参数对其他进程可见（`ps`、进程列表），所以
 *      写入一律走 stdin：macOS 用 `security -i` 的交互命令、Linux 用
 *      `secret-tool store` 的 stdin、Windows 用 `[Console]::In.ReadToEnd()`。
 *   2. **不可用要如实报告，不猜。** 每次探测都返回具体后端与失败原因，面板
 *      据此告诉人「钥匙串被拒了，现在退化成 0600 文件」，而不是默默降级。
 *   3. **失败要可恢复。** 任何后端失败都抛带原因的错误，由上层决定回落到
 *      文件还是停下来等人确认。
 *
 * @module dsh-sign/keychain
 */
import { execFile } from 'node:child_process'

/** 子进程超时：钥匙串弹窗等待时不该永久挂住宿主。 */
const TIMEOUT_MS = 20_000

/** 统一跑一个子进程，返回 `{ code, stdout, stderr }`；不抛错。 */
function run(command, args, input) {
  return new Promise((resolve) => {
    const child = execFile(
      command,
      args,
      { timeout: TIMEOUT_MS, maxBuffer: 1024 * 1024, windowsHide: true },
      (error, stdout, stderr) => {
        resolve({
          code: error === null ? 0 : typeof error.code === 'number' ? error.code : 1,
          stdout: typeof stdout === 'string' ? stdout : '',
          stderr: typeof stderr === 'string' ? stderr : error === null ? '' : String(error.message ?? ''),
        })
      },
    )
    if (input !== undefined) {
      child.stdin?.end(input)
    } else {
      child.stdin?.end()
    }
  })
}

/** 十六进制编码：钥匙串交互命令按空白分词，十六进制不会有歧义。 */
function toHex(value) {
  return Buffer.from(String(value), 'utf8').toString('hex')
}

/** 去尾部空白（`security -w` 会补一个换行）。 */
function trimOutput(value) {
  return String(value).replace(/\r?\n$/, '')
}

/* --------------------------------------------------------------- macOS */

/**
 * macOS：/usr/bin/security。
 *
 * `keychainPath` 可选：指定时读写一个专门的钥匙串文件，而不是用户的登录
 * 钥匙串。自测用它建临时钥匙串，用户也可能想把密钥箱私钥和别的东西隔开。
 */
export function createMacKeychain(service, account, keychainPath) {
  const base = ['-s', service, '-a', account]
  const tail = keychainPath === undefined ? [] : [keychainPath]
  return {
    backend: 'macos-keychain',
    async available() {
      const probe = await run('/usr/bin/security', ['help'])
      if (probe.code !== 0) return { ok: false, reason: '/usr/bin/security 不可用' }
      return { ok: true }
    },
    async get() {
      const result = await run('/usr/bin/security', ['find-generic-password', ...base, '-w', ...tail])
      if (result.code !== 0) {
        // 44 = item not found，其余视为拒绝访问（Sandbox 下常见 EPERM）。
        return result.code === 44 ? { ok: false, missing: true } : { ok: false, reason: result.stderr.trim() }
      }
      return { ok: true, value: trimOutput(result.stdout) }
    },
    async set(value) {
      // 交互模式：命令行走 stdin，私钥因此不出现在任何进程参数里。
      // 显式钥匙串路径必须放在 -w/-X 之后，security 才把它当位置参数解析。
      const script = `add-generic-password -U ${base.join(' ')} -X ${toHex(value)}${keychainPath === undefined ? '' : ` ${keychainPath}`}\n`
      const result = await run('/usr/bin/security', ['-i'], script)
      if (result.code !== 0) return { ok: false, reason: (result.stderr || result.stdout).trim() }
      return { ok: true }
    },
    async remove() {
      const result = await run('/usr/bin/security', ['delete-generic-password', ...base, ...tail])
      return result.code === 0 || result.code === 44 ? { ok: true } : { ok: false, reason: result.stderr.trim() }
    },
  }
}

/* --------------------------------------------------------------- Linux */

/** Linux：secret-tool（Secret Service 的命令行入口）。 */
function createLinuxKeychain(service, account) {
  const attributes = ['service', service, 'account', account]
  return {
    backend: 'secret-service',
    async available() {
      const probe = await run('secret-tool', ['--version'])
      if (probe.code !== 0) return { ok: false, reason: 'secret-tool 未安装；可安装 libsecret-tools 或改用口令保护' }
      return { ok: true }
    },
    async get() {
      const result = await run('secret-tool', ['lookup', ...attributes])
      if (result.code !== 0) return { ok: false, missing: result.code === 1 }
      return { ok: true, value: trimOutput(result.stdout) }
    },
    async set(value) {
      // 私钥从 stdin 进，不进 argv。
      const result = await run('secret-tool', ['store', '--label', `${service} ${account}`, ...attributes], String(value))
      return result.code === 0 ? { ok: true } : { ok: false, reason: result.stderr.trim() }
    },
    async remove() {
      const result = await run('secret-tool', ['clear', ...attributes])
      return result.code === 0 ? { ok: true } : { ok: false, reason: result.stderr.trim() }
    },
  }
}

/* ------------------------------------------------------------- Windows */

/** Windows：DPAPI（按当前用户加密），经 PowerShell 调用。 */
function createWindowsKeychain(service, account) {
  const label = `${service}:${account}`
  /** 用环境变量传标签，避免标签里的特殊字符影响脚本。 */
  const env = { DSH_SIGN_LABEL: label }
  return {
    backend: 'windows-dpapi',
    async available() {
      const probe = await run('powershell', ['-NoProfile', '-NonInteractive', '-Command', '$PSVersionTable.PSVersion.Major'])
      if (probe.code !== 0) return { ok: false, reason: 'PowerShell 不可用' }
      return { ok: true }
    },
    async get() {
      const script = [
        '$ErrorActionPreference = "Stop"',
        '$path = Join-Path $env:LOCALAPPDATA "dsh-sign\\keys"',
        '$file = Join-Path $path (($env:DSH_SIGN_LABEL -replace "[^a-zA-Z0-9._-]", "_") + ".dpapi")',
        'if (-not (Test-Path $file)) { exit 44 }',
        '$encrypted = (Get-Content -Raw $file).Trim()',
        '$secure = ConvertTo-SecureString $encrypted',
        '$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)',
        'try { [Console]::Out.Write([Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)) }',
        'finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }',
      ].join('; ')
      const result = await run('powershell', ['-NoProfile', '-NonInteractive', '-Command', script])
      if (result.code === 44) return { ok: false, missing: true }
      if (result.code !== 0) return { ok: false, reason: result.stderr.trim() }
      return { ok: true, value: trimOutput(result.stdout) }
    },
    async set(value) {
      // 私钥经 stdin 进入 PowerShell，同样不进 argv。
      const script = [
        '$ErrorActionPreference = "Stop"',
        '$plain = [Console]::In.ReadToEnd()',
        '$secure = ConvertTo-SecureString $plain -AsPlainText -Force',
        '$encrypted = ConvertFrom-SecureString $secure',
        '$path = Join-Path $env:LOCALAPPDATA "dsh-sign\\keys"',
        'New-Item -ItemType Directory -Force -Path $path | Out-Null',
        '$file = Join-Path $path (($env:DSH_SIGN_LABEL -replace "[^a-zA-Z0-9._-]", "_") + ".dpapi")',
        'Set-Content -Path $file -Value $encrypted -NoNewline',
      ].join('; ')
      const result = await run('powershell', ['-NoProfile', '-NonInteractive', '-Command', script], String(value))
      return result.code === 0 ? { ok: true } : { ok: false, reason: result.stderr.trim() }
    },
    async remove() {
      const script = [
        '$path = Join-Path $env:LOCALAPPDATA "dsh-sign\\keys"',
        '$file = Join-Path $path (($env:DSH_SIGN_LABEL -replace "[^a-zA-Z0-9._-]", "_") + ".dpapi")',
        'if (Test-Path $file) { Remove-Item $file -Force }',
      ].join('; ')
      const result = await run('powershell', ['-NoProfile', '-NonInteractive', '-Command', script])
      return result.code === 0 ? { ok: true } : { ok: false, reason: result.stderr.trim() }
    },
  }
}

/**
 * 选中当前平台的后端。
 *
 * @param {{ service?: string, account?: string, keychainPath?: string }} options 条目定位信息。
 * @returns {{ backend: string, available(): Promise<{ok: boolean, reason?: string}>, get(): Promise<object>, set(v: string): Promise<object>, remove(): Promise<object> }}
 */
export function createKeychain(options = {}) {
  const service = options.service ?? 'dsh-sign'
  const account = options.account ?? 'vault-private-key'
  if (process.platform === 'darwin') return createMacKeychain(service, account, options.keychainPath)
  if (process.platform === 'win32') return createWindowsKeychain(service, account)
  return createLinuxKeychain(service, account)
}

/** 后端名字的本地化说明，面板直接用。 */
export const BACKEND_LABELS = {
  'macos-keychain': 'macOS 钥匙串',
  'windows-dpapi': 'Windows DPAPI（当前用户）',
  'secret-service': 'Linux Secret Service',
}
