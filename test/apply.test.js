/**
 * dsh-sign —— `apply()` 的装配测试。
 *
 * 专门盯一类真实事故：**服务在 apply 时还没组合完成**。
 *
 * 曾经的现象：插件加载正常、secret_* 工具都在，但面板所有请求 404，
 * 而且没有任何日志指向原因。根因是路由用 `ctx.get('webServer')` 一次性探查——
 * 那一刻 webServer 尚未就位就返回 undefined，于是路由永远不注册；而这个顺序
 * 会随每次重启变化，所以表现为「昨天还好、今天 404」。
 *
 * 这里用假 ctx 复现两种顺序，断言路由在两种情况下都会注册：
 *   - webServer 一开始就可用；
 *   - webServer 直到 `ctx.inject` 回调时才可用（事故现场）。
 *
 * 运行：node test/apply.test.js
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

const roots = []
function tempRoot() {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'dsh-sign-apply-'))
  roots.push(dir)
  return dir
}

let failures = 0
async function test(name, body) {
  try {
    await body()
    console.log(`  ok   ${name}`)
  } catch (error) {
    failures += 1
    console.error(`  FAIL ${name}`)
    console.error(`       ${error instanceof Error ? error.stack : String(error)}`)
  }
}

/**
 * 造一个最小 ctx。
 *
 * `webServerAtApply` 决定事故现场还是正常顺序：
 *   - true  ：`ctx.get('webServer')` 一开始就能拿到；
 *   - false ：只有 `ctx.inject` 的回调里才有（服务稍后才组合完成）。
 *
 * 注意即使为 true，真实 DSH 里也完全可能走 inject 路径，所以两种都测。
 */
function makeCtx(options = {}) {
  const seen = { tools: [], routes: [], effects: [], sections: [], injections: [], warnings: [] }
  const webServer = {
    register(route) {
      seen.routes.push(route)
      return () => {}
    },
  }
  const systemPrompt = {
    section(section) {
      seen.sections.push(section)
      return () => {}
    },
    getSectionOrder() {
      return 2800
    },
  }

  const ctx = {
    logger: {
      info() {},
      debug() {},
      warn: (message) => seen.warnings.push(String(message)),
    },
    effect(fn, label) {
      seen.effects.push(label)
      const disposer = fn()
      return disposer
    },
    get(name) {
      if (name === 'systemPrompt') return systemPrompt
      // 事故现场：apply 阶段拿不到 webServer
      if (name === 'webServer') return options.webServerAtApply === true ? webServer : undefined
      return undefined
    },
    inject(names, callback) {
      seen.injections.push([...names])
      // 真实 Cordis 会在依赖就位时调用回调；这里模拟「稍后就位」。
      const host = {
        webServer,
        systemPrompt,
        logger: { warn: (message) => seen.warnings.push(String(message)) },
        effect(fn, label) {
          seen.effects.push(label)
          return fn()
        },
      }
      callback(host)
      return () => {}
    },
    tools: {
      register(definition) {
        seen.tools.push(definition.name)
        return () => {}
      },
    },
  }
  return { ctx, seen }
}

/** 跑一次 apply 并等初始化落定（初始化里有异步的钥匙箱创建）。 */
async function runApply(options = {}) {
  const { apply } = await import('../index.js')
  const dir = tempRoot()
  const { ctx, seen } = makeCtx(options)
  apply(ctx, { directory: path.join(dir, 'vault'), allowKeychainFallback: true })
  // 让 ready 里的异步初始化跑完，避免临时目录在创建过程中被删。
  await new Promise((resolve) => setTimeout(resolve, 300))
  return seen
}

await test('webServer 一开始就可用时，注册 /api/dsh-sign 前缀路由', async () => {
  const seen = await runApply({ webServerAtApply: true })
  const route = seen.routes.find((candidate) => candidate.path === '/api/dsh-sign')
  assert.ok(route !== undefined, `路由没注册。已注册：${JSON.stringify(seen.routes.map((r) => r.path))}`)
  assert.equal(route.kind, 'prefix')
})

await test('webServer 稍后才就位时，仍然通过 ctx.inject 注册路由（事故回归）', async () => {
  const seen = await runApply({ webServerAtApply: false })
  // 必须走 inject，而不是一次性 ctx.get 拿到 undefined 就放弃
  assert.ok(
    seen.injections.some((names) => names.includes('webServer')),
    `没有通过 ctx.inject 声明 webServer 依赖，注入记录：${JSON.stringify(seen.injections)}`,
  )
  const route = seen.routes.find((candidate) => candidate.path === '/api/dsh-sign')
  assert.ok(
    route !== undefined,
    `webServer 晚到时路由没有注册——这正是面板 404 的根因。已注册：${JSON.stringify(seen.routes.map((r) => r.path))}`,
  )
  assert.equal(route.kind, 'prefix')
  // 这次不应该出现「未挂载 webServer」的误导性警告
  assert.equal(
    seen.warnings.some((message) => message.includes('webServer')),
    false,
    `不该告警：${JSON.stringify(seen.warnings)}`,
  )
})

await test('六个密钥工具都注册了', async () => {
  const seen = await runApply({ webServerAtApply: false })
  for (const name of [
    'secret_list',
    'secret_get',
    'secret_save',
    'secret_delete',
    'secret_request_access',
    'secret_audit',
  ]) {
    assert.ok(seen.tools.includes(name), `缺少工具 ${name}，已注册：${JSON.stringify(seen.tools)}`)
  }
})

await test('注册的路由带 handler，且前缀与客户端一致', async () => {
  const seen = await runApply({ webServerAtApply: false })
  const route = seen.routes.find((candidate) => candidate.path === '/api/dsh-sign')
  assert.equal(typeof route.handler, 'function')
  // 客户端把 /api/dsh-sign 拼在 baseURI 后面；宿主侧必须是同一路径
  assert.equal(route.path, '/api/dsh-sign')
})

/* ----------------------------------------------------------------- 收尾 */

for (const dir of roots) {
  try {
    rmSync(dir, { recursive: true, force: true })
  } catch {
    // 清理失败不影响结论。
  }
}

if (failures > 0) {
  console.error(`\n${failures} 个用例失败`)
  process.exitCode = 1
} else {
  console.log('\n全部用例通过')
}
