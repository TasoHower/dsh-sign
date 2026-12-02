/**
 * dsh-sign —— 插件市场索引的一致性测试。
 *
 * 市场索引最容易出的错不是格式，而是**漂移**：版本号升了、代码提交了，
 * 但 `index.json` 还指着上一次的 commit，用户装到的就是旧代码。
 *
 * 所以这里断言的是「索引与仓库是否描述同一件事」：
 *   1. 格式是 format 1，根级 title 存在；
 *   2. 条目名、版本号与 `package.json` 一致；
 *   3. `source.type` 是 git，地址与 `repository` 一致；
 *   4. 指向的 commit 真实存在、且是 HEAD 的祖先（不是未来或不存在的提交）；
 *   5. icon 不是明文 http。
 *
 * 为什么不断言 commit === HEAD：发布顺序是「提交代码 → 生成索引 → 提交索引」，
 * 提交 `index.json` 本身就会让 HEAD 前移，用 HEAD 比对会永远不一致。索引本就
 * 该指向代码那次提交。
 *
 * 可选的强校验：设置 `DSH_MARKET_INDEX_VALIDATOR` 为
 * `@deepseek-ai/dsh-plugin-market-index` 的 lib/index.js 路径时，会再用 DSH
 * 官方校验器跑一遍。注意该包在 Desktop 里位于 app.asar 内，纯 node 读不了，
 * 需要 `ELECTRON_RUN_AS_NODE=1` 配 DSH 自带的 Electron 可执行文件。
 *
 * 运行：node test/market-index.test.js
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)))
const pkg = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8'))
const index = JSON.parse(readFileSync(path.join(root, 'index.json'), 'utf8'))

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

await test('索引是 format 1，且根级 title 与 description 是双语对象', () => {
  assert.equal(index.format, 1)
  assert.equal(typeof index.title, 'object')
  assert.equal(typeof index.title.en, 'string')
  assert.equal(typeof index.title.zh, 'string')
  assert.equal(typeof index.description.en, 'string')
})

await test('声明的分类包含条目使用的分类', () => {
  const categories = index.metadata?.categories ?? {}
  for (const plugin of index.plugins) {
    assert.ok(
      Object.hasOwn(categories, plugin.metadata.category),
      `分类 ${plugin.metadata.category} 没有在 metadata.categories 里声明`,
    )
  }
})

await test('条目名与版本号与 package.json 一致', () => {
  assert.equal(index.plugins.length, 1, '这个仓库只发布一个插件')
  const plugin = index.plugins[0]
  assert.equal(plugin.name, pkg.name)
  const version = plugin.versions[0]
  assert.equal(version.version, pkg.version, '版本号漂移了：请运行 npm run market')
})

await test('展示信息是双语的，且含图标引用', () => {
  const plugin = index.plugins[0]
  assert.equal(typeof plugin.title.en, 'string')
  assert.equal(typeof plugin.title.zh, 'string')
  assert.equal(typeof plugin.description.en, 'string')
  assert.equal(typeof plugin.description.zh, 'string')
  assert.equal(typeof plugin.icon, 'string')
  assert.equal(/^http:\/\//u.test(plugin.icon), false, '图标必须走 https 或相对路径')
})

await test('source 是 git，地址与 package.json 的 repository 一致', () => {
  const plugin = index.plugins[0]
  const version = plugin.versions[0]
  assert.equal(version.source.type, 'git')
  const repoUrl = typeof pkg.repository === 'string' ? pkg.repository : pkg.repository.url
  const normalized = repoUrl.replace(/^git\+/u, '').replace(/\.git$/u, '')
  assert.equal(version.source.url, normalized)
  assert.equal(plugin.repository.url, normalized)
})

await test('指向的 commit 真实存在，且是 HEAD 的祖先', () => {
  const commit = index.plugins[0].versions[0].source.commit
  assert.match(commit, /^[0-9a-f]{40}$/u, 'commit 必须是 40 位小写十六进制')
  // 存在
  assert.doesNotThrow(() => {
    execFileSync('git', ['cat-file', '-t', commit], { cwd: root, stdio: 'pipe' })
  }, `commit ${commit} 在本仓库不存在`)
  // 是 HEAD 的祖先：若不是，说明索引指向了还没进主线的提交
  assert.doesNotThrow(() => {
    execFileSync('git', ['merge-base', '--is-ancestor', commit, 'HEAD'], { cwd: root, stdio: 'pipe' })
  }, `commit ${commit} 不是 HEAD 的祖先`)
})

await test('声明了 DSH 版本下界', () => {
  const engines = index.plugins[0].versions[0].engines
  assert.equal(typeof engines?.dsh, 'string')
  assert.match(engines.dsh, /^[<>]=?/u, 'engines.dsh 应该是 SemVer 范围')
})

await test('用 DSH 官方校验器复验（设置了 DSH_MARKET_INDEX_VALIDATOR 时）', async () => {
  const validatorPath = process.env.DSH_MARKET_INDEX_VALIDATOR
  if (typeof validatorPath !== 'string' || validatorPath === '') {
    console.log('       （跳过：未设置 DSH_MARKET_INDEX_VALIDATOR）')
    return
  }
  const { parseMarketIndex, marketInstallTarget } = await import(validatorPath)
  const indexUrl = 'https://cdn.jsdelivr.net/gh/TasoHower/dsh-sign@main/index.json'
  const parsed = parseMarketIndex(index, indexUrl)
  const plugin = parsed.plugins[0]
  const target = marketInstallTarget(plugin.name, plugin.versions[0])
  // 装出来的必须是那个固定 commit，而不是浮动分支
  assert.ok(target.spec.endsWith(`#${plugin.versions[0].source.commit}`), `install spec 不对：${target.spec}`)
})

if (failures > 0) {
  console.error(`\n${failures} 个用例失败`)
  process.exitCode = 1
} else {
  console.log('\n全部用例通过')
}
